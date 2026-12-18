// @author kongweiguang

//! Detail pages beyond the overview: snapshots, activity, host interop,
//! image library and task center. They only render snapshots and limitations.

use super::super::activity::{self, ActivityFilter};
use super::super::interop::{PairingCodeState, pairing_countdown, refresh_exec_disclosure};
use super::super::snapshots;
use super::{BusyKind, RetryAction, ShownError, ToastKind, Workbench, now};
use crate::{components, model};
use ::gpui::{AnyElement, Context, IntoElement, ParentElement as _, Styled as _, Window, div, px};
use gpui_kit::component::{
    ActiveTheme as _, Disableable as _, Icon, IconName, Selectable as _, Sizable as _,
    StyledExt as _, WindowExt as _,
    button::{Button, ButtonVariants as _},
    h_flex,
    input::Input,
    v_flex,
};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use taovm_domain::{LifecycleState, Machine, Operation, OperationKind};

impl Workbench {
    /// 快照页（P21b 接入；P21c 合入正式基线）。
    ///
    /// 页面只展示磁盘上的真实事实：一致性阻断、快照清单（含未完成/损坏）、校验
    /// 结果与进度；控制通道受理的复制单独一行并可由用户停止。没有可创建条件时
    /// **只显示一条可执行的阻断说明并隐藏创建入口**（不渲染两个禁用按钮、不弹
    /// “暂不可用”）；已有快照仍可查看与校验。已校验快照提供克隆与单文件便携
    /// 导出；工具栏提供便携导入（先只读预检并确认），并可通过逐次确认对话框执行
    /// 本机就地恢复与删除（控制通道仍不提供这两个动作）。
    pub(super) fn render_snapshots(&self, cx: &mut Context<Self>) -> AnyElement {
        let panel = &self.snapshots;
        let readiness = panel.readiness.clone();
        let library = panel.library.clone();
        let loading = panel.loading;
        let error = panel.error.clone();
        let verify_error = panel.verify_error.clone();
        let action_error = panel.action_error.clone();
        let task_kind = panel.task_kind();
        let progress = panel.progress();
        let external_task = panel.external_task().cloned();
        let clone_status = panel.clone_status.clone();
        let portable_status = panel.portable_status.clone();
        let restore_status = panel.restore_status.clone();
        let busy = panel.busy();
        let label_input = panel.label.clone();
        let offer_create = snapshots::can_offer_create(readiness.as_ref());

        let mut body = v_flex().w_full().gap_3();

        // 目标机器上的持久克隆现场：重开后仍要看到“克隆中/失败/完成”，而不是
        // 一个没有解释的普通机器。状态来自 `clone/clone.json`，不是本进程内存。
        if let Some(status) = clone_status {
            let tone = if status.state == taovm_application::SnapshotCloneState::Complete {
                cx.theme().success
            } else if status.state.is_terminal() {
                cx.theme().warning
            } else {
                cx.theme().muted_foreground
            };
            let mut line = v_flex()
                .w_full()
                .gap_1()
                .p_3()
                .rounded(px(11.))
                .border_1()
                .border_color(cx.theme().border)
                .bg(cx.theme().popover)
                .child(
                    div()
                        .text_size(px(12.))
                        .font_semibold()
                        .text_color(tone)
                        .child(format!(
                            "{} · 来源快照「{}」",
                            status.state.label(),
                            status.snapshot_label
                        )),
                );
            if let Some(message) = status.message.clone() {
                line = line.child(
                    div()
                        .text_size(px(11.5))
                        .line_height(px(17.))
                        .text_color(cx.theme().danger)
                        .child(message),
                );
            }
            if let Some(hint) = status.hint.clone() {
                line = line.child(
                    div()
                        .text_size(px(11.5))
                        .line_height(px(17.))
                        .text_color(cx.theme().muted_foreground)
                        .child(hint),
                );
            }
            for warning in &status.warnings {
                line = line.child(
                    div()
                        .text_size(px(11.5))
                        .line_height(px(17.))
                        .text_color(cx.theme().warning)
                        .child(warning.clone()),
                );
            }
            body = body.child(line);
        }

        // 目标机器上的持久便携导入现场：重开后仍能看到完成/失败/取消与边界提示。
        if let Some(status) = portable_status {
            let tone = if status.state == taovm_application::SnapshotPortableState::Complete {
                cx.theme().success
            } else if status.state.is_terminal() {
                cx.theme().warning
            } else {
                cx.theme().muted_foreground
            };
            let mut line = v_flex()
                .w_full()
                .gap_1()
                .p_3()
                .rounded(px(11.))
                .border_1()
                .border_color(cx.theme().border)
                .bg(cx.theme().popover)
                .child(
                    div()
                        .text_size(px(12.))
                        .font_semibold()
                        .text_color(tone)
                        .child(format!(
                            "{} · 便携包「{}」",
                            status.state.label(),
                            status.package_label
                        )),
                );
            if let Some(message) = status.message.clone() {
                line = line.child(
                    div()
                        .text_size(px(11.5))
                        .line_height(px(17.))
                        .text_color(cx.theme().danger)
                        .child(message),
                );
            }
            if let Some(hint) = status.hint.clone() {
                line = line.child(
                    div()
                        .text_size(px(11.5))
                        .line_height(px(17.))
                        .text_color(cx.theme().muted_foreground)
                        .child(hint),
                );
            }
            for warning in &status.warnings {
                line = line.child(
                    div()
                        .text_size(px(11.5))
                        .line_height(px(17.))
                        .text_color(cx.theme().warning)
                        .child(warning.clone()),
                );
            }
            body = body.child(line);
        }

        // 最近一次快照恢复事务的持久状态：让用户看到“恢复完成/已安全回退”和旧盘
        // 备份目录；路径是机器内相对路径，不展示宿主绝对路径。
        if let Some(status) = restore_status {
            let tone = if status.state == taovm_application::SnapshotRestoreState::Committed {
                cx.theme().success
            } else if status.state.is_terminal() {
                cx.theme().warning
            } else {
                cx.theme().muted_foreground
            };
            let mut card = v_flex()
                .w_full()
                .gap_1()
                .p_3()
                .rounded(px(11.))
                .border_1()
                .border_color(cx.theme().border)
                .bg(cx.theme().popover)
                .child(
                    div()
                        .text_size(px(12.))
                        .font_semibold()
                        .text_color(tone)
                        .child(format!(
                            "{} · 快照「{}」",
                            status.state.label(),
                            status.snapshot_label
                        )),
                );
            if let Some(backup) = status.backup_relative.clone() {
                card = card.child(
                    div()
                        .text_size(px(11.5))
                        .line_height(px(17.))
                        .text_color(cx.theme().muted_foreground)
                        .child(format!("旧盘与旧启动链备份：{backup}")),
                );
            }
            if let Some(message) = status.message.clone() {
                card = card.child(
                    div()
                        .text_size(px(11.5))
                        .line_height(px(17.))
                        .text_color(cx.theme().muted_foreground)
                        .child(message),
                );
            }
            if let Some(hint) = status.hint.clone() {
                card = card.child(
                    div()
                        .text_size(px(11.5))
                        .line_height(px(17.))
                        .text_color(cx.theme().warning)
                        .child(hint),
                );
            }
            body = body.child(card);
        }

        // 1) 无法创建时把阻断项逐条列出：用户需要知道下一步做什么。
        if let Some(readiness) = readiness.as_ref()
            && !readiness.ready
        {
            let mut blockers = v_flex()
                .w_full()
                .gap_2()
                .p_4()
                .rounded(px(11.))
                .border_1()
                .border_color(cx.theme().warning.alpha(0.5))
                .bg(cx.theme().warning.alpha(0.08));
            blockers = blockers.child(
                div()
                    .text_size(px(12.5))
                    .font_semibold()
                    .text_color(cx.theme().warning)
                    .child("暂时无法创建快照"),
            );
            for blocker in &readiness.blockers {
                blockers = blockers.child(
                    v_flex()
                        .w_full()
                        .min_w(px(0.))
                        .gap_0p5()
                        .child(
                            div()
                                .w_full()
                                .min_w(px(0.))
                                .text_size(px(12.))
                                .font_medium()
                                .child(blocker.message.clone()),
                        )
                        .child(
                            div()
                                .w_full()
                                .min_w(px(0.))
                                .text_size(px(11.5))
                                .line_height(px(17.))
                                .text_color(cx.theme().muted_foreground)
                                .child(blocker.hint.clone()),
                        ),
                );
            }
            body = body.child(blockers);
        }

        // 2) 已核对通过的证据：让“可以创建”可复核，而不是一句口号。
        if let Some(readiness) = readiness.as_ref()
            && readiness.ready
            && !readiness.evidence.is_empty()
        {
            body = body.child(
                v_flex()
                    .w_full()
                    .gap_1()
                    .p_3()
                    .rounded(px(11.))
                    .border_1()
                    .border_color(cx.theme().border)
                    .bg(cx.theme().popover)
                    .child(div().text_size(px(12.)).font_semibold().child("一致性证据"))
                    .child(
                        div()
                            .text_size(px(11.5))
                            .line_height(px(17.))
                            .text_color(cx.theme().muted_foreground)
                            .child(readiness.evidence.join(" · ")),
                    ),
            );
        }

        // 3) 工具栏：名称输入 + 创建/刷新/取消。只有就绪时才出现创建控件，
        // 且整个空态不再重复第二个“创建快照”按钮。
        let mut toolbar = h_flex().w_full().items_center().gap_2();
        if offer_create && let Some(input) = label_input {
            toolbar = toolbar.child(
                div()
                    .flex_1()
                    .min_w(px(180.))
                    .child(Input::new(&input).small().w_full()),
            );
        }
        let create_label = if busy && task_kind == Some(snapshots::SnapshotTaskKind::Create) {
            "正在创建…"
        } else {
            "创建快照"
        };
        let create = Button::new("snapshot-create")
            .secondary()
            .icon(IconName::Plus)
            .label(create_label)
            .disabled(busy)
            .on_click(cx.listener(|this, _, _window, cx| {
                let Some(machine) = this.selected_machine() else {
                    return;
                };
                this.start_snapshot_create(&machine, None, cx);
            }));
        if offer_create {
            toolbar = toolbar.child(create);
        }
        toolbar = toolbar.child(
            Button::new("snapshot-portable-import")
                .ghost()
                .label("导入便携包…")
                .disabled(busy)
                .on_click(cx.listener(|this, _, window, cx| {
                    this.pick_snapshot_portable_import(window, cx)
                })),
        );
        toolbar = toolbar.child(
            Button::new("snapshot-refresh")
                .ghost()
                .icon(IconName::RefreshCw)
                .label("刷新")
                .disabled(busy)
                .on_click(cx.listener(|this, _, _window, cx| this.refresh_snapshots(cx))),
        );
        if busy {
            toolbar = toolbar.child(
                Button::new("snapshot-cancel")
                    .ghost()
                    .label("取消")
                    .on_click(cx.listener(|this, _, _window, cx| this.cancel_snapshot_task(cx))),
            );
        }
        body = body.child(toolbar);

        // 4) 进度：只显示阶段与真实字节，不插值；外部（控制通道受理）的任务
        // 单独一行并给出用户取消入口——一键停止 AI 控制不能只停在“阻止新动作”。
        if let (Some(kind), Some(progress)) = (task_kind, progress) {
            body = body.child(
                v_flex()
                    .w_full()
                    .gap_1()
                    .p_3()
                    .rounded(px(11.))
                    .border_1()
                    .border_color(cx.theme().border)
                    .child(
                        h_flex()
                            .w_full()
                            .items_center()
                            .justify_between()
                            .child(div().text_size(px(12.)).font_medium().child(format!(
                                "{} · {}",
                                kind.label(),
                                snapshots::progress_text(progress)
                            )))
                            .child(
                                div()
                                    .text_size(px(11.5))
                                    .text_color(cx.theme().muted_foreground)
                                    .child("取消只会停在安全块边界"),
                            ),
                    )
                    .child(snapshots::progress_bar(cx, progress)),
            );
        }
        if let Some(external) = external_task {
            let progress = taovm_application::SnapshotProgress {
                phase: external.phase,
                bytes_done: external.bytes_done,
                bytes_total: external.bytes_total,
                written_bytes: external.written_bytes,
            };
            let mut line = h_flex()
                .w_full()
                .items_center()
                .justify_between()
                .gap_2()
                .child(div().flex_1().text_size(px(12.)).child(format!(
                    "后台{}（AI 受理）· {}",
                    external.task_kind.label(),
                    snapshots::progress_text(progress)
                )));
            if !external.cancel_requested {
                line = line.child(
                    Button::new("snapshot-cancel-external")
                        .ghost()
                        .label("停止")
                        .on_click(
                            cx.listener(|this, _, _window, cx| this.cancel_external_snapshot(cx)),
                        ),
                );
            } else {
                line = line.child(
                    div()
                        .text_size(px(11.5))
                        .text_color(cx.theme().muted_foreground)
                        .child("已请求停止"),
                );
            }
            body = body.child(
                v_flex()
                    .w_full()
                    .gap_1()
                    .p_3()
                    .rounded(px(11.))
                    .border_1()
                    .border_color(cx.theme().border)
                    .bg(cx.theme().popover)
                    .child(line)
                    .child(snapshots::progress_bar(cx, progress)),
            );
        }

        // 5) 错误保留稳定码与建议；动作错误不会因随后的状态刷新被清掉。
        if let Some(error) = error.or(verify_error).or(action_error) {
            body = body.child(components::notice_panel(
                cx,
                format!("{}（{}）", error.message, error.code),
                error
                    .hint
                    .clone()
                    .unwrap_or_else(|| "确认原因后再重试；不会自动删除任何内容".into()),
            ));
        }

        // 6) 列表。
        let entries = library
            .as_ref()
            .map(|library| library.entries.clone())
            .unwrap_or_default();
        let issues = library
            .as_ref()
            .map(|library| library.issues.clone())
            .unwrap_or_default();
        if entries.is_empty() && issues.is_empty() {
            // 未就绪时上方阻断已经给出唯一可执行的下一步；这里不再重复空态文案，
            // 也不放第二个创建按钮。读取中/就绪时才显示空态。
            if offer_create || loading || readiness.is_none() {
                let hint = snapshots::empty_hint(readiness.as_ref());
                body = body.child(components::empty_state(
                    cx,
                    IconName::GalleryVerticalEnd,
                    if loading {
                        "正在读取快照…"
                    } else {
                        "还没有快照"
                    },
                    hint,
                    None,
                ));
            }
        }
        for entry in entries {
            body = body.child(self.render_snapshot_row(entry, busy, cx));
        }
        if !issues.is_empty() {
            let mut panel = v_flex()
                .w_full()
                .gap_1()
                .p_3()
                .rounded(px(11.))
                .border_1()
                .border_color(cx.theme().border)
                .child(
                    div()
                        .text_size(px(12.))
                        .font_semibold()
                        .child("无法解析的快照目录（不会被删除）"),
                );
            for issue in issues {
                panel = panel.child(
                    div()
                        .text_size(px(11.5))
                        .line_height(px(17.))
                        .text_color(cx.theme().muted_foreground)
                        .child(format!(
                            "{}：{}",
                            if issue.name.is_empty() {
                                "(未知)"
                            } else {
                                &issue.name
                            },
                            issue.message
                        )),
                );
            }
            body = body.child(panel);
        }

        body.into_any_element()
    }

    /// 一行快照：状态、时间、大小、摘要、校验结果与可用动作。
    ///
    /// 为什么把“未完成/损坏”放在同一行而不是隐藏：重启后用户需要看到上次失败
    /// 的现场，并能直接重试，而不是只看到一个“没有快照”的空页面。
    fn render_snapshot_row(
        &self,
        entry: taovm_application::SnapshotEntry,
        busy: bool,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let state = entry.state;
        let state_color = if entry.is_usable() {
            cx.theme().success
        } else if state.is_retriable() {
            cx.theme().warning
        } else {
            cx.theme().muted_foreground
        };
        let created = model::relative_time(entry.created_at, now());
        let size = format!(
            "{:.1} GiB（实际写入 {:.1} GiB）",
            entry.disk_bytes as f64 / (1024.0 * 1024.0 * 1024.0),
            entry.stored_bytes as f64 / (1024.0 * 1024.0 * 1024.0),
        );
        let checksum = entry
            .checksum_sha256
            .as_ref()
            .map(|value| format!("SHA-256 {}…", value.get(..12).unwrap_or(value)))
            .unwrap_or_else(|| "未计算摘要".to_owned());
        let verify = match (entry.verified_at, entry.verify_ok) {
            (Some(_), Some(true)) => "上次校验通过",
            (Some(_), Some(false)) => "上次校验未通过",
            _ => "尚未校验",
        };

        let mut row = v_flex()
            .w_full()
            .gap_1()
            .p_3()
            .rounded(px(11.))
            .border_1()
            .border_color(cx.theme().border)
            .bg(cx.theme().popover)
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
                                    .text_size(px(13.))
                                    .font_semibold()
                                    .child(entry.label.clone()),
                            )
                            .child(
                                div()
                                    .px_2()
                                    .py_0p5()
                                    .rounded(px(9999.))
                                    .bg(state_color.alpha(0.14))
                                    .text_size(px(11.5))
                                    .text_color(state_color)
                                    .child(state.label()),
                            ),
                    )
                    .child(
                        div()
                            .text_size(px(11.5))
                            .text_color(cx.theme().muted_foreground)
                            .child(format!("{created} · 第 {} 次尝试", entry.attempt)),
                    ),
            )
            .child(
                div()
                    .text_size(px(11.5))
                    .line_height(px(17.))
                    .text_color(cx.theme().muted_foreground)
                    .child(format!("{size} · {checksum} · {verify}")),
            );
        if let Some(issue) = entry.issue.clone() {
            row = row.child(
                div()
                    .text_size(px(11.5))
                    .line_height(px(17.))
                    .text_color(cx.theme().warning)
                    .child(issue),
            );
        }
        // 已发布但辅助步骤失败的告警：条目仍可用，但必须提示用户复核。
        for warning in &entry.warnings {
            row = row.child(
                div()
                    .text_size(px(11.5))
                    .line_height(px(17.))
                    .text_color(cx.theme().warning)
                    .child(warning.clone()),
            );
        }

        let mut actions = h_flex().gap_2();
        if entry.can_retry() {
            // 闭包必须拿住一份完整条目（标题与标识）才能发起重试；原条目还要用于
            // 下面的“校验”按钮，所以先克隆。
            let retry_entry = entry.clone();
            actions = actions.child(
                Button::new(format!("snapshot-retry-{}", entry.id.canonical()))
                    .small()
                    .secondary()
                    .label("重试")
                    .disabled(busy)
                    .on_click(cx.listener(move |this, _, _window, cx| {
                        let Some(machine) = this.selected_machine() else {
                            return;
                        };
                        this.start_snapshot_create(&machine, Some(retry_entry.clone()), cx);
                    })),
            );
        }
        if entry.is_usable() {
            let id = entry.id;
            actions = actions.child(
                Button::new(format!("snapshot-verify-{}", entry.id.canonical()))
                    .small()
                    .ghost()
                    .label("校验")
                    .disabled(busy)
                    .on_click(cx.listener(move |this, _, _window, cx| {
                        let Some(machine) = this.selected_machine() else {
                            return;
                        };
                        this.start_snapshot_verify(&machine, id, cx);
                    })),
            );
        }
        if entry.can_clone() {
            let clone_entry = entry.clone();
            actions = actions.child(
                Button::new(format!("snapshot-clone-{}", entry.id.canonical()))
                    .small()
                    .secondary()
                    .label("克隆…")
                    .disabled(busy)
                    .on_click(cx.listener(move |this, _, window, cx| {
                        let Some(machine) = this.selected_machine() else {
                            return;
                        };
                        this.confirm_snapshot_clone(&machine, clone_entry.clone(), window, cx);
                    })),
            );
            let export_entry = entry.clone();
            actions = actions.child(
                Button::new(format!("snapshot-export-{}", entry.id.canonical()))
                    .small()
                    .ghost()
                    .label("导出…")
                    .disabled(busy)
                    .on_click(cx.listener(move |this, _, window, cx| {
                        let Some(machine) = this.selected_machine() else {
                            return;
                        };
                        this.start_snapshot_portable_export_pick(
                            &machine,
                            export_entry.clone(),
                            window,
                            cx,
                        );
                    })),
            );
        } else if entry.is_usable()
            && let Some(reason) = entry.clone_blocker.clone()
        {
            // 校验通过但缺少引导卷/运行时绑定的旧快照：给出唯一、可执行的下一步，
            // 而不是渲染一个点了也没有用的克隆按钮。
            actions = actions.child(
                div()
                    .text_size(px(11.5))
                    .line_height(px(17.))
                    .text_color(cx.theme().muted_foreground)
                    .child(reason),
            );
        }
        if entry.can_restore() {
            let restore_entry = entry.clone();
            actions = actions.child(
                Button::new(format!("snapshot-restore-{}", entry.id.canonical()))
                    .small()
                    .secondary()
                    .label("恢复…")
                    .disabled(busy)
                    .on_click(cx.listener(move |this, _, window, cx| {
                        let Some(machine) = this.selected_machine() else {
                            return;
                        };
                        this.confirm_snapshot_restore(&machine, restore_entry.clone(), window, cx);
                    })),
            );
        }
        {
            // 删除对完整/未完成条目都开放，但必须经过逐次确认并绑定当前修订与
            // 条目事实；损坏目录不在 entries 列表里，只作为 issue 保留不可删除。
            let delete_entry = entry.clone();
            actions = actions.child(
                Button::new(format!("snapshot-delete-{}", entry.id.canonical()))
                    .small()
                    .ghost()
                    .label("删除…")
                    .disabled(busy)
                    .on_click(cx.listener(move |this, _, window, cx| {
                        let Some(machine) = this.selected_machine() else {
                            return;
                        };
                        this.confirm_snapshot_delete(&machine, delete_entry.clone(), window, cx);
                    })),
            );
        }
        row.child(actions).into_any_element()
    }

    /// 按机器活动页：真实 SQLite 时间线、按日期分组、分类筛选、刷新与打开日志。
    ///
    /// 空态区分“从未有活动”和“当前分类无匹配”；读取失败保留旧列表并给出
    /// 重试按钮，绝不让错误伪装成“没有记录”。时间线只显示应用层封闭事件
    /// 的中文摘要与稳定结果码，不渲染数据库原始 detail。
    pub(crate) fn render_activity(&self, machine: &Machine, cx: &mut Context<Self>) -> AnyElement {
        let panel = &self.activity;
        let machine_id = machine.id();
        let current = now();
        let total = panel.entries.as_ref().map(Vec::len).unwrap_or(0);
        let visible = panel.visible_entries();
        let visible_records: Vec<_> = visible.into_iter().cloned().collect();
        let mut body = v_flex().w_full().gap_3();

        let mut filters = h_flex()
            .items_center()
            .gap_0p5()
            .p_0p5()
            .rounded(px(8.))
            .border_1()
            .border_color(cx.theme().border)
            .bg(cx.theme().muted)
            .flex_wrap();
        for filter in ActivityFilter::ALL {
            let selected = panel.filter == filter;
            filters = filters.child(
                Button::new(format!("activity-filter-{}", filter.label()))
                    .small()
                    .compact()
                    .selected(selected)
                    .when(selected, |this| this.primary().font_semibold())
                    .when(!selected, |this| {
                        this.ghost().text_color(cx.theme().muted_foreground)
                    })
                    .label(filter.label())
                    .accessibility_label(format!("筛选活动：{}", filter.label()))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.activity.filter = filter;
                        cx.notify();
                    })),
            );
        }
        let refresh = Button::new("activity-refresh")
            .ghost()
            .small()
            .icon(IconName::RefreshCw)
            .label("刷新")
            .disabled(panel.loading)
            .on_click(cx.listener(move |this, _, _, cx| this.refresh_activity_for(machine_id, cx)));
        let open_log = Button::new("activity-open-log")
            .secondary()
            .small()
            .icon(IconName::ExternalLink)
            .label("打开日志")
            .on_click(cx.listener(move |this, _, window, cx| {
                // The timeline is modal now; close it before opening the log
                // viewer so two modal layers never compete for focus.
                window.close_dialog(cx);
                this.open_activity_log_dialog_for(machine_id, window, cx);
            }));

        let heading = v_flex()
            .gap_0p5()
            .child(
                div()
                    .text_size(px(13.))
                    .font_semibold()
                    .text_color(cx.theme().foreground)
                    .child("活动记录"),
            )
            .child(
                div()
                    .text_size(px(11.5))
                    .text_color(cx.theme().muted_foreground)
                    .child(activity::activity_count_label(
                        panel.filter,
                        visible_records.len(),
                        total,
                    )),
            );
        body = body.child(
            h_flex()
                .w_full()
                .items_center()
                .justify_between()
                .gap_3()
                .flex_wrap()
                .child(heading)
                .child(
                    h_flex()
                        .items_center()
                        .gap_2()
                        .flex_wrap()
                        .child(filters)
                        .child(refresh)
                        .child(open_log),
                ),
        );

        if let Some(error) = panel.error.clone() {
            let retry = Button::new("activity-retry")
                .secondary()
                .small()
                .label("重试")
                .disabled(panel.loading)
                .on_click(
                    cx.listener(move |this, _, _, cx| this.refresh_activity_for(machine_id, cx)),
                );
            let banner = h_flex()
                .w_full()
                .items_start()
                .gap_3()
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
                        .flex_1()
                        .min_w(px(0.))
                        .gap_1()
                        .child(
                            div()
                                .text_size(px(12.))
                                .font_semibold()
                                .text_color(cx.theme().danger)
                                .child("活动记录读取失败"),
                        )
                        .child(
                            div()
                                .text_size(px(11.5))
                                .text_color(cx.theme().muted_foreground)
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
                .child(retry);
            body = body.child(banner);
        }

        if panel.loading && panel.entries.is_none() {
            body = body.child(
                components::card(cx).child(
                    v_flex()
                        .w_full()
                        .items_center()
                        .justify_center()
                        .gap_2()
                        .p_8()
                        .child(
                            Icon::new(IconName::Loader)
                                .size(px(20.))
                                .text_color(cx.theme().ring),
                        )
                        .child(
                            div()
                                .text_size(px(12.))
                                .text_color(cx.theme().muted_foreground)
                                .child("正在读取活动记录…"),
                        ),
                ),
            );
            return body.into_any_element();
        }

        let Some(entries) = panel.entries.as_ref() else {
            return body.into_any_element();
        };
        if entries.is_empty() {
            let action = Button::new("activity-empty-refresh")
                .secondary()
                .small()
                .label("刷新")
                .on_click(
                    cx.listener(move |this, _, _, cx| this.refresh_activity_for(machine_id, cx)),
                );
            return body
                .child(
                    components::card(cx).child(components::empty_state(
                        cx,
                        IconName::Inbox,
                        "还没有活动记录",
                        format!(
                            "「{}」的真实动作会记录在这里：启动、停止、安装/试用任务、快照、异常与接管。",
                            machine.name().as_str()
                        ),
                        Some(action.into_any_element()),
                    )),
                )
                .into_any_element();
        }
        if visible_records.is_empty() {
            let action = Button::new("activity-show-all")
                .secondary()
                .small()
                .label("查看全部")
                .on_click(cx.listener(|this, _, _, cx| {
                    this.activity.filter = ActivityFilter::All;
                    cx.notify();
                }));
            return body
                .child(components::card(cx).child(components::empty_state(
                    cx,
                    IconName::Inbox,
                    "该分类暂无记录",
                    "切换到“全部”查看其他类型的记录。",
                    Some(action.into_any_element()),
                )))
                .into_any_element();
        }

        let groups = activity::group_by_day(&visible_records, current);
        let mut timeline = v_flex().w_full().gap_2();
        for group in groups {
            let mut section = v_flex().w_full().gap_0p5();
            section = section.child(
                div()
                    .px_1()
                    .pb_1()
                    .border_b_1()
                    .border_color(cx.theme().border)
                    .text_size(px(11.))
                    .font_semibold()
                    .text_color(cx.theme().muted_foreground)
                    .child(group.label),
            );
            for entry in group.entries {
                let (color, background) = match entry.severity() {
                    taovm_application::ActivitySeverity::Error => {
                        (cx.theme().danger, cx.theme().danger.alpha(0.10))
                    }
                    taovm_application::ActivitySeverity::Warning => {
                        (cx.theme().warning, cx.theme().warning.alpha(0.14))
                    }
                    taovm_application::ActivitySeverity::Success => {
                        (cx.theme().success, cx.theme().success.alpha(0.12))
                    }
                    taovm_application::ActivitySeverity::Info => {
                        (cx.theme().ring, cx.theme().accent)
                    }
                };
                let mut text = v_flex().flex_1().min_w(px(0.)).gap_0p5().child(
                    div()
                        .text_size(px(12.))
                        .font_medium()
                        .text_color(cx.theme().foreground)
                        .child(entry.label()),
                );
                if let Some(code) = entry.detail_code.clone() {
                    text = text.child(
                        div()
                            .w_full()
                            .min_w(px(0.))
                            .overflow_hidden()
                            .truncate()
                            .text_size(px(10.5))
                            .font_family("Cascadia Mono")
                            .text_color(cx.theme().muted_foreground)
                            .child(code),
                    );
                }
                section = section.child(
                    h_flex()
                        .w_full()
                        .items_start()
                        .gap_3()
                        .px_2()
                        .py_2()
                        .border_b_1()
                        .border_color(cx.theme().border.alpha(0.55))
                        .child(
                            div()
                                .size(px(22.))
                                .flex_shrink_0()
                                .rounded(px(6.))
                                .bg(background)
                                .flex()
                                .items_center()
                                .justify_center()
                                .child(
                                    Icon::new(activity::activity_icon(entry.kind))
                                        .size(px(12.))
                                        .text_color(color),
                                ),
                        )
                        .child(text)
                        .child(
                            div()
                                .flex_shrink_0()
                                .text_size(px(10.5))
                                .text_color(cx.theme().muted_foreground)
                                .child(model::relative_time(entry.at, current)),
                        ),
                );
            }
            timeline = timeline.child(section);
        }
        body =
            body.child(components::card(cx).child(v_flex().w_full().px_3().py_2().child(timeline)));
        body.child(
            div()
                .text_size(px(11.))
                .line_height(px(17.))
                .text_color(cx.theme().muted_foreground)
                .child("只读时间线；不含剪贴板、路径、命令行、密钥或错误原文。"),
        )
        .into_any_element()
    }

    /// 按实际快照显示互通状态。配对进行时将首次配对放在状态卡下方，便于看到时限。
    pub(super) fn render_interop(&self, cx: &mut Context<Self>) -> AnyElement {
        use super::super::interop::{
            InteropAccessInfoState, InteropConfirm, capability_label, channel_state_label,
            close_reason_label, not_connected_hint, not_running_hint, recoverable_port_error_code,
            refresh_countdown, short_fingerprint, show_bootstrap_card, show_boundary_notes,
            show_maintenance_actions, show_paired_guests_card, text_blocker_label,
            text_direction_label, text_error_label,
        };
        use taovm_application::GuestStepState;

        let snapshot = self.interop_snapshot().cloned();
        let code_state = self.interop_code_state();
        let error = self.interop_error().cloned();
        let confirm = self.interop_confirm().cloned();
        let loading = self.interop_loading();
        let busy = self.busy.is_some();

        // Capability chips keep the raw protocol names visible in the tooltip; the
        // label explains what the capability means today.
        let chips = |names: &[String], cx: &Context<Self>| {
            let mut row = h_flex().flex_wrap().gap_1p5();
            for name in names {
                let label = capability_label(name);
                row = row.child(
                    div()
                        .id(format!("interop-cap-{name}"))
                        .px_2()
                        .py_0p5()
                        .rounded(px(9999.))
                        .border_1()
                        .border_color(cx.theme().border)
                        .bg(cx.theme().muted)
                        .text_size(px(11.))
                        .text_color(cx.theme().muted_foreground)
                        .aria_label(name.clone())
                        .child(label),
                );
            }
            row
        };

        let state_chip = |state: GuestStepState, cx: &Context<Self>| {
            let (color, background) = match state {
                GuestStepState::Ready => (cx.theme().success, cx.theme().success.alpha(0.12)),
                GuestStepState::NeedsUser => (cx.theme().ring, cx.theme().accent),
                GuestStepState::Unavailable => (cx.theme().danger, cx.theme().danger.alpha(0.10)),
                GuestStepState::Unverified => (cx.theme().warning, cx.theme().warning.alpha(0.14)),
            };
            div()
                .px_2()
                .py_0p5()
                .rounded(px(9999.))
                .bg(background)
                .text_size(px(11.))
                .text_color(color)
                .child(state.label())
        };

        let mut page = v_flex().w_full().gap_4();

        // Header: the only primary action on this page is starting pairing, and
        // it is disabled until the application says the preconditions hold.
        let can_begin = snapshot
            .as_ref()
            .is_some_and(|snapshot| snapshot.can_begin_pairing);
        let window_open = snapshot
            .as_ref()
            .is_some_and(|snapshot| snapshot.channel.pairing.is_some());
        let begin_label = if window_open {
            "重新生成配对码"
        } else {
            "开始首次配对"
        };
        let begin = Button::new("interop-begin")
            .primary()
            .small()
            .label(begin_label)
            .disabled(!can_begin || busy || loading)
            .on_click(cx.listener(|this, _, _, cx| this.interop_begin_pairing(cx)));
        let refresh = Button::new("interop-refresh")
            .ghost()
            .small()
            .icon(IconName::RefreshCw)
            .label("刷新")
            .disabled(loading)
            .on_click(cx.listener(|this, _, _, cx| this.refresh_interop(cx)));
        // 关机时配对入口不可用，不再摆一个永远禁用的主按钮；页面内的提示
        // 会告诉用户先启动或先安装。
        let show_begin = snapshot.as_ref().is_none_or(|snapshot| {
            matches!(
                snapshot.lifecycle,
                LifecycleState::Running | LifecycleState::Paused
            )
        });
        let mut header_actions = h_flex().gap_2().child(refresh);
        if show_begin {
            header_actions = header_actions.child(begin);
        }
        page = page.child(
            h_flex()
                .items_center()
                .justify_between()
                .gap_3()
                .child(div().text_size(px(16.)).font_semibold().child("宿主互通"))
                .child(header_actions),
        );

        // 失败时保留可执行提示；原始 wire code 留给诊断入口，不进入默认视图。
        if let Some(error) = &error {
            page = page.child(
                v_flex()
                    .gap_1()
                    .p_3()
                    .rounded(px(8.))
                    .border_1()
                    .border_color(cx.theme().danger.alpha(0.35))
                    .bg(cx.theme().danger.alpha(0.08))
                    .child(
                        div()
                            .text_size(px(12.))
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
                    }),
            );
        }

        // Inline confirmation: destructive actions never fire from a single click.
        if let Some(confirm) = confirm {
            let (title, body, action_label) = match &confirm {
                InteropConfirm::Revoke { short, .. } => (
                    "撤销这个来宾身份？".to_owned(),
                    format!(
                        "指纹 {short} 将立即失效，已建立的连接会被关闭；重新使用需要新的配对码与用户确认。"
                    ),
                    "确认撤销",
                ),
                InteropConfirm::StopChannel => (
                    "停止来访通道？".to_owned(),
                    "监听与会话会关闭；持久身份与已配对记录保留，下次运行可重新连接。".to_owned(),
                    "确认停止",
                ),
                InteropConfirm::ResetIdentity => (
                    "重置本机通道身份？".to_owned(),
                    "宿主身份与全部配对记录会被删除，所有来宾必须用新的配对码重新配对。这不会放宽认证要求，也不会删除虚拟机或磁盘。"
                        .to_owned(),
                    "确认重置",
                ),
                InteropConfirm::ResetPort => (
                    "重置通道端口？".to_owned(),
                    "下次启动会重新选取回环端口；已配对记录与宿主身份保留，但来宾配置里的端点需要更新。这不会删除虚拟机或磁盘。"
                        .to_owned(),
                    "确认重置端口",
                ),
            };
            page = page.child(
                v_flex()
                    .gap_2()
                    .p_3()
                    .rounded(px(8.))
                    .border_1()
                    .border_color(cx.theme().warning.alpha(0.45))
                    .bg(cx.theme().warning.alpha(0.08))
                    .child(div().text_size(px(12.)).font_semibold().child(title))
                    .child(
                        div()
                            .text_size(px(11.5))
                            .text_color(cx.theme().muted_foreground)
                            .child(body),
                    )
                    .child(
                        h_flex()
                            .gap_2()
                            .child(
                                Button::new("interop-confirm")
                                    .secondary()
                                    .small()
                                    .label(action_label)
                                    .disabled(busy)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.interop_confirm_action(cx)
                                    })),
                            )
                            .child(
                                Button::new("interop-dismiss")
                                    .ghost()
                                    .small()
                                    .label("取消")
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.interop_dismiss_confirm(cx)
                                    })),
                            ),
                    ),
            );
        }

        let Some(snapshot) = snapshot else {
            page = page.child(components::notice_panel(
                cx,
                if loading {
                    "正在读取互通状态…"
                } else {
                    "还没有互通状态"
                },
                "打开互通页会读取真实状态；未启动通道时这里不会显示“已监听”或“已配对”。",
            ));
            return page.into_any_element();
        };

        let channel = &snapshot.channel;
        let running = matches!(
            snapshot.lifecycle,
            LifecycleState::Running | LifecycleState::Paused
        );
        // 接入信息只在“运行且有真实可抄值/配对引导”或“可恢复端口异常”时出现；
        // 关机且未安装时不再用空横线占位字段铺满整页。状态完全来自快照证据。
        let access_state = InteropAccessInfoState::from_snapshot(
            &snapshot,
            error.as_ref().map(|error| error.code.as_ref()),
        );
        let port_anomaly_message = if access_state.port_anomaly {
            error
                .as_ref()
                .filter(|error| recoverable_port_error_code(error.code.as_ref()))
                .map(|error| error.message.to_string())
                .or_else(|| channel.listener_error.clone())
                .or_else(|| {
                    channel
                        .last_failure
                        .as_ref()
                        .filter(|failure| recoverable_port_error_code(&failure.code))
                        .map(|failure| failure.action.clone())
                })
                .or_else(|| {
                    snapshot
                        .blockers
                        .iter()
                        .find(|blocker| {
                            blocker.code == taovm_application::GuestBlockerCode::ListenerFailed
                        })
                        .map(|blocker| format!("{}：{}", blocker.message, blocker.hint))
                })
                .unwrap_or_else(|| "通道端口存在可恢复异常；请重置通道端口后重试。".to_owned())
        } else {
            String::new()
        };

        if !running {
            // 关机、启动中、停止中与未知状态的下一步不同：只给一句与当前
            // 生命周期匹配的可执行提示，不逐条列举阻断原因或原始原因码。
            page = page.child(
                components::card(cx).child(
                    v_flex()
                        .p_4()
                        .gap_2()
                        .child(components::card_header(
                            cx,
                            format!("虚拟机{}", snapshot.lifecycle.label()),
                        ))
                        .child(
                            div()
                                .text_size(px(12.))
                                .line_height(px(18.))
                                .text_color(cx.theme().foreground)
                                .child(not_running_hint(snapshot.lifecycle)),
                        ),
                ),
            );
        } else {
            // 运行中：状态只保留用户能理解的三项；代次、主机身份等诊断字段
            // 不再默认铺开，需要核对的指纹放在配对窗口里。
            let mut status_card = v_flex()
                .p_4()
                .gap_2()
                .child(components::card_header(cx, "状态"))
                .child(components::info_row(
                    cx,
                    "虚拟机",
                    snapshot.lifecycle.label(),
                    false,
                ))
                .child(components::info_row(
                    cx,
                    "通道",
                    channel_state_label(channel),
                    false,
                ));
            if channel.listening
                && let Some(address) = &channel.address
            {
                status_card =
                    status_card.child(components::info_row(cx, "监听地址", address.clone(), true));
            }
            if channel.registry_error.is_some() {
                status_card = status_card.child(
                    div()
                        .text_size(px(11.5))
                        .text_color(cx.theme().warning)
                        .child("配对记录读取失败，下面的列表可能不完整；可在「诊断」中查看详情。"),
                );
            }
            page = page.child(components::card(cx).child(status_card));

            let mut pairing_card = Some(Self::render_first_pairing(
                cx,
                channel,
                &code_state,
                can_begin,
                busy,
            ));
            if window_open || matches!(code_state, PairingCodeState::Active { .. }) {
                page = page.children(pairing_card.take());
            }

            // 2.5) 待批准的续接请求：用户必须看清设备身份与单次会话确认信息后显式决定。
            let pending_poll_paused = self.interop_pending_poll_exhausted();
            if let Some(request) = channel.pending_refresh.clone() {
                let approve_id = request.request_id.clone();
                let reject_id = request.request_id.clone();
                let restart_id = request.request_id.clone();
                let remaining_seconds = refresh_countdown(&request, now());
                let expired = remaining_seconds == 0;
                let exec_disclosure = refresh_exec_disclosure(&request);
                let exec_acknowledged = self.interop_refresh_exec_acknowledged(&request);
                let mut pending_card = v_flex()
                    .p_4()
                    .gap_2()
                    .child(components::card_header(cx, "请求接入（需要你批准）"))
                    .child(
                        div()
                            .text_size(px(11.5))
                            .text_color(cx.theme().muted_foreground)
                            .child("一台已配对设备请求接入本次运行。已配对只证明它持有长期身份密钥，**长期密钥本身不足以自动接入**：这次运行仍需要你在这里显式允许。批准只绑定当前这一次活跃会话，连接结束、超时或拒绝后立即作废，且只使用一次；不会自动代批，命令行或 MCP 也没有入口。旧快照同样需要你就新请求作出决定。"),
                    )
                    .child(
                        div()
                            .text_size(px(11.5))
                            .text_color(cx.theme().muted_foreground)
                            .child("下方 6 位单次会话确认码只在发起请求的来宾进程内存、交互终端/系统界面与这里出现；TaoVM 不把它写入文件、事件或日志。若来宾是后台代理且没有可用交互终端，它不会显示代码，此时只在你确认请求来自预期来宾程序时允许。注意：TaoVM 无法区分同一来宾用户下的所有进程，同一用户的另一个进程也可能先发起请求并让你看到它自己的新码；只批准你正在等待的那次接入。"),
                    )
                    .child(components::info_row(
                        cx,
                        "本次协商能力",
                        exec_disclosure.capabilities_line.clone(),
                        true,
                    ))
                    .child(components::info_row(
                        cx,
                        "命令执行能力",
                        exec_disclosure.exec_summary.clone(),
                        false,
                    ))
                    .child(
                        v_flex()
                            .gap_1()
                            .p_3()
                            .rounded(px(8.))
                            .border_1()
                            .border_color(if exec_disclosure.negotiated {
                                cx.theme().warning.alpha(0.45)
                            } else {
                                cx.theme().border
                            })
                            .bg(if exec_disclosure.negotiated {
                                cx.theme().warning.alpha(0.08)
                            } else {
                                cx.theme().muted
                            })
                            .child(
                                div()
                                    .text_size(px(12.))
                                    .font_semibold()
                                    .text_color(if exec_disclosure.negotiated {
                                        cx.theme().warning
                                    } else {
                                        cx.theme().muted_foreground
                                    })
                                    .child(exec_disclosure.exec_summary.clone()),
                            )
                            .child(
                                div()
                                    .text_size(px(11.5))
                                    .text_color(cx.theme().muted_foreground)
                                    .child(exec_disclosure.exec_detail.clone()),
                            ),
                    )
                    .child(components::info_row(
                        cx,
                        "设备",
                        format!(
                            "{} · {}",
                            short_fingerprint(&request.guest_fingerprint),
                            request.guest_machine_uuid
                        ),
                        true,
                    ))
                    .child(hand_copy_block(cx, "设备指纹", request.guest_fingerprint.clone()))
                    .child(hand_copy_block(
                        cx,
                        "单次会话确认码（与来宾交互终端核对）",
                        request.confirmation_code.clone(),
                    ))
                    .child(components::info_row(
                        cx,
                        "会话确认",
                        if request.confirmed {
                            "发起请求的来宾进程已在当前活跃连接上回执本次代码"
                        } else {
                            "等待发起请求的来宾进程在当前连接上回执；未回执前不能批准"
                        },
                        false,
                    ))
                    .child(components::info_row(
                        cx,
                        "请求代次",
                        request.host_generation.to_string(),
                        true,
                    ))
                    .child(components::info_row(
                        cx,
                        if request.approved { "批准剩余" } else { "请求剩余" },
                        if expired {
                            "已过期，正在重新读取状态…".to_owned()
                        } else {
                            format!("{remaining_seconds} 秒")
                        },
                        false,
                    ));
                if exec_disclosure.negotiated && !request.approved && !expired {
                    let ack_id = request.request_id.clone();
                    pending_card = pending_card.child(
                        Button::new("interop-refresh-exec-ack")
                            .ghost()
                            .compact()
                            .selected(exec_acknowledged)
                            .label(format!(
                                "{} 我已知晓本次续接包含命令执行能力及风险",
                                if exec_acknowledged { "☑" } else { "☐" }
                            ))
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.interop_toggle_refresh_exec_ack(ack_id.clone(), cx)
                            })),
                    );
                }
                if pending_poll_paused && !expired {
                    pending_card = pending_card.child(
                        div()
                            .text_size(px(11.5))
                            .text_color(cx.theme().muted_foreground)
                            .child(
                                "自动刷新已到 15 分钟上限并暂停；请点击右上角“刷新”查看最新状态。",
                            ),
                    );
                }
                if expired {
                    // 过期后不再提供按钮：等下一次快照给出真实状态，
                    // 不能对一条已失效的请求显示“可允许”。
                } else if request.approved {
                    pending_card = pending_card.child(
                        div()
                            .text_size(px(11.5))
                            .text_color(cx.theme().muted_foreground)
                            .child(if exec_disclosure.negotiated {
                                "已允许（含命令执行），等待设备在同一条活跃连接上领取结果…（批准只在本代次内有效）"
                            } else {
                                "已允许（不含命令执行），等待设备在同一条活跃连接上领取结果…（批准只在本代次内有效）"
                            }),
                    );
                } else {
                    pending_card = pending_card.child(
                        h_flex()
                            .gap_2()
                            .child(
                                Button::new("interop-approve-refresh")
                                    .secondary()
                                    .small()
                                    .label(exec_disclosure.approval_label)
                                    .disabled(busy || !request.confirmed || !exec_acknowledged)
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.interop_approve_refresh(approve_id.clone(), cx)
                                    })),
                            )
                            .child(
                                Button::new("interop-reject-refresh")
                                    .ghost()
                                    .small()
                                    .label("拒绝")
                                    .disabled(busy)
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.interop_reject_refresh(reject_id.clone(), cx)
                                    })),
                            )
                            .child(
                                Button::new("interop-restart-refresh")
                                    .ghost()
                                    .small()
                                    .label("重新请求")
                                    .disabled(busy)
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.interop_restart_refresh(restart_id.clone(), cx)
                                    })),
                            ),
                    );
                }
                page = page.child(components::card(cx).child(pending_card));
            }

            // 文本剪贴板：只展示真实协商后的状态；图片有独立卡片，文件尚未接入。
            let text = &snapshot.text;
            let text_state = if text.ready {
                "已就绪".to_owned()
            } else {
                text.blocker
                    .as_deref()
                    .map(text_blocker_label)
                    .unwrap_or_else(|| "未就绪".to_owned())
            };
            let mut text_card = v_flex()
                .p_4()
                .gap_2()
                .child(components::card_header(cx, "文本剪贴板"))
                .child(components::info_row(cx, "状态", text_state, false));
            if text.ready {
                text_card = text_card
                    .child(components::info_row(
                        cx,
                        "方向",
                        text_direction_label(&text.direction),
                        false,
                    ))
                    .child(
                        div()
                            .text_size(px(11.5))
                            .text_color(cx.theme().muted_foreground)
                            .child("发送文本只填入来宾前台应用，不会自动回车。"),
                    )
                    .child(
                        h_flex()
                            .gap_2()
                            .items_center()
                            .child(
                                div()
                                    .flex_1()
                                    .child(Input::new(&self.text_input).small().w_full()),
                            )
                            .child(
                                Button::new("interop-send-text")
                                    .secondary()
                                    .small()
                                    .label("发送文本")
                                    .disabled(busy)
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.interop_send_text(window, cx)
                                    })),
                            ),
                    );
            } else {
                text_card = text_card.child(
                    div()
                        .text_size(px(11.5))
                        .text_color(cx.theme().muted_foreground)
                        .child("未就绪时不会读取或写入系统剪贴板。"),
                );
            }
            if let Some(code) = text.last_error.as_deref() {
                // 内容级拒绝只发生一次（不重复轮询）；这里给出可见、稳定的
                // 解释，并说明下一步：复制新内容会自动重试。
                text_card = text_card.child(components::info_row(
                    cx,
                    "上次同步",
                    format!("{}；复制新内容后会重新尝试", text_error_label(code)),
                    false,
                ));
            }
            let has_counts =
                text.pending > 0 || text.applied > 0 || text.suppressed > 0 || text.cancelled > 0;
            if has_counts {
                text_card = text_card.child(
                    div()
                        .text_size(px(11.))
                        .text_color(cx.theme().muted_foreground)
                        .child(format!(
                            "待确认 {} · 已应用 {} · 抑制 {} · 取消 {}",
                            text.pending, text.applied, text.suppressed, text.cancelled
                        )),
                );
            }
            page = page.child(components::card(cx).child(text_card));

            // 图片剪贴板：独立默认关闭，单独协商；未验证平台或未开启不显示就绪。
            let image = &snapshot.image;
            let image_state = if !image.enabled {
                "未开启（默认关闭）".to_owned()
            } else if image.ready {
                "已就绪".to_owned()
            } else {
                image
                    .blocker
                    .as_deref()
                    .map(text_blocker_label)
                    .unwrap_or_else(|| "未就绪".to_owned())
            };
            let mut image_card = v_flex()
                .p_4()
                .gap_2()
                .child(components::card_header(cx, "图片剪贴板"))
                .child(components::info_row(cx, "状态", image_state, false));
            if image.enabled && image.ready {
                image_card = image_card
                    .child(components::info_row(
                        cx,
                        "方向",
                        text_direction_label(&image.direction),
                        false,
                    ))
                    .child(
                        div()
                            .text_size(px(11.5))
                            .text_color(cx.theme().muted_foreground)
                            .child(
                                "复制 PNG 图片后按当前焦点同步；解锁或恢复后只取基线，不回放历史。",
                            ),
                    );
            } else if !image.enabled {
                image_card = image_card.child(
                    div()
                        .text_size(px(11.5))
                        .text_color(cx.theme().muted_foreground)
                        .child("在机器配置的「剪贴板」中开启；默认关闭。"),
                );
            } else {
                image_card = image_card.child(
                    div()
                        .text_size(px(11.5))
                        .text_color(cx.theme().muted_foreground)
                        .child("未就绪时不会读取或写入系统剪贴板。"),
                );
            }
            if let Some(code) = image.last_error.as_deref() {
                image_card = image_card.child(components::info_row(
                    cx,
                    "上次同步",
                    format!("{}；复制新图片后会重新尝试", text_error_label(code)),
                    false,
                ));
            }
            let image_has_counts = image.pending > 0
                || image.applied > 0
                || image.suppressed > 0
                || image.cancelled > 0;
            if image_has_counts {
                image_card = image_card.child(
                    div()
                        .text_size(px(11.))
                        .text_color(cx.theme().muted_foreground)
                        .child(format!(
                            "待确认 {} · 已应用 {} · 抑制 {} · 取消 {}",
                            image.pending, image.applied, image.suppressed, image.cancelled
                        )),
                );
            }
            page = page.child(components::card(cx).child(image_card));

            // 阻断：只在实际运行但条件不满足时出现；同一原因已在应用层合并。
            if !snapshot.blockers.is_empty() {
                let mut list = v_flex().gap_2();
                for blocker in &snapshot.blockers {
                    list = list.child(Self::blocker_row(cx, blocker));
                }
                page = page.child(
                    components::card(cx).child(
                        v_flex()
                            .p_4()
                            .gap_2()
                            .child(components::card_header(cx, "还不能配对"))
                            .child(list),
                    ),
                );
            }

            page = page.children(pairing_card);

            // 连接：未连接 / 当前连接 / 最近一条；能力按真实协商展示，原始
            // 关闭原因码与心跳计数不进入普通视图。
            let mut connection = v_flex()
                .p_4()
                .gap_2()
                .child(components::card_header(cx, "连接"));
            match &channel.session {
                Some(session) => {
                    let title = if session.is_open() {
                        "当前连接"
                    } else {
                        "最近一条连接"
                    };
                    connection = connection
                        .child(div().text_size(px(12.)).font_semibold().child(title))
                        .child(components::info_row(
                            cx,
                            "对端指纹",
                            short_fingerprint(&session.peer_fingerprint),
                            true,
                        ))
                        .child(components::info_row(cx, "协议", &session.protocol, true))
                        .child(components::info_row(
                            cx,
                            if session.is_open() {
                                "建立"
                            } else {
                                "结束"
                            },
                            self.interop_connection_time(session.opened_at, session.closed_at),
                            false,
                        ));
                    if let Some(reason) = &session.close_reason {
                        connection = connection.child(components::info_row(
                            cx,
                            "关闭原因",
                            close_reason_label(reason),
                            false,
                        ));
                    }
                    connection = connection.child(
                        v_flex()
                            .gap_1()
                            .child(
                                div()
                                    .text_size(px(11.5))
                                    .text_color(cx.theme().muted_foreground)
                                    .child("这条连接协商到的能力"),
                            )
                            .child(chips(&session.capabilities, cx)),
                    );
                }
                None => {
                    connection = connection.child(
                        div()
                            .text_size(px(11.5))
                            .text_color(cx.theme().muted_foreground)
                            .child(not_connected_hint()),
                    );
                }
            }
            if let Some(failure) = &channel.last_failure {
                // 默认只给下一步动作；原始错误码留给诊断入口。
                connection = connection.child(
                    div()
                        .text_size(px(11.5))
                        .text_color(cx.theme().muted_foreground)
                        .child(format!("最近一次失败：{}", failure.action)),
                );
            }
            let mut actions = h_flex().gap_2();
            if channel.listening {
                actions = actions.child(
                    Button::new("interop-stop")
                        .ghost()
                        .small()
                        .label("停止通道")
                        .disabled(busy)
                        .on_click(cx.listener(|this, _, _, cx| this.interop_ask_stop(cx))),
                );
            } else {
                actions = actions.child(
                    Button::new("interop-reconnect")
                        .secondary()
                        .small()
                        .label("恢复监听")
                        // 监听失败本身就是阻断项；重连是它的恢复路径，不能
                        // 因为 can_begin=false 而永远禁用。
                        .disabled(busy || loading)
                        .on_click(cx.listener(|this, _, _, cx| this.interop_reconnect(cx))),
                );
            }
            connection = connection.child(actions);
            page = page.child(components::card(cx).child(connection));
        }

        // 接入信息：需要时只展示真实存在的必要值，不再渲染“—”占位。
        //
        // 不做“复制到剪贴板”：不接触真实系统剪贴板，也不能把“已复制”
        // 当成“已配置”。完整核对字段（宿主通道 UUID、完整宿主指纹、代次）
        // 默认收起，按需展开；候选 NAT 端点永远带着真实验证状态。
        if access_state.show {
            let machine_uuid = snapshot.machine_id.to_string();
            let loopback_endpoint = channel
                .listener_port
                .map(|port| format!("127.0.0.1:{port}"));
            let guest_endpoint = channel.guest_endpoint.clone();
            let has_hand_copy = loopback_endpoint.is_some() || guest_endpoint.is_some();
            let has_low_frequency = channel.host_uuid.is_some()
                || channel.host_fingerprint.is_some()
                || channel.run_generation.is_some();
            let details_open = self.interop_access_details_open();
            let mut access_card = v_flex().p_4().gap_2().child(components::card_header(
                cx,
                if access_state.port_anomaly {
                    "通道端口异常"
                } else {
                    "接入信息（手抄）"
                },
            ));
            if access_state.port_anomaly {
                access_card = access_card.child(
                    div()
                        .text_size(px(11.5))
                        .text_color(cx.theme().warning)
                        .child(port_anomaly_message),
                );
            } else {
                access_card = access_card.child(
                    div()
                        .text_size(px(11.5))
                        .text_color(cx.theme().muted_foreground)
                        .child("仅在需要配置来宾 Tools 时抄录；完整核对字段默认收起。"),
                );
            }
            if has_hand_copy {
                access_card = access_card.child(hand_copy_block(cx, "虚拟机 UUID", machine_uuid));
                if let Some(endpoint) = guest_endpoint {
                    let state = if channel.guest_endpoint_verified {
                        "来宾端点已实测可达"
                    } else {
                        "来宾端点未验证：需在真实来宾中确认可达后才能使用。"
                    };
                    access_card = access_card
                        .child(hand_copy_block(cx, "来宾端点", endpoint))
                        .child(
                            div()
                                .text_size(px(11.5))
                                .text_color(cx.theme().muted_foreground)
                                .child(state),
                        );
                }
                if let Some(endpoint) = loopback_endpoint {
                    access_card = access_card.child(hand_copy_block(cx, "宿主回环端点", endpoint));
                }
            }
            if has_low_frequency {
                access_card =
                    access_card.child(
                        h_flex().gap_2().child(
                            Button::new("interop-access-details")
                                .ghost()
                                .small()
                                .label(if details_open {
                                    "收起完整信息"
                                } else {
                                    "完整核对信息"
                                })
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.interop_toggle_access_details(cx)
                                })),
                        ),
                    );
                if details_open {
                    if let Some(uuid) = channel.host_uuid.clone() {
                        access_card = access_card.child(hand_copy_block(cx, "宿主通道 UUID", uuid));
                    }
                    if let Some(fingerprint) = channel.host_fingerprint.clone() {
                        access_card =
                            access_card.child(hand_copy_block(cx, "宿主指纹", fingerprint));
                    }
                    if let Some(generation) = channel.run_generation {
                        access_card = access_card.child(components::info_row(
                            cx,
                            "运行代次",
                            generation.to_string(),
                            true,
                        ));
                    }
                }
            }
            if access_state.port_anomaly && !channel.listening {
                access_card = access_card.child(
                    h_flex().gap_2().child(
                        Button::new("interop-reset-port")
                            .secondary()
                            .small()
                            .label("重置通道端口…")
                            .disabled(busy)
                            .on_click(
                                cx.listener(|this, _, _, cx| this.interop_ask_reset_port(cx)),
                            ),
                    ),
                );
            }
            page = page.child(components::card(cx).child(access_card));
        }

        // 已配对的来宾：离线也可撤销，因此有记录时总是展示；空提示只在运行中。
        if show_paired_guests_card(&snapshot) {
            let mut guests = v_flex()
                .p_4()
                .gap_2()
                .child(components::card_header(cx, "已配对的来宾"));
            if channel.paired_guests.is_empty() {
                guests = guests.child(
                    div()
                        .text_size(px(11.5))
                        .text_color(cx.theme().muted_foreground)
                        .child("尚未配对来宾。配对需要来宾中运行 TaoVM Tools 与一次性配对码。"),
                );
            } else {
                for guest in &channel.paired_guests {
                    let fingerprint = guest.fingerprint.clone();
                    guests = guests.child(
                        h_flex()
                            .w_full()
                            .items_center()
                            .gap_3()
                            .p_2()
                            .rounded(px(8.))
                            .border_1()
                            .border_color(cx.theme().border)
                            .child(
                                v_flex()
                                    .flex_1()
                                    .min_w_0()
                                    .gap_1()
                                    .child(
                                        div()
                                            .font_family("Cascadia Mono")
                                            .text_size(px(11.5))
                                            .child(short_fingerprint(&guest.fingerprint)),
                                    )
                                    .child(
                                        div()
                                            .text_size(px(11.))
                                            .text_color(cx.theme().muted_foreground)
                                            .child(format!(
                                                "协议 {} · 配对于 {}",
                                                guest.protocol,
                                                crate::model::relative_time(guest.paired_at, now())
                                            )),
                                    )
                                    .child(chips(&guest.capabilities, cx)),
                            )
                            .child(
                                Button::new(format!("interop-revoke-{fingerprint}"))
                                    .secondary()
                                    .small()
                                    .label("撤销")
                                    .disabled(busy)
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.interop_ask_revoke(fingerprint.clone(), cx)
                                    })),
                            ),
                    );
                }
            }
            page = page.child(components::card(cx).child(guests));
        }

        // 首次安装与配对：只在运行中且尚未配对时显示；关机页只保留生命周期提示。
        if show_bootstrap_card(&snapshot) {
            let mut steps = v_flex().gap_2();
            for (index, step) in snapshot.bootstrap.steps.iter().enumerate() {
                steps = steps.child(
                    h_flex()
                        .items_start()
                        .gap_3()
                        .child(
                            div()
                                .size(px(20.))
                                .rounded(px(10.))
                                .bg(cx.theme().muted)
                                .flex()
                                .items_center()
                                .justify_center()
                                .text_size(px(11.))
                                .child((index + 1).to_string()),
                        )
                        .child(
                            v_flex()
                                .flex_1()
                                .min_w_0()
                                .gap_1()
                                .child(
                                    h_flex()
                                        .items_center()
                                        .gap_2()
                                        .child(
                                            div()
                                                .text_size(px(12.))
                                                .font_medium()
                                                .child(step.title.clone()),
                                        )
                                        .child(state_chip(step.state, cx)),
                                )
                                .child(
                                    div()
                                        .text_size(px(11.5))
                                        .line_height(px(17.))
                                        .text_color(cx.theme().muted_foreground)
                                        .child(step.detail.clone()),
                                ),
                        ),
                );
            }
            page = page.child(
                components::card(cx).child(
                    v_flex()
                        .p_4()
                        .gap_3()
                        .child(components::card_header(
                            cx,
                            format!("首次安装与配对（{}）", snapshot.bootstrap.family.label()),
                        ))
                        .child(steps),
                ),
            );
        }

        // 边界与维护：静态说明只在运行中出现；重置入口只在确有持久状态或
        // 可恢复端口异常时出现，避免关机页堆满无用提示与按钮。
        let show_notes = show_boundary_notes(&snapshot);
        let has_persisted_state = channel.listener_port.is_some()
            || channel.host_uuid.is_some()
            || !channel.paired_guests.is_empty();
        let show_actions = show_maintenance_actions(&snapshot, access_state.port_anomaly)
            && (!access_state.port_anomaly || has_persisted_state);
        if show_notes || show_actions {
            let mut boundary = v_flex().p_4().gap_2().child(components::card_header(
                cx,
                if show_notes {
                    "边界与说明"
                } else {
                    "维护"
                },
            ));
            if show_notes {
                for note in &snapshot.notes {
                    boundary = boundary.child(
                        div()
                            .text_size(px(11.5))
                            .line_height(px(17.))
                            .text_color(cx.theme().muted_foreground)
                            .child(format!("· {note}")),
                    );
                }
            }
            if show_actions {
                let mut actions = h_flex().gap_2();
                // 端口异常卡已经提供重置端口按钮时，这里只保留重置身份，
                // 避免重复入口；无异常时仍在维护区保留端口恢复按钮。
                if !access_state.port_anomaly {
                    actions = actions.child(
                        Button::new("interop-reset-port")
                            .ghost()
                            .small()
                            .label("重置通道端口…")
                            .disabled(busy)
                            .on_click(
                                cx.listener(|this, _, _, cx| this.interop_ask_reset_port(cx)),
                            ),
                    );
                }
                actions = actions.child(
                    Button::new("interop-reset")
                        .ghost()
                        .small()
                        .label("重置本机通道身份…")
                        .disabled(busy)
                        .on_click(cx.listener(|this, _, _, cx| this.interop_ask_reset(cx))),
                );
                boundary = boundary.child(actions);
            }
            page = page.child(components::card(cx).child(boundary));
        }

        page.into_any_element()
    }

    /// 渲染首次配对卡，供常规位置和状态卡下方共用同一份配对信息。
    fn render_first_pairing(
        cx: &mut Context<Self>,
        channel: &taovm_application::GuestChannelStatus,
        code_state: &PairingCodeState<'_>,
        can_begin: bool,
        busy: bool,
    ) -> AnyElement {
        // 首次配对：未开启时只给一句下一步；完整指纹只在配对窗口打开时
        // 展示，供用户与来宾 Tools 里的同名值核对。
        let mut pairing = v_flex()
            .p_4()
            .gap_2()
            .child(components::card_header(cx, "首次配对"));
        if channel.pairing.is_some()
            && let Some(fingerprint) = &channel.host_fingerprint
        {
            pairing = pairing
                .child(
                    div()
                        .text_size(px(11.5))
                        .text_color(cx.theme().muted_foreground)
                        .child("宿主指纹（在来宾 Tools 里预先固定同名值，可防看错机器）"),
                )
                .child(
                    div()
                        .id("interop-host-fingerprint")
                        .w_full()
                        .p_2()
                        .rounded(px(6.))
                        .bg(cx.theme().muted)
                        .font_family("Cascadia Mono")
                        .text_size(px(11.))
                        .text_color(cx.theme().foreground)
                        .aria_label(fingerprint.clone())
                        .child(fingerprint.clone()),
                );
        }
        match (code_state, &channel.pairing) {
            (PairingCodeState::Active { code, seconds_left }, _) => {
                pairing = pairing
                    .child(
                        div()
                            .text_size(px(11.5))
                            .text_color(cx.theme().muted_foreground)
                            .child("把配对码输入来宾中的 TaoVM Tools；只显示这一次。"),
                    )
                    .child(
                        div()
                            .id("interop-pairing-code")
                            .w_full()
                            .p_3()
                            .rounded(px(8.))
                            .bg(cx.theme().muted)
                            .font_family("Cascadia Mono")
                            .text_size(px(13.))
                            .text_color(cx.theme().foreground)
                            .aria_label(code.grouped.clone())
                            .child(code.grouped.clone()),
                    )
                    .child(
                        div()
                            .text_size(px(11.5))
                            .text_color(cx.theme().muted_foreground)
                            .child(format!(
                                "剩余 {seconds_left} 秒 · 还可失败 {} 次",
                                code.attempts_left
                            )),
                    );
            }
            (PairingCodeState::Expired, _) => {
                pairing = pairing.child(
                    div()
                        .text_size(px(11.5))
                        .text_color(cx.theme().warning)
                        .child("配对码已过期，请重新生成。"),
                );
            }
            (PairingCodeState::None, Some(window)) => {
                pairing = pairing
                    .child(
                        div()
                            .text_size(px(11.5))
                            .text_color(cx.theme().muted_foreground)
                            .child("配对窗口已开启；配对码只显示一次，离开页面后请重新生成。"),
                    )
                    .child(
                        div()
                            .text_size(px(11.5))
                            .text_color(cx.theme().muted_foreground)
                            .child(pairing_countdown(window)),
                    );
            }
            (PairingCodeState::None, None) => {
                pairing = pairing.child(
                    div()
                        .text_size(px(11.5))
                        .text_color(cx.theme().muted_foreground)
                        .child(if can_begin {
                            "尚未开启配对。点击右上角「开始首次配对」生成一次性配对码。"
                        } else {
                            "还不能开始配对：先处理上面的原因。"
                        }),
                );
            }
        }
        if channel.pairing.is_some() {
            pairing = pairing.child(
                h_flex().gap_2().child(
                    Button::new("interop-cancel-pairing")
                        .secondary()
                        .small()
                        .label("取消配对窗口")
                        .disabled(busy)
                        .on_click(cx.listener(|this, _, _, cx| this.interop_cancel_pairing(cx))),
                ),
            );
        }
        components::card(cx).child(pairing).into_any_element()
    }

    /// One blocker row: the user-facing reason and the next step.
    ///
    /// 默认不展示稳定原因码：同一原因已在应用层合并，原始枚举只适合诊断。
    fn blocker_row(cx: &Context<Self>, blocker: &taovm_application::GuestBlocker) -> AnyElement {
        v_flex()
            .gap_1()
            .p_2()
            .rounded(px(6.))
            .bg(cx.theme().warning.alpha(0.08))
            .child(
                h_flex()
                    .gap_2()
                    .child(
                        Icon::new(IconName::CircleAlert)
                            .size(px(13.))
                            .text_color(cx.theme().warning),
                    )
                    .child(
                        div()
                            .text_size(px(12.))
                            .text_color(cx.theme().foreground)
                            .child(blocker.message.clone()),
                    ),
            )
            .child(
                div()
                    .text_size(px(11.5))
                    .text_color(cx.theme().muted_foreground)
                    .child(blocker.hint.clone()),
            )
            .into_any_element()
    }

    /// Open the on-demand task panel. The builder enters a Workbench context
    /// through the weak entity so the existing real-task renderer and its
    /// explicit-id callbacks remain the single implementation.
    pub(crate) fn open_tasks_dialog(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let width = super::super::dialog_width(window.bounds().size.width, 720.);
        let weak = cx.entity().downgrade();
        window.open_dialog(cx, move |dialog, _window, cx| {
            let content = weak
                .upgrade()
                .map(|entity| entity.update(cx, |this, cx| this.render_tasks_dialog(cx)))
                .unwrap_or_else(|| div().into_any_element());
            let close_weak = weak.clone();
            dialog.title("顶部任务面板").width(width).child(
                v_flex()
                    .w_full()
                    .gap_3()
                    .child(
                        div()
                            .id("tasks-dialog-scroll")
                            .w_full()
                            .max_h(px(440.))
                            .overflow_y_scroll()
                            .child(content),
                    )
                    .child(
                        h_flex().w_full().justify_end().child(
                            Button::new("tasks-dialog-close")
                                .primary()
                                .label("关闭")
                                .on_click(move |_, window, cx| {
                                    Workbench::close_dialog_with_focus(&close_weak, window, cx)
                                }),
                        ),
                    ),
            )
        });
    }

    /// Render persisted operations, interrupted work and active install sessions.
    /// Recent terminal operations remain visible for recovery context; no sample
    /// progress or fabricated task rows are introduced.
    pub(super) fn render_tasks_dialog(&self, cx: &mut Context<Self>) -> AnyElement {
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

        let active_operations = tasks
            .iter()
            .filter(|(_, operation)| !operation.status().is_terminal())
            .count();
        let interrupted_operations = tasks
            .iter()
            .filter(|(_, operation)| {
                operation.status() == taovm_domain::OperationStatus::Interrupted
            })
            .count();
        let recent_operations = tasks.len().saturating_sub(active_operations);
        let mut active_installs = self.installation.active_install_ids().peekable();
        if tasks.is_empty() && active_installs.peek().is_none() {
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
        if active_installs.peek().is_some() {
            list = list.child(components::section_heading(cx, "活跃安装"));
        }
        for id in active_installs {
            let Some((machine, view)) = self
                .machines
                .iter()
                .find(|machine| machine.id() == id)
                .zip(self.installation.view(id))
            else {
                continue;
            };
            let progress = view.progress_snapshot();
            let status = view.status.value.as_ref();
            let title = if view.shows_restored_system() {
                "系统启动与设置"
            } else {
                "安装与恢复"
            };
            let detail = progress
                .as_ref()
                .map(super::installation::progress_line)
                .or_else(|| status.map(|value| value.stage_label.clone()))
                .unwrap_or_else(|| "等待阶段回报".to_owned());
            let install_cancellable =
                view.install.cancel.is_some() && !view.install.cancel_requested;
            let install_cancel_requested = view.install.cancel_requested;
            list = list.child(
                h_flex()
                    .w_full()
                    .items_center()
                    .gap_3()
                    .p_3()
                    .rounded(px(10.))
                    .border_1()
                    .border_color(cx.theme().border)
                    .bg(cx.theme().popover)
                    .child(
                        v_flex()
                            .flex_1()
                            .min_w_0()
                            .gap_0p5()
                            .child(
                                div()
                                    .text_size(px(12.))
                                    .font_semibold()
                                    .child(format!("{title} · {}", machine.name().as_str())),
                            )
                            .child(
                                div()
                                    .text_size(px(11.5))
                                    .text_color(cx.theme().muted_foreground)
                                    .child(detail),
                            ),
                    )
                    .child(
                        h_flex()
                            .items_center()
                            .gap_2()
                            .when(install_cancellable || install_cancel_requested, |this| {
                                this.child(
                                    Button::new(format!("task-cancel-install-{id}"))
                                        .secondary()
                                        .small()
                                        .disabled(self.busy.is_some() || !install_cancellable)
                                        .label(if install_cancel_requested {
                                            "正在取消…"
                                        } else {
                                            "取消任务"
                                        })
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.cancel_installation_task_for(
                                                id,
                                                super::super::installation::InstallationTask::Install,
                                                cx,
                                            )
                                        })),
                                )
                            })
                            .child(
                                Button::new(format!("task-show-install-{id}"))
                                    .secondary()
                                    .small()
                                    .label("前往虚拟机")
                                    .on_click(cx.listener(move |this, _, window, cx| {
                                        window.close_dialog(cx);
                                        this.guide_to_install(id, window, cx)
                                    })),
                            ),
                    ),
            );
        }
        if !tasks.is_empty() {
            list = list.child(components::section_heading(
                cx,
                format!(
                    "机器任务 · 进行中 {active_operations} · 已中断 {interrupted_operations} · 最近 {recent_operations}"
                ),
            ));
        }
        for (machine, operation) in tasks {
            let cancellable = operation.is_cancellable()
                && !operation.is_cancel_requested()
                && !operation.status().is_terminal();
            let weak = cx.entity().downgrade();
            let machine_id = machine.id();
            let revision = machine.revision();
            let operation_id = operation.id();
            let operation_kind = operation.kind();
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
                .child(
                    h_flex()
                        .items_center()
                        .gap_2()
                        .when(cancellable, |this| {
                            this.child(
                                Button::new(format!("task-cancel-{}", operation_id.canonical()))
                                    .secondary()
                                    .small()
                                    .disabled(self.busy.is_some())
                                    .label("取消任务")
                                    .on_click(move |_, _window, cx| {
                                        let _ = weak.update(cx, |this, cx| {
                                            this.request_cancel_task(
                                                machine_id,
                                                revision,
                                                operation_id,
                                                cx,
                                            )
                                        });
                                    }),
                            )
                        })
                        .child(
                            Button::new(format!("task-open-{}", operation_id.canonical()))
                                .secondary()
                                .small()
                                .label("前往虚拟机")
                                .tooltip(
                                    if operation.status()
                                        == taovm_domain::OperationStatus::Interrupted
                                    {
                                        "打开目标机器，继续或重新处理中断任务"
                                    } else {
                                        "打开这条任务所属的虚拟机"
                                    },
                                )
                                .on_click(cx.listener(move |this, _, window, cx| {
                                    this.open_task_machine(machine_id, operation_kind, window, cx)
                                })),
                        ),
                );
            list = list.child(row);
        }

        v_flex()
            .w_full()
            .gap_3()
            .child(
                div()
                    .text_size(px(11.5))
                    .text_color(cx.theme().muted_foreground)
                    .child("取消请求会在当前阶段到达可取消检查点后生效，不会提前显示为已取消；已中断任务请前往所属虚拟机的恢复入口处理，任务面板不直接续作或放弃。"),
            )
            .child(list)
            .into_any_element()
    }

    /// Navigate to the machine that owns a task, choosing the recovery surface
    /// appropriate to its kind. Selection is guarded; a dirty draft on another
    /// machine requires an explicit save/discard decision instead of retargeting
    /// the action or silently dropping the draft.
    ///
    /// Do not replace this with a generic resume/abandon call. Those domain
    /// transitions need executor-owned stage, cancellability and cleanup evidence;
    /// the dialog deliberately delegates recovery to the owning machine surface.
    fn open_task_machine(
        &mut self,
        machine_id: taovm_domain::MachineId,
        kind: OperationKind,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        // Navigation replaces the task modal rather than leaving it floating
        // over the destination page.
        window.close_dialog(cx);
        match kind {
            OperationKind::Install => self.guide_to_install(machine_id, window, cx),
            OperationKind::SnapshotCreate
            | OperationKind::SnapshotRestore
            | OperationKind::Clone => self.open_snapshots_for(machine_id, window, cx),
            _ => {
                if !self.select_machine_for_destination(
                    machine_id,
                    super::super::WorkspacePage::Machines,
                    super::super::DetailTab::Overview,
                    window,
                    cx,
                ) {
                    return;
                }
                self.set_page(super::super::WorkspacePage::Machines, window, cx);
                self.set_tab(super::super::DetailTab::Overview, window, cx);
            }
        }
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
        cx.notify();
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

/// 完整值的等宽展示块（标签 + 全宽值），供用户手工抄录。
///
/// 只渲染文本，不调用系统剪贴板：本阶段的“手抄即可用”不等于“已复制”，
/// 也不能把界面上的一个按钮当成配置已经写入来宾。
fn hand_copy_block(cx: &::gpui::App, label: &str, value: String) -> impl IntoElement {
    v_flex()
        .gap_1()
        .child(
            div()
                .text_size(px(11.))
                .text_color(cx.theme().muted_foreground)
                .child(label.to_owned()),
        )
        .child(
            div()
                .w_full()
                .p_2()
                .rounded(px(6.))
                .bg(cx.theme().muted)
                .font_family("Cascadia Mono")
                .text_size(px(10.5))
                .text_color(cx.theme().foreground)
                .child(value),
        )
}
