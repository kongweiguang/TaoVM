// @author kongweiguang

//! Detail pages beyond the overview: snapshots, activity, host interop,
//! image library and task center. They only render snapshots and limitations.

use super::super::activity::{self, ActivityFilter};
use super::super::interop::{
    PairingCodeState, capability_label, channel_state_label, close_reason_label,
    not_connected_hint, not_running_hint, pairing_countdown, recoverable_port_error_code,
    refresh_countdown, refresh_exec_disclosure, short_fingerprint, show_maintenance_actions,
    text_blocker_label, text_direction_label, text_error_label,
};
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
        // Create/restore readiness is an authorization fact, not a stale cache:
        // only the current `(id, lifecycle, revision)` Ready read may offer it.
        let readiness = self
            .selected_machine()
            .and_then(|machine| panel.readiness_for(&machine))
            .cloned();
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
                .bg(cx.theme().group_box)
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
                        .text_size(px(components::TEXT_CONTROL))
                        .line_height(px(17.))
                        .text_color(cx.theme().danger)
                        .child(message),
                );
            }
            if let Some(hint) = status.hint.clone() {
                line = line.child(
                    div()
                        .text_size(px(components::TEXT_CONTROL))
                        .line_height(px(17.))
                        .text_color(cx.theme().muted_foreground)
                        .child(hint),
                );
            }
            for warning in &status.warnings {
                line = line.child(
                    div()
                        .text_size(px(components::TEXT_CONTROL))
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
                .bg(cx.theme().group_box)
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
                        .text_size(px(components::TEXT_CONTROL))
                        .line_height(px(17.))
                        .text_color(cx.theme().danger)
                        .child(message),
                );
            }
            if let Some(hint) = status.hint.clone() {
                line = line.child(
                    div()
                        .text_size(px(components::TEXT_CONTROL))
                        .line_height(px(17.))
                        .text_color(cx.theme().muted_foreground)
                        .child(hint),
                );
            }
            for warning in &status.warnings {
                line = line.child(
                    div()
                        .text_size(px(components::TEXT_CONTROL))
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
                .bg(cx.theme().group_box)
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
                        .text_size(px(components::TEXT_CONTROL))
                        .line_height(px(17.))
                        .text_color(cx.theme().muted_foreground)
                        .child(format!("旧盘与旧启动链备份：{backup}")),
                );
            }
            if let Some(message) = status.message.clone() {
                card = card.child(
                    div()
                        .text_size(px(components::TEXT_CONTROL))
                        .line_height(px(17.))
                        .text_color(cx.theme().muted_foreground)
                        .child(message),
                );
            }
            if let Some(hint) = status.hint.clone() {
                card = card.child(
                    div()
                        .text_size(px(components::TEXT_CONTROL))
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
                    .text_size(px(components::TEXT_CONTROL))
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
                                .text_size(px(components::TEXT_CONTROL))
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
                    .bg(cx.theme().group_box)
                    .child(div().text_size(px(12.)).font_semibold().child("一致性证据"))
                    .child(
                        div()
                            .text_size(px(components::TEXT_CONTROL))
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
                                    .text_size(px(components::TEXT_CONTROL))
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
                        .text_size(px(components::TEXT_CONTROL))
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
                    .bg(cx.theme().group_box)
                    .child(line)
                    .child(snapshots::progress_bar(cx, progress)),
            );
        }

        // 5) Primary errors use human-readable recovery copy; wire codes stay
        // in the diagnostic model rather than being printed in the banner.
        if let Some(error) = error.or(verify_error).or(action_error) {
            body = body.child(components::notice_panel(
                cx,
                error.message.clone(),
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
                        .text_size(px(components::TEXT_CONTROL))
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
            .bg(cx.theme().group_box)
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
                                    .text_size(px(components::TEXT_CONTROL))
                                    .text_color(state_color)
                                    .child(state.label()),
                            ),
                    )
                    .child(
                        div()
                            .text_size(px(components::TEXT_CONTROL))
                            .text_color(cx.theme().muted_foreground)
                            .child(format!("{created} · 第 {} 次尝试", entry.attempt)),
                    ),
            )
            .child(
                div()
                    .text_size(px(components::TEXT_CONTROL))
                    .line_height(px(17.))
                    .text_color(cx.theme().muted_foreground)
                    .child(format!("{size} · {checksum} · {verify}")),
            );
        if let Some(issue) = entry.issue.clone() {
            row = row.child(
                div()
                    .text_size(px(components::TEXT_CONTROL))
                    .line_height(px(17.))
                    .text_color(cx.theme().warning)
                    .child(issue),
            );
        }
        // 已发布但辅助步骤失败的告警：条目仍可用，但必须提示用户复核。
        for warning in &entry.warnings {
            row = row.child(
                div()
                    .text_size(px(components::TEXT_CONTROL))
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
                    .text_size(px(components::TEXT_CONTROL))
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
    /// 的中文摘要；稳定结果码留在“打开日志”详情中，不渲染数据库原始 detail。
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
                    .text_size(px(components::TEXT_CONTROL))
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
                                .text_size(px(components::TEXT_CONTROL))
                                .text_color(cx.theme().muted_foreground)
                                .child(error.message.clone()),
                        )
                        .when_some(error.hint.clone(), |this, hint| {
                            this.child(
                                div()
                                    .text_size(px(components::TEXT_CONTROL))
                                    .text_color(cx.theme().muted_foreground)
                                    .child(hint),
                            )
                        }),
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
                    .text_size(px(components::TEXT_CAPTION))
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
                let text = v_flex().flex_1().min_w(px(0.)).gap_0p5().child(
                    div()
                        .text_size(px(12.))
                        .font_medium()
                        .text_color(cx.theme().foreground)
                        .child(entry.label()),
                );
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
                                .text_size(px(components::TEXT_CAPTION))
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
                .text_size(px(components::TEXT_CAPTION))
                .line_height(px(17.))
                .text_color(cx.theme().muted_foreground)
                .child(
                    "只读时间线；稳定代码见打开日志，不含剪贴板、路径、命令行、密钥或错误原文。",
                ),
        )
        .into_any_element()
    }

    /// Render the unified Tools surface from one snapshot. Normal, onboarding,
    /// offline and pending-authorization states all use the same compact renderer;
    /// no legacy card wall is appended after it.
    pub(super) fn render_interop(&self, cx: &mut Context<Self>) -> AnyElement {
        let snapshot = self.interop_snapshot().cloned();
        let connected = snapshot.as_ref().is_some_and(|snapshot| {
            snapshot
                .channel
                .session
                .as_ref()
                .is_some_and(|session| session.is_open())
        });
        let running = snapshot.as_ref().is_some_and(|snapshot| {
            matches!(
                snapshot.lifecycle,
                LifecycleState::Running | LifecycleState::Paused
            )
        });
        let can_begin = snapshot
            .as_ref()
            .is_some_and(|snapshot| snapshot.can_begin_pairing);
        let window_open = snapshot
            .as_ref()
            .is_some_and(|snapshot| snapshot.channel.pairing.is_some());
        let loading = self.interop_loading();
        let busy = self.busy.is_some();
        let error = self.interop_error().cloned();
        let confirm = self.interop_confirm().cloned();
        let mut page = v_flex().w_full().gap_3();

        let refresh = Button::new("interop-refresh")
            .ghost()
            .small()
            .icon(IconName::RefreshCw)
            .label("刷新")
            .disabled(loading)
            .on_click(cx.listener(|this, _, _, cx| this.refresh_interop(cx)));
        let mut header_actions = h_flex().gap_2().child(refresh);
        if running && !connected {
            header_actions = header_actions.child(
                Button::new("interop-begin")
                    .primary()
                    .small()
                    .label(if window_open {
                        "重新生成配对码"
                    } else {
                        "开始配对"
                    })
                    .disabled(!can_begin || busy || loading)
                    .on_click(cx.listener(|this, _, _, cx| this.interop_begin_pairing(cx))),
            );
        }
        page = page.child(
            h_flex()
                .w_full()
                .items_center()
                .justify_between()
                .gap_3()
                .child(components::section_heading(cx, "Tools / 剪贴板"))
                .child(header_actions),
        );

        if let Some(error) = error {
            page = page.child(
                v_flex()
                    .w_full()
                    .gap_1()
                    .p_3()
                    .rounded(cx.theme().radius)
                    .border_1()
                    .border_color(cx.theme().danger.alpha(0.35))
                    .bg(cx.theme().danger.alpha(0.08))
                    .child(
                        div()
                            .text_size(px(components::TEXT_CONTROL))
                            .font_semibold()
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
            );
        }

        // Destructive actions retain an explicit inline confirmation. This is
        // intentionally outside the compact renderer so it cannot be hidden by
        // a disclosure or a stale-while-revalidate frame.
        if let Some(confirm) = confirm {
            let (title, body, action_label) = match &confirm {
                super::super::interop::InteropConfirm::Revoke { short, .. } => (
                    "撤销这个来宾身份？".to_owned(),
                    format!("指纹 {short} 将立即失效，当前连接会关闭；重新使用需要重新配对。"),
                    "确认撤销",
                ),
                super::super::interop::InteropConfirm::StopChannel => (
                    "停止来访通道？".to_owned(),
                    "监听与会话会关闭；持久身份与已配对记录保留。".to_owned(),
                    "确认停止",
                ),
                super::super::interop::InteropConfirm::ResetIdentity => (
                    "重置本机通道身份？".to_owned(),
                    "宿主身份与全部配对记录会被删除，所有来宾需要重新配对；不会删除虚拟机或磁盘。"
                        .to_owned(),
                    "确认重置",
                ),
                super::super::interop::InteropConfirm::ResetPort => (
                    "重置通道端口？".to_owned(),
                    "下次启动会重新选择回环端口；已配对记录保留，来宾端点需要更新。".to_owned(),
                    "确认重置端口",
                ),
            };
            page = page.child(
                v_flex()
                    .w_full()
                    .gap_2()
                    .p_3()
                    .rounded(cx.theme().radius)
                    .border_1()
                    .border_color(cx.theme().warning.alpha(0.45))
                    .bg(cx.theme().warning.alpha(0.08))
                    .child(
                        div()
                            .text_size(px(components::TEXT_CONTROL))
                            .font_semibold()
                            .child(title),
                    )
                    .child(
                        div()
                            .text_size(px(components::TEXT_CAPTION))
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

        if let Some(snapshot) = snapshot {
            page = page.child(self.render_compact_interop(&snapshot, cx));
        } else {
            page = page.child(components::notice_panel(
                cx,
                if loading {
                    "正在读取互通状态…"
                } else {
                    "还没有互通状态"
                },
                "打开互通页会读取真实状态；未连接时不会显示已配对或已监听。",
            ));
        }
        page.into_any_element()
    }

    /// Compact Tools surface for connected and onboarding states. The last
    /// snapshot remains rendered during SWR; authorization invalidation clears it.
    fn render_compact_interop(
        &self,
        snapshot: &taovm_application::GuestInteropSnapshot,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let channel = &snapshot.channel;
        let session = channel.session.as_ref();
        let connected = session.is_some_and(|session| session.is_open());
        let running = matches!(
            snapshot.lifecycle,
            LifecycleState::Running | LifecycleState::Paused
        );
        let busy = self.busy.is_some() || self.interop_loading();
        let mut page = v_flex().w_full().gap_3();
        page = page.child(
            h_flex()
                .w_full()
                .items_center()
                .justify_between()
                .gap_3()
                .child(
                    h_flex()
                        .min_w_0()
                        .items_center()
                        .gap_2()
                        .child(components::status_dot(if !running {
                            components::status_color(cx, snapshot.lifecycle)
                        } else if connected {
                            cx.theme().success
                        } else {
                            cx.theme().muted_foreground
                        }))
                        .child(
                            v_flex()
                                .min_w_0()
                                .gap_0p5()
                                .child(
                                    div()
                                        .text_size(px(components::TEXT_CONTROL))
                                        .font_semibold()
                                        .child(if !running {
                                            snapshot.lifecycle.label()
                                        } else if connected {
                                            "已连接"
                                        } else {
                                            channel_state_label(channel)
                                        }),
                                )
                                .child(
                                    div()
                                        .truncate()
                                        .text_size(px(components::TEXT_CAPTION))
                                        .text_color(cx.theme().muted_foreground)
                                        .child(if !running {
                                            not_running_hint(snapshot.lifecycle).to_owned()
                                        } else if let Some(session) = session {
                                            format!(
                                                "{} · 协议 {}",
                                                short_fingerprint(&session.peer_fingerprint),
                                                session.protocol
                                            )
                                        } else {
                                            not_connected_hint().to_owned()
                                        }),
                                ),
                        ),
                )
                .child(
                    h_flex()
                        .gap_1()
                        .when(running && channel.listening, |this| {
                            this.child(
                                Button::new("interop-stop")
                                    .ghost()
                                    .small()
                                    .label("停止通道")
                                    .disabled(busy)
                                    .on_click(
                                        cx.listener(|this, _, _, cx| this.interop_ask_stop(cx)),
                                    ),
                            )
                        })
                        .when(running && snapshot.can_begin_pairing && connected, |this| {
                            this.child(
                                Button::new("interop-repair")
                                    .secondary()
                                    .small()
                                    .label("重新配对")
                                    .disabled(busy)
                                    .on_click(
                                        cx.listener(|this, _, _, cx| {
                                            this.interop_begin_pairing(cx)
                                        }),
                                    ),
                            )
                        })
                        .when(running && channel.pairing.is_some(), |this| {
                            this.child(
                                Button::new("interop-cancel-pairing")
                                    .ghost()
                                    .small()
                                    .label("取消配对")
                                    .disabled(busy)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.interop_cancel_pairing(cx)
                                    })),
                            )
                        })
                        .when(running && !channel.listening, |this| {
                            this.child(
                                Button::new("interop-reconnect")
                                    .secondary()
                                    .small()
                                    .label("恢复监听")
                                    .disabled(busy)
                                    .on_click(
                                        cx.listener(|this, _, _, cx| this.interop_reconnect(cx)),
                                    ),
                            )
                        }),
                ),
        );

        // Clipboard controls are the primary connected workflow; counters and
        // protocol diagnostics stay out of this default view.
        let text = &snapshot.text;
        let mut clipboard = v_flex()
            .w_full()
            .gap_2()
            .child(
                div()
                    .text_size(px(components::TEXT_CONTROL))
                    .font_semibold()
                    .child("剪贴板"),
            )
            .child(components::info_row(
                cx,
                "文本",
                if text.ready {
                    format!("已就绪 · {}", text_direction_label(&text.direction))
                } else {
                    text.blocker
                        .as_deref()
                        .map(text_blocker_label)
                        .unwrap_or_else(|| "未就绪".to_owned())
                        .to_owned()
                },
                false,
            ));
        if let Some(code) = text.last_error.as_deref() {
            clipboard = clipboard.child(components::info_row(
                cx,
                "上次文本同步",
                format!("{}；复制新内容后会重试", text_error_label(code)),
                false,
            ));
        }
        if text.ready {
            clipboard = clipboard.child(
                h_flex()
                    .w_full()
                    .items_center()
                    .gap_2()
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
        }
        let image = &snapshot.image;
        clipboard = clipboard.child(components::info_row(
            cx,
            "图片",
            if !image.enabled {
                "未开启".to_owned()
            } else if image.ready {
                format!("已就绪 · {}", text_direction_label(&image.direction))
            } else {
                image
                    .blocker
                    .as_deref()
                    .map(text_blocker_label)
                    .unwrap_or_else(|| "未就绪".to_owned())
                    .to_owned()
            },
            false,
        ));
        if let Some(code) = image.last_error.as_deref() {
            clipboard = clipboard.child(components::info_row(
                cx,
                "上次图片同步",
                format!("{}；复制新图片后会重试", text_error_label(code)),
                false,
            ));
        }
        page = page.child(clipboard);

        if running && !connected && !snapshot.bootstrap.steps.is_empty() {
            let mut onboarding = v_flex().w_full().gap_1().child(
                div()
                    .text_size(px(components::TEXT_CONTROL))
                    .font_semibold()
                    .child("开始使用"),
            );
            for step in snapshot.bootstrap.steps.iter().take(3) {
                onboarding = onboarding.child(
                    div()
                        .text_size(px(components::TEXT_CAPTION))
                        .text_color(cx.theme().muted_foreground)
                        .child(format!("{} · {}", step.title, step.state.label())),
                );
            }
            page = page.child(onboarding);
        }

        if running
            && let PairingCodeState::Active { code, seconds_left } = self.interop_code_state()
        {
            let countdown = channel.pairing.as_ref().map_or_else(
                || format!("本次配对码 · 剩余 {seconds_left} 秒"),
                |window| format!("本次配对码 · {}", pairing_countdown(window)),
            );
            page = page.child(
                v_flex()
                    .w_full()
                    .gap_1()
                    .child(
                        div()
                            .text_size(px(components::TEXT_CAPTION))
                            .text_color(cx.theme().muted_foreground)
                            .child(countdown),
                    )
                    .child(
                        div()
                            .text_size(px(components::TEXT_CONTROL))
                            .font_family(cx.theme().mono_font_family.clone())
                            .child(code.grouped.clone()),
                    ),
            );
        }

        // Reauthorization remains a explicit security gate even while the old
        // session is connected; never hide it behind the compact status strip.
        if let Some(request) = channel.pending_refresh.clone() {
            let disclosure = refresh_exec_disclosure(&request);
            let acknowledged = self.interop_refresh_exec_acknowledged(&request);
            let poll_paused = self.interop_pending_poll_exhausted();
            let seconds_left = refresh_countdown(&request, now());
            let expired = seconds_left == 0;
            let approve_id = request.request_id.clone();
            let reject_id = request.request_id.clone();
            let restart_id = request.request_id.clone();
            let ack_id = request.request_id.clone();
            let mut pending = v_flex()
                .w_full()
                .gap_2()
                .child(
                    div()
                        .text_size(px(components::TEXT_CONTROL))
                        .font_semibold()
                        .child(if request.approved {
                            "接入已批准"
                        } else if expired {
                            "接入请求已过期"
                        } else {
                            "请求接入（需要你批准）"
                        }),
                )
                .child(
                    div()
                        .text_size(px(components::TEXT_CAPTION))
                        .text_color(cx.theme().muted_foreground)
                        .child(format!(
                            "设备 {} · {}",
                            short_fingerprint(&request.guest_fingerprint),
                            disclosure.exec_summary
                        )),
                )
                .child(components::info_row(
                    cx,
                    "本次能力",
                    disclosure.capabilities_line.clone(),
                    false,
                ))
                .child(components::info_row(
                    cx,
                    "单次确认码",
                    request.confirmation_code.clone(),
                    true,
                ))
                .when(!request.approved && !expired, |this| {
                    this.child(components::info_row(
                        cx,
                        "剩余时间",
                        format!("{seconds_left} 秒"),
                        false,
                    ))
                })
                .child(
                    div()
                        .text_size(px(components::TEXT_CAPTION))
                        .line_height(px(17.))
                        .text_color(if disclosure.negotiated {
                            cx.theme().warning
                        } else {
                            cx.theme().muted_foreground
                        })
                        .child(disclosure.exec_detail.clone()),
                )
                .child(
                    div()
                        .text_size(px(components::TEXT_CAPTION))
                        .text_color(cx.theme().muted_foreground)
                        .child(if request.approved {
                            "本次接入已批准；凭据仅在当前运行代次有效。"
                        } else if request.confirmed {
                            "来宾已回执本次确认码。"
                        } else {
                            "等待来宾回执；未回执前不能批准。"
                        }),
                );
            if poll_paused {
                pending = pending.child(
                    div()
                        .text_size(px(components::TEXT_CAPTION))
                        .text_color(cx.theme().warning)
                        .child("自动刷新已暂停；请手动刷新以核对最新状态。"),
                );
            }
            if disclosure.negotiated && !request.approved && !expired {
                pending = pending.child(
                    Button::new("interop-refresh-exec-ack")
                        .ghost()
                        .compact()
                        .selected(acknowledged)
                        .label(format!(
                            "{} 我已知晓本次续接包含命令执行能力及风险",
                            if acknowledged { "☑" } else { "☐" }
                        ))
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.interop_toggle_refresh_exec_ack(ack_id.clone(), cx)
                        })),
                );
            }
            if !expired && !request.approved {
                pending = pending.child(
                    h_flex()
                        .flex_wrap()
                        .gap_2()
                        .child(
                            Button::new("interop-approve-refresh")
                                .secondary()
                                .small()
                                .label(disclosure.approval_label)
                                .disabled(busy || !request.confirmed || !acknowledged)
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
            page = page.child(pending);
        }

        if !snapshot.blockers.is_empty() {
            let mut blockers = v_flex().w_full().gap_1();
            for blocker in &snapshot.blockers {
                blockers = blockers.child(
                    div()
                        .text_size(px(components::TEXT_CAPTION))
                        .text_color(cx.theme().warning)
                        .child(format!("{}；{}", blocker.message, blocker.hint)),
                );
            }
            page = page.child(blockers);
        }

        let details_open = self.interop_access_details_open();
        page = page.child(
            Button::new("interop-access-details")
                .ghost()
                .compact()
                .label(if details_open {
                    "收起连接详情"
                } else {
                    "连接详情"
                })
                .on_click(cx.listener(|this, _, _, cx| this.interop_toggle_access_details(cx))),
        );
        if details_open {
            let mut details = v_flex().w_full().gap_2().child(components::hairline(cx));
            details = details.child(hand_copy_block(
                cx,
                "虚拟机 UUID",
                snapshot.machine_id.to_string(),
            ));
            if let Some(session) = session {
                details = details
                    .child(hand_copy_block(
                        cx,
                        "对端指纹",
                        session.peer_fingerprint.clone(),
                    ))
                    .child(components::info_row(
                        cx,
                        "协议版本",
                        session.protocol.clone(),
                        true,
                    ))
                    .child(components::info_row(
                        cx,
                        if session.closed_at.is_some() {
                            "结束"
                        } else {
                            "建立"
                        },
                        self.interop_connection_time(session.opened_at, session.closed_at),
                        false,
                    ))
                    .when_some(session.close_reason.clone(), |this, reason| {
                        this.child(components::info_row(
                            cx,
                            "关闭原因",
                            close_reason_label(&reason),
                            false,
                        ))
                    });
            }
            if let Some(uuid) = channel.host_uuid.clone() {
                details = details.child(hand_copy_block(cx, "宿主通道 UUID", uuid));
            }
            if let Some(fingerprint) = channel.host_fingerprint.clone() {
                details = details.child(hand_copy_block(cx, "宿主指纹", fingerprint));
            }
            if let Some(endpoint) = channel.guest_endpoint.clone() {
                details = details.child(hand_copy_block(cx, "来宾端点", endpoint));
            }
            if let Some(port) = channel.listener_port {
                details = details.child(hand_copy_block(
                    cx,
                    "宿主回环端点",
                    format!("127.0.0.1:{port}"),
                ));
            }
            if let Some(session) = session {
                let mut capabilities = h_flex().flex_wrap().gap_1();
                for capability in &session.capabilities {
                    capabilities = capabilities.child(
                        div()
                            .px_2()
                            .py_0p5()
                            .rounded_full()
                            .bg(cx.theme().muted)
                            .text_size(px(components::TEXT_CAPTION))
                            .child(capability_label(capability)),
                    );
                }
                details = details.child(capabilities);
            }
            for guest in &channel.paired_guests {
                let fingerprint = guest.fingerprint.clone();
                details = details.child(
                    h_flex()
                        .w_full()
                        .items_center()
                        .justify_between()
                        .gap_2()
                        .child(
                            div()
                                .text_size(px(components::TEXT_CAPTION))
                                .font_family(cx.theme().mono_font_family.clone())
                                .child(short_fingerprint(&guest.fingerprint)),
                        )
                        .child(
                            Button::new(format!("interop-revoke-{fingerprint}"))
                                .ghost()
                                .small()
                                .label("撤销")
                                .disabled(busy)
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.interop_ask_revoke(fingerprint.clone(), cx)
                                })),
                        ),
                );
            }
            let port_anomaly = self
                .interop_error()
                .is_some_and(|error| recoverable_port_error_code(error.code.as_ref()))
                || channel
                    .last_failure
                    .as_ref()
                    .is_some_and(|failure| recoverable_port_error_code(&failure.code))
                || channel.listener_error.is_some()
                || snapshot.blockers.iter().any(|blocker| {
                    blocker.code == taovm_application::GuestBlockerCode::ListenerFailed
                });
            if show_maintenance_actions(snapshot, port_anomaly) {
                let mut maintenance = h_flex().flex_wrap().gap_2();
                if port_anomaly
                    || channel.listener_port.is_some()
                    || channel.listener_error.is_some()
                {
                    maintenance = maintenance.child(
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
                if channel.host_uuid.is_some() || !channel.paired_guests.is_empty() {
                    maintenance = maintenance.child(
                        Button::new("interop-reset")
                            .ghost()
                            .small()
                            .label("重置本机通道身份…")
                            .disabled(busy)
                            .on_click(cx.listener(|this, _, _, cx| this.interop_ask_reset(cx))),
                    );
                }
                details = details.child(maintenance);
            }
            page = page.child(details);
        }
        page.into_any_element()
    }

    /// Open the on-demand task panel. The builder enters a Workbench context
    /// through the weak entity so the existing real-task renderer and its
    /// explicit-id callbacks remain the single implementation.
    pub(crate) fn open_tasks_dialog(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let width = super::super::dialog_width(window.bounds().size.width, 720.);
        let weak = cx.entity().downgrade();
        window.open_dialog(cx, move |dialog, _window, cx| {
            let dialog = super::super::dialog_surface(dialog, cx);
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
                    .bg(cx.theme().group_box)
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
                                    .text_size(px(components::TEXT_CONTROL))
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
                .bg(cx.theme().group_box)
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
                                .text_size(px(components::TEXT_CONTROL))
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
                                    .text_size(px(components::TEXT_CONTROL))
                                    .text_color(cx.theme().danger)
                                    .child(message.to_owned()),
                            )
                        }),
                )
                .child(
                    div()
                        .text_size(px(components::TEXT_CONTROL))
                        .font_family(cx.theme().mono_font_family.clone())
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
                    .text_size(px(components::TEXT_CONTROL))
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
                .text_size(px(components::TEXT_CAPTION))
                .text_color(cx.theme().muted_foreground)
                .child(label.to_owned()),
        )
        .child(
            div()
                .w_full()
                .p_2()
                .rounded(px(6.))
                .bg(cx.theme().muted)
                .font_family(cx.theme().mono_font_family.clone())
                .text_size(px(components::TEXT_CAPTION))
                .text_color(cx.theme().foreground)
                .child(value),
        )
}
