// @author kongweiguang

//! Detail pages beyond the overview: snapshots, activity, host interop,
//! image library and task center. They only render snapshots and limitations.

use super::super::snapshots;
use super::{BusyKind, RetryAction, ShownError, ToastKind, Workbench, now};
use crate::{components, model};
use ::gpui::{AnyElement, Context, IntoElement, ParentElement as _, Styled as _, div, px};
use gpui_kit::component::{
    ActiveTheme as _, Disableable as _, Icon, IconName, Sizable as _, StyledExt as _,
    button::{Button, ButtonVariants as _},
    h_flex,
    input::Input,
    v_flex,
};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use taovm_domain::{Machine, Operation};

impl Workbench {
    /// 快照页（P21b 接入；P21c 合入正式基线）。
    ///
    /// 页面只展示磁盘上的真实事实：一致性阻断、快照清单（含未完成/损坏）、校验
    /// 结果与进度；控制通道受理的复制单独一行并可由用户停止。没有可创建条件时
    /// **只显示一条可执行的阻断说明并隐藏创建入口**（不渲染两个禁用按钮、不弹
    /// “暂不可用”）；已有快照仍可查看与校验。不提供恢复/删除/克隆。
    pub(super) fn render_snapshots(&self, cx: &mut Context<Self>) -> AnyElement {
        let panel = &self.snapshots;
        let readiness = panel.readiness.clone();
        let library = panel.library.clone();
        let loading = panel.loading;
        let error = panel.error.clone();
        let verify_error = panel.verify_error.clone();
        let task_kind = panel.task_kind();
        let progress = panel.progress();
        let external_task = panel.external_task().cloned();
        let busy = panel.busy();
        let label_input = panel.label.clone();
        let offer_create = snapshots::can_offer_create(readiness.as_ref());

        let mut body = v_flex().w_full().gap_3();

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
                    "后台快照（AI 受理）· {}",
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

        // 5) 错误保留稳定码与建议。
        if let Some(error) = error.or(verify_error) {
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
        row.child(actions).into_any_element()
    }

    /// Activity page: no persisted event reader exists in the UI API, so the page
    /// says exactly that rather than inventing a timeline. The previous copy
    /// claimed records would appear once the system ran, which was not true:
    /// nothing in this build writes or reads a machine event stream.
    pub(super) fn render_activity(&self, machine: &Machine, cx: &mut Context<Self>) -> AnyElement {
        components::empty_state(
            cx,
            IconName::Inbox,
            "还没有活动记录",
            format!(
                "「{}」的电源、配置与任务变更目前不会在这里汇总：本版本还没有事件读取用例，\
                 记录只在机器快照里保留最新状态。",
                machine.name().as_str()
            ),
            None,
        )
        .into_any_element()
    }

    /// Host interop page. Every fact comes from the application snapshot: real VM
    /// state, real listener, per-connection negotiated capabilities and the last
    /// error. Nothing here pretends a VM is running or that a listener exists
    /// before the user started one.
    pub(super) fn render_interop(&self, machine: &Machine, cx: &mut Context<Self>) -> AnyElement {
        use super::super::interop::{
            InteropConfirm, PairingCodeState, capability_label, channel_state_label,
            close_reason_label, pairing_countdown, short_fingerprint,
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
        page = page.child(
            h_flex()
                .items_center()
                .justify_between()
                .gap_3()
                .child(div().text_size(px(16.)).font_semibold().child("宿主互通"))
                .child(h_flex().gap_2().child(refresh).child(begin)),
        );

        // Errors stay on the page with their wire code and hint.
        if let Some(error) = error {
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
                    })
                    .child(
                        div()
                            .text_size(px(11.))
                            .font_family("Cascadia Mono")
                            .text_color(cx.theme().muted_foreground)
                            .child(error.code.to_string()),
                    ),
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
                "互通状态来自应用层快照：未启动通道时这里不会显示“已监听”或“已配对”。",
            ));
            return page.into_any_element();
        };

        // 1) Real status. The VM state is the domain state, not an inference.
        let channel = &snapshot.channel;
        let address = channel.address.clone().unwrap_or_else(|| "—".to_owned());
        let generation = channel
            .run_generation
            .map(|value| value.to_string())
            .unwrap_or_else(|| "—".to_owned());
        let host_identity = channel
            .host_uuid
            .as_deref()
            .map(short_fingerprint)
            .unwrap_or_else(|| "—".to_owned());
        let evidence = if snapshot.observation_confirmed {
            "引擎已确认运行会话"
        } else {
            "运行会话未确认"
        };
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
            .child(components::info_row(cx, "运行证据", evidence, false))
            .child(components::info_row(
                cx,
                "来访通道",
                channel_state_label(channel),
                false,
            ))
            .child(components::info_row(cx, "监听地址", address, true))
            .child(components::info_row(cx, "运行代次", generation, true))
            .child(components::info_row(cx, "通道身份", host_identity, true))
            .child(components::info_row(
                cx,
                "宿主指纹",
                channel
                    .host_fingerprint
                    .as_deref()
                    .map(short_fingerprint)
                    .unwrap_or_else(|| "—".to_owned()),
                true,
            ));
        // 离线读取注册表失败时必须说明“列表可能不完整”，不能默默显示 0 条。
        if let Some(error) = &channel.registry_error {
            status_card = status_card.child(
                v_flex()
                    .gap_1()
                    .p_2()
                    .rounded(px(6.))
                    .bg(cx.theme().danger.alpha(0.08))
                    .child(
                        div()
                            .text_size(px(11.5))
                            .text_color(cx.theme().danger)
                            .child("配对记录读取失败，下面的列表可能不完整。"),
                    )
                    .child(
                        div()
                            .font_family("Cascadia Mono")
                            .text_size(px(10.5))
                            .text_color(cx.theme().muted_foreground)
                            .child(error.clone()),
                    ),
            );
        }
        status_card = status_card.child(
            h_flex().gap_2().child(
                Button::new("interop-reset")
                    .ghost()
                    .small()
                    .label("重置本机通道身份…")
                    // 通道运行中不允许重置；先停止，避免在会话进行中换键。
                    .disabled(busy || channel.listening)
                    .on_click(cx.listener(|this, _, _, cx| this.interop_ask_reset(cx))),
            ),
        );
        page = page.child(components::card(cx).child(status_card));

        // 2) Why pairing cannot start. Each blocker carries the next step.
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
                        .child(components::card_header(cx, "现在不能配对的原因"))
                        .child(list),
                ),
            );
        }

        // 3) Pairing window and the one-time code.
        let mut pairing = v_flex()
            .p_4()
            .gap_2()
            .child(components::card_header(cx, "首次配对"));
        // 完整指纹供用户与来宾 Tools 的 `host_fingerprint` 核对：配对码只证明
        // “用户授权了这次配对”，预先固定指纹才能排除“看错机器”的路径。
        if let Some(fingerprint) = &channel.host_fingerprint {
            pairing = pairing
                .child(
                    div()
                        .text_size(px(11.5))
                        .text_color(cx.theme().muted_foreground)
                        .child("宿主指纹（在来宾 Tools 配置里预先固定同名值，可防看错机器）"),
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
        match (&code_state, &channel.pairing) {
            (PairingCodeState::Active { code, seconds_left }, _) => {
                pairing = pairing
                    .child(
                        div()
                            .text_size(px(11.5))
                            .text_color(cx.theme().muted_foreground)
                            .child("把下面的配对码输入来宾中 TaoVM Tools 的配对提示（输入时去掉分隔符）。它只显示这一次。"),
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
                        .child("配对码已过期。请重新生成；过期的配对码不再显示，也不能使用。"),
                );
            }
            (PairingCodeState::None, Some(window)) => {
                pairing = pairing
                    .child(
                        div()
                            .text_size(px(11.5))
                            .text_color(cx.theme().muted_foreground)
                            .child("配对窗口已开启，但配对码只显示一次；离开页面后请重新生成。"),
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
                        .child("未开启配对窗口。配对由你在这里主动开始；TaoVM 不会自动开放监听或自动信任未知证书。"),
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
        page = page.child(components::card(cx).child(pairing));

        // 4) Connection facts: negotiated capabilities and the last error belong
        // to one real connection; the page never reports the "latest" set as if
        // it applied to every connection.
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
                        "对端机器",
                        short_fingerprint(&session.peer_machine_uuid),
                        true,
                    ))
                    .child(components::info_row(
                        cx,
                        "对端指纹",
                        short_fingerprint(&session.peer_fingerprint),
                        true,
                    ))
                    .child(components::info_row(cx, "协议", &session.protocol, true))
                    .child(components::info_row(
                        cx,
                        "宿主代次",
                        session.host_generation.to_string(),
                        true,
                    ))
                    .child(components::info_row(
                        cx,
                        if session.is_open() {
                            "建立"
                        } else {
                            "结束"
                        },
                        self.interop_connection_time(session.opened_at, session.closed_at),
                        false,
                    ))
                    .child(components::info_row(
                        cx,
                        "心跳",
                        session.heartbeats.to_string(),
                        true,
                    ));
                if let Some(reason) = &session.close_reason {
                    connection = connection.child(components::info_row(
                        cx,
                        "关闭原因",
                        format!("{reason} · {}", close_reason_label(reason)),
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
                        .child("还没有连接记录。来宾完成配对后，这里会显示这条连接的协议版本与协商能力。"),
                );
            }
        }
        if let Some(failure) = &channel.last_failure {
            connection = connection
                .child(
                    div()
                        .mt_2()
                        .text_size(px(11.5))
                        .text_color(cx.theme().muted_foreground)
                        .child("最后错误"),
                )
                .child(
                    div()
                        .w_full()
                        .p_2()
                        .rounded(px(6.))
                        .bg(cx.theme().danger.alpha(0.08))
                        .child(
                            h_flex()
                                .gap_2()
                                .child(
                                    div()
                                        .font_family("Cascadia Mono")
                                        .text_size(px(11.5))
                                        .text_color(cx.theme().danger)
                                        .child(failure.code.clone()),
                                )
                                .child(
                                    div()
                                        .text_size(px(11.5))
                                        .text_color(cx.theme().muted_foreground)
                                        .child(failure.action.clone()),
                                ),
                        ),
                );
        }
        // Reconnect / stop paths act on real state only.
        let mut actions = h_flex().gap_2();
        let not_listening = !channel.listening || channel.listener_error.is_some();
        if not_listening {
            actions = actions.child(
                Button::new("interop-reconnect")
                    .secondary()
                    .small()
                    .label("重新连接（恢复监听）")
                    .disabled(!can_begin || busy || loading)
                    .on_click(cx.listener(|this, _, _, cx| this.interop_reconnect(cx))),
            );
        } else {
            actions = actions.child(
                Button::new("interop-stop")
                    .ghost()
                    .small()
                    .label("停止通道")
                    .disabled(busy)
                    .on_click(cx.listener(|this, _, _, cx| this.interop_ask_stop(cx))),
            );
        }
        connection = connection.child(actions);
        page = page.child(components::card(cx).child(connection));

        // 5) Paired guests with revoke path.
        let mut guests = v_flex()
            .p_4()
            .gap_2()
            .child(components::card_header(cx, "已配对的来宾"));
        if channel.paired_guests.is_empty() {
            guests = guests.child(
                div()
                    .text_size(px(11.5))
                    .text_color(cx.theme().muted_foreground)
                    .child("尚未配对任何来宾。配对需要来宾中已运行的 TaoVM Tools 与你手上的一次性配对码。"),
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

        // 6) Install guidance without SSH. Steps marked unavailable/unverified
        // are exactly the parts this snapshot does not provide.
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
                        format!(
                            "首次安装与配对（{} · 不依赖 SSH）",
                            snapshot.bootstrap.family.label()
                        ),
                    ))
                    .child(steps),
            ),
        );

        // 7) Boundaries stay visible: loopback only, no transfer capability yet.
        let mut notes = v_flex().gap_1();
        for note in &snapshot.notes {
            notes = notes.child(
                div()
                    .text_size(px(11.5))
                    .line_height(px(17.))
                    .text_color(cx.theme().muted_foreground)
                    .child(format!("· {note}")),
            );
        }
        page = page.child(
            components::card(cx).child(
                v_flex()
                    .p_4()
                    .gap_2()
                    .child(components::card_header(cx, "边界与说明"))
                    .child(notes)
                    .child(
                        div()
                            .text_size(px(11.))
                            .text_color(cx.theme().muted_foreground)
                            .child(format!(
                                "虚拟机 {} · {}",
                                machine.name().as_str(),
                                machine.state().label()
                            )),
                    ),
            ),
        );

        page.into_any_element()
    }

    /// One blocker row: stable code, user-facing reason and the next step.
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
                    )
                    .child(
                        div()
                            .font_family("Cascadia Mono")
                            .text_size(px(10.5))
                            .text_color(cx.theme().muted_foreground)
                            .child(blocker.code.as_str()),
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
