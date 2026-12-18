// @author kongweiguang

//! 活动页视图状态、筛选/分组纯函数与后台读取。
//!
//! 约束：
//! - 所有 SQLite 读取都在 GPUI 后台执行器上发生，界面线程只应用结果；
//! - 读取带代次，切机器后旧响应直接丢弃；失败保留上一次成功列表并显示可重试
//!   错误，不清空成“没有记录”误导用户；
//! - 页面不自己拼接任何数据库 detail，只展示应用层封闭类型的中文文案和稳定码。

use super::Workbench;
use crate::error::UiError;
use ::gpui::{
    AppContext as _, Context, InteractiveElement as _, IntoElement as _, ParentElement as _,
    StatefulInteractiveElement as _, Styled as _, Window, div, px,
};
use gpui_kit::component::{
    ActiveTheme as _, Disableable as _, Sizable as _, StyledExt as _, WindowExt as _,
    button::{Button, ButtonVariants as _},
    h_flex, v_flex,
};
use taovm_application::{ActivityCategory, ActivityKind, ActivityRecord, ServiceError};
use taovm_domain::{MachineId, Timestamp};

/// 日志弹窗的说明保持一行短句：窄窗下尾部不出现孤字换行。
pub(super) const ACTIVITY_LOG_NOTE: &str = "按 UTC 显示；不含敏感内容或错误原文。";

/// 活动筛选：与设计稿的“全部/电源/配置/任务/连接”一致。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) enum ActivityFilter {
    #[default]
    All,
    Power,
    Config,
    Task,
    Connection,
}

impl ActivityFilter {
    /// 固定顺序供分段按钮渲染，避免每帧重新排序。
    pub(super) const ALL: [Self; 5] = [
        Self::All,
        Self::Power,
        Self::Config,
        Self::Task,
        Self::Connection,
    ];

    /// 按钮文案；也是测试断言的稳定文本。
    pub(super) const fn label(self) -> &'static str {
        match self {
            Self::All => "全部",
            Self::Power => ActivityCategory::Power.label(),
            Self::Config => ActivityCategory::Config.label(),
            Self::Task => ActivityCategory::Task.label(),
            Self::Connection => ActivityCategory::Connection.label(),
        }
    }

    /// 分类匹配；“全部”不做过滤。
    pub(super) fn matches(self, record: &ActivityRecord) -> bool {
        match self {
            Self::All => true,
            Self::Power => record.category() == ActivityCategory::Power,
            Self::Config => record.category() == ActivityCategory::Config,
            Self::Task => record.category() == ActivityCategory::Task,
            Self::Connection => record.category() == ActivityCategory::Connection,
        }
    }
}

/// 按日期分组后的一段活动；保持输入的新到旧顺序。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ActivityDay {
    pub label: String,
    pub entries: Vec<ActivityRecord>,
}

/// 活动页取景器。
#[derive(Default)]
pub(super) struct ActivityPanel {
    pub(super) machine: Option<MachineId>,
    pub(super) entries: Option<Vec<ActivityRecord>>,
    pub(super) loading: bool,
    /// 是否已经为当前机器自动读取过；失败后不自动循环重试，只走“重试/刷新”。
    attempted: bool,
    generation: u64,
    pub(super) error: Option<UiError>,
    pub(super) filter: ActivityFilter,
}

impl ActivityPanel {
    /// 切换选中机器：清掉上一台的事实并让在途响应作废。
    pub(super) fn select_machine(&mut self, id: MachineId) {
        if self.machine == Some(id) {
            return;
        }
        self.machine = Some(id);
        self.entries = None;
        self.loading = false;
        self.attempted = false;
        self.error = None;
        self.generation = self.generation.wrapping_add(1);
    }

    /// 标记需要重新读取并作废在途响应。
    ///
    /// 只设 `attempted=false` 会留下“旧请求仍在 loading”的窗口：本帧不发起新读取，
    /// 旧响应落地后又把 `attempted=true`，刚完成的动作要等手工刷新才出现。递增
    /// 代次并清掉 loading 让旧响应必然被丢弃，下一帧立即发起新读取。
    pub(super) fn mark_stale(&mut self) {
        self.attempted = false;
        self.loading = false;
        self.generation = self.generation.wrapping_add(1);
    }

    /// 开始一次读取并返回代次。
    fn begin(&mut self) -> u64 {
        self.generation = self.generation.wrapping_add(1);
        self.loading = true;
        self.attempted = true;
        self.error = None;
        self.generation
    }

    /// 只有同一台机器、同一代次的结果可以落盘到视图。
    fn accepts(&self, generation: u64) -> bool {
        self.generation == generation
    }

    /// 应用一次读取结果；失败保留旧列表（若存在），让用户能继续查看并重试。
    fn apply(
        &mut self,
        generation: u64,
        result: Result<Vec<ActivityRecord>, ServiceError>,
    ) -> bool {
        if !self.accepts(generation) {
            return false;
        }
        self.loading = false;
        self.attempted = true;
        match result {
            Ok(entries) => {
                self.entries = Some(entries);
                self.error = None;
            }
            Err(error) => {
                // 活动页错误态只显示稳定码与固定恢复说明，不透传可能含数据根
                // 路径或 SQLite 原文的 message/hint。
                self.error = Some(activity_ui_error(error));
            }
        }
        true
    }

    /// 当前筛选下可见的记录（新到旧）。
    pub(super) fn visible_entries(&self) -> Vec<&ActivityRecord> {
        self.entries
            .as_deref()
            .map(|entries| filtered_entries(entries, self.filter))
            .unwrap_or_default()
    }
}

/// 活动页读失败的安全错误形状：稳定码保留，文本与下一步都使用固定短句。
fn activity_ui_error(error: ServiceError) -> UiError {
    UiError::new(
        error.wire_code(),
        "活动记录读取失败；数据未被修改。",
        Some("点“重试”再读；若仍失败，请打开诊断查看存储状态。"),
    )
}

/// 标题计数：筛选态同时展示当前分类条数与总数，避免“筛选为空但左上总数”歧义。
pub(super) fn activity_count_label(filter: ActivityFilter, visible: usize, total: usize) -> String {
    if filter == ActivityFilter::All {
        format!("{total} 条 · 仅当前虚拟机")
    } else {
        format!("{} {visible} 条 · 共 {total} 条", filter.label())
    }
}

/// 应用筛选但保留原顺序。
pub(super) fn filtered_entries(
    entries: &[ActivityRecord],
    filter: ActivityFilter,
) -> Vec<&ActivityRecord> {
    entries
        .iter()
        .filter(|entry| filter.matches(entry))
        .collect()
}

/// 把 Unix 毫秒映射到 UTC 日序号；只用于分组标签，不参与业务判定。
fn day_index(millis: i64) -> i64 {
    millis.div_euclid(86_400_000)
}

/// 由 UTC 日序号计算公历年月日（Howard Hinnant civil-from-days）。
///
/// 为什么手写而不引入日期库：界面只需要稳定分组标签；手写算法无平台行为、
/// 无新依赖，也能在无窗口测试里穷举跨年/闰日边界。时间展示标注 UTC，避免把
/// 无法获取的本地时区伪装成精确本地时间。
fn civil_date(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    let y = y + if m <= 2 { 1 } else { 0 };
    (y, m as u32, d as u32)
}

/// 日期分组标签：今天/昨天/UTC 日期。
pub(super) fn day_label(at: Timestamp, now: Timestamp) -> String {
    let today = day_index(now.millis());
    let day = day_index(at.millis());
    if day == today {
        "今天".to_owned()
    } else if day == today - 1 {
        "昨天".to_owned()
    } else {
        let (year, month, date) = civil_date(day);
        format!("{year:04}-{month:02}-{date:02}")
    }
}

/// 按日期分组；输入已按新到旧排序，连续同一天合并成一组。
pub(super) fn group_by_day(entries: &[ActivityRecord], now: Timestamp) -> Vec<ActivityDay> {
    let mut groups: Vec<ActivityDay> = Vec::new();
    for entry in entries {
        let label = day_label(entry.at, now);
        match groups.last_mut() {
            Some(group) if group.label == label => group.entries.push(entry.clone()),
            _ => groups.push(ActivityDay {
                label,
                entries: vec![entry.clone()],
            }),
        }
    }
    groups
}

/// 日志弹窗正文状态：有缓存列表就展示列表；无列表时区分加载、失败与真空态，
/// 失败不再误显示“正在读取”。
pub(super) fn log_dialog_text(
    entries: Option<&[ActivityRecord]>,
    loading: bool,
    has_error: bool,
) -> String {
    if let Some(entries) = entries {
        return format_log_lines(entries);
    }
    if loading {
        return "正在读取活动记录…".to_owned();
    }
    if has_error {
        return "活动记录读取失败，可重试。".to_owned();
    }
    "暂无活动日志。".to_owned()
}

/// 日志对话框里的单行格式：只含安全中文摘要与稳定结果码，不含原始 detail。
pub(super) fn format_log_lines(entries: &[ActivityRecord]) -> String {
    if entries.is_empty() {
        return "暂无活动日志。".to_owned();
    }
    entries
        .iter()
        .map(|entry| {
            let (year, month, date) = civil_date(day_index(entry.at.millis()));
            let millis_of_day = entry.at.millis().rem_euclid(86_400_000);
            let seconds = millis_of_day / 1000;
            let hour = seconds / 3600;
            let minute = (seconds % 3600) / 60;
            let second = seconds % 60;
            let mut line = format!(
                "[{year:04}-{month:02}-{date:02} {hour:02}:{minute:02}:{second:02} UTC] {} · {}",
                entry.category().label(),
                entry.label()
            );
            if let Some(code) = entry.detail_code.as_deref() {
                line.push_str(" · ");
                line.push_str(code);
            }
            line
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// 分类对应的图标；使用完整图标目录中的已有图标，不引入额外资源。
pub(super) fn activity_icon(kind: ActivityKind) -> gpui_kit::assets::IconName {
    use gpui_kit::assets::IconName;
    match kind {
        ActivityKind::PowerStarted | ActivityKind::PowerResumed | ActivityKind::PowerRestarted => {
            IconName::Play
        }
        ActivityKind::PowerPaused => IconName::Pause,
        ActivityKind::PowerStopped | ActivityKind::PowerFailed | ActivityKind::Anomaly => {
            IconName::CircleAlert
        }
        ActivityKind::SnapshotStarted
        | ActivityKind::SnapshotCreated
        | ActivityKind::SnapshotVerified
        | ActivityKind::SnapshotCloned
        | ActivityKind::SnapshotRestored
        | ActivityKind::SnapshotDeleted
        | ActivityKind::SnapshotFailed
        | ActivityKind::SnapshotCancelled => IconName::Camera,
        ActivityKind::Takeover => IconName::RefreshCw,
        ActivityKind::ConfigFailed => IconName::TriangleAlert,
        ActivityKind::InstallFailed => IconName::TriangleAlert,
        _ => match kind.category() {
            ActivityCategory::Power => IconName::Play,
            ActivityCategory::Config => IconName::Settings2,
            ActivityCategory::Task => IconName::Terminal,
            ActivityCategory::Connection => IconName::RefreshCw,
        },
    }
}

impl Workbench {
    /// 活动页进入点：只在需要时读取一次，不写任何东西。
    pub(super) fn ensure_activity_status(
        &mut self,
        machine: &taovm_domain::Machine,
        cx: &mut Context<Self>,
    ) {
        self.activity.select_machine(machine.id());
        let should_load = !self.activity.attempted && !self.activity.loading;
        if should_load {
            self.request_activity(machine.id(), cx);
        }
    }

    /// 读取当前机器活动；切机器后旧结果由代次与 machine 双重检查丢弃。
    pub(super) fn request_activity(&mut self, id: MachineId, cx: &mut Context<Self>) {
        if self.activity.machine != Some(id) {
            return;
        }
        let generation = self.activity.begin();
        let backend = self.backend.clone();
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn(async move { backend.machine_activity(id) })
                .await;
            let _ = this.update(cx, |this, cx| {
                if this.activity.machine != Some(id) {
                    return;
                }
                if this.activity.apply(generation, result) {
                    cx.notify();
                }
            });
        })
        .detach();
    }

    /// 显式刷新指定机器：保留已显示的旧列表，失败时只叠加错误与重试入口。
    /// 不读取 selected，因此侧栏 B 的活动对话框不会刷新或重试 A。
    pub(super) fn refresh_activity_for(&mut self, id: MachineId, cx: &mut Context<Self>) {
        self.activity.select_machine(id);
        self.activity.mark_stale();
        self.request_activity(id, cx);
        cx.notify();
    }

    /// 侧栏/页头菜单的统一入口；活动是按需模态框，不再占用 DetailTab。
    pub(super) fn open_activity_for_machine(
        &mut self,
        id: MachineId,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.open_activity_dialog(id, window, cx);
    }

    /// Open the selected-by-id machine's activity timeline in a modal. The
    /// dialog reuses the existing timeline renderer inside a Workbench context,
    /// while all refresh/log callbacks carry the explicit id rather than selected.
    pub(super) fn open_activity_dialog(
        &mut self,
        machine_id: MachineId,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(machine) = self.machine_by_id(machine_id) else {
            self.show_toast("虚拟机不存在或已从列表移除", super::ToastKind::Info, cx);
            return;
        };
        self.activity.select_machine(machine_id);
        self.activity.mark_stale();
        self.ensure_activity_status(&machine, cx);
        let title = format!("{} · 活动与日志", machine.name().as_str());
        let width = super::dialog_width(window.bounds().size.width, 720.);
        let weak = cx.entity().downgrade();
        window.open_dialog(cx, move |dialog, _window, cx| {
            // Dialog builders receive &mut App. Updating through the weak entity
            // gives the existing renderer its proper Context<Workbench> without
            // making the dialog a second owner of activity state.
            let content = weak
                .upgrade()
                .map(|entity| {
                    entity.update(cx, |this, cx| {
                        if let Some(machine) = this.machine_by_id(machine_id) {
                            this.render_activity(&machine, cx)
                        } else {
                            div().into_any_element()
                        }
                    })
                })
                .unwrap_or_else(|| div().into_any_element());
            let close_weak = weak.clone();
            dialog.title(title.clone()).width(width).child(
                v_flex()
                    .w_full()
                    .gap_3()
                    .child(
                        div()
                            .id("activity-dialog-scroll")
                            .w_full()
                            .max_h(px(420.))
                            .overflow_y_scroll()
                            .child(content),
                    )
                    .child(
                        h_flex().w_full().justify_end().child(
                            Button::new("activity-dialog-close")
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

    /// 打开由真实活动记录生成的日志对话框；不读取磁盘文件或任何原始错误文本。
    ///
    /// 弹窗每次重建时从活动取景器读取最新状态：空列表失败显示固定脱敏错误与
    /// “重试”按钮（触发同一后台读取），成功后自动切回日志行；不会把失败误报
    /// 成“正在读取”。
    pub(super) fn open_activity_log_dialog_for(
        &mut self,
        machine_id: MachineId,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(machine) = self.machine_by_id(machine_id) else {
            return;
        };
        let title = format!("{} · 日志", machine.name().as_str());
        let width = super::dialog_width(window.bounds().size.width, 620.);
        let weak = cx.entity().downgrade();
        window.open_dialog(cx, move |dialog, _window, cx| {
            let (entries, loading, error) = weak
                .upgrade()
                .map(|entity| {
                    let this = entity.read(cx);
                    if this.activity.machine == Some(machine_id) {
                        (
                            this.activity.entries.clone(),
                            this.activity.loading,
                            this.activity.error.clone(),
                        )
                    } else {
                        (None, false, None)
                    }
                })
                .unwrap_or((None, false, None));
            let lines = log_dialog_text(entries.as_deref(), loading, error.is_some());
            let mut body = v_flex().w_full().gap_3().child(
                div()
                    .text_size(px(11.5))
                    .line_height(px(17.))
                    .text_color(cx.theme().muted_foreground)
                    .child(ACTIVITY_LOG_NOTE),
            );
            if let Some(error) = error.clone() {
                let mut notice = v_flex()
                    .w_full()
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
                            .child("活动记录读取失败"),
                    )
                    .child(
                        div()
                            .text_size(px(11.5))
                            .text_color(cx.theme().muted_foreground)
                            .child(error.message.clone()),
                    );
                if let Some(hint) = error.hint.clone() {
                    notice = notice.child(
                        div()
                            .text_size(px(11.5))
                            .text_color(cx.theme().muted_foreground)
                            .child(hint),
                    );
                }
                body = body.child(
                    notice.child(
                        div()
                            .text_size(px(11.5))
                            .font_family("Cascadia Mono")
                            .text_color(cx.theme().muted_foreground)
                            .child(error.code.clone()),
                    ),
                );
            }
            body = body.child(
                div()
                    .id("activity-log-lines")
                    .w_full()
                    .max_h(px(260.))
                    .overflow_y_scroll()
                    .p_3()
                    .rounded(px(8.))
                    .border_1()
                    .border_color(cx.theme().border)
                    .bg(cx.theme().muted)
                    .font_family("Cascadia Mono")
                    .text_size(px(11.))
                    .line_height(px(17.))
                    .text_color(cx.theme().foreground)
                    .child(lines),
            );
            let close_weak = weak.clone();
            let retry_weak = weak.clone();
            let mut footer = h_flex().w_full().items_center().justify_end().gap_2();
            if error.is_some() {
                footer = footer.child(
                    Button::new("activity-log-retry")
                        .secondary()
                        .small()
                        .disabled(loading)
                        .label("重试")
                        .on_click(move |_, _window, cx| {
                            let _ = retry_weak
                                .update(cx, |this, cx| this.refresh_activity_for(machine_id, cx));
                        }),
                );
            }
            body = body.child(
                footer.child(
                    Button::new("activity-log-close")
                        .primary()
                        .label("关闭")
                        .on_click(move |_, window, cx| {
                            Workbench::close_dialog_with_focus(&close_weak, window, cx)
                        }),
                ),
            );
            dialog.title(title.clone()).width(width).child(body)
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use taovm_application::{ActivityKind, ActivitySeverity, ServiceErrorCode};
    use taovm_domain::MachineId;

    /// 构造测试活动；只使用安全字段。
    fn record(id: i64, at: i64, kind: ActivityKind, code: Option<&str>) -> ActivityRecord {
        ActivityRecord {
            id,
            at: Timestamp::from_millis(at),
            machine_id: Some(MachineId::new_v4()),
            kind,
            detail_code: code.map(str::to_owned),
        }
    }

    /// 筛选按设计稿分类，接管归连接，异常归电源健康。
    #[test]
    fn filter_matches_design_categories() {
        let power = record(1, 10, ActivityKind::PowerStarted, None);
        let config = record(2, 11, ActivityKind::ConfigUpdated, None);
        let task = record(3, 12, ActivityKind::SnapshotCreated, None);
        let takeover = record(4, 13, ActivityKind::Takeover, None);
        assert!(ActivityFilter::All.matches(&power));
        assert!(ActivityFilter::Power.matches(&power));
        assert!(!ActivityFilter::Power.matches(&config));
        assert!(ActivityFilter::Config.matches(&config));
        assert!(ActivityFilter::Task.matches(&task));
        assert!(ActivityFilter::Connection.matches(&takeover));
        assert!(!ActivityFilter::Connection.matches(&task));
    }

    /// 按日期分组保持新到旧顺序，并正确处理跨日边界。
    #[test]
    fn groups_keep_order_and_use_stable_day_labels() {
        const DAY_MS: i64 = 86_400_000;
        let now = Timestamp::from_millis(2 * DAY_MS + 3_600_000);
        let entries = vec![
            record(3, 2 * DAY_MS + 1_000, ActivityKind::PowerStarted, None),
            record(2, DAY_MS + 5_000, ActivityKind::PowerStopped, None),
            record(1, DAY_MS + 1_000, ActivityKind::SnapshotCreated, Some("OK")),
        ];
        let groups = group_by_day(&entries, now);
        assert_eq!(groups.len(), 2);
        assert_eq!(groups[0].label, "今天");
        assert_eq!(groups[0].entries.len(), 1);
        assert_eq!(groups[1].label, "昨天");
        assert_eq!(groups[1].entries.len(), 2);
        assert_eq!(groups[1].entries[0].id, 2);
        assert_eq!(groups[1].entries[1].id, 1);
    }

    /// 读取失败保留旧列表；旧代次结果被丢弃；切机器清空旧事实。
    #[test]
    fn panel_applies_generation_and_preserves_entries_on_error() {
        let machine = MachineId::new_v4();
        let mut panel = ActivityPanel::default();
        panel.select_machine(machine);
        let generation = panel.begin();
        assert!(panel.apply(
            generation,
            Ok(vec![record(1, 1, ActivityKind::PowerStarted, None)])
        ));
        assert_eq!(panel.entries.as_ref().unwrap().len(), 1);
        assert!(panel.error.is_none());

        let refresh = panel.begin();
        assert!(panel.apply(
            refresh,
            Err(ServiceError::new(ServiceErrorCode::StorageBusy, "忙"))
        ));
        assert_eq!(panel.entries.as_ref().unwrap().len(), 1);
        assert!(panel.error.is_some());

        // 旧代次结果不能覆盖新状态。
        assert!(!panel.apply(generation, Ok(vec![])));
        assert_eq!(panel.entries.as_ref().unwrap().len(), 1);

        panel.select_machine(MachineId::new_v4());
        assert!(panel.entries.is_none());
        assert!(panel.error.is_none());
    }

    /// 筛选后标题同时显示当前分类条数与总数。
    #[test]
    fn count_label_distinguishes_filtered_and_total() {
        assert_eq!(
            activity_count_label(ActivityFilter::All, 0, 1),
            "1 条 · 仅当前虚拟机"
        );
        assert_eq!(
            activity_count_label(ActivityFilter::Power, 0, 1),
            "电源 0 条 · 共 1 条"
        );
        assert_eq!(
            activity_count_label(ActivityFilter::Task, 2, 5),
            "任务 2 条 · 共 5 条"
        );
    }

    /// 刷新/动作后的 mark_stale 必须作废旧在途读取，并允许立即重新读取。
    #[test]
    fn mark_stale_invalidates_in_flight_read_and_unblocks_next_frame() {
        let machine = MachineId::new_v4();
        let mut panel = ActivityPanel::default();
        panel.select_machine(machine);
        let old_generation = panel.begin();
        assert!(panel.loading);
        panel.mark_stale();
        assert!(!panel.loading);
        assert_eq!(panel.generation, old_generation.wrapping_add(1));
        let new_generation = panel.begin();
        assert!(!panel.apply(
            old_generation,
            Ok(vec![record(1, 1, ActivityKind::PowerStarted, None)])
        ));
        assert!(panel.entries.is_none());
        assert!(panel.apply(
            new_generation,
            Ok(vec![record(2, 2, ActivityKind::PowerStopped, None)])
        ));
        assert_eq!(
            panel.entries.as_ref().unwrap()[0].kind,
            ActivityKind::PowerStopped
        );
    }

    /// 读取错误态不展示后端原始 message/hint（可能含路径或 SQLite 原文）。
    #[test]
    fn error_keeps_code_but_redacts_raw_message_and_hint() {
        let machine = MachineId::new_v4();
        let mut panel = ActivityPanel::default();
        panel.select_machine(machine);
        let generation = panel.begin();
        let raw = ServiceError::new(
            ServiceErrorCode::Storage,
            r"读取 C:\Users\secret\state.db 失败：no such table: events",
        )
        .with_hint("SQLite error /home/me/secret");
        assert!(panel.apply(generation, Err(raw)));
        let error = panel.error.as_ref().expect("error");
        assert_eq!(error.code.as_ref(), "TAOVM_APP_STORAGE");
        assert!(!error.message.contains("secret"));
        assert!(!error.message.contains("state.db"));
        assert!(!error.message.contains("no such table"));
        let hint = error.hint.as_deref().unwrap_or_default();
        assert!(!hint.contains("secret"));
        assert!(!hint.contains("SQLite"));
    }

    /// 弹窗说明是短句，适配窄窗口并避免尾部孤字。
    #[test]
    fn log_note_stays_short() {
        assert!(ACTIVITY_LOG_NOTE.chars().count() <= 24);
        assert!(!ACTIVITY_LOG_NOTE.contains('\n'));
    }

    /// 日志弹窗无列表时正确区分加载、失败可重试与空态，不把失败说成加载中。
    #[test]
    fn log_dialog_text_distinguishes_loading_failure_and_empty() {
        let loading = log_dialog_text(None, true, false);
        assert!(loading.contains("正在读取"));
        let failed = log_dialog_text(None, false, true);
        assert!(failed.contains("失败"));
        assert!(failed.contains("重试"));
        assert!(!failed.contains("正在读取"));
        assert_eq!(log_dialog_text(Some(&[]), false, false), "暂无活动日志。");
        let failed_with_old = log_dialog_text(
            Some(&[record(1, 1, ActivityKind::PowerStarted, None)]),
            false,
            true,
        );
        assert!(failed_with_old.contains("虚拟机已启动"));
    }

    /// 日志对话框只格式化安全类型与稳定码，不含数据库原始 detail。
    #[test]
    fn log_lines_only_contain_safe_labels_and_codes() {
        let entries = vec![
            record(
                1,
                1_700_000_000_000,
                ActivityKind::PowerFailed,
                Some("TAOVM_APP_ENGINE_FAILED"),
            ),
            record(2, 1_700_000_000_000, ActivityKind::Takeover, None),
        ];
        let lines = format_log_lines(&entries);
        assert!(lines.contains("电源操作失败"));
        assert!(lines.contains("TAOVM_APP_ENGINE_FAILED"));
        assert!(lines.contains("已接管运行会话"));
        assert!(lines.contains("UTC"));
        assert_eq!(format_log_lines(&[]), "暂无活动日志。");
    }

    /// 严重程度映射不丢分支。
    #[test]
    fn severity_covers_error_and_warning() {
        assert_eq!(
            ActivityKind::PowerFailed.severity(),
            ActivitySeverity::Error
        );
        assert_eq!(
            ActivityKind::SnapshotCancelled.severity(),
            ActivitySeverity::Warning
        );
    }
}
