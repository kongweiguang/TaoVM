// @author kongweiguang

//! The two launcher groups: quick launch and detached windows.
//!
//! The plan allows the same app in both groups because the two affordances mean
//! different things: open it in the guest desktop, or open it as a host window.
//! They are therefore independent ordered lists, not one list with a mode flag.
//!
//! Order is explicit user data (manual order). Sorting is a *view* computed on
//! demand, so switching to "by name" never destroys the manual arrangement the
//! user dragged into place. All limits and warnings (duplicate, full) are
//! reported per item; nothing is silently dropped.

use crate::catalog::AppCatalog;
use crate::error::{AppErrorCode, AppResult, app_error};
use std::cmp::Reverse;
use taovm_apps_protocol::BundleId;

/// Upper bound per group. Twelve fits two rows of six at the default window and
/// keeps the management list reviewable without paging.
pub const MAX_GROUP_ENTRIES: usize = 12;

/// Which launcher affordance a group backs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum GroupKind {
    QuickLaunch,
    DetachedWindow,
}

impl GroupKind {
    /// 分段控件与分组标题的固定文案。
    pub const fn label(self) -> &'static str {
        match self {
            Self::QuickLaunch => "快速启动",
            Self::DetachedWindow => "单独打开",
        }
    }

    /// 持久化用稳定文本；改名需要迁移而不是静默丢失。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::QuickLaunch => "quick_launch",
            Self::DetachedWindow => "detached_window",
        }
    }

    /// 从持久化文本恢复；未知值返回可显示错误，不猜默认分组。
    pub fn parse(value: &str) -> AppResult<Self> {
        match value {
            "quick_launch" => Ok(Self::QuickLaunch),
            "detached_window" => Ok(Self::DetachedWindow),
            _ => Err(app_error(AppErrorCode::UnknownGroup, "未知的应用分组")
                .with_hint("分组只能是 quick_launch 或 detached_window")),
        }
    }
}

/// One ordered membership. `last_used_micros` drives the "recent" view; `None`
/// means never launched from this group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupEntry {
    bundle_id: BundleId,
    last_used_micros: Option<u64>,
}

impl GroupEntry {
    /// 分组条目只保存身份与最近使用时间；展示名从目录读取，
    /// 这样应用改名后不需要迁移分组数据。
    fn new(bundle_id: BundleId) -> Self {
        Self {
            bundle_id,
            last_used_micros: None,
        }
    }

    /// 应用标识。
    pub fn bundle_id(&self) -> &BundleId {
        &self.bundle_id
    }

    /// 最近一次从本组启动的时间；从未启动为 `None`。
    pub const fn last_used_micros(&self) -> Option<u64> {
        self.last_used_micros
    }
}

/// Result of adding one item.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddOutcome {
    Added,
    Duplicate,
    Full,
}

/// Result of a multi-select add. Every input bundle appears in exactly one list,
/// so the dialog can say precisely what happened.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AddReport {
    pub added: Vec<BundleId>,
    pub duplicates: Vec<BundleId>,
    pub overflow: Vec<BundleId>,
}

impl AddReport {
    /// 已添加数量。
    pub fn added_count(&self) -> usize {
        self.added.len()
    }

    /// 因重复或已满而跳过的数量。
    pub fn skipped_count(&self) -> usize {
        self.duplicates.len() + self.overflow.len()
    }

    /// 是否完全没有变化，用于决定是否显示回执。
    pub fn is_empty(&self) -> bool {
        self.added.is_empty() && self.skipped_count() == 0
    }
}

/// How the group is presented; never mutates the stored order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupSort {
    Manual,
    DisplayName,
    LastUsed,
    RunningFirst,
}

/// One ordered launcher group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppGroup {
    kind: GroupKind,
    entries: Vec<GroupEntry>,
}

impl AppGroup {
    /// 新组为空；kind 决定它属于哪一段交互。
    pub fn new(kind: GroupKind) -> Self {
        Self {
            kind,
            entries: Vec::new(),
        }
    }

    /// 所属分组类型。
    pub const fn kind(&self) -> GroupKind {
        self.kind
    }

    /// 条目数量。
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// 空组显示“添加应用”引导，而不是空卡片。
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// 手动顺序的只读条目。
    pub fn entries(&self) -> &[GroupEntry] {
        &self.entries
    }

    /// 大小写不敏感的存在检查。
    pub fn contains(&self, bundle_id: &BundleId) -> bool {
        self.entries
            .iter()
            .any(|entry| entry.bundle_id.matches(bundle_id))
    }

    /// 添加一个应用。重复或已满返回明确结果，不修改顺序。
    pub fn add(&mut self, bundle_id: BundleId) -> AddOutcome {
        if self.contains(&bundle_id) {
            return AddOutcome::Duplicate;
        }
        if self.entries.len() >= MAX_GROUP_ENTRIES {
            return AddOutcome::Full;
        }
        self.entries.push(GroupEntry::new(bundle_id));
        AddOutcome::Added
    }

    /// 多选添加：按输入顺序尽量添加，直到分组满。输入中后面的条目仍会
    /// 被检查重复，因此报告能逐项解释，而不是只返回一个布尔值。
    pub fn add_many(&mut self, bundle_ids: &[BundleId]) -> AddReport {
        let mut report = AddReport::default();
        for bundle_id in bundle_ids {
            match self.add(bundle_id.clone()) {
                AddOutcome::Added => report.added.push(bundle_id.clone()),
                AddOutcome::Duplicate => report.duplicates.push(bundle_id.clone()),
                AddOutcome::Full => report.overflow.push(bundle_id.clone()),
            }
        }
        report
    }

    /// 移除一个应用；返回是否实际移除。
    pub fn remove(&mut self, bundle_id: &BundleId) -> bool {
        let before = self.entries.len();
        self.entries
            .retain(|entry| !entry.bundle_id.matches(bundle_id));
        self.entries.len() != before
    }

    /// 上移一位。已在首位或不存在时返回 `false`，调用方据此禁用按钮。
    pub fn move_up(&mut self, bundle_id: &BundleId) -> bool {
        match self.index_of(bundle_id) {
            Some(0) | None => false,
            Some(index) => {
                self.entries.swap(index - 1, index);
                true
            }
        }
    }

    /// 下移一位。已在末位或不存在时返回 `false`。
    pub fn move_down(&mut self, bundle_id: &BundleId) -> bool {
        match self.index_of(bundle_id) {
            Some(index) if index + 1 < self.entries.len() => {
                self.entries.swap(index, index + 1);
                true
            }
            _ => false,
        }
    }

    /// 移动到指定位置（拖拽落点）。越界目标夹到末尾/首位；位置未变返回 false。
    /// 拖拽落点是界面坐标，不是信任边界，因此夹取而不是报错。
    pub fn move_to(&mut self, bundle_id: &BundleId, target: usize) -> bool {
        let Some(index) = self.index_of(bundle_id) else {
            return false;
        };
        let target = target.min(self.entries.len().saturating_sub(1));
        if index == target {
            return false;
        }
        let entry = self.entries.remove(index);
        self.entries.insert(target, entry);
        true
    }

    /// 记录一次从本组发起的启动。仅影响排序视图，不改变手动顺序。
    pub fn mark_used(&mut self, bundle_id: &BundleId, now_micros: u64) -> bool {
        match self
            .entries
            .iter_mut()
            .find(|entry| entry.bundle_id.matches(bundle_id))
        {
            Some(entry) => {
                entry.last_used_micros = Some(now_micros);
                true
            }
            None => false,
        }
    }

    /// 计算展示顺序。排序是纯函数：相同输入与目录快照得到相同顺序，
    /// 不依赖 HashMap 迭代或系统时间。
    pub fn ordered(&self, sort: GroupSort, catalog: &AppCatalog) -> Vec<BundleId> {
        let mut indexed: Vec<(usize, &GroupEntry)> = self.entries.iter().enumerate().collect();
        match sort {
            GroupSort::Manual => {}
            GroupSort::DisplayName => {
                indexed.sort_by(|(left_index, left), (right_index, right)| {
                    let left_name = catalog
                        .get(&left.bundle_id)
                        .map(|entry| entry.display_name().as_str().to_lowercase())
                        .unwrap_or_else(|| left.bundle_id.as_str().to_lowercase());
                    let right_name = catalog
                        .get(&right.bundle_id)
                        .map(|entry| entry.display_name().as_str().to_lowercase())
                        .unwrap_or_else(|| right.bundle_id.as_str().to_lowercase());
                    left_name
                        .cmp(&right_name)
                        .then_with(|| left_index.cmp(right_index))
                })
            }
            GroupSort::LastUsed => indexed.sort_by_key(|(index, entry)| {
                (Reverse(entry.last_used_micros.unwrap_or(0)), *index)
            }),
            GroupSort::RunningFirst => indexed.sort_by_key(|(index, entry)| {
                let running = catalog
                    .get(&entry.bundle_id)
                    .is_some_and(|entry| entry.is_running());
                (Reverse(running), *index)
            }),
        }
        indexed
            .into_iter()
            .map(|(_, entry)| entry.bundle_id.clone())
            .collect()
    }

    /// 内部查找；大小写不敏感，返回手动顺序下标。
    fn index_of(&self, bundle_id: &BundleId) -> Option<usize> {
        self.entries
            .iter()
            .position(|entry| entry.bundle_id.matches(bundle_id))
    }
}

/// Both groups, kept together so an add/remove cannot update only one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppGroups {
    quick: AppGroup,
    detached: AppGroup,
}

impl AppGroups {
    /// 初始为空：首次运行是否预填由调用方决定，避免在领域层偷偷改用户配置。
    pub fn new() -> Self {
        Self {
            quick: AppGroup::new(GroupKind::QuickLaunch),
            detached: AppGroup::new(GroupKind::DetachedWindow),
        }
    }

    /// 首次运行建议：把快照中实际存在的首批验收应用加入“快速启动”，
    /// 顺序与计划一致。它不是“已安装”声明，只是入口预填。
    pub fn with_first_acceptance(catalog: &AppCatalog) -> Self {
        let mut groups = Self::new();
        let bundles: Vec<BundleId> = catalog
            .first_acceptance_entries()
            .into_iter()
            .map(|entry| entry.bundle_id().clone())
            .collect();
        groups.quick.add_many(&bundles);
        groups
    }

    /// 按类型取只读分组。
    pub const fn group(&self, kind: GroupKind) -> &AppGroup {
        match kind {
            GroupKind::QuickLaunch => &self.quick,
            GroupKind::DetachedWindow => &self.detached,
        }
    }

    /// 按类型取可变分组；增删都经由封装的 `AppGroup` 方法。
    pub const fn group_mut(&mut self, kind: GroupKind) -> &mut AppGroup {
        match kind {
            GroupKind::QuickLaunch => &mut self.quick,
            GroupKind::DetachedWindow => &mut self.detached,
        }
    }

    /// 多选添加到指定分组。
    pub fn add_many(&mut self, kind: GroupKind, bundle_ids: &[BundleId]) -> AddReport {
        self.group_mut(kind).add_many(bundle_ids)
    }

    /// 从指定分组移除。
    pub fn remove(&mut self, kind: GroupKind, bundle_id: &BundleId) -> bool {
        self.group_mut(kind).remove(bundle_id)
    }

    /// 同时出现在两个分组是允许的；此方法只表示事实，不用于拒绝添加。
    pub fn in_both(&self, bundle_id: &BundleId) -> bool {
        self.quick.contains(bundle_id) && self.detached.contains(bundle_id)
    }

    /// 两个分组去重后的应用数量，用于概览摘要。
    pub fn unique_count(&self) -> usize {
        let mut seen: Vec<&BundleId> = Vec::new();
        for entry in self.quick.entries().iter().chain(self.detached.entries()) {
            if !seen.iter().any(|bundle| bundle.matches(entry.bundle_id())) {
                seen.push(entry.bundle_id());
            }
        }
        seen.len()
    }
}

impl Default for AppGroups {
    /// 默认空布局，与 `new` 一致。
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::named_entry;
    use crate::entry::AppEntry;

    /// Parses a fixed valid bundle id for group membership tests.
    fn bundle(value: &str) -> BundleId {
        BundleId::parse(value).unwrap()
    }

    /// Builds a deterministic catalog snapshot from name pairs.
    fn catalog(entries: &[(&str, &str)]) -> AppCatalog {
        let entries: Vec<AppEntry> = entries
            .iter()
            .map(|(bundle_id, name)| named_entry(bundle_id, name).unwrap())
            .collect();
        AppCatalog::build(entries).catalog
    }

    /// The same app in both groups is a documented product rule, not a bug; a
    /// later "de-duplicate" cleanup would silently remove a user's entry.
    #[test]
    fn same_app_may_live_in_both_groups() {
        let mut groups = AppGroups::new();
        assert_eq!(
            groups.add_many(GroupKind::QuickLaunch, &[bundle("com.apple.Safari")]),
            AddReport {
                added: vec![bundle("com.apple.Safari")],
                duplicates: vec![],
                overflow: vec![],
            }
        );
        groups.add_many(GroupKind::DetachedWindow, &[bundle("com.apple.Safari")]);
        assert!(groups.in_both(&bundle("com.apple.Safari")));
        assert_eq!(groups.unique_count(), 1);
    }

    /// Duplicate adds are reported and do not move an existing entry, because a
    /// second add from the picker must not reorder the grid.
    #[test]
    fn duplicate_add_is_reported_without_reordering() {
        let mut group = AppGroup::new(GroupKind::QuickLaunch);
        assert_eq!(group.add(bundle("com.apple.Safari")), AddOutcome::Added);
        assert_eq!(group.add(bundle("com.apple.Safari")), AddOutcome::Duplicate);
        assert_eq!(group.add(bundle("com.apple.safari")), AddOutcome::Duplicate);
        assert_eq!(group.len(), 1);
    }

    /// Group capacity is a hard bound. Multi-select fills what fits and reports
    /// the rest as overflow so the dialog can offer to remove an entry.
    #[test]
    fn multi_add_stops_at_capacity_and_reports_overflow() {
        let mut group = AppGroup::new(GroupKind::DetachedWindow);
        let bundles: Vec<BundleId> = (0..MAX_GROUP_ENTRIES + 2)
            .map(|index| bundle(&format!("com.example.app{index}")))
            .collect();
        let report = group.add_many(&bundles);
        assert_eq!(report.added_count(), MAX_GROUP_ENTRIES);
        assert_eq!(report.overflow.len(), 2);
        assert_eq!(group.len(), MAX_GROUP_ENTRIES);
        assert_eq!(group.add(bundle("com.example.extra")), AddOutcome::Full);
    }

    /// Manual order is user data. Move operations are bounds-checked and report
    /// whether the UI should repaint.
    #[test]
    fn manual_reorder_is_bounded_and_explicit() {
        let mut group = AppGroup::new(GroupKind::QuickLaunch);
        group.add_many(&[
            bundle("com.apple.finder"),
            bundle("com.apple.Safari"),
            bundle("com.apple.Terminal"),
        ]);
        assert!(!group.move_up(&bundle("com.apple.finder")));
        assert!(group.move_down(&bundle("com.apple.finder")));
        assert_eq!(
            group
                .entries()
                .iter()
                .map(|entry| entry.bundle_id().as_str())
                .collect::<Vec<_>>(),
            ["com.apple.Safari", "com.apple.finder", "com.apple.Terminal"]
        );
        assert!(group.move_to(&bundle("com.apple.Terminal"), 0));
        assert_eq!(
            group.entries()[0].bundle_id().as_str(),
            "com.apple.Terminal"
        );
        assert!(!group.move_to(&bundle("com.apple.Terminal"), 0));
        assert!(group.move_down(&bundle("com.apple.Terminal")));
        assert_eq!(
            group.entries()[1].bundle_id().as_str(),
            "com.apple.Terminal"
        );
    }

    /// Sorting is a view: it must not rewrite the stored order. This is what
    /// lets the management list sort by name while the grid stays as dragged.
    #[test]
    fn sort_views_do_not_mutate_manual_order() {
        let mut groups = AppGroups::new();
        groups.add_many(
            GroupKind::QuickLaunch,
            &[
                bundle("com.apple.Terminal"),
                bundle("com.apple.finder"),
                bundle("com.apple.Safari"),
            ],
        );
        let catalog = catalog(&[
            ("com.apple.Terminal", "Terminal"),
            ("com.apple.finder", "Finder"),
            ("com.apple.Safari", "Safari"),
        ]);
        let by_name = groups
            .group(GroupKind::QuickLaunch)
            .ordered(GroupSort::DisplayName, &catalog);
        assert_eq!(
            by_name.iter().map(BundleId::as_str).collect::<Vec<_>>(),
            ["com.apple.finder", "com.apple.Safari", "com.apple.Terminal"]
        );
        let manual = groups
            .group(GroupKind::QuickLaunch)
            .ordered(GroupSort::Manual, &catalog);
        assert_eq!(
            manual.iter().map(BundleId::as_str).collect::<Vec<_>>(),
            ["com.apple.Terminal", "com.apple.finder", "com.apple.Safari"]
        );
    }

    /// "Recently used" must put the latest launch first and keep never-used
    /// entries last, even when insertion order differs.
    #[test]
    fn last_used_sort_is_descending() {
        let mut group = AppGroup::new(GroupKind::QuickLaunch);
        group.add_many(&[
            bundle("com.apple.finder"),
            bundle("com.apple.Safari"),
            bundle("com.apple.Terminal"),
        ]);
        assert!(group.mark_used(&bundle("com.apple.Safari"), 100));
        assert!(group.mark_used(&bundle("com.apple.Terminal"), 200));
        let catalog = catalog(&[]);
        let ordered = group.ordered(GroupSort::LastUsed, &catalog);
        assert_eq!(
            ordered.iter().map(BundleId::as_str).collect::<Vec<_>>(),
            ["com.apple.Terminal", "com.apple.Safari", "com.apple.finder"]
        );
    }

    /// Running-first is a hint view for "focus the existing instance"; it must
    /// not drop apps missing from the catalog.
    #[test]
    fn running_first_keeps_unknown_entries() {
        let mut group = AppGroup::new(GroupKind::QuickLaunch);
        group.add_many(&[
            bundle("com.apple.finder"),
            bundle("com.apple.Safari"),
            bundle("com.example.missing"),
        ]);
        let mut catalog =
            AppCatalog::build(vec![named_entry("com.apple.Safari", "Safari").unwrap()]).catalog;
        catalog.set_running(&bundle("com.apple.Safari"), true, 1);
        let ordered = group.ordered(GroupSort::RunningFirst, &catalog);
        assert_eq!(ordered.len(), 3);
        assert_eq!(ordered[0].as_str(), "com.apple.Safari");
    }

    /// First-run defaults are limited to apps actually present and follow the
    /// acceptance order; a missing Terminal must not leave a blank slot.
    #[test]
    fn first_acceptance_defaults_use_present_apps_only() {
        let catalog = catalog(&[
            ("com.apple.Safari", "Safari"),
            ("com.apple.finder", "Finder"),
            ("com.apple.Terminal", "Terminal"),
        ]);
        let groups = AppGroups::with_first_acceptance(&catalog);
        let bundles: Vec<&str> = groups
            .group(GroupKind::QuickLaunch)
            .entries()
            .iter()
            .map(|entry| entry.bundle_id().as_str())
            .collect();
        assert_eq!(
            bundles,
            ["com.apple.finder", "com.apple.Terminal", "com.apple.Safari"]
        );
        assert!(groups.group(GroupKind::DetachedWindow).is_empty());
    }

    /// Group kind round-trips through its stable storage text and unknown text
    /// is rejected instead of defaulting to a group.
    #[test]
    fn group_kind_parses_only_known_values() {
        assert_eq!(
            GroupKind::parse("quick_launch").unwrap(),
            GroupKind::QuickLaunch
        );
        assert_eq!(
            GroupKind::parse("detached_window").unwrap(),
            GroupKind::DetachedWindow
        );
        assert!(GroupKind::parse("grid").is_err());
    }

    /// Removing an entry must work case-insensitively and be a no-op otherwise,
    /// so a stale click after a refresh does not corrupt the order.
    #[test]
    fn removal_is_idempotent_and_case_insensitive() {
        let mut group = AppGroup::new(GroupKind::DetachedWindow);
        group.add(bundle("com.apple.Safari"));
        assert!(group.remove(&bundle("com.apple.safari")));
        assert!(!group.remove(&bundle("com.apple.safari")));
        assert!(group.is_empty());
    }
}
