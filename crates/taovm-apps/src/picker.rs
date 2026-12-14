// @author kongweiguang

//! Multi-select state for the "add apps" dialog.
//!
//! The picker is a separate model so the dialog can be cancelled without
//! touching the launcher groups. Selection keeps the order in which the user
//! clicked, which becomes the group's manual order after confirmation; that is
//! the only ordering signal available in a multi-select flow.
//!
//! Unknown bundles are rejected against the current snapshot: a stale row from
//! a previous catalog response must not be addable after the app disappeared.

use crate::catalog::AppCatalog;
use crate::entry::AppEntry;
use crate::error::{AppErrorCode, AppResult, app_error};
use crate::layout::MAX_GROUP_ENTRIES;
use taovm_apps_protocol::BundleId;

/// Default selection ceiling equals one full group.
pub const DEFAULT_MAX_SELECTION: usize = MAX_GROUP_ENTRIES;
/// Same query bound as catalog search; kept local to make the picker contract
/// readable without importing a normalization helper.
const MAX_QUERY_CHARS: usize = 64;

/// Outcome of toggling one row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToggleOutcome {
    Selected,
    Deselected,
    LimitReached,
    Unknown,
}

/// Dialog selection state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppPicker {
    query: String,
    selected: Vec<BundleId>,
    max_selection: usize,
}

impl AppPicker {
    /// 上限必须落在 1 至分组容量之间；0 选择没有意义，超过容量会在确认时
    /// 被分组拒绝，提前拒绝能给出更准确的提示。
    pub fn new(max_selection: usize) -> AppResult<Self> {
        if !(1..=MAX_GROUP_ENTRIES).contains(&max_selection) {
            return Err(app_error(
                AppErrorCode::InvalidQuery,
                "选择上限必须在 1 至 12 之间",
            ));
        }
        Ok(Self {
            query: String::new(),
            selected: Vec::new(),
            max_selection,
        })
    }

    /// 以分组剩余容量构造选择器；剩余为 0 时返回错误，界面应引导先移除条目。
    pub fn for_remaining(remaining: usize) -> AppResult<Self> {
        if remaining == 0 {
            return Err(app_error(AppErrorCode::GroupFull, "该分组已满")
                .with_hint("先在管理应用中移除一个条目"));
        }
        Self::new(remaining.min(MAX_GROUP_ENTRIES))
    }

    /// 当前筛选文本（已裁剪并去除控制字符）。
    pub fn query(&self) -> &str {
        &self.query
    }

    /// 设置筛选文本。输入是视图条件，截断而不是报错；选择不受筛选影响，
    /// 否则切换搜索会悄悄丢掉已选应用。
    pub fn set_query(&mut self, query: &str) {
        self.query = query
            .trim()
            .chars()
            .filter(|character| !character.is_control())
            .take(MAX_QUERY_CHARS)
            .collect();
    }

    /// 当前筛选下可见的目录行，顺序沿用目录的稳定顺序。
    pub fn visible<'a>(&self, catalog: &'a AppCatalog) -> Vec<&'a AppEntry> {
        catalog.search(&self.query)
    }

    /// 选择或取消一个应用。确认前不写入分组。
    pub fn toggle(&mut self, bundle_id: BundleId, catalog: &AppCatalog) -> ToggleOutcome {
        if let Some(index) = self
            .selected
            .iter()
            .position(|selected| selected.matches(&bundle_id))
        {
            self.selected.remove(index);
            return ToggleOutcome::Deselected;
        }
        if !catalog.contains(&bundle_id) {
            return ToggleOutcome::Unknown;
        }
        if self.selected.len() >= self.max_selection {
            return ToggleOutcome::LimitReached;
        }
        self.selected.push(bundle_id);
        ToggleOutcome::Selected
    }

    /// 全选当前筛选结果；返回新增数量。已选与超出上限的行不计入。
    pub fn select_all_visible(&mut self, catalog: &AppCatalog) -> usize {
        let visible: Vec<BundleId> = self
            .visible(catalog)
            .iter()
            .map(|entry| entry.bundle_id().clone())
            .collect();
        let mut added = 0_usize;
        for bundle_id in visible {
            if self.selected.len() >= self.max_selection {
                break;
            }
            if self
                .selected
                .iter()
                .any(|selected| selected.matches(&bundle_id))
            {
                continue;
            }
            self.selected.push(bundle_id);
            added += 1;
        }
        added
    }

    /// 取消全部选择，保留筛选文本。
    pub fn clear(&mut self) {
        self.selected.clear();
    }

    /// 已选数量。
    pub fn len(&self) -> usize {
        self.selected.len()
    }

    /// 未选任何应用；确认按钮据此禁用。
    pub fn is_empty(&self) -> bool {
        self.selected.is_empty()
    }

    /// 还能再选几个。
    pub fn remaining(&self) -> usize {
        self.max_selection - self.selected.len()
    }

    /// 按点击顺序返回已选应用，用作确认后的手动顺序。
    pub fn selected(&self) -> &[BundleId] {
        &self.selected
    }

    /// 按目录稳定顺序返回已选应用，用于界面回显复选框状态。
    pub fn selected_in_catalog_order(&self, catalog: &AppCatalog) -> Vec<BundleId> {
        catalog
            .entries()
            .iter()
            .filter(|entry| {
                self.selected
                    .iter()
                    .any(|selected| selected.matches(entry.bundle_id()))
            })
            .map(|entry| entry.bundle_id().clone())
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::named_entry;

    /// Parses a fixed valid bundle id for picker interaction tests.
    fn bundle(value: &str) -> BundleId {
        BundleId::parse(value).unwrap()
    }

    /// Builds a three-app snapshot so selection order and filtering are visible.
    fn catalog() -> AppCatalog {
        AppCatalog::build(vec![
            named_entry("com.apple.Safari", "Safari").unwrap(),
            named_entry("com.apple.Terminal", "Terminal").unwrap(),
            named_entry("com.apple.finder", "Finder").unwrap(),
        ])
        .catalog
    }

    /// Selection is the multi-select contract: toggle adds, toggling again
    /// removes, and the click order is preserved for the resulting group.
    #[test]
    fn toggle_preserves_click_order() {
        let catalog = catalog();
        let mut picker = AppPicker::new(3).unwrap();
        assert_eq!(
            picker.toggle(bundle("com.apple.Terminal"), &catalog),
            ToggleOutcome::Selected
        );
        assert_eq!(
            picker.toggle(bundle("com.apple.finder"), &catalog),
            ToggleOutcome::Selected
        );
        assert_eq!(
            picker
                .selected()
                .iter()
                .map(BundleId::as_str)
                .collect::<Vec<_>>(),
            ["com.apple.Terminal", "com.apple.finder"]
        );
        assert_eq!(
            picker.toggle(bundle("com.apple.Terminal"), &catalog),
            ToggleOutcome::Deselected
        );
        assert_eq!(picker.len(), 1);
    }

    /// A stale row (app removed from the snapshot) cannot be selected; this
    /// keeps the picker from adding an entry that cannot be launched.
    #[test]
    fn unknown_bundles_are_rejected() {
        let catalog = catalog();
        let mut picker = AppPicker::new(3).unwrap();
        assert_eq!(
            picker.toggle(bundle("com.example.gone"), &catalog),
            ToggleOutcome::Unknown
        );
        assert!(picker.is_empty());
    }

    /// The ceiling is reported, not silently ignored; the UI can focus the
    /// limit hint instead of pretending the click worked.
    #[test]
    fn selection_limit_is_reported() {
        let catalog = catalog();
        let mut picker = AppPicker::new(1).unwrap();
        assert_eq!(
            picker.toggle(bundle("com.apple.Safari"), &catalog),
            ToggleOutcome::Selected
        );
        assert_eq!(
            picker.toggle(bundle("com.apple.finder"), &catalog),
            ToggleOutcome::LimitReached
        );
        assert_eq!(picker.len(), 1);
        assert_eq!(picker.remaining(), 0);
    }

    /// Select-all must respect the limit, skip already-selected rows and count
    /// only newly added ones, otherwise the dialog's summary is wrong.
    #[test]
    fn select_all_respects_limit_and_skips_selected() {
        let catalog = catalog();
        let mut picker = AppPicker::new(2).unwrap();
        picker.toggle(bundle("com.apple.Safari"), &catalog);
        let added = picker.select_all_visible(&catalog);
        assert_eq!(added, 1);
        assert_eq!(picker.len(), 2);
    }

    /// Filtering changes only the visible rows; a hidden selection stays
    /// selected so a search-for-narrowing workflow does not lose work.
    #[test]
    fn filtering_does_not_drop_hidden_selection() {
        let catalog = catalog();
        let mut picker = AppPicker::new(3).unwrap();
        picker.toggle(bundle("com.apple.Safari"), &catalog);
        picker.set_query("term");
        assert_eq!(picker.visible(&catalog).len(), 1);
        assert_eq!(picker.len(), 1);
        picker.set_query("");
        assert_eq!(picker.selected_in_catalog_order(&catalog).len(), 1);
    }

    /// Query text is clamped and cleaned; pasting a huge string must not create
    /// a huge needle or feed control characters into the search view.
    #[test]
    fn query_is_normalized() {
        let mut picker = AppPicker::new(3).unwrap();
        picker.set_query("  safari\n  ");
        assert_eq!(picker.query(), "safari");
        picker.set_query(&"a".repeat(1_000));
        assert_eq!(picker.query().chars().count(), MAX_QUERY_CHARS);
    }

    /// A full group cannot open a picker with zero capacity; the honest answer
    /// is an actionable error, not an empty dialog.
    #[test]
    fn zero_capacity_is_rejected() {
        assert!(AppPicker::for_remaining(0).is_err());
        assert!(AppPicker::new(0).is_err());
        assert!(AppPicker::new(MAX_GROUP_ENTRIES + 1).is_err());
        assert_eq!(AppPicker::for_remaining(5).unwrap().remaining(), 5);
    }
}
