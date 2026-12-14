// @author kongweiguang

//! The guest app catalog.
//!
//! The catalog is a validated snapshot, not a filesystem query. The helper
//! reports bundle identifiers, names and running facts; this type de-duplicates,
//! orders and searches them. Ordering is deterministic (display name, then
//! bundle id) so the same snapshot renders identically in the picker and in the
//! management list, and a refresh does not reshuffle rows.

use crate::entry::AppEntry;
use crate::error::{AppErrorCode, AppResult, app_error};
use taovm_apps_protocol::{AppDisplayName, BundleId};

/// Hard cap on one catalog snapshot; matches the wire response ceiling.
pub const MAX_CATALOG_ENTRIES: usize = 512;
/// Search input is clamped to this many characters instead of erroring.
pub const MAX_QUERY_CHARS: usize = 64;

/// The four apps the plan requires first on macOS, in acceptance order.
pub const FIRST_ACCEPTANCE_BUNDLES: [&str; 4] = [
    "com.apple.finder",
    "com.apple.TextEdit",
    "com.apple.Terminal",
    "com.apple.Safari",
];

/// Later expansion targets from the plan; listed separately so a test cannot
/// mistake them for first-round acceptance coverage.
pub const EXTENDED_BUNDLES: [&str; 2] = ["com.apple.dt.Xcode", "com.microsoft.VSCode"];

/// Outcome of building a snapshot; rejected rows are counted, never partially
/// applied, so the UI can say "some entries were skipped" without guessing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogBuild {
    pub catalog: AppCatalog,
    pub duplicates: u16,
    pub overflow: u16,
}

/// De-duplicated, deterministically ordered app snapshot.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AppCatalog {
    entries: Vec<AppEntry>,
}

impl AppCatalog {
    /// 空目录用于首次加载与“无应用”状态；它不是错误。
    pub fn empty() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    /// 构建快照：按展示名稳定排序，重复 bundle 以先到者为准，超过上限的条目
    /// 计入 overflow。排序让目录、选择器和“管理应用”共享同一顺序。
    pub fn build(entries: Vec<AppEntry>) -> CatalogBuild {
        let mut unique: Vec<AppEntry> = Vec::new();
        let mut duplicates = 0_u16;
        let mut overflow = 0_u16;
        for entry in entries {
            if unique
                .iter()
                .any(|existing| existing.bundle_id().matches(entry.bundle_id()))
            {
                duplicates = duplicates.saturating_add(1);
                continue;
            }
            if unique.len() >= MAX_CATALOG_ENTRIES {
                overflow = overflow.saturating_add(1);
                continue;
            }
            unique.push(entry);
        }
        unique.sort_by(|left, right| {
            let left_name = left.display_name().as_str().to_lowercase();
            let right_name = right.display_name().as_str().to_lowercase();
            left_name
                .cmp(&right_name)
                .then_with(|| left.bundle_id().as_str().cmp(right.bundle_id().as_str()))
        });
        CatalogBuild {
            catalog: Self { entries: unique },
            duplicates,
            overflow,
        }
    }

    /// 条目数量。
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// 空目录不显示“无匹配”，而显示“尚未读取应用目录”。
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// 只读快照；顺序是构建时的稳定顺序。
    pub fn entries(&self) -> &[AppEntry] {
        &self.entries
    }

    /// 大小写不敏感查找；返回空表示该应用不在当前快照中。
    pub fn get(&self, bundle_id: &BundleId) -> Option<&AppEntry> {
        self.entries
            .iter()
            .find(|entry| entry.bundle_id().matches(bundle_id))
    }

    /// 大小写不敏感判断存在性。
    pub fn contains(&self, bundle_id: &BundleId) -> bool {
        self.get(bundle_id).is_some()
    }

    /// 更新一个应用的运行时事实；快照身份与图标保持不变。
    /// 返回 `false` 表示条目已不存在（目录刷新竞态），调用方按“已移除”处理。
    pub fn set_running(
        &mut self,
        bundle_id: &BundleId,
        is_running: bool,
        window_count: u16,
    ) -> bool {
        match self
            .entries
            .iter_mut()
            .find(|entry| entry.bundle_id().matches(bundle_id))
        {
            Some(entry) => {
                entry.set_running(is_running, window_count);
                true
            }
            None => false,
        }
    }

    /// 冲突时优先保留先到条目，便于把并发响应合并成一个快照。
    pub fn insert(&mut self, entry: AppEntry) -> AppResult<()> {
        if self.contains(entry.bundle_id()) {
            return Err(app_error(
                AppErrorCode::DuplicateApp,
                "应用目录中已存在该应用",
            ));
        }
        if self.entries.len() >= MAX_CATALOG_ENTRIES {
            return Err(app_error(AppErrorCode::CatalogFull, "应用目录已达到上限")
                .with_hint("刷新目录或先移除不再使用的应用"));
        }
        self.entries.push(entry);
        self.entries.sort_by(|left, right| {
            left.display_name()
                .as_str()
                .to_lowercase()
                .cmp(&right.display_name().as_str().to_lowercase())
                .then_with(|| left.bundle_id().as_str().cmp(right.bundle_id().as_str()))
        });
        Ok(())
    }

    /// 搜索展示名或 bundle id，大小写不敏感。输入是视图条件，过长会被截断到
    /// 64 字符并去掉控制字符，而不是返回错误打断输入。
    pub fn search(&self, query: &str) -> Vec<&AppEntry> {
        let normalized = normalize_query(query);
        if normalized.is_empty() {
            return self.entries.iter().collect();
        }
        self.entries
            .iter()
            .filter(|entry| entry.matches_query(&normalized))
            .collect()
    }

    /// 首次验收的四个应用，按计划顺序返回目录中实际存在的那几个。
    /// 缺失的项不伪造条目，界面据此显示“该应用未安装”。
    pub fn first_acceptance_entries(&self) -> Vec<&AppEntry> {
        FIRST_ACCEPTANCE_BUNDLES
            .iter()
            .filter_map(|raw| {
                BundleId::parse(raw)
                    .ok()
                    .and_then(|bundle| self.get(&bundle))
            })
            .collect()
    }

    /// 运行中的应用，用于“已在运行”提示与运行优先排序。
    pub fn running(&self) -> impl Iterator<Item = &AppEntry> {
        self.entries.iter().filter(|entry| entry.is_running())
    }
}

/// Trim, clamp and strip control characters from a search query.
///
/// The query is not a trust boundary, but it is user text that reaches a case
/// folding allocation; clamping keeps a pasted megabyte from becoming a per-row
/// lowercase allocation.
fn normalize_query(query: &str) -> String {
    query
        .trim()
        .chars()
        .filter(|character| !character.is_control())
        .take(MAX_QUERY_CHARS)
        .collect::<String>()
        .to_lowercase()
}

/// Build a name-only entry; used by tests and by callers that only need search.
pub fn named_entry(bundle: &str, name: &str) -> AppResult<AppEntry> {
    let bundle_id = BundleId::parse(bundle).map_err(|_| {
        app_error(AppErrorCode::InvalidName, "应用标识不是有效的反向域名")
            .with_hint("应用目录只能接受反向域名形式的 bundle 标识")
    })?;
    let display_name = AppDisplayName::parse(name).map_err(|_| {
        app_error(AppErrorCode::InvalidName, "应用名称不可显示")
            .with_hint("名称必须为 1 至 96 个可显示字符")
    })?;
    AppEntry::new(bundle_id, display_name, false, 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Test helper: a catalog entry with a display name and no icon.
    fn entry(bundle: &str, name: &str, running: bool) -> AppEntry {
        let mut entry = named_entry(bundle, name).unwrap();
        entry.set_running(running, u16::from(running));
        entry
    }

    /// Duplicate bundle ids would render twice and make the picker's selection
    /// ambiguous. The first observation wins, and the skip is reported.
    #[test]
    fn build_deduplicates_case_insensitively() {
        let build = AppCatalog::build(vec![
            entry("com.apple.Safari", "Safari", false),
            entry("com.apple.safari", "Safari 副本", true),
        ]);
        assert_eq!(build.catalog.len(), 1);
        assert_eq!(build.duplicates, 1);
        assert_eq!(build.catalog.entries()[0].display_name().as_str(), "Safari");
    }

    /// Deterministic ordering is what keeps a refresh from reshuffling the grid.
    #[test]
    fn build_orders_by_name_then_bundle() {
        let build = AppCatalog::build(vec![
            entry("com.apple.Terminal", "终端", false),
            entry("com.apple.Safari", "Safari", false),
            entry("com.apple.finder", "Finder", false),
        ]);
        let names: Vec<&str> = build
            .catalog
            .entries()
            .iter()
            .map(|entry| entry.display_name().as_str())
            .collect();
        assert_eq!(names, ["Finder", "Safari", "终端"]);
    }

    /// The snapshot stays bounded even if a helper sends one row over the wire
    /// ceiling; overflow is counted for diagnostics rather than panicking.
    #[test]
    fn build_reports_overflow_at_the_catalog_ceiling() {
        let entries = (0..=MAX_CATALOG_ENTRIES)
            .map(|index| entry(&format!("com.example.app{index}"), "Example", false))
            .collect();
        let build = AppCatalog::build(entries);
        assert_eq!(build.catalog.len(), MAX_CATALOG_ENTRIES);
        assert_eq!(build.overflow, 1);
    }

    /// Search is the primary picker interaction; it must work for Chinese names,
    /// Latin names and bundle fragments, and an empty query shows everything.
    #[test]
    fn search_matches_names_and_bundles() {
        let build = AppCatalog::build(vec![
            entry("com.apple.Safari", "Safari", false),
            entry("com.apple.Terminal", "终端", false),
        ]);
        let catalog = build.catalog;
        assert_eq!(catalog.search("").len(), 2);
        assert_eq!(catalog.search("终").len(), 1);
        assert_eq!(catalog.search("TERM").len(), 1);
        assert_eq!(catalog.search("com.apple.safari").len(), 1);
        assert!(catalog.search("xcode").is_empty());
    }

    /// A pasted control character or an oversized query must not error or grow
    /// work per row; it is normalized down to a bounded needle.
    #[test]
    fn search_query_is_normalized_and_clamped() {
        let catalog = AppCatalog::build(vec![entry("com.apple.Safari", "Safari", false)]).catalog;
        assert_eq!(catalog.search("  safari\n").len(), 1);
        let long = "a".repeat(1_000);
        assert!(catalog.search(&long).is_empty());
    }

    /// First-acceptance defaults must come from the real snapshot in plan order;
    /// missing apps are omitted instead of being invented.
    #[test]
    fn first_acceptance_entries_follow_plan_order_and_presence() {
        let catalog = AppCatalog::build(vec![
            entry("com.apple.Safari", "Safari", false),
            entry("com.apple.finder", "Finder", true),
        ])
        .catalog;
        let names: Vec<&str> = catalog
            .first_acceptance_entries()
            .iter()
            .map(|entry| entry.bundle_id().as_str())
            .collect();
        assert_eq!(names, ["com.apple.finder", "com.apple.Safari"]);
    }

    /// Lookup is case-insensitive but a missing app is a clean `None`.
    #[test]
    fn lookup_is_case_insensitive() {
        let catalog =
            AppCatalog::build(vec![entry("com.apple.Terminal", "Terminal", false)]).catalog;
        assert!(catalog.contains(&BundleId::parse("com.apple.terminal").unwrap()));
        assert!(!catalog.contains(&BundleId::parse("com.apple.Safari").unwrap()));
    }

    /// Runtime refresh must not add or remove rows; only facts change, otherwise
    /// a focus check could silently invalidate the user's pinned group entries.
    #[test]
    fn running_facts_update_in_place() {
        let mut catalog =
            AppCatalog::build(vec![entry("com.apple.Terminal", "Terminal", false)]).catalog;
        assert!(catalog.set_running(&BundleId::parse("com.apple.Terminal").unwrap(), true, 2));
        let entry = catalog
            .get(&BundleId::parse("com.apple.Terminal").unwrap())
            .unwrap();
        assert!(entry.is_running());
        assert_eq!(entry.window_count(), 2);
        assert_eq!(catalog.running().count(), 1);
        assert!(!catalog.set_running(&BundleId::parse("com.apple.Safari").unwrap(), true, 1));
    }
}
