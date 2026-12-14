// @author kongweiguang

//! Pure workbench presentation logic.
//!
//! List ordering, search matching, selection movement and formatting are kept
//! here so they can be tested without a window. The view still owns rendering,
//! but it must not reimplement these rules in a callback.

use ::gpui::{Pixels, Size, px};
use taovm_application::{MachineSort, WorkbenchPreferences};
use taovm_domain::{Machine, MachineId, Timestamp};

/// Layout breakpoints from the reviewed interaction spec.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LayoutMetrics {
    pub narrow: bool,
    pub tight: bool,
    pub compact_height: bool,
    pub very_compact_height: bool,
}

impl LayoutMetrics {
    /// Derive all breakpoints from logical viewport pixels. Logical pixels keep
    /// the thresholds stable across 100%-200% DPI.
    pub fn for_size(size: Size<Pixels>) -> Self {
        Self {
            narrow: size.width < px(900.),
            tight: size.width < px(1150.),
            compact_height: size.height < px(780.),
            very_compact_height: size.height < px(660.),
        }
    }

    /// The information column stacks under the main column below 1150px, which
    /// is also the point where the page uses narrower outer margins.
    pub fn stacked_detail(self) -> bool {
        self.tight
    }
}

/// Search name, family, architecture and description. Empty input returns true
/// so clearing the query restores the whole list in one step.
pub fn matches_query(machine: &Machine, query: &str) -> bool {
    let query = query.trim().to_lowercase();
    if query.is_empty() {
        return true;
    }
    let spec = machine.spec();
    let haystack = format!(
        "{} {} {} {}",
        spec.name.as_str(),
        spec.guest.family.label(),
        spec.guest.arch.label(),
        spec.description
    )
    .to_lowercase();
    haystack.contains(&query)
}

/// Return filtered machines in display order. Sorting is stable through the
/// machine id tie-breaker, which prevents rows from jumping when timestamps match.
pub fn ordered_machines<'a>(
    machines: &'a [Machine],
    query: &str,
    sort: MachineSort,
    manual_order: &[MachineId],
) -> Vec<&'a Machine> {
    let mut filtered: Vec<&Machine> = machines
        .iter()
        .filter(|machine| matches_query(machine, query))
        .collect();

    filtered.sort_by(|left, right| {
        let order = match sort {
            MachineSort::Name => left.name().key().cmp(&right.name().key()),
            MachineSort::Recent => right
                .updated_at()
                .cmp(&left.updated_at())
                .then_with(|| left.name().key().cmp(&right.name().key())),
            MachineSort::Created => right
                .created_at()
                .cmp(&left.created_at())
                .then_with(|| left.name().key().cmp(&right.name().key())),
            MachineSort::Manual => {
                let left_position = manual_order
                    .iter()
                    .position(|id| *id == left.id())
                    .unwrap_or(usize::MAX);
                let right_position = manual_order
                    .iter()
                    .position(|id| *id == right.id())
                    .unwrap_or(usize::MAX);
                left_position
                    .cmp(&right_position)
                    .then_with(|| left.name().key().cmp(&right.name().key()))
            }
        };
        order.then_with(|| left.id().cmp(&right.id()))
    });
    filtered
}

/// The favorites group keeps the same filtered order as the main list, so a
/// favorite never changes position just because it is starred.
pub fn favorite_machines<'a>(
    ordered: &[&'a Machine],
    preferences: &WorkbenchPreferences,
) -> Vec<&'a Machine> {
    ordered
        .iter()
        .copied()
        .filter(|machine| preferences.is_favorite(machine.id()))
        .collect()
}

/// Move the selection in the navigation order. `delta` is -1/1 for arrow keys;
/// `None` means nothing is selected and the first row should be chosen.
pub fn move_selection(
    ordered: &[&Machine],
    current: Option<MachineId>,
    delta: isize,
) -> Option<MachineId> {
    if ordered.is_empty() {
        return None;
    }
    let Some(current) = current else {
        return Some(ordered[0].id());
    };
    let Some(position) = ordered.iter().position(|machine| machine.id() == current) else {
        return Some(ordered[0].id());
    };
    let next = (position as isize + delta).clamp(0, ordered.len() as isize - 1) as usize;
    Some(ordered[next].id())
}

/// Select the first or last row for Home/End.
pub fn edge_selection(ordered: &[&Machine], end: bool) -> Option<MachineId> {
    if end {
        ordered.last().map(|machine| machine.id())
    } else {
        ordered.first().map(|machine| machine.id())
    }
}

/// Resolve a restored selection: keep it only when the record still exists.
pub fn restored_selection(machines: &[Machine], restore: Option<MachineId>) -> Option<MachineId> {
    restore.filter(|id| machines.iter().any(|machine| machine.id() == *id))
}

/// One guard for every user-driven selection change. Re-selecting the current
/// row is always allowed; switching away while a config draft is dirty is not,
/// so list keyboard movement, context-menu edit/rename and wizard completion all
/// share the same no-loss rule.
pub fn selection_change_allowed(
    current: Option<MachineId>,
    target: MachineId,
    draft_dirty: bool,
) -> bool {
    current.is_none() || current == Some(target) || !draft_dirty
}

/// Selection after wizard completion. A dirty main-window draft keeps the
/// current selection; only a clean view may jump to the new machine.
pub fn selection_after_create(
    current: Option<MachineId>,
    created: MachineId,
    draft_dirty: bool,
) -> Option<MachineId> {
    if selection_change_allowed(current, created, draft_dirty) {
        Some(created)
    } else {
        current
    }
}

/// Decision for closing the main window. Busy mutations and an open wizard are
/// hard blocks; a dirty config draft asks before discarding; only a clean view
/// can close directly. The order is deliberate: a busy save must not be
/// interrupted even if the draft also looks dirty.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloseDecision {
    Allow,
    Block,
    ConfirmDiscard,
}

impl CloseDecision {
    /// Derive the close path from the three independent guards.
    pub fn for_state(busy: bool, wizard_open: bool, draft_dirty: bool) -> Self {
        if busy || wizard_open {
            Self::Block
        } else if draft_dirty {
            Self::ConfirmDiscard
        } else {
            Self::Allow
        }
    }
}

/// Background work that must finish (or be cancelled) before the process exits.
///
/// The window-close guard and the "discard and quit" confirmation must agree: a
/// dialog opened while the view was idle can outlive a settings-window runtime
/// import that starts afterwards. Keeping the signals in one value lets the real
/// exit path re-evaluate them instead of trusting the state when the dialog was
/// built. Each field is a separate observable job so the message can name the
/// one that blocks.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BackgroundWork {
    /// Image import, verification or download worker.
    pub image_task: bool,
    /// Installation, preflight, media preparation, diskless check or abandon.
    pub installation: bool,
    /// Runtime import/probe started from the independent settings window.
    pub runtime_probe: bool,
    /// A preferences write is queued or already in flight.
    pub preferences_write: bool,
    /// A short mutation (rename, delete, rebind) is waiting for its result.
    pub busy_mutation: bool,
    /// The rename dialog owns an input that must not be discarded.
    pub rename_open: bool,
}

impl BackgroundWork {
    /// Whether any signal requires blocking an exit.
    pub fn running(self) -> bool {
        self.image_task
            || self.installation
            || self.runtime_probe
            || self.preferences_write
            || self.busy_mutation
            || self.rename_open
    }

    /// Short label of the first blocking job, for the toast that explains why
    /// the process did not quit. Ordering follows the close decision: an image
    /// download is the job a user is most likely to pause first.
    pub fn describe(self) -> Option<&'static str> {
        if self.image_task {
            Some("镜像下载或导入")
        } else if self.installation {
            Some("安装、预检或恢复准备")
        } else if self.runtime_probe {
            Some("设置窗口的运行环境导入")
        } else if self.preferences_write {
            Some("偏好保存")
        } else if self.busy_mutation {
            Some("正在执行的界面操作")
        } else if self.rename_open {
            Some("重命名对话框")
        } else {
            None
        }
    }
}

/// Human memory label in GiB. Domain stores MiB, so the conversion belongs in one
/// place instead of being repeated by the overview and the wizard.
pub fn memory_gib_label(mib: u64) -> String {
    let gib = mib as f64 / 1024.;
    if (gib - gib.round()).abs() < f64::EPSILON {
        format!("{} GB", gib.round() as u64)
    } else {
        format!("{gib:.1} GB")
    }
}

/// File name for compact notices. The view never needs to parse a path to show
/// which file was dropped; it must not derive version information from it either,
/// so this helper deliberately returns only the final component.
pub fn short_file_name(path: &str) -> String {
    path.rsplit(['\\', '/'])
        .next()
        .filter(|name| !name.is_empty())
        .unwrap_or(path)
        .to_owned()
}

/// Relative timestamp with a stable "较早" floor. The UI never claims a precise
/// local time it cannot format without a date-time dependency.
pub fn relative_time(timestamp: Timestamp, now: Timestamp) -> String {
    let delta = now.millis().saturating_sub(timestamp.millis());
    if delta <= 0 {
        return "刚刚".to_owned();
    }
    let seconds = delta / 1000;
    if seconds < 60 {
        "刚刚".to_owned()
    } else if seconds < 3_600 {
        format!("{} 分钟前", seconds / 60)
    } else if seconds < 86_400 {
        format!("{} 小时前", seconds / 3_600)
    } else if seconds < 2_592_000 {
        format!("{} 天前", seconds / 86_400)
    } else {
        "较早".to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use taovm_domain::{
        GuestArch, GuestFamily, GuestProfile, HostPlatform, MachineName, MachineSpec,
    };

    /// Build deterministic machines without touching a store. Creation time and
    /// update time are derived from the seed so ordering is reproducible.
    fn machine(name: &str, family: GuestFamily, seed: i64) -> Machine {
        let arch = if family == GuestFamily::Macos {
            GuestArch::Aarch64
        } else {
            GuestArch::X86_64
        };
        let mut spec = MachineSpec::new(
            MachineName::parse(name).unwrap(),
            GuestProfile::new(family, arch),
        );
        if family == GuestFamily::Macos {
            spec = spec.with_memory_mib(16_384);
        }
        taovm_domain::Machine::create(
            taovm_domain::MachineId::new_v4(),
            spec,
            HostPlatform::WindowsX64,
            Timestamp::from_millis(seed),
        )
        .unwrap()
    }

    /// Search matches the displayed family/arch labels and the description.
    #[test]
    fn search_covers_name_family_arch_and_description() {
        let mut windows = machine("Build Box", GuestFamily::Windows, 10);
        windows
            .apply_changes(
                vec![taovm_domain::ConfigChange::description("CI 环境")],
                Timestamp::from_millis(20),
            )
            .unwrap();
        assert!(matches_query(&windows, "build"));
        assert!(matches_query(&windows, "windows"));
        assert!(matches_query(&windows, "x86_64"));
        assert!(matches_query(&windows, "CI 环境"));
        assert!(!matches_query(&windows, "macos"));
        assert!(matches_query(&windows, "  "));
    }

    /// Name order is the default; recent and created order use the real
    /// timestamps, not list insertion order.
    #[test]
    fn all_sort_modes_are_deterministic() {
        let first = machine("Beta", GuestFamily::Linux, 30);
        let second = machine("alpha", GuestFamily::Windows, 10);
        let machines = vec![first.clone(), second.clone()];

        let by_name = ordered_machines(&machines, "", MachineSort::Name, &[]);
        assert_eq!(by_name[0].name().as_str(), "alpha");

        let by_created = ordered_machines(&machines, "", MachineSort::Created, &[]);
        assert_eq!(by_created[0].id(), first.id());

        let manual = vec![first.id(), second.id()];
        let by_manual = ordered_machines(&machines, "", MachineSort::Manual, &manual);
        assert_eq!(by_manual[0].id(), first.id());
    }

    /// Favorites filter the already-ordered list and keep the same selection id.
    #[test]
    fn favorites_keep_the_main_order() {
        let first = machine("Alpha", GuestFamily::Linux, 10);
        let second = machine("Beta", GuestFamily::Windows, 20);
        let machines = vec![first.clone(), second.clone()];
        let ordered = ordered_machines(&machines, "", MachineSort::Name, &[]);
        let mut preferences = WorkbenchPreferences::default();
        preferences.toggle_favorite(second.id());
        let favorites = favorite_machines(&ordered, &preferences);
        assert_eq!(favorites.len(), 1);
        assert_eq!(favorites[0].id(), second.id());
        assert_eq!(favorites[0].id(), ordered[1].id());
    }

    /// Arrow movement clamps at both ends and starts at the first row.
    #[test]
    fn selection_movement_is_clamped() {
        let first = machine("Alpha", GuestFamily::Linux, 10);
        let second = machine("Beta", GuestFamily::Windows, 20);
        let machines = vec![first.clone(), second.clone()];
        let ordered = ordered_machines(&machines, "", MachineSort::Name, &[]);
        assert_eq!(move_selection(&ordered, None, 1), Some(first.id()));
        assert_eq!(
            move_selection(&ordered, Some(first.id()), -1),
            Some(first.id())
        );
        assert_eq!(
            move_selection(&ordered, Some(first.id()), 1),
            Some(second.id())
        );
        assert_eq!(
            move_selection(&ordered, Some(second.id()), 1),
            Some(second.id())
        );
        assert_eq!(edge_selection(&ordered, true), Some(second.id()));
        assert_eq!(edge_selection(&ordered, false), Some(first.id()));
        assert_eq!(
            restored_selection(&machines, Some(first.id())),
            Some(first.id())
        );
        assert_eq!(restored_selection(&machines, None), None);
    }

    /// The same no-loss guard must be used by list clicks, keyboard movement and
    /// wizard completion: a dirty draft may not switch away, but reselecting the
    /// current row is harmless.
    #[test]
    fn selection_guard_preserves_dirty_drafts() {
        let first = machine("Alpha", GuestFamily::Linux, 10);
        let second = machine("Beta", GuestFamily::Windows, 20);
        assert!(!selection_change_allowed(
            Some(first.id()),
            second.id(),
            true
        ));
        assert!(selection_change_allowed(Some(first.id()), first.id(), true));
        assert!(selection_change_allowed(
            Some(first.id()),
            second.id(),
            false
        ));
        assert!(selection_change_allowed(None, second.id(), true));
    }

    /// Wizard completion must not jump selections while the main window has a
    /// dirty draft; a clean window still selects the created machine.
    #[test]
    fn wizard_completion_keeps_a_dirty_draft_selection() {
        let current = MachineId::new_v4();
        let created = MachineId::new_v4();
        assert_eq!(
            selection_after_create(Some(current), created, true),
            Some(current)
        );
        assert_eq!(
            selection_after_create(Some(current), created, false),
            Some(created)
        );
    }

    /// Close ordering: busy/wizard outrank a dirty draft, and only a clean view
    /// can close without asking.
    #[test]
    fn close_decision_protects_busy_and_draft() {
        assert_eq!(
            CloseDecision::for_state(true, false, true),
            CloseDecision::Block
        );
        assert_eq!(
            CloseDecision::for_state(false, true, true),
            CloseDecision::Block
        );
        assert_eq!(
            CloseDecision::for_state(false, false, true),
            CloseDecision::ConfirmDiscard
        );
        assert_eq!(
            CloseDecision::for_state(false, false, false),
            CloseDecision::Allow
        );
    }

    /// Every background signal must block the real quit path, and the label must
    /// name the first one. This is the regression guard for the exit-confirmation
    /// window: a settings-window runtime import started afterwards must still
    /// stop `cx.quit()` instead of being killed.
    #[test]
    fn every_background_signal_blocks_an_exit_after_confirmation() {
        assert!(!BackgroundWork::default().running());
        assert_eq!(BackgroundWork::default().describe(), None);
        let signals = [
            BackgroundWork {
                image_task: true,
                ..BackgroundWork::default()
            },
            BackgroundWork {
                installation: true,
                ..BackgroundWork::default()
            },
            BackgroundWork {
                runtime_probe: true,
                ..BackgroundWork::default()
            },
            BackgroundWork {
                preferences_write: true,
                ..BackgroundWork::default()
            },
            BackgroundWork {
                busy_mutation: true,
                ..BackgroundWork::default()
            },
            BackgroundWork {
                rename_open: true,
                ..BackgroundWork::default()
            },
        ];
        for signal in signals {
            assert!(signal.running(), "{signal:?} must block the exit");
            assert!(signal.describe().is_some());
        }
        // The first active signal wins, so the message names the job the user
        // should stop rather than an unrelated one.
        let both = BackgroundWork {
            image_task: true,
            runtime_probe: true,
            ..BackgroundWork::default()
        };
        assert_eq!(both.describe(), Some("镜像下载或导入"));
    }

    /// The reviewed breakpoints must stack the information column below 1150 and
    /// switch to the rail below 900.
    #[test]
    fn layout_breakpoints_match_the_spec() {
        let desktop = LayoutMetrics::for_size(::gpui::size(px(1280.), px(800.)));
        assert!(!desktop.narrow);
        assert!(!desktop.tight);
        assert!(!desktop.stacked_detail());

        let stacked = LayoutMetrics::for_size(::gpui::size(px(1100.), px(800.)));
        assert!(!stacked.narrow);
        assert!(stacked.stacked_detail());

        let narrow = LayoutMetrics::for_size(::gpui::size(px(720.), px(560.)));
        assert!(narrow.narrow);
        assert!(narrow.tight);
        assert!(narrow.compact_height);
        assert!(narrow.very_compact_height);

        // 验收最小窗口 790×600 必须走图标轨 + 抽屉侧栏，且高度进入紧凑区；
        // 菜单/“去安装/恢复状态”都是弹层，不依赖宽侧栏展开。
        let minimum = LayoutMetrics::for_size(::gpui::size(px(790.), px(600.)));
        assert!(minimum.narrow);
        assert!(minimum.tight);
        assert!(minimum.compact_height);
        assert!(minimum.very_compact_height);
    }

    /// Formatting is shared by overview and config; the labels must not imply
    /// more precision than the stored integer.
    #[test]
    fn memory_and_time_labels_are_stable() {
        assert_eq!(memory_gib_label(16_384), "16 GB");
        assert_eq!(memory_gib_label(12_288), "12 GB");
        assert_eq!(memory_gib_label(8_192), "8 GB");
        assert_eq!(
            relative_time(
                Timestamp::from_millis(1_000),
                Timestamp::from_millis(4_601_000)
            ),
            "1 小时前"
        );
        assert_eq!(
            relative_time(Timestamp::from_millis(1_000), Timestamp::from_millis(2_000)),
            "刚刚"
        );
    }
}
