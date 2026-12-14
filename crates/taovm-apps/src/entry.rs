// @author kongweiguang

//! Catalog entries and icon images.
//!
//! An entry is the host-visible fact set for one app: validated bundle id,
//! validated display name, running state, window count and an optional icon.
//! The icon is keyed by the same bundle id so attaching it to a different app
//! is rejected instead of silently showing the wrong picture. No entry carries
//! a filesystem path or a window title.

use crate::error::{AppErrorCode, AppResult, app_error};
use taovm_apps_protocol::{AppDisplayName, AppListEntry, BundleId, IconBytes};

/// Upper bound for a single icon edge; mirrors the wire protocol.
pub const MAX_ICON_EDGE: u16 = 256;
/// Lower bound for a single icon edge; smaller icons are unusable on 2× DPI.
pub const MIN_ICON_EDGE: u16 = 16;

/// Decoded PNG icon for one app.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IconImage {
    bundle_id: BundleId,
    width: u16,
    height: u16,
    png: IconBytes,
}

impl IconImage {
    /// 图标必须与所属应用绑定，且 PNG 内部尺寸必须与声明尺寸一致。宽高来自助手，
    /// 既是布局输入也是解码上限；两者不一致时拒绝，避免小声明解出大位图。
    pub fn new(bundle_id: BundleId, width: u16, height: u16, png: IconBytes) -> AppResult<Self> {
        if !(MIN_ICON_EDGE..=MAX_ICON_EDGE).contains(&width)
            || !(MIN_ICON_EDGE..=MAX_ICON_EDGE).contains(&height)
        {
            return Err(
                app_error(AppErrorCode::InvalidIcon, "图标边长必须在 16 至 256 之间")
                    .with_hint("请重新从应用目录读取图标"),
            );
        }
        if png.png_size() != (width, height) {
            return Err(
                app_error(AppErrorCode::InvalidIcon, "PNG 尺寸与图标声明不一致")
                    .with_hint("请重新从应用目录读取图标"),
            );
        }
        Ok(Self {
            bundle_id,
            width,
            height,
            png,
        })
    }

    /// 图标所属应用标识，用于防止串图。
    pub fn bundle_id(&self) -> &BundleId {
        &self.bundle_id
    }

    /// 图标宽度（点）。
    pub const fn width(&self) -> u16 {
        self.width
    }

    /// 图标高度（点）。
    pub const fn height(&self) -> u16 {
        self.height
    }

    /// PNG 字节；渲染层只接受这一种格式。
    pub fn png(&self) -> &IconBytes {
        &self.png
    }
}

/// One app as shown in the picker and the two launcher groups.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppEntry {
    bundle_id: BundleId,
    display_name: AppDisplayName,
    is_running: bool,
    window_count: u16,
    icon: Option<IconImage>,
}

impl AppEntry {
    /// 构造目录条目。窗口数上限与协议一致，避免 UI 摘要被异常计数撑开。
    pub fn new(
        bundle_id: BundleId,
        display_name: AppDisplayName,
        is_running: bool,
        window_count: u16,
    ) -> AppResult<Self> {
        if window_count > 64 {
            return Err(app_error(
                AppErrorCode::InvalidName,
                "单应用窗口数不得超过 64",
            ));
        }
        Ok(Self {
            bundle_id,
            display_name,
            is_running,
            window_count,
            icon: None,
        })
    }

    /// 应用标识。
    pub fn bundle_id(&self) -> &BundleId {
        &self.bundle_id
    }

    /// 已校验的展示名。
    pub fn display_name(&self) -> &AppDisplayName {
        &self.display_name
    }

    /// 当前是否在来宾中运行；用于“聚焦现有实例”的提示。
    pub const fn is_running(&self) -> bool {
        self.is_running
    }

    /// 当前主窗口与弹窗数量；0 表示只有进程没有窗口。
    pub const fn window_count(&self) -> u16 {
        self.window_count
    }

    /// 图标尚未读取时返回 `None`，界面显示占位而不是伪造图标。
    pub fn icon(&self) -> Option<&IconImage> {
        self.icon.as_ref()
    }

    /// 更新运行状态；目录刷新不应丢弃已加载的图标或改变条目身份。
    pub fn set_running(&mut self, is_running: bool, window_count: u16) {
        self.is_running = is_running;
        self.window_count = window_count.min(64);
    }

    /// 附加图标。bundle 不一致时返回 `false` 且保留原图标，
    /// 这样并发刷新不会把 A 的图标贴到 B 上。
    pub fn attach_icon(&mut self, icon: IconImage) -> bool {
        if !self.bundle_id.matches(&icon.bundle_id) {
            return false;
        }
        self.icon = Some(icon);
        true
    }

    /// 把协议目录行转为领域条目。协议层已校验字段，这里仍走同一个构造函数，
    /// 避免“线路合法但领域上限不同”时出现两套规则。
    pub fn from_wire(entry: &AppListEntry) -> AppResult<Self> {
        Self::new(
            entry.bundle_id.clone(),
            entry.display_name.clone(),
            entry.is_running,
            entry.window_count,
        )
    }

    /// 供目录查找使用的名称摘要；名称来自来宾但已通过长度与字符校验。
    pub fn matches_query(&self, needle_lower: &str) -> bool {
        self.display_name
            .as_str()
            .to_lowercase()
            .contains(needle_lower)
            || self
                .bundle_id
                .as_str()
                .to_lowercase()
                .contains(needle_lower)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use taovm_apps_protocol::IconBytes;

    /// Builds a syntactically valid PNG header with the requested IHDR size.
    /// Only the signature and IHDR dimensions are inspected at this layer.
    fn png_at(width: u32, height: u32) -> IconBytes {
        let mut bytes = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
        bytes.extend_from_slice(&13_u32.to_be_bytes());
        bytes.extend_from_slice(b"IHDR");
        bytes.extend_from_slice(&width.to_be_bytes());
        bytes.extend_from_slice(&height.to_be_bytes());
        bytes.extend_from_slice(&[8, 6, 0, 0, 0]);
        bytes.extend_from_slice(&[0, 0, 0, 0]); // CRC placeholder
        IconBytes::new(bytes).unwrap()
    }

    /// 32 × 32 fixture used by most tests.
    fn png() -> IconBytes {
        png_at(32, 32)
    }

    /// Parses a fixed valid bundle id so each test varies only the one field
    /// under test.
    fn bundle(value: &str) -> BundleId {
        BundleId::parse(value).unwrap()
    }

    /// An icon attached to the wrong bundle must be refused; otherwise a stale
    /// async response could put Safari's icon on Terminal.
    #[test]
    fn icon_cannot_cross_app_boundaries() {
        let mut entry = AppEntry::new(
            bundle("com.apple.Terminal"),
            AppDisplayName::parse("终端").unwrap(),
            false,
            0,
        )
        .unwrap();
        let wrong = IconImage::new(bundle("com.apple.Safari"), 64, 64, png_at(64, 64)).unwrap();
        assert!(!entry.attach_icon(wrong));
        assert!(entry.icon().is_none());

        let right = IconImage::new(bundle("com.apple.Terminal"), 64, 64, png_at(64, 64)).unwrap();
        assert!(entry.attach_icon(right));
        assert!(entry.icon().is_some());
    }

    /// Icon dimensions are layout inputs; out-of-range values are rejected
    /// rather than clamped, so the UI never renders a broken grid silently.
    #[test]
    fn icon_edge_must_be_within_layout_range() {
        let bundle = bundle("com.apple.finder");
        assert!(IconImage::new(bundle.clone(), 8, 32, png()).is_err());
        assert!(IconImage::new(bundle.clone(), 32, 300, png()).is_err());
        assert!(IconImage::new(bundle.clone(), 32, 32, png_at(64, 64)).is_err());
        assert!(IconImage::new(bundle, 32, 32, png()).is_ok());
    }

    /// Refreshing a running app must keep the same entry and its icon; only the
    /// observed facts change.
    #[test]
    fn refresh_updates_facts_without_changing_identity() {
        let mut entry = AppEntry::new(
            bundle("com.apple.Safari"),
            AppDisplayName::parse("Safari").unwrap(),
            false,
            0,
        )
        .unwrap();
        entry.attach_icon(IconImage::new(bundle("com.apple.Safari"), 32, 32, png()).unwrap());
        entry.set_running(true, 2);
        assert!(entry.is_running());
        assert_eq!(entry.window_count(), 2);
        assert!(entry.icon().is_some());
    }

    /// A protocol catalog row must become the same domain entry as a directly
    /// constructed one; otherwise the two validation paths could drift.
    #[test]
    fn wire_entry_converts_through_the_same_rules() {
        let wire = AppListEntry {
            bundle_id: bundle("com.apple.Safari"),
            display_name: AppDisplayName::parse("Safari").unwrap(),
            is_running: true,
            window_count: 2,
        };
        let entry = AppEntry::from_wire(&wire).unwrap();
        assert!(entry.is_running());
        assert_eq!(entry.window_count(), 2);
        assert_eq!(entry.bundle_id().as_str(), "com.apple.Safari");
    }

    /// Search matches both the visible name and the bundle id, case-insensitively.
    /// Users may search "终端" or "Terminal" or "com.apple.Terminal".
    #[test]
    fn search_matches_name_and_bundle() {
        let entry = AppEntry::new(
            bundle("com.apple.Terminal"),
            AppDisplayName::parse("Terminal").unwrap(),
            false,
            0,
        )
        .unwrap();
        assert!(entry.matches_query("term"));
        assert!(entry.matches_query("com.apple"));
        assert!(!entry.matches_query("safari"));
    }

    /// The window-count ceiling is part of the same bound as the wire message;
    /// a count above it is rejected instead of being truncated to 64.
    #[test]
    fn window_count_is_bounded() {
        assert!(
            AppEntry::new(
                bundle("com.apple.finder"),
                AppDisplayName::parse("Finder").unwrap(),
                false,
                65,
            )
            .is_err()
        );
    }
}
