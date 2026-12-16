// @author kongweiguang

//! PNG icon decoding for launcher tiles.
//!
//! Icons arrive as validated PNG bytes from the guest app catalog. The rule
//! layer already checked the signature, the IHDR dimensions and the byte ceiling,
//! so this module only decodes and converts; a decode failure returns `None` and
//! the tile falls back to a neutral mark. It must never draw a guessed icon:
//! showing the wrong app icon is worse than showing a placeholder.
//!
//! The workbench reuses matching decoded icons across catalog snapshots.

use crate::window_images::WindowImages;
use ::gpui::RenderImage;
use image::{Frame as ImageFrame, ImageBuffer, Rgba};
use std::collections::HashMap;
use std::sync::Arc;
use taovm_application::apps::{AppsSnapshot, BundleId, MAX_LAYOUT_ENTRIES};
use taovm_domain::MachineId;

pub(super) type AppIcons = WindowImages<(MachineId, BundleId)>;

/// Reconcile just the pinned slots for the selected machine. Compare the source
/// icons before decoding so unchanged snapshots share the same atlas entries.
pub(super) fn update_app_icons(
    cache: &mut AppIcons,
    snapshot: &AppsSnapshot,
    previous: Option<&AppsSnapshot>,
) {
    let previous = previous.filter(|previous| previous.machine == snapshot.machine);
    let mut icons = HashMap::new();
    for slot in snapshot
        .groups
        .iter()
        .flat_map(|group| &group.slots)
        .take(2 * MAX_LAYOUT_ENTRIES)
    {
        let key = (snapshot.machine, slot.bundle_id.clone());
        if icons.contains_key(&key) {
            continue;
        }
        let Some(icon) = snapshot
            .entries
            .iter()
            .find(|entry| slot.bundle_id.matches(entry.bundle_id()))
            .and_then(|entry| entry.icon())
        else {
            continue;
        };
        let old_icon = previous
            .and_then(|previous| {
                previous
                    .entries
                    .iter()
                    .find(|entry| slot.bundle_id.matches(entry.bundle_id()))
            })
            .and_then(|entry| entry.icon());
        let reused = if old_icon == Some(icon) {
            cache.get(&key).cloned()
        } else {
            None
        };
        if let Some(image) = reused.or_else(|| icon_image(icon)) {
            icons.insert(key, image);
        }
    }
    cache.replace(icons);
}

/// Decode one icon into a GPUI render image.
///
/// The declared icon edge is bounded by the rule layer, but the decoded bitmap is
/// still checked against that bound: a decompression bomb is possible even inside
/// a small PNG, and GPUI would allocate the full surface.
pub fn icon_image(icon: &taovm_application::apps::IconImage) -> Option<Arc<RenderImage>> {
    let bytes = icon.png().as_slice();
    let decoded = image::load_from_memory_with_format(bytes, image::ImageFormat::Png).ok()?;
    let rgba = decoded.to_rgba8();
    let (width, height) = rgba.dimensions();
    if width == 0
        || height == 0
        || width > u32::from(icon.width())
        || height > u32::from(icon.height())
    {
        return None;
    }
    let buffer = ImageBuffer::<Rgba<u8>, _>::from_raw(width, height, rgba.into_raw())?;
    Some(Arc::new(RenderImage::new([ImageFrame::new(buffer)])))
}

#[cfg(test)]
mod tests {
    use super::*;
    use taovm_application::apps::{BundleId, IconImage};

    /// A 16x16 RGBA PNG generated once for this test. Embedding the bytes keeps
    /// the test independent of a filesystem fixture.
    const TINY_PNG: &[u8] = &[
        137, 80, 78, 71, 13, 10, 26, 10, 0, 0, 0, 13, 73, 72, 68, 82, 0, 0, 0, 16, 0, 0, 0, 16, 8,
        6, 0, 0, 0, 31, 243, 255, 97, 0, 0, 0, 1, 115, 82, 71, 66, 0, 174, 206, 28, 233, 0, 0, 0,
        4, 103, 65, 77, 65, 0, 0, 177, 143, 11, 252, 97, 5, 0, 0, 0, 9, 112, 72, 89, 115, 0, 0, 14,
        195, 0, 0, 14, 195, 1, 199, 111, 168, 100, 0, 0, 0, 29, 73, 68, 65, 84, 56, 79, 99, 208,
        207, 127, 253, 159, 18, 204, 128, 46, 64, 42, 30, 53, 96, 212, 128, 81, 3, 6, 139, 1, 0,
        27, 29, 136, 31, 157, 252, 35, 70, 0, 0, 0, 0, 73, 69, 78, 68, 174, 66, 96, 130,
    ];

    /// A valid PNG decodes to an image of the declared size.
    #[test]
    fn valid_png_decodes() {
        let png = taovm_application::apps::IconBytes::new(TINY_PNG.to_vec()).unwrap();
        let icon =
            IconImage::new(BundleId::parse("com.apple.Safari").unwrap(), 16, 16, png).unwrap();
        let render = icon_image(&icon).expect("有效 PNG 必须解码");
        assert_eq!(render.size(0).width.0, 16);
        assert_eq!(render.size(0).height.0, 16);
    }

    /// Truncated bytes are rejected by the rule layer before decoding.
    #[test]
    fn truncated_png_is_rejected_before_decode() {
        let error = taovm_application::apps::IconBytes::new(TINY_PNG[..20].to_vec()).unwrap_err();
        assert_eq!(error.code().as_str(), "invalid_icon");
    }
}
