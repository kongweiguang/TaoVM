// @author kongweiguang

//! Cross-DPI geometry for guest app proxy windows.
//!
//! The host window lives in GPUI *logical* pixels, while the guest reports its
//! content size in points. A 150% display therefore needs an explicit division,
//! not an implicit one: mixing the two scales produces a window whose guest
//! surface is either blurry or clipped, and a restored position that looks
//! correct on one monitor and lands off-screen on another.
//!
//! All functions here are pure so the mapping can be tested without a display.
//! They never capture, move a guest window or read a screen.

use ::gpui::{Bounds, Pixels, point, px, size};

/// Reviewed independent-window floor from the interaction spec.
pub const MIN_PROXY_WIDTH: f32 = 500.;
pub const MIN_PROXY_HEIGHT: f32 = 360.;
/// Rule-layer window bounds. Duplicated as constants only to clamp *before* the
/// rule layer sees a value; the rule layer remains authoritative.
pub const MIN_GUEST_EDGE: u32 = 160;
pub const MAX_GUEST_EDGE: u32 = 8192;

/// Guest content size for a host-side client area.
///
/// The scale factor is clamped to a plausible range and falls back to 1.0 for a
/// non-finite value: a bad scale must produce a usable window, not a zero-size
/// or 4 000-pixel surface. The result is clamped to the rule layer's edges.
pub fn guest_size(host_width: f32, host_height: f32, scale: f32) -> (u32, u32) {
    let scale = if scale.is_finite() && scale > 0.1 {
        scale
    } else {
        1.0
    };
    let width = (host_width / scale).round().clamp(0.0, f32::from(u16::MAX)) as u32;
    let height = (host_height / scale)
        .round()
        .clamp(0.0, f32::from(u16::MAX)) as u32;
    (
        width.clamp(MIN_GUEST_EDGE, MAX_GUEST_EDGE),
        height.clamp(MIN_GUEST_EDGE, MAX_GUEST_EDGE),
    )
}

/// Subtract window chrome in host logical pixels before converting to guest
/// points. The height is clamped at zero so a tiny/restoring window cannot wrap
/// around into a huge guest surface; DPI conversion remains in [`guest_size`].
pub fn content_surface_size(host_width: f32, host_height: f32, chrome_height: f32) -> (f32, f32) {
    let width = if host_width.is_finite() {
        host_width.max(0.0)
    } else {
        0.0
    };
    let height = if host_height.is_finite() {
        host_height.max(0.0)
    } else {
        0.0
    };
    let chrome = if chrome_height.is_finite() {
        chrome_height.max(0.0)
    } else {
        0.0
    };
    (width, (height - chrome).max(0.0))
}

/// Map a point in canvas-local logical pixels into the letterboxed guest image.
/// Points in the contain letterbox are rejected rather than clamped to an edge;
/// this is the same coordinate space used for guest pointer events.
pub fn contain_normalized_point(
    canvas_width: f32,
    canvas_height: f32,
    frame_width: u32,
    frame_height: u32,
    x: f32,
    y: f32,
) -> Option<(f64, f64)> {
    if !canvas_width.is_finite()
        || !canvas_height.is_finite()
        || !x.is_finite()
        || !y.is_finite()
        || canvas_width <= 0.0
        || canvas_height <= 0.0
        || frame_width == 0
        || frame_height == 0
    {
        return None;
    }
    let frame_width = frame_width as f32;
    let frame_height = frame_height as f32;
    let scale = (canvas_width / frame_width).min(canvas_height / frame_height);
    let content_width = frame_width * scale;
    let content_height = frame_height * scale;
    if !scale.is_finite() || content_width <= 0.0 || content_height <= 0.0 {
        return None;
    }
    let origin_x = (canvas_width - content_width) / 2.0;
    let origin_y = (canvas_height - content_height) / 2.0;
    if x < origin_x
        || y < origin_y
        || x >= origin_x + content_width
        || y >= origin_y + content_height
    {
        return None;
    }
    let normalized = (
        f64::from((x - origin_x) / content_width),
        f64::from((y - origin_y) / content_height),
    );
    (normalized.0.is_finite() && normalized.1.is_finite()).then_some(normalized)
}

/// Decide the initial host size for a proxy.
///
/// When the session already knows an effective guest size (for example after a
/// reopen), the host window starts at that size converted through the display
/// scale. This is the restore half of the cross-DPI contract: the guest keeps its
/// size and the host window scales to it, not the other way round.
pub fn initial_proxy_size(
    guest: Option<taovm_application::apps::Size>,
    scale: f32,
    fallback: (f32, f32),
) -> (f32, f32) {
    match guest {
        Some(size) => host_size(size.width(), size.height(), scale),
        None => fallback,
    }
}

/// Host-side client size for a guest content size. Used by diagnostics and the
/// restore path, where the stored value is measured in guest points.
pub fn host_size(guest_width: u32, guest_height: u32, scale: f32) -> (f32, f32) {
    let scale = if scale.is_finite() && scale > 0.1 {
        scale
    } else {
        1.0
    };
    let width = (guest_width as f32 * scale).max(MIN_PROXY_WIDTH);
    let height = (guest_height as f32 * scale).max(MIN_PROXY_HEIGHT);
    (width, height)
}

/// Place a new proxy window inside the visible area.
///
/// `visible` is the display (or parent window) rectangle in host logical pixels.
/// New windows cascade by `ordinal` so opening several apps does not stack them
/// exactly on top of each other. A window is always clamped so its title bar and
/// footer stay reachable, which is what makes "the second app opens off-screen"
/// impossible on a smaller display.
pub fn proxy_bounds(visible: Option<Bounds<Pixels>>, ordinal: usize) -> Bounds<Pixels> {
    let cascade = (ordinal.min(8) as f32) * 24.;
    let Some(visible) = visible else {
        return Bounds::new(
            point(px(80. + cascade), px(80. + cascade)),
            size(px(900.), px(620.)),
        );
    };
    let available_width = (visible.size.width.as_f32() - 40.).max(320.);
    let available_height = (visible.size.height.as_f32() - 40.).max(240.);
    let width = 900.0_f32
        .min(available_width)
        .max(MIN_PROXY_WIDTH.min(available_width));
    let height = 620.0_f32
        .min(available_height)
        .max(MIN_PROXY_HEIGHT.min(available_height));
    let max_x = (visible.origin.x.as_f32() + visible.size.width.as_f32() - width)
        .max(visible.origin.x.as_f32());
    let max_y = (visible.origin.y.as_f32() + visible.size.height.as_f32() - height)
        .max(visible.origin.y.as_f32());
    let x = (visible.origin.x.as_f32() + 60. + cascade).clamp(visible.origin.x.as_f32(), max_x);
    let y = (visible.origin.y.as_f32() + 60. + cascade).clamp(visible.origin.y.as_f32(), max_y);
    Bounds::new(point(px(x), px(y)), size(px(width), px(height)))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A 150% display divides the host client area; the rounding must be stable.
    #[test]
    fn guest_size_follows_the_dpi_scale() {
        assert_eq!(guest_size(900., 600., 1.0), (900, 600));
        assert_eq!(guest_size(900., 600., 1.5), (600, 400));
        assert_eq!(guest_size(900., 600., 2.0), (450, 300));
        assert_eq!(guest_size(900., 600., f32::NAN), (900, 600));
        assert_eq!(guest_size(900., 600., 0.0), (900, 600));
    }

    /// Values outside the rule-layer range are clamped, never passed through.
    #[test]
    fn guest_size_is_clamped_to_the_rule_edges() {
        assert_eq!(guest_size(10., 10., 1.0), (MIN_GUEST_EDGE, MIN_GUEST_EDGE));
        assert_eq!(
            guest_size(40_000., 40_000., 1.0),
            (MAX_GUEST_EDGE, MAX_GUEST_EDGE)
        );
    }

    /// Letterbox clicks are rejected and content points retain their normalized
    /// guest coordinates instead of being clamped to the nearest edge.
    #[test]
    fn contain_point_rejects_letterbox_and_preserves_guest_coordinates() {
        assert_eq!(
            contain_normalized_point(1000., 450., 1920, 1080, 500., 225.),
            Some((0.5, 0.5))
        );
        assert_eq!(
            contain_normalized_point(1000., 450., 1920, 1080, 50., 225.),
            None
        );
        assert_eq!(
            contain_normalized_point(1000., 1000., 1920, 1080, 500., 10.),
            None
        );
        assert_eq!(contain_normalized_point(0., 450., 1920, 1080, 0., 0.), None);
    }

    /// Chrome is removed in host pixels before DPI conversion, never after it.
    #[test]
    fn content_surface_subtracts_chrome_before_dpi_conversion() {
        let (width, height) = content_surface_size(900., 620., 36.);
        assert_eq!((width, height), (900., 584.));
        assert_eq!(guest_size(width, height, 1.0), (900, 584));
        assert_eq!(guest_size(width, height, 1.5), (600, 389));
        assert_eq!(content_surface_size(900., 20., 36.), (900., 0.));
        assert_eq!(content_surface_size(900., 620., -4.), (900., 620.));
    }

    /// Host size keeps the reviewed minimum even for a tiny guest surface.
    #[test]
    fn host_size_keeps_the_reviewed_minimum() {
        assert_eq!(host_size(600, 400, 1.5), (900., 600.));
        assert_eq!(
            host_size(100, 100, 1.0),
            (MIN_PROXY_WIDTH, MIN_PROXY_HEIGHT)
        );
    }

    /// A restored guest size wins over the fallback; otherwise the fallback is
    /// used unchanged.
    #[test]
    fn restored_guest_size_is_scaled_for_the_host() {
        let guest = taovm_application::apps::Size::new(640, 480).unwrap();
        assert_eq!(
            initial_proxy_size(Some(guest), 1.5, (900., 620.)),
            (960., 720.)
        );
        assert_eq!(initial_proxy_size(None, 1.5, (900., 620.)), (900., 620.));
    }

    /// A cascaded window stays inside the visible bounds, including the last
    /// cascade step on a small display.
    #[test]
    fn proxy_bounds_stay_inside_the_display() {
        let display = Bounds::new(point(px(0.), px(0.)), size(px(1024.), px(700.)));
        for ordinal in 0..12 {
            let bounds = proxy_bounds(Some(display), ordinal);
            assert!(bounds.origin.x.as_f32() >= 0.);
            assert!(bounds.origin.y.as_f32() >= 0.);
            assert!(
                bounds.origin.x.as_f32() + bounds.size.width.as_f32()
                    <= display.size.width.as_f32() + 0.5
            );
            assert!(
                bounds.origin.y.as_f32() + bounds.size.height.as_f32()
                    <= display.size.height.as_f32() + 0.5
            );
        }
    }

    /// Without a display the window still gets a usable size and position.
    #[test]
    fn proxy_bounds_without_a_display_are_usable() {
        let bounds = proxy_bounds(None, 3);
        assert!(bounds.size.width.as_f32() >= MIN_PROXY_WIDTH);
        assert!(bounds.size.height.as_f32() >= MIN_PROXY_HEIGHT);
    }
}
