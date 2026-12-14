// @author kongweiguang

//! BGRA frame conversion for a proxy window.
//!
//! The application layer already validated identity, generation, sequence and
//! budget and returned exactly `width * height * 4` bytes. This module does the
//! one remaining step: build a GPUI `RenderImage` from those bytes. It is pure and
//! testable so the render path can be proven without a display or a guest.
//!
//! GPUI's frame buffer is BGRA, while `image`'s `ImageBuffer<Rgba<_>>` is only a
//! byte container here. Filling it with the incoming BGRA bytes is therefore the
//! correct conversion, not a channel swap.

use ::gpui::RenderImage;
use image::{Frame as ImageFrame, ImageBuffer, Rgba};
use std::sync::Arc;
use taovm_application::apps::AppsFrame;

/// Convert one validated frame into a render image.
///
/// A length mismatch is reported instead of panicking or padding: a renderer must
/// never be handed a buffer whose declared size differs from its bytes.
pub fn to_render_image(frame: &AppsFrame) -> Result<Arc<RenderImage>, String> {
    let expected = (frame.width as usize)
        .checked_mul(frame.height as usize)
        .and_then(|pixels| pixels.checked_mul(4))
        .ok_or_else(|| "帧尺寸溢出".to_owned())?;
    if frame.width == 0 || frame.height == 0 || frame.bgra.len() != expected {
        return Err(format!(
            "帧像素长度 {} 与标记 {}×{} 不符（应为 {expected}）",
            frame.bgra.len(),
            frame.width,
            frame.height
        ));
    }
    let buffer =
        ImageBuffer::<Rgba<u8>, _>::from_raw(frame.width, frame.height, frame.bgra.clone())
            .ok_or_else(|| "无法根据帧尺寸建立图像缓冲".to_owned())?;
    Ok(Arc::new(RenderImage::new([ImageFrame::new(buffer)])))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Four pixels of BGRA bytes become a 2x2 render image.
    #[test]
    fn bgra_bytes_become_a_render_image() {
        let frame = AppsFrame {
            key: 1,
            sequence: 3,
            width: 2,
            height: 2,
            // BGRA order: blue, green, red, alpha for each pixel.
            bgra: vec![
                10, 20, 30, 255, 11, 21, 31, 255, 12, 22, 32, 255, 13, 23, 33, 255,
            ],
        };
        let render = to_render_image(&frame).expect("长度正确时必须转换成功");
        assert_eq!(render.size(0).width.0, 2);
        assert_eq!(render.size(0).height.0, 2);
    }

    /// A short or empty payload is refused rather than rendered as garbage.
    #[test]
    fn mismatched_payload_is_refused() {
        let short = AppsFrame {
            key: 1,
            sequence: 1,
            width: 4,
            height: 4,
            bgra: vec![0; 8],
        };
        assert!(to_render_image(&short).is_err());
        let empty = AppsFrame {
            key: 1,
            sequence: 1,
            width: 0,
            height: 0,
            bgra: Vec::new(),
        };
        assert!(to_render_image(&empty).is_err());
    }
}
