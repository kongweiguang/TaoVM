// @author kongweiguang

use ::gpui::{RenderImage, Window};
use std::{collections::HashMap, hash::Hash, sync::Arc};

/// Images owned by one window. GPUI's atlas owns its upload separately from the
/// Rust image. Retain one set for the next draw and one set from the last draw.
pub(crate) struct WindowImages<K> {
    current: HashMap<K, Arc<RenderImage>>,
    drawn: HashMap<K, Arc<RenderImage>>,
}

impl<K> Default for WindowImages<K> {
    /// Start with no images or pending atlas entries.
    fn default() -> Self {
        Self {
            current: HashMap::new(),
            drawn: HashMap::new(),
        }
    }
}

impl<K: Clone + Eq + Hash> WindowImages<K> {
    /// Replace the next draw's set. Keep the previous draw alive until the
    /// window next draws or closes, even if many updates arrive while hidden.
    pub(crate) fn replace(&mut self, images: HashMap<K, Arc<RenderImage>>) {
        self.current = images;
    }

    /// Update a slot. A superseded image that never drew can drop immediately.
    pub(crate) fn insert(&mut self, key: K, image: Arc<RenderImage>) {
        self.current.insert(key, image);
    }

    /// Forget the working set on a session reset. The window evicts the last
    /// drawn set when it replaces the scene.
    pub(crate) fn clear(&mut self) {
        self.current.clear();
    }

    /// Get the image owned by this slot before building the scene.
    pub(crate) fn get(&self, key: &K) -> Option<&Arc<RenderImage>> {
        self.current.get(key)
    }

    /// At the start of the owning window's draw, retire image IDs that its new
    /// scene will no longer use. Only this window uploads these IDs.
    pub(crate) fn prepare_draw(&mut self, window: &mut Window) {
        self.advance(|image| {
            let _ = window.drop_image(image);
        });
    }

    /// Release the current pixels and evict the last drawn scene's atlas entries
    /// on close, including when the window stopped drawing while hidden.
    pub(crate) fn release(&mut self, window: &mut Window) {
        self.clear();
        self.prepare_draw(window);
    }

    /// Run the same retirement policy for a window or a headless atlas test.
    /// The incoming draw can add at most the size of the latest working set.
    fn advance(&mut self, mut evict: impl FnMut(Arc<RenderImage>)) {
        self.drawn.retain(|key, old| {
            if self
                .current
                .get(key)
                .is_some_and(|new| Arc::ptr_eq(old, new))
            {
                return true;
            }
            evict(old.clone());
            false
        });
        self.drawn.clone_from(&self.current);
    }
}

impl WindowImages<()> {
    /// A streaming canvas owns one slot. New frame IDs must retire the last one.
    pub(crate) fn set_frame(&mut self, image: Arc<RenderImage>) {
        self.insert((), image);
    }

    /// Share the current CPU pixels with the element for this draw.
    pub(crate) fn frame(&self) -> Option<Arc<RenderImage>> {
        self.get(&()).cloned()
    }

    /// Input and UI state need to know whether the current slot has a frame.
    pub(crate) fn has_frame(&self) -> bool {
        self.get(&()).is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ::gpui::{AtlasKey, AtlasState, HeadlessAtlasBackend, RenderImageParams};
    use image::{Frame, RgbaImage};
    use std::borrow::Cow;

    /// Create distinct image IDs and BGRA buffers, like consecutive video frames.
    fn frame(width: u32, height: u32, value: u8) -> Arc<RenderImage> {
        let bytes = vec![value; (width * height * 4) as usize];
        let buffer = RgbaImage::from_raw(width, height, bytes).expect("frame dimensions");
        Arc::new(RenderImage::new([Frame::new(buffer)]))
    }

    /// Use the same atlas key as GPUI's upload and eviction methods.
    fn key(image: &RenderImage) -> AtlasKey {
        RenderImageParams {
            image_id: image.id,
            frame_index: 0,
        }
        .into()
    }

    /// Exercise GPUI's atlas bookkeeping with a headless backend and no native window.
    fn upload(atlas: &mut AtlasState<HeadlessAtlasBackend>, image: &RenderImage) {
        assert!(
            atlas
                .get_or_insert_with(key(image), &mut || {
                    Ok(Some((
                        image.size(0),
                        Cow::Borrowed(image.as_bytes(0).unwrap()),
                    )))
                })
                .expect("upload")
                .is_some()
        );
    }

    /// Hundreds of distinct 1080p uploads must leave only the last draw's key.
    /// Dropping only the Rust Arc leaves old keys in this same GPUI atlas state.
    #[test]
    fn frame_cache_continuous_1080p_retires_every_previous_texture() {
        let mut images = WindowImages::default();
        let mut atlas = AtlasState::<HeadlessAtlasBackend>::default();
        let mut previous = None;
        let mut previous_pixels = None::<std::sync::Weak<RenderImage>>;
        for sequence in 0..200u8 {
            let image = frame(1920, 1080, sequence);
            assert_eq!(image.as_bytes(0).unwrap().len(), 8_294_400);
            images.set_frame(image.clone());
            images.advance(|retired| atlas.remove(&key(&retired)));
            if let Some(old) = previous.replace(key(&image)) {
                assert!(!atlas.contains(&old));
                assert!(previous_pixels.take().unwrap().upgrade().is_none());
            }
            previous_pixels = Some(Arc::downgrade(&image));
            upload(&mut atlas, &image);
            assert!(atlas.contains(&key(&image)));
        }
        images.clear();
        images.advance(|retired| atlas.remove(&key(&retired)));
        assert!(!atlas.contains(&previous.unwrap()));
        assert!(previous_pixels.unwrap().upgrade().is_none());
    }

    /// A hidden window can accept many frames before the next draw. Only one
    /// pending frame may survive and each close clears both it and the old texture.
    #[test]
    fn frame_cache_hidden_window_and_repeated_close_leave_no_images() {
        let mut atlas = AtlasState::<HeadlessAtlasBackend>::default();
        for _ in 0..50 {
            let mut images = WindowImages::default();
            let drawn = frame(64, 64, 0);
            let drawn_key = key(&drawn);
            let drawn_pixels = Arc::downgrade(&drawn);
            images.set_frame(drawn);
            images.advance(|retired| atlas.remove(&key(&retired)));
            upload(&mut atlas, &images.frame().unwrap());
            for sequence in 1..16 {
                let previous_pending = Arc::downgrade(&images.frame().unwrap());
                images.set_frame(frame(64, 64, sequence));
                assert_eq!(images.current.len(), 1);
                assert_eq!(images.drawn.len(), 1);
                assert_eq!(previous_pending.upgrade().is_some(), sequence == 1);
            }
            let pending = Arc::downgrade(&images.frame().unwrap());
            images.clear();
            images.advance(|retired| atlas.remove(&key(&retired)));
            assert!(!images.has_frame());
            assert!(!atlas.contains(&drawn_key));
            assert!(drawn_pixels.upgrade().is_none());
            assert!(pending.upgrade().is_none());
        }
    }

    /// Thumbnail refresh preserves identical images and evicts removed or
    /// replaced entries even when the next working set is completely different.
    #[test]
    fn frame_cache_thumbnail_refresh_keeps_only_current_keys() {
        let mut atlas = AtlasState::<HeadlessAtlasBackend>::default();
        let mut images = WindowImages::default();
        let stable = frame(16, 16, 0);
        let mut retired = None;
        for sequence in 1..60 {
            let changed = frame(16, 16, sequence);
            images.replace(HashMap::from([(0, stable.clone()), (1, changed.clone())]));
            images.advance(|image| atlas.remove(&key(&image)));
            if let Some(old) = retired.replace(key(&changed)) {
                assert!(!atlas.contains(&old));
                assert!(atlas.contains(&key(&stable)));
            }
            upload(&mut atlas, &stable);
            upload(&mut atlas, &changed);
        }
        images.clear();
        images.advance(|image| atlas.remove(&key(&image)));
        assert!(!atlas.contains(&key(&stable)));
        assert!(!atlas.contains(&retired.unwrap()));
    }
}
