// @author kongweiguang
//!
//! The background-callable inspector contract.
//!
//! The trait is synchronous and object-safe so the manager can choose an
//! implementation at runtime without coupling the image crate to an async
//! runtime or to the UI. Callers run `inspect` on a worker thread, pass a
//! [`CancelToken`] and receive progress through a borrowed sink.

use std::path::Path;

use crate::error::Result;
use crate::ipsw::IpswLimits;
use crate::model::{ImageFormat, ImageMetadata};
use crate::progress::{CancelToken, ProgressSink};

/// Options shared by all inspectors.
#[derive(Debug, Clone, Default)]
pub struct InspectOptions {
    /// Container-specific resource limits. The IPSW implementation uses this
    /// to bound entries, paths, decompressed bytes and compression ratio.
    pub limits: IpswLimits,
    /// Cooperative cancellation observed between bounded reads.
    pub cancel: CancelToken,
}

/// Identifies an image from its content and returns serializable metadata.
///
/// Implementations must not extract archive members to disk and must not infer
/// metadata from the file name or extension. The returned metadata is expected
/// to be safe to persist and to render in a non-UI layer after escaping.
pub trait ImageInspector {
    /// Format this inspector recognises.
    fn format(&self) -> ImageFormat;

    /// Inspects `path` with bounded resources and periodic progress.
    ///
    /// A cancelled operation returns [`crate::ImageError::Cancelled`] and has no
    /// filesystem side effect.
    fn inspect(
        &self,
        path: &Path,
        options: &InspectOptions,
        progress: &mut dyn ProgressSink,
    ) -> Result<ImageMetadata>;
}
