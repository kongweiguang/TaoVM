// @author kongweiguang
//!
//! The background-callable inspector contract.
//!
//! The trait is synchronous and object-safe so the manager can choose an
//! implementation at runtime without coupling the image crate to an async
//! runtime or to the UI. Callers run `inspect` on a worker thread, pass a
//! [`CancelToken`] and receive progress through a borrowed sink.
//!
//! Inspectors return [`ImageFacts`], which keeps the IPSW and ISO metadata shapes
//! apart. A generic return value lets the catalog store and re-read either format
//! without pretending an ISO has an Apple manifest.

use std::path::Path;

use crate::error::Result;
use crate::ipsw::IpswLimits;
use crate::iso::IsoLimits;
use crate::model::{ImageFacts, ImageFormat};
use crate::progress::{CancelToken, ProgressSink};

/// Options shared by all inspectors.
#[derive(Debug, Clone, Default)]
pub struct InspectOptions {
    /// ZIP/IPSW resource limits. The IPSW implementation uses this to bound
    /// entries, paths, decompressed bytes and compression ratio.
    pub limits: IpswLimits,
    /// ISO 9660 resource limits. The ISO implementation uses this to bound
    /// descriptors, directories, entries and metadata reads.
    pub iso_limits: IsoLimits,
    /// Cooperative cancellation observed between bounded reads.
    pub cancel: CancelToken,
}

/// Identifies an image from its content and returns serializable metadata.
///
/// Implementations must not extract archive members to disk and must not infer
/// metadata from the file name or extension. The returned metadata is expected
/// to be safe to persist and to render in a non-UI layer after escaping.
pub trait ImageInspector {
    /// Format this inspector recognises. The value is used by the manager to pick
    /// an inspector from the detected container; the metadata's own `format` is
    /// the authority after inspection.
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
    ) -> Result<ImageFacts>;
}
