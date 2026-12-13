// @author kongweiguang
//!
//! Free-space checks.
//!
//! A 25 GB image on a volume with 20 GB free must fail before the transfer
//! starts, not when the disk is full and the user has to guess whether the
//! partial file is still usable. The reserve keeps room for the image library
//! database and the operating system while the transfer runs.

use std::path::Path;

use crate::error::{DownloadError, Result};

/// Ensures the target volume can hold `needed` bytes and still keep `reserve`
/// bytes free.
///
/// `needed` is the number of bytes still to be appended, not the final size, so
/// a resumed download only has to fit what is missing. The comparison uses a
/// saturating addition because an absurd reserve (or a `u64::MAX` from a test)
/// must fail the check instead of wrapping into a bogus success.
pub(crate) fn ensure_headroom(dir: &Path, needed: u64, reserve: u64) -> Result<()> {
    let available = fs2::available_space(dir).map_err(|error| DownloadError::Io {
        path: dir.to_path_buf(),
        source: error,
    })?;
    let required = needed.saturating_add(reserve);
    if available < required {
        return Err(DownloadError::InsufficientDisk {
            required,
            available,
            reserve,
        });
    }
    Ok(())
}
