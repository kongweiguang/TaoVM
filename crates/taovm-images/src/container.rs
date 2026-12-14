// @author kongweiguang
//!
//! Content-based container detection for local image imports.
//!
//! Why detection lives here instead of in the manager:
//!
//! * The manager must pick one inspector before reading metadata, and that
//!   decision has to be made from bytes. A file name, an extension or a GUI
//!   filter can be wrong or deliberately misleading.
//! * A compressed image (`.iso.gz`, `.iso.xz`, `.iso.zst`, a ZIP-wrapped ISO)
//!   must produce an explicit "not supported, extract it first" error instead of
//!   being read as a truncated ISO. TaoVM never decompresses an image.
//! * Detection reads a fixed, small number of bytes and never hashes, extracts
//!   or executes anything. The inspector still performs the real validation.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use crate::error::{ImageError, Result};
use crate::fscheck;
use crate::iso::{ISO_LOGICAL_BLOCK_BYTES, VOLUME_DESCRIPTOR_START_SECTOR};

/// Container family proven by the first bytes of the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContainerKind {
    /// ZIP container: offered to the IPSW inspector, which requires
    /// `BuildManifest.plist` at the archive root.
    Zip,
    /// ISO 9660 volume: offered to the ISO inspector.
    Iso,
    /// Neither recognised container nor a known compressed family.
    Unknown,
}

/// Reads the container signature and classifies the file.
///
/// The function returns an error for a compressed container because that is a
/// user-actionable condition (extract the file), while `Unknown` is returned as
/// a value so the manager can describe both supported families in one message.
pub fn detect_container(path: &Path) -> Result<ContainerKind> {
    let fscheck::OpenedFile {
        mut file, identity, ..
    } = fscheck::open_regular(path)?;
    if identity.size_bytes == 0 {
        return Err(ImageError::EmptyFile {
            path: path.to_path_buf(),
        });
    }

    let mut head = [0_u8; 16];
    let head_len = read_prefix(&mut file, path, &mut head)?;
    if head_len >= 4 {
        if let Some(kind) = compressed_family(&head[..head_len]) {
            return Err(ImageError::CompressedImage {
                kind: kind.to_string(),
            });
        }
        if head[..4] == [b'P', b'K', 0x03, 0x04]
            || (head_len >= 6 && head[..6] == [b'P', b'K', 0x05, 0x06])
        {
            return Ok(ContainerKind::Zip);
        }
    }

    let descriptor_offset = VOLUME_DESCRIPTOR_START_SECTOR
        .checked_mul(ISO_LOGICAL_BLOCK_BYTES)
        .ok_or_else(|| ImageError::IsoStructure {
            detail: "ISO descriptor offset overflows".to_string(),
        })?;
    if identity.size_bytes >= descriptor_offset + 6 {
        file.seek(SeekFrom::Start(descriptor_offset))
            .map_err(|error| fscheck::io_error(path, error))?;
        // A volume descriptor is `type` at byte 0 and `CD001` at bytes 1..6, so
        // the signature starts one byte into the sector, not at the sector.
        let mut descriptor = [0_u8; 6];
        file.read_exact(&mut descriptor)
            .map_err(|error| fscheck::io_error(path, error))?;
        if &descriptor[1..6] == b"CD001" {
            return Ok(ContainerKind::Iso);
        }
    }
    Ok(ContainerKind::Unknown)
}

/// Reads up to `buffer.len()` bytes from the start of the file.
///
/// A file shorter than the buffer is not an error here: the caller only needs
/// the bytes that exist to classify the container.
fn read_prefix(file: &mut File, path: &Path, buffer: &mut [u8]) -> Result<usize> {
    let mut total = 0_usize;
    while total < buffer.len() {
        match file.read(&mut buffer[total..]) {
            Ok(0) => break,
            Ok(read) => total += read,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(fscheck::io_error(path, error)),
        }
    }
    Ok(total)
}

/// Maps common compressed-container magic bytes to a fixed family name.
///
/// The list is deliberately short and common: detecting more families would add
/// branches for files TaoVM would still refuse. `None` means "not one of these".
fn compressed_family(head: &[u8]) -> Option<&'static str> {
    if head.starts_with(&[0x1F, 0x8B]) {
        return Some("gzip");
    }
    if head.starts_with(&[0xFD, b'7', b'z', b'X', b'Z', 0x00]) {
        return Some("xz");
    }
    if head.starts_with(&[0x28, 0xB5, 0x2F, 0xFD]) {
        return Some("zstd");
    }
    if head.starts_with(b"BZh") {
        return Some("bzip2");
    }
    if head.starts_with(&[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C]) {
        return Some("7z");
    }
    if head.starts_with(&[0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x00]) {
        return Some("rar");
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    /// Writes a file with the given bytes under the process temp root.
    fn write_fixture(name: &str, bytes: &[u8]) -> std::path::PathBuf {
        let directory = std::env::temp_dir()
            .join("taovm-images-tests")
            .join(format!("container-{}-{name}", std::process::id()));
        fs::create_dir_all(&directory).expect("fixture dir");
        let path = directory.join(name);
        fs::write(&path, bytes).expect("fixture write");
        path
    }

    /// An ISO signature at sector 16 is the only evidence that selects the ISO
    /// inspector; the extension is irrelevant.
    #[test]
    fn iso_signature_is_detected_at_sector_sixteen() {
        let mut bytes = vec![0_u8; 40 * 1024];
        bytes[32768] = 1;
        bytes[32769..32774].copy_from_slice(b"CD001");
        let path = write_fixture("plain.bin", &bytes);
        assert_eq!(detect_container(&path).expect("detect"), ContainerKind::Iso);
    }

    /// A ZIP header selects the IPSW inspector even when the name says ISO; the
    /// IPSW inspector then rejects the missing manifest instead of pretending.
    #[test]
    fn zip_signature_is_detected_by_content() {
        let mut bytes = vec![0_u8; 64];
        bytes[..4].copy_from_slice(&[b'P', b'K', 0x03, 0x04]);
        let path = write_fixture("image.iso", &bytes);
        assert_eq!(detect_container(&path).expect("detect"), ContainerKind::Zip);
    }

    /// Compressed images are rejected with a specific family, not read as a
    /// truncated ISO.
    #[test]
    fn compressed_containers_are_rejected_by_family() {
        for (name, magic, family) in [
            ("a.iso.gz", vec![0x1F, 0x8B, 0x08, 0x00], "gzip"),
            ("a.iso.xz", b"\xfd7zXZ\x00".to_vec(), "xz"),
            ("a.iso.zst", vec![0x28, 0xB5, 0x2F, 0xFD], "zstd"),
            ("a.iso.bz2", b"BZh9".to_vec(), "bzip2"),
            ("a.iso.7z", vec![0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C], "7z"),
        ] {
            let path = write_fixture(name, &magic);
            let error = detect_container(&path).expect_err("compressed");
            match error {
                ImageError::CompressedImage { kind } => assert_eq!(kind, family),
                other => panic!("unexpected error: {other}"),
            }
        }
    }

    /// Files with no known signature stay `Unknown`; the manager converts that
    /// into a clear "not IPSW and not ISO 9660" message.
    #[test]
    fn unknown_content_is_not_guessed() {
        let path = write_fixture("random.iso", b"not an image at all");
        assert_eq!(
            detect_container(&path).expect("detect"),
            ContainerKind::Unknown
        );
    }
}
