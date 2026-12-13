// @author kongweiguang
//!
//! Shared test fixtures for the image crate.
//!
//! Fixtures are written under the process temp root in a unique
//! `taovm-images-tests` directory and deliberately left in place. Writing into
//! the system temp root keeps build and test output out of the repository, so a
//! test run cannot look like uncommitted source changes. The task forbids
//! deleting real files, so tests never call `remove_file`/`remove_dir_all`;
//! unique names make repeated runs safe.

#![allow(dead_code)]

use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

static COUNTER: AtomicU64 = AtomicU64::new(0);

/// Creates a unique, persistent test directory under the process temp root.
///
/// It must not live in `CARGO_MANIFEST_DIR`: a test must never create files in
/// the repository, and `target/` can be shared by concurrent builds. The temp
/// root is the isolated location the phase allows.
pub fn unique_dir(label: &str) -> PathBuf {
    let base = std::env::temp_dir().join("taovm-images-tests");
    fs::create_dir_all(&base).expect("test artifact root");
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let suffix = COUNTER.fetch_add(1, Ordering::Relaxed);
    let directory = base.join(format!("{label}-{}-{stamp}-{suffix}", std::process::id()));
    fs::create_dir_all(&directory).expect("unique test directory");
    directory
}

/// Writes a fixture file, creating its parent directory.
pub fn write_file(path: &Path, bytes: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("fixture parent");
    }
    fs::write(path, bytes).expect("fixture write");
}

/// One ZIP entry for a synthetic IPSW.
pub struct ZipEntry<'a> {
    /// Entry name, possibly a traversal fixture.
    pub name: &'a str,
    /// Entry bytes.
    pub data: &'a [u8],
    /// Whether to deflate the entry.
    pub deflated: bool,
}

/// Writes a ZIP with the exact entry order and names supplied.
///
/// Duplicate names are intentionally allowed so the inspector's ambiguity
/// rejection can be tested.
pub fn write_zip(path: &Path, entries: &[ZipEntry<'_>]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("zip parent");
    }
    let file = File::create(path).expect("zip file");
    let mut writer = ZipWriter::new(file);
    for entry in entries {
        let method = if entry.deflated {
            CompressionMethod::Deflated
        } else {
            CompressionMethod::Stored
        };
        let options = SimpleFileOptions::default().compression_method(method);
        writer
            .start_file(entry.name, options)
            .expect("start zip entry");
        writer.write_all(entry.data).expect("write zip entry");
    }
    writer.finish().expect("finish zip");
}

/// Writes a ZIP with the exact entry order and names supplied.
///
/// Duplicate names are intentionally allowed so the inspector's ambiguity
/// rejection can be tested. The `zip` writer refuses duplicates, so this
/// builder emits the minimal local headers, central directory and EOCD itself.
pub fn write_duplicate_zip(path: &Path, entries: &[(&str, &[u8])]) {
    let mut archive = Vec::new();
    let mut central = Vec::new();
    for (name, data) in entries {
        let name_bytes = name.as_bytes();
        let offset = u32::try_from(archive.len()).expect("fixture offset");
        let size = u32::try_from(data.len()).expect("fixture size");
        let crc = crc32(data);

        push_u32(&mut archive, 0x0403_4b50);
        push_u16(&mut archive, 20);
        push_u16(&mut archive, 0);
        push_u16(&mut archive, 0);
        push_u16(&mut archive, 0);
        push_u16(&mut archive, 0x0021);
        push_u32(&mut archive, crc);
        push_u32(&mut archive, size);
        push_u32(&mut archive, size);
        push_u16(
            &mut archive,
            u16::try_from(name_bytes.len()).expect("name length"),
        );
        push_u16(&mut archive, 0);
        archive.extend_from_slice(name_bytes);
        archive.extend_from_slice(data);

        push_u32(&mut central, 0x0201_4b50);
        push_u16(&mut central, 20);
        push_u16(&mut central, 20);
        push_u16(&mut central, 0);
        push_u16(&mut central, 0);
        push_u16(&mut central, 0);
        push_u16(&mut central, 0x0021);
        push_u32(&mut central, crc);
        push_u32(&mut central, size);
        push_u32(&mut central, size);
        push_u16(
            &mut central,
            u16::try_from(name_bytes.len()).expect("name length"),
        );
        push_u16(&mut central, 0);
        push_u16(&mut central, 0);
        push_u16(&mut central, 0);
        push_u16(&mut central, 0);
        push_u32(&mut central, 0);
        push_u32(&mut central, offset);
        central.extend_from_slice(name_bytes);
    }
    let directory_offset = u32::try_from(archive.len()).expect("directory offset");
    archive.extend_from_slice(&central);
    push_u32(&mut archive, 0x0605_4b50);
    push_u16(&mut archive, 0);
    push_u16(&mut archive, 0);
    push_u16(
        &mut archive,
        u16::try_from(entries.len()).expect("entry count"),
    );
    push_u16(
        &mut archive,
        u16::try_from(entries.len()).expect("entry count"),
    );
    push_u32(
        &mut archive,
        u32::try_from(central.len()).expect("directory size"),
    );
    push_u32(&mut archive, directory_offset);
    push_u16(&mut archive, 0);
    write_file(path, &archive);
}

/// Appends a little-endian `u16` to the hand-built ZIP fixture.
fn push_u16(buffer: &mut Vec<u8>, value: u16) {
    buffer.extend_from_slice(&value.to_le_bytes());
}

/// Appends a little-endian `u32` to the hand-built ZIP fixture.
fn push_u32(buffer: &mut Vec<u8>, value: u32) {
    buffer.extend_from_slice(&value.to_le_bytes());
}

/// Standard CRC-32 used by the stored entries in the duplicate-name fixture.
/// The zip writer refuses duplicates, so the fixture has to be assembled here.
fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = 0xffff_ffff_u32;
    for byte in bytes {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            let mask = 0_u32.wrapping_sub(crc & 1);
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}

/// Builds a minimal but structurally realistic Apple XML BuildManifest.
pub fn manifest_xml(version: &str, build: &str, models: &[&str]) -> Vec<u8> {
    manifest_xml_with(version, build, models, true, Some("macosx"))
}

/// Builds a BuildManifest with switches used by negative tests.
pub fn manifest_xml_with(
    version: &str,
    build: &str,
    models: &[&str],
    include_supported_types: bool,
    sdk_platform: Option<&str>,
) -> Vec<u8> {
    let identities = models
        .iter()
        .map(|model| {
            let sdk = sdk_platform
                .map(|value| format!("<key>Ap,SDKPlatform</key><string>{value}</string>"))
                .unwrap_or_default();
            format!(
                "<dict>\
                   <key>Ap,ProductType</key><string>{model}</string>\
                   {sdk}\
                   <key>Info</key><dict>\
                     <key>BuildNumber</key><string>{build}</string>\
                   </dict>\
                 </dict>"
            )
        })
        .collect::<String>();
    let supported = models
        .iter()
        .map(|model| format!("<string>{model}</string>"))
        .collect::<String>();
    let supported_section = if include_supported_types {
        format!("<key>SupportedProductTypes</key><array>{supported}</array>")
    } else {
        String::new()
    };
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \
         \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
         <plist version=\"1.0\"><dict>\
           <key>BuildIdentities</key><array>{identities}</array>\
           <key>ProductBuildVersion</key><string>{build}</string>\
           <key>ProductVersion</key><string>{version}</string>\
           {supported_section}\
         </dict></plist>\n"
    )
    .into_bytes()
}

/// Writes one BuildManifest entry plus optional additional entries.
pub fn write_ipsw(path: &Path, manifest: &[u8], additional: &[ZipEntry<'_>]) {
    let mut entries = vec![ZipEntry {
        name: "BuildManifest.plist",
        data: manifest,
        deflated: true,
    }];
    entries.extend(additional.iter().map(|entry| ZipEntry {
        name: entry.name,
        data: entry.data,
        deflated: entry.deflated,
    }));
    write_zip(path, &entries);
}

/// Creates a valid IPSW for the supplied model list.
pub fn simple_ipsw(path: &Path, models: &[&str]) -> PathBuf {
    let manifest = manifest_xml("27.2.1", "26B131", models);
    write_ipsw(path, &manifest, &[]);
    path.to_path_buf()
}

/// Creates a valid IPSW plus a large stored padding entry so hash progress and
/// cancellation can be observed without a real image.
pub fn padded_ipsw(path: &Path, padding_bytes: usize) -> PathBuf {
    let manifest = manifest_xml("27.2.1", "26B131", &["Mac14,2"]);
    let padding = vec![0_u8; padding_bytes];
    write_ipsw(
        path,
        &manifest,
        &[ZipEntry {
            name: "Firmware/pad.bin",
            data: &padding,
            deflated: false,
        }],
    );
    path.to_path_buf()
}

/// A small file snapshot used by catalog ownership tests to prove a rejected
/// file was not modified. Reading the bytes also covers accidental header or
/// content writes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileSnapshot {
    /// Full-file SHA-256 captured from disk.
    pub sha256: String,
    /// File length in bytes.
    pub len: u64,
    /// Portable read-only mode flag.
    pub readonly: bool,
    /// Windows file attributes when available; `None` elsewhere.
    pub attributes: Option<u32>,
}

/// Captures hash, length, read-only mode and Windows attributes of a fixture
/// file.
pub fn file_snapshot(path: &Path) -> FileSnapshot {
    let bytes = read_file(path);
    let metadata = fs::metadata(path).expect("snapshot metadata");
    #[cfg(windows)]
    let attributes = {
        use std::os::windows::fs::MetadataExt;
        Some(metadata.file_attributes())
    };
    #[cfg(not(windows))]
    let attributes = None;
    FileSnapshot {
        sha256: sha256(&bytes),
        len: metadata.len(),
        readonly: metadata.permissions().readonly(),
        attributes,
    }
}

/// Lists directory entries, sorted, without following links.
pub fn directory_entries(directory: &Path) -> Vec<String> {
    let mut names = fs::read_dir(directory)
        .expect("directory listing")
        .map(|entry| {
            entry
                .expect("directory entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect::<Vec<_>>();
    names.sort();
    names
}

/// Returns only SQLite sidecar names so a rejection test can assert that no
/// `-wal`/`-shm`/`-journal` file was established.
pub fn sqlite_sidecars(directory: &Path) -> Vec<String> {
    directory_entries(directory)
        .into_iter()
        .filter(|name| {
            name.ends_with("-wal") || name.ends_with("-shm") || name.ends_with("-journal")
        })
        .collect()
}

/// Reads a small fixture file back as bytes.
pub fn read_file(path: &Path) -> Vec<u8> {
    fs::read(path).expect("read fixture")
}

/// SHA-256 of a byte slice, used to build expected-digest fixtures.
pub fn sha256(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Creates a directory junction (Windows) or symlink (other platforms).
///
/// Junctions do not require administrator privileges on Windows and exercise
/// the reparse-point rejection path. If neither mechanism is available the
/// helper returns false and the caller records the environment limitation.
pub fn create_directory_link(link: &Path, target: &Path) -> bool {
    if fs::symlink_metadata(link).is_ok() {
        return true;
    }
    #[cfg(windows)]
    {
        if std::os::windows::fs::symlink_dir(target, link).is_ok() {
            return true;
        }
        let status = Command::new("cmd")
            .arg("/C")
            .arg("mklink")
            .arg("/J")
            .arg(link)
            .arg(target)
            .status();
        status.is_ok_and(|status| status.success()) && fs::symlink_metadata(link).is_ok()
    }
    #[cfg(not(windows))]
    {
        std::os::unix::fs::symlink(target, link).is_ok()
    }
}
