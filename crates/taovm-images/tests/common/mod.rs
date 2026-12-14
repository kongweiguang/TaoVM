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

// ---------------------------------------------------------------------------
// ISO 9660 fixtures
// ---------------------------------------------------------------------------

/// One node of the synthetic ISO 9660 tree.
///
/// Names are the on-disk primary-tree names, so tests exercise the same
/// `;1`/trailing-dot normalization the production reader uses. The builder
/// deliberately writes a real volume descriptor, directory records and (when
/// asked) an El Torito catalog, so a passing test proves the parser read the
/// structures instead of matching a file name.
pub struct IsoNode {
    /// Primary-tree name, for example `CASPER` or `INFO.;1`.
    pub name: &'static str,
    /// Directory children or file bytes.
    pub kind: IsoNodeKind,
}

/// Kind of one ISO fixture node.
pub enum IsoNodeKind {
    /// A directory with its children in record order.
    Dir(Vec<IsoNode>),
    /// A regular file with its bytes.
    File(Vec<u8>),
    /// A file represented by consecutive ISO 9660 multi-extent records. Each
    /// segment is laid out contiguously like a real large `install.wim`; the
    /// directory records mark every segment except the last with flag `0x80`.
    MultiExtentFile(Vec<Vec<u8>>),
}

/// Builds a directory node.
pub fn iso_dir(name: &'static str, children: Vec<IsoNode>) -> IsoNode {
    IsoNode {
        name,
        kind: IsoNodeKind::Dir(children),
    }
}

/// Builds a regular-file node.
pub fn iso_file(name: &'static str, data: impl Into<Vec<u8>>) -> IsoNode {
    IsoNode {
        name,
        kind: IsoNodeKind::File(data.into()),
    }
}

/// Builds a multi-extent regular-file node from ordered segment bytes.
pub fn iso_multi_extent_file(name: &'static str, segments: Vec<Vec<u8>>) -> IsoNode {
    assert!(!segments.is_empty(), "fixture needs at least one segment");
    IsoNode {
        name,
        kind: IsoNodeKind::MultiExtentFile(segments),
    }
}

/// Builds one El Torito validation entry for the given platform.
pub fn boot_validation_entry(platform: u8) -> [u8; 32] {
    let mut entry = [0_u8; 32];
    entry[0] = 0x01;
    entry[1] = platform;
    entry[4..14].copy_from_slice(b"TaoVM test");
    entry[30] = 0x55;
    entry[31] = 0xAA;
    let sum = entry.chunks_exact(2).fold(0_u16, |acc, pair| {
        acc.wrapping_add(u16::from_le_bytes([pair[0], pair[1]]))
    });
    entry[28..30].copy_from_slice(&0_u16.wrapping_sub(sum).to_le_bytes());
    entry
}

/// Builds one bootable El Torito boot entry.
pub fn boot_boot_entry() -> [u8; 32] {
    let mut entry = [0_u8; 32];
    entry[0] = 0x88;
    entry[6..8].copy_from_slice(&4_u16.to_le_bytes());
    entry[8..12].copy_from_slice(&24_u32.to_le_bytes());
    entry
}

/// Builds a multi-section El Torito catalog.
///
/// The first platform starts a validation section; every further platform adds
/// a section header (the last one marked final) and one bootable entry. This is
/// the shape Ubuntu hybrid media uses for BIOS followed by EFI.
pub fn boot_catalog(platforms: &[u8]) -> Vec<u8> {
    let Some((first, rest)) = platforms.split_first() else {
        return boot_validation_entry(0).to_vec();
    };
    let mut catalog = boot_validation_entry(*first).to_vec();
    catalog.extend_from_slice(&boot_boot_entry());
    for (index, platform) in rest.iter().enumerate() {
        let mut header = [0_u8; 32];
        header[0] = if index + 1 == rest.len() { 0x91 } else { 0x90 };
        header[1] = *platform;
        catalog.extend_from_slice(&header);
        catalog.extend_from_slice(&boot_boot_entry());
    }
    catalog
}

/// First data sector used by [`write_test_iso`]. Exposed so a test that mutates a
/// record can compute the same offset instead of hard-coding a layout.
pub const ISO_DATA_START: u64 = 24;

/// Builds a minimally valid SquashFS 4.0 image of `size` bytes.
///
/// Only the superblock is real; the body is zero-filled. The inspector reads the
/// superblock and never decompresses, so this is enough to exercise header,
/// version, table, length and size-floor validation without a real rootfs.
pub fn squashfs_bytes(size: usize) -> Vec<u8> {
    assert!(
        size >= 1024 * 1024,
        "live rootfs fixture must meet the size floor"
    );
    let mut bytes = vec![0_u8; size];
    bytes[0..4].copy_from_slice(b"hsqs");
    bytes[4..8].copy_from_slice(&1_u32.to_le_bytes());
    bytes[12..16].copy_from_slice(&131_072_u32.to_le_bytes());
    bytes[20..22].copy_from_slice(&4_u16.to_le_bytes());
    bytes[22..24].copy_from_slice(&17_u16.to_le_bytes());
    bytes[26..28].copy_from_slice(&1_u16.to_le_bytes());
    bytes[28..30].copy_from_slice(&4_u16.to_le_bytes());
    bytes[30..32].copy_from_slice(&0_u16.to_le_bytes());
    bytes[32..40].copy_from_slice(&1_u64.to_le_bytes());
    bytes[40..48].copy_from_slice(&(size as u64).to_le_bytes());
    bytes[48..56].copy_from_slice(&96_u64.to_le_bytes());
    bytes[56..64].copy_from_slice(&u64::MAX.to_le_bytes());
    bytes[64..72].copy_from_slice(&96_u64.to_le_bytes());
    bytes[72..80].copy_from_slice(&96_u64.to_le_bytes());
    bytes[80..88].copy_from_slice(&u64::MAX.to_le_bytes());
    bytes[88..96].copy_from_slice(&u64::MAX.to_le_bytes());
    bytes
}

/// Writes one synthetic ISO 9660 image and returns its path.
///
/// Sector layout: system area 0-15, primary volume descriptor 16, optional boot
/// record 17, terminator 18, boot catalog 19, data from sector 24. Every extent
/// is laid out from real record lengths, so the image is structurally valid.
pub fn write_test_iso(
    path: &Path,
    volume_label: &str,
    children: Vec<IsoNode>,
    boot_platforms: Option<&[u8]>,
) -> PathBuf {
    const DATA_START: u64 = ISO_DATA_START;
    const BOOT_CATALOG_LBA: u64 = 19;
    const BLOCK: usize = 2048;

    let root = IsoNode {
        name: "",
        kind: IsoNodeKind::Dir(children),
    };
    let mut next_lba = DATA_START;
    let placed = place_node(&root, &mut next_lba);
    let total_sectors = next_lba.max(DATA_START + 1);
    let total_bytes = usize::try_from(total_sectors).expect("fixture size") * BLOCK;
    let mut image = vec![0_u8; total_bytes];

    let pvd = &mut image[16 * BLOCK..17 * BLOCK];
    pvd[0] = 1;
    pvd[1..6].copy_from_slice(b"CD001");
    pvd[6] = 1;
    let label = volume_label.as_bytes();
    let label_len = label.len().min(32);
    pvd[40..40 + label_len].copy_from_slice(&label[..label_len]);
    for byte in &mut pvd[40 + label_len..72] {
        *byte = b' ';
    }
    put_both_u32(
        pvd,
        80,
        u32::try_from(total_sectors).expect("volume sectors"),
    );
    put_both_u16(pvd, 120, 1);
    put_both_u16(pvd, 124, 1);
    put_both_u16(pvd, 128, u16::try_from(BLOCK).expect("block size"));
    put_both_u32(pvd, 132, 0);
    write_record(pvd, 156, placed.lba, placed.size, true, &[0_u8]);

    if let Some(platforms) = boot_platforms {
        let boot_record = &mut image[17 * BLOCK..18 * BLOCK];
        boot_record[0] = 0;
        boot_record[1..6].copy_from_slice(b"CD001");
        boot_record[6] = 1;
        boot_record[7..7 + 23].copy_from_slice(b"EL TORITO SPECIFICATION");
        boot_record[71..75].copy_from_slice(
            &u32::try_from(BOOT_CATALOG_LBA)
                .expect("catalog lba")
                .to_le_bytes(),
        );
        let catalog = boot_catalog(platforms);
        assert!(catalog.len() <= BLOCK, "catalog must fit one sector");
        let catalog_start = BOOT_CATALOG_LBA as usize * BLOCK;
        image[catalog_start..catalog_start + catalog.len()].copy_from_slice(&catalog);
    }

    let terminator_sector = if boot_platforms.is_some() { 18 } else { 17 };
    let terminator = &mut image[terminator_sector * BLOCK..(terminator_sector + 1) * BLOCK];
    terminator[0] = 255;
    terminator[1..6].copy_from_slice(b"CD001");
    terminator[6] = 1;

    write_directory(&mut image, &placed, placed.lba, placed.size);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("fixture parent");
    }
    fs::write(path, &image).expect("fixture write");
    path.to_path_buf()
}

/// One placed node with its final sector extent.
struct PlacedIsoNode {
    name: &'static str,
    lba: u64,
    size: u64,
    kind: PlacedIsoKind,
}

/// One placed segment of a multi-extent file.
struct PlacedSegment {
    lba: u64,
    data: Vec<u8>,
}

/// Placed kind, mirroring [`IsoNodeKind`] with fixed extents.
enum PlacedIsoKind {
    Dir(Vec<PlacedIsoNode>),
    File(Vec<u8>),
    MultiExtentFile(Vec<PlacedSegment>),
}

/// Assigns contiguous extents to a node and its children.
fn place_node(node: &IsoNode, next_lba: &mut u64) -> PlacedIsoNode {
    match &node.kind {
        IsoNodeKind::Dir(children) => {
            let size = directory_data_len(children);
            let lba = *next_lba;
            *next_lba += size.div_ceil(2048);
            let placed = children
                .iter()
                .map(|child| place_node(child, next_lba))
                .collect();
            PlacedIsoNode {
                name: node.name,
                lba,
                size,
                kind: PlacedIsoKind::Dir(placed),
            }
        }
        IsoNodeKind::File(data) => {
            let size = u64::try_from(data.len()).expect("file size");
            let lba = *next_lba;
            *next_lba += size.div_ceil(2048);
            PlacedIsoNode {
                name: node.name,
                lba,
                size,
                kind: PlacedIsoKind::File(data.clone()),
            }
        }
        IsoNodeKind::MultiExtentFile(segments) => {
            let mut placed_segments = Vec::with_capacity(segments.len());
            let mut total_size = 0_u64;
            for data in segments {
                let size = u64::try_from(data.len()).expect("file segment size");
                let lba = *next_lba;
                *next_lba += size.div_ceil(2048);
                total_size += size;
                placed_segments.push(PlacedSegment {
                    lba,
                    data: data.clone(),
                });
            }
            PlacedIsoNode {
                name: node.name,
                lba: placed_segments[0].lba,
                size: total_size,
                kind: PlacedIsoKind::MultiExtentFile(placed_segments),
            }
        }
    }
}

/// Length of one record including the even-length padding.
fn padded_record_len(name_len: usize) -> u64 {
    let raw = 33 + u64::try_from(name_len).expect("name length");
    raw + (raw % 2)
}

/// Byte length of a directory extent with both special records and children.
fn directory_data_len(children: &[IsoNode]) -> u64 {
    let mut offset = 0_u64;
    advance_directory(&mut offset, 34);
    advance_directory(&mut offset, 34);
    for child in children {
        let records = match &child.kind {
            IsoNodeKind::MultiExtentFile(segments) => segments.len(),
            _ => 1,
        };
        for _ in 0..records {
            advance_directory(&mut offset, padded_record_len(child.name.len()));
        }
    }
    offset
}

/// Places one record, moving to the next sector when it would cross a boundary.
fn advance_directory(offset: &mut u64, length: u64) {
    let in_sector = *offset % 2048;
    if in_sector + length > 2048 {
        *offset += 2048 - in_sector;
    }
    *offset += length;
}

/// Writes a directory extent and, recursively, its child directories.
fn write_directory(image: &mut [u8], node: &PlacedIsoNode, parent_lba: u64, parent_size: u64) {
    let PlacedIsoKind::Dir(children) = &node.kind else {
        return;
    };
    let start = u64_to_usize(node.lba) * 2048;
    let mut position = start;
    write_record(image, position, node.lba, node.size, true, &[0_u8]);
    position += 34;
    write_record(image, position, parent_lba, parent_size, true, &[1_u8]);
    position += 34;
    for child in children {
        match &child.kind {
            PlacedIsoKind::MultiExtentFile(segments) => {
                for (index, segment) in segments.iter().enumerate() {
                    let length = usize::try_from(padded_record_len(child.name.len()))
                        .expect("record length");
                    let in_sector = (position - start) % 2048;
                    if in_sector + length > 2048 {
                        position += 2048 - in_sector;
                    }
                    write_record_flags(
                        image,
                        position,
                        segment.lba,
                        u64::try_from(segment.data.len()).expect("segment size"),
                        false,
                        index + 1 < segments.len(),
                        child.name.as_bytes(),
                    );
                    position += length;
                    let file_start = u64_to_usize(segment.lba) * 2048;
                    image[file_start..file_start + segment.data.len()]
                        .copy_from_slice(&segment.data);
                }
            }
            _ => {
                let length =
                    usize::try_from(padded_record_len(child.name.len())).expect("record length");
                let in_sector = (position - start) % 2048;
                if in_sector + length > 2048 {
                    position += 2048 - in_sector;
                }
                write_record(
                    image,
                    position,
                    child.lba,
                    child.size,
                    matches!(child.kind, PlacedIsoKind::Dir(_)),
                    child.name.as_bytes(),
                );
                position += length;
                if let PlacedIsoKind::Dir(_) = child.kind {
                    write_directory(image, child, node.lba, node.size);
                } else if let PlacedIsoKind::File(data) = &child.kind {
                    let file_start = u64_to_usize(child.lba) * 2048;
                    image[file_start..file_start + data.len()].copy_from_slice(data);
                }
            }
        }
    }
}

/// Writes one ISO 9660 directory record without the multi-extent flag.
fn write_record(
    image: &mut [u8],
    position: usize,
    extent_lba: u64,
    size: u64,
    is_dir: bool,
    name: &[u8],
) {
    write_record_flags(image, position, extent_lba, size, is_dir, false, name);
}

/// Writes one ISO 9660 directory record with optional multi-extent flag.
fn write_record_flags(
    image: &mut [u8],
    position: usize,
    extent_lba: u64,
    size: u64,
    is_dir: bool,
    multi_extent: bool,
    name: &[u8],
) {
    let unpadded = 33 + name.len();
    let padded = unpadded + (unpadded % 2);
    let record = &mut image[position..position + padded];
    record.fill(0);
    record[0] = u8::try_from(padded).expect("record length");
    put_both_u32(record, 2, u32::try_from(extent_lba).expect("extent"));
    put_both_u32(record, 10, u32::try_from(size).expect("size"));
    record[18..25].copy_from_slice(&[124, 1, 1, 0, 0, 0, 0]);
    record[25] = (if is_dir { 0x02 } else { 0x00 }) | (if multi_extent { 0x80 } else { 0x00 });
    put_both_u16(record, 28, 1);
    record[32] = u8::try_from(name.len()).expect("name length");
    record[33..33 + name.len()].copy_from_slice(name);
}

/// Writes a little-endian and big-endian pair for a `u32`.
fn put_both_u32(target: &mut [u8], offset: usize, value: u32) {
    target[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    target[offset + 4..offset + 8].copy_from_slice(&value.to_be_bytes());
}

/// Writes a little-endian and big-endian pair for a `u16`.
fn put_both_u16(target: &mut [u8], offset: usize, value: u16) {
    target[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
    target[offset + 2..offset + 4].copy_from_slice(&value.to_be_bytes());
}

/// Converts a sector number to a byte offset for fixture slicing.
fn u64_to_usize(value: u64) -> usize {
    usize::try_from(value).expect("sector fits in memory")
}
