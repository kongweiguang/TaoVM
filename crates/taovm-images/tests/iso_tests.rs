// @author kongweiguang
//!
//! Behaviour tests for bounded ISO 9660 inspection and its catalog integration.
//!
//! Every fixture is synthesised into the process temp root: the tests must not
//! read a user's ISO, mount a volume or depend on the network. The fixtures are
//! structurally valid ISO images (volume descriptor, directory records, El
//! Torito catalog), so a passing assertion proves the reader parsed those
//! structures rather than matching a file name.

mod common;

use std::fs;
use std::path::Path;

use common::{
    ISO_DATA_START, IsoNode, iso_dir, iso_file, iso_multi_extent_file, sha256, squashfs_bytes,
    unique_dir, write_file, write_test_iso,
};
use taovm_images::{
    AppleReference, Architecture, CancelToken, ImageCatalog, ImageError, ImageFormat,
    ImportOptions, InspectOptions, IsoInspector, IsoLimits, IsoMetadata, Sha256Digest, TrustState,
    WindowsWimKind,
};

/// Inspects one fixture with default limits.
fn inspect(path: &Path) -> taovm_images::Result<IsoMetadata> {
    IsoInspector.inspect_iso(path, &InspectOptions::default(), &mut ())
}

/// Inspects one fixture with explicit ISO limits.
fn inspect_with(path: &Path, iso_limits: IsoLimits) -> taovm_images::Result<IsoMetadata> {
    IsoInspector.inspect_iso(
        path,
        &InspectOptions {
            iso_limits,
            ..InspectOptions::default()
        },
        &mut (),
    )
}

/// Ubuntu live-media tree used by the positive fixtures.
fn ubuntu_tree(release: &'static str, efi_boot_file: &'static str) -> Vec<IsoNode> {
    vec![
        iso_dir(".DISK", vec![iso_file("INFO.;1", release)]),
        iso_dir(
            "CASPER",
            vec![
                iso_file("VMLINUZ.;1", vec![1_u8; 64]),
                iso_file("INITRD.;1", vec![2_u8; 64]),
                iso_file("FILESYSTEM.SQUASHFS;1", squashfs_bytes(1_100_000)),
            ],
        ),
        iso_dir(
            "EFI",
            vec![iso_dir(
                "BOOT",
                vec![iso_file(efi_boot_file, vec![0_u8; 512])],
            )],
        ),
        iso_dir(
            "ISOLINUX",
            vec![iso_file("ISOLINUX.BIN;1", vec![0_u8; 512])],
        ),
    ]
}

const UBUNTU_AMD64_RELEASE: &str =
    "Ubuntu 24.04.3 LTS \"Noble Numbat\" - Release amd64 (20250805)\n";

/// El Torito platform sequence for a hybrid BIOS + EFI Ubuntu medium.
const BIOS_AND_EFI: &[u8] = &[0x00, 0xEF];
/// El Torito platform sequence for a UEFI-only medium.
const EFI_ONLY: &[u8] = &[0xEF];

/// Ubuntu amd64 metadata must come from the release file and the tree, never
/// from the file name. The file is deliberately named after another distro.
#[test]
fn ubuntu_amd64_metadata_comes_from_iso_content_not_the_file_name() {
    let directory = unique_dir("iso-ubuntu-amd64");
    let path = write_test_iso(
        &directory.join("debian-12.5.0-amd64-DVD-1.iso"),
        "Ubuntu 24.04.3 LTS amd64",
        ubuntu_tree(UBUNTU_AMD64_RELEASE, "BOOTX64.EFI;1"),
        Some(BIOS_AND_EFI),
    );

    let metadata = inspect(&path).expect("valid synthetic Ubuntu ISO");
    assert_eq!(metadata.format, ImageFormat::Iso);
    assert_eq!(metadata.platform, "Ubuntu");
    assert_eq!(metadata.product_version, "24.04.3 LTS");
    assert_eq!(metadata.product_build, "20250805");
    assert_eq!(metadata.display_name, "Ubuntu 24.04.3 LTS (20250805)");
    assert_eq!(metadata.architectures, vec![Architecture::X86_64]);
    assert_eq!(metadata.volume_label, "Ubuntu 24.04.3 LTS amd64");
    assert_eq!(
        metadata.efi_boot_file.as_deref(),
        Some("EFI/BOOT/BOOTX64.EFI")
    );
    assert!(metadata.boot.bios, "isolinux and BIOS catalog entry");
    assert!(metadata.boot.uefi, "EFI catalog section and boot file");
    assert!(metadata.boot.el_torito);
    assert_eq!(metadata.boot.label(), "BIOS + UEFI");
    assert!(metadata.warnings.is_empty(), "{:?}", metadata.warnings);
    assert!(metadata.is_ubuntu());
    assert!(metadata.bindable());
    assert_eq!(metadata.file_size_bytes, fs::metadata(&path).unwrap().len());
    assert_eq!(metadata.directories, 6);
    assert_eq!(metadata.entries, 11);
}

/// arm64 media identifies arm64 and a UEFI-only boot path.
#[test]
fn arm64_release_maps_to_arm64_and_uefi_only_boot() {
    let directory = unique_dir("iso-ubuntu-arm64");
    let mut tree = ubuntu_tree(
        "Ubuntu 24.04 LTS \"Noble Numbat\" - Release arm64 (20240425)\n",
        "BOOTAA64.EFI;1",
    );
    // arm64 Ubuntu media is UEFI-only; the BIOS ISOLINUX tree belongs to amd64.
    tree.retain(|node| node.name != "ISOLINUX");
    let path = write_test_iso(
        &directory.join("ubuntu-arm64.iso"),
        "Ubuntu 24.04 LTS arm64",
        tree,
        Some(EFI_ONLY),
    );
    let metadata = inspect(&path).expect("valid arm64 ISO");
    assert_eq!(metadata.architectures, vec![Architecture::Arm64]);
    assert!(metadata.boot.uefi);
    assert!(!metadata.boot.bios);
    assert_eq!(metadata.boot.label(), "UEFI");
    assert_eq!(
        metadata.efi_boot_file.as_deref(),
        Some("EFI/BOOT/BOOTAA64.EFI")
    );
    assert!(metadata.bindable());
}

/// Ubuntu Server 24.04.5 splits the live root file system into several
/// `*.SQUASHFS` entries instead of one `filesystem.squashfs`. The evidence rule
/// must accept the structural fact (kernel + initrd + a non-empty squashfs under
/// `casper/`) without hard-coding that product's file names.
#[test]
fn split_squashfs_server_media_is_recognized() {
    let directory = unique_dir("iso-ubuntu-server-split");
    let tree = vec![
        iso_dir(
            ".DISK",
            vec![iso_file(
                "INFO.;1",
                "Ubuntu-Server 24.04.5 LTS \"Noble Numbat\" - Release amd64 (20260909)\n",
            )],
        ),
        iso_dir(
            "CASPER",
            vec![
                iso_file("VMLINUZ.;1", vec![1_u8; 64]),
                iso_file("INITRD.;1", vec![2_u8; 64]),
                iso_file(
                    "UBUNTU_SERVER_MINIMAL.SQUASHFS;1",
                    squashfs_bytes(1_100_000),
                ),
                iso_file(
                    "UBUNTU_SERVER_MINIMAL_UBUN0.SQUASHFS;1",
                    squashfs_bytes(1_200_000),
                ),
            ],
        ),
        iso_dir(
            "EFI",
            vec![iso_dir(
                "BOOT",
                vec![iso_file("BOOTX64.EFI;1", vec![0_u8; 512])],
            )],
        ),
    ];
    let path = write_test_iso(
        &directory.join("server.iso"),
        "Ubuntu-Server 24.04.5 LTS amd64",
        tree,
        Some(BIOS_AND_EFI),
    );
    let metadata = inspect(&path).expect("valid server ISO");
    assert_eq!(metadata.platform, "Ubuntu");
    assert_eq!(metadata.product_version, "24.04.5 LTS");
    assert_eq!(metadata.product_build, "20260909");
    assert_eq!(metadata.architectures, vec![Architecture::X86_64]);
    assert!(metadata.boot.bios && metadata.boot.uefi);
    assert!(metadata.warnings.is_empty(), "{:?}", metadata.warnings);
    assert!(metadata.bindable());
}

/// A random or header-only file named `.SQUASHFS` is not a root file system.
#[test]
fn invalid_squashfs_component_is_not_bindable() {
    let directory = unique_dir("iso-invalid-squashfs");
    let tree = vec![
        iso_dir(".DISK", vec![iso_file("INFO.;1", UBUNTU_AMD64_RELEASE)]),
        iso_dir(
            "CASPER",
            vec![
                iso_file("VMLINUZ.;1", vec![1_u8; 64]),
                iso_file("INITRD.;1", vec![2_u8; 64]),
                iso_file("FILESYSTEM.SQUASHFS;1", vec![0_u8; 1_100_000]),
            ],
        ),
        iso_dir(
            "EFI",
            vec![iso_dir(
                "BOOT",
                vec![iso_file("BOOTX64.EFI;1", vec![0_u8; 512])],
            )],
        ),
    ];
    let path = write_test_iso(
        &directory.join("invalid.iso"),
        "INVALID",
        tree,
        Some(BIOS_AND_EFI),
    );
    let metadata = inspect(&path).expect("ISO structure is valid");
    assert!(metadata.rootfs.is_none());
    assert!(!metadata.is_ubuntu());
    assert!(!metadata.bindable());
    assert!(
        metadata
            .warnings
            .iter()
            .any(|warning| warning.contains("not a valid SquashFS")),
        "{:?}",
        metadata.warnings
    );
}

/// A valid SquashFS superblock with a length that exceeds its ISO record is
/// corruption, not a usable root file system.
#[test]
fn squashfs_length_outside_record_is_not_bindable() {
    let directory = unique_dir("iso-squashfs-length");
    let mut rootfs = squashfs_bytes(1_100_000);
    let oversized = 1_100_001_u64;
    rootfs[40..48].copy_from_slice(&oversized.to_le_bytes());
    let tree = vec![
        iso_dir(".DISK", vec![iso_file("INFO.;1", UBUNTU_AMD64_RELEASE)]),
        iso_dir(
            "CASPER",
            vec![
                iso_file("VMLINUZ.;1", vec![1_u8; 64]),
                iso_file("INITRD.;1", vec![2_u8; 64]),
                iso_file("FILESYSTEM.SQUASHFS;1", rootfs),
            ],
        ),
    ];
    let path = write_test_iso(
        &directory.join("length.iso"),
        "LENGTH",
        tree,
        Some(BIOS_AND_EFI),
    );
    let metadata = inspect(&path).expect("ISO structure is valid");
    assert!(metadata.rootfs.is_none());
    assert!(!metadata.bindable());
    assert!(
        metadata
            .warnings
            .iter()
            .any(|warning| warning.contains("not a valid SquashFS")),
        "{:?}",
        metadata.warnings
    );
}

/// A parsed checksum manifest that names every component is recorded as checked
/// by name coverage. The digests are not recomputed at inspection time.
#[test]
fn checksum_manifest_coverage_is_checked() {
    let directory = unique_dir("iso-manifest-covered");
    let manifest = format!("{} *filesystem.squashfs\n", "a".repeat(64));
    let tree = vec![
        iso_dir(".DISK", vec![iso_file("INFO.;1", UBUNTU_AMD64_RELEASE)]),
        iso_dir(
            "CASPER",
            vec![
                iso_file("VMLINUZ.;1", vec![1_u8; 64]),
                iso_file("INITRD.;1", vec![2_u8; 64]),
                iso_file("FILESYSTEM.SQUASHFS;1", squashfs_bytes(1_100_000)),
                iso_file("SHA256SUMS.;1", manifest),
            ],
        ),
        iso_dir(
            "EFI",
            vec![iso_dir(
                "BOOT",
                vec![iso_file("BOOTX64.EFI;1", vec![0_u8; 512])],
            )],
        ),
    ];
    let path = write_test_iso(
        &directory.join("covered.iso"),
        "COVERED",
        tree,
        Some(BIOS_AND_EFI),
    );
    let metadata = inspect(&path).expect("ISO structure is valid");
    let rootfs = metadata.rootfs.as_ref().expect("rootfs evidence");
    assert!(rootfs.verified());
    assert!(rootfs.manifest_checked);
    assert_eq!(rootfs.components.len(), 1);
    assert!(rootfs.components[0].manifest_listed);
    assert!(metadata.warnings.is_empty(), "{:?}", metadata.warnings);
    assert!(metadata.bindable());
}

/// A manifest that does not name the actual component blocks binding even
/// though the SquashFS header itself is valid.
#[test]
fn checksum_manifest_mismatch_blocks_binding() {
    let directory = unique_dir("iso-manifest-mismatch");
    let manifest = format!("{} *other.squashfs\n", "b".repeat(64));
    let tree = vec![
        iso_dir(".DISK", vec![iso_file("INFO.;1", UBUNTU_AMD64_RELEASE)]),
        iso_dir(
            "CASPER",
            vec![
                iso_file("VMLINUZ.;1", vec![1_u8; 64]),
                iso_file("INITRD.;1", vec![2_u8; 64]),
                iso_file("FILESYSTEM.SQUASHFS;1", squashfs_bytes(1_100_000)),
                iso_file("SHA256SUMS.;1", manifest),
            ],
        ),
        iso_dir(
            "EFI",
            vec![iso_dir(
                "BOOT",
                vec![iso_file("BOOTX64.EFI;1", vec![0_u8; 512])],
            )],
        ),
    ];
    let path = write_test_iso(
        &directory.join("mismatch.iso"),
        "MISMATCH",
        tree,
        Some(BIOS_AND_EFI),
    );
    let metadata = inspect(&path).expect("ISO structure is valid");
    assert!(metadata.is_ubuntu());
    assert!(!metadata.bindable());
    assert!(
        metadata
            .warnings
            .iter()
            .any(|warning| warning.contains("checksum manifest")),
        "{:?}",
        metadata.warnings
    );
}

/// An amd64 release that only ships an arm64 loader is contradictory and must
/// not be bindable even though every individual file is valid.
#[test]
fn architecture_contradiction_blocks_binding() {
    let directory = unique_dir("iso-arch-contradiction");
    let mut tree = ubuntu_tree(UBUNTU_AMD64_RELEASE, "BOOTAA64.EFI;1");
    // Remove the BIOS evidence so the remaining boot mode is the contradictory
    // EFI file.
    tree.retain(|node| node.name != "ISOLINUX");
    let path = write_test_iso(
        &directory.join("contradiction.iso"),
        "CONTRADICTION",
        tree,
        Some(EFI_ONLY),
    );
    let metadata = inspect(&path).expect("structurally valid ISO");
    assert!(metadata.is_ubuntu());
    assert!(
        metadata
            .warnings
            .iter()
            .any(|warning| warning.contains("release architecture is amd64")),
        "{:?}",
        metadata.warnings
    );
    assert!(
        !metadata.bindable(),
        "a contradictory loader is not bindable"
    );
}

/// A valid ISO whose release record is not Ubuntu stays readable but is never
/// claimed as an Ubuntu medium.
#[test]
fn foreign_release_record_degrades_to_unidentified_iso() {
    let directory = unique_dir("iso-foreign-release");
    let path = write_test_iso(
        &directory.join("other-distro.iso"),
        "OTHER DISTRO",
        ubuntu_tree(
            "Debian GNU/Linux 12 \"Bookworm\" - Official amd64 NETINST (20230610)\n",
            "BOOTX64.EFI;1",
        ),
        Some(BIOS_AND_EFI),
    );
    let metadata = inspect(&path).expect("ISO structure is valid");
    assert!(!metadata.is_ubuntu());
    assert!(!metadata.bindable());
    assert_eq!(metadata.platform, "Linux（未识别发行版）");
    assert!(metadata.product_version.is_empty());
    assert!(
        metadata
            .warnings
            .iter()
            .any(|warning| warning.contains("not a valid Ubuntu release record")),
        "{:?}",
        metadata.warnings
    );
}

/// A release file without the casper live tree is not an install medium.
#[test]
fn release_without_live_media_is_not_bindable() {
    let directory = unique_dir("iso-no-live-media");
    let tree = vec![
        iso_dir(".DISK", vec![iso_file("INFO.;1", UBUNTU_AMD64_RELEASE)]),
        iso_dir("CASPER", vec![iso_file("VMLINUZ.;1", vec![1_u8; 64])]),
        iso_dir(
            "ISOLINUX",
            vec![iso_file("ISOLINUX.BIN;1", vec![0_u8; 512])],
        ),
    ];
    let path = write_test_iso(&directory.join("partial.iso"), "PARTIAL", tree, None);
    let metadata = inspect(&path).expect("structurally valid ISO");
    assert!(!metadata.is_ubuntu());
    assert!(!metadata.bindable());
    assert!(
        metadata
            .warnings
            .iter()
            .any(|warning| warning.contains("casper")),
        "{:?}",
        metadata.warnings
    );
}

/// Content without a volume descriptor is not an ISO, and the error says so
/// instead of being reported as corruption.
#[test]
fn file_without_iso_descriptor_is_rejected_as_not_iso() {
    let directory = unique_dir("iso-no-magic");
    let path = directory.join("zeros.iso");
    write_file(&path, &vec![0_u8; 40 * 1024]);
    assert!(matches!(
        inspect(&path),
        Err(ImageError::IsoNotIso9660 { .. })
    ));
}

/// A declared volume larger than the file is structural corruption; the reader
/// must not read past the end and pretend the image is complete.
#[test]
fn truncated_image_is_rejected() {
    let directory = unique_dir("iso-truncated");
    let source = write_test_iso(
        &directory.join("full.iso"),
        "TRUNCATE",
        ubuntu_tree(UBUNTU_AMD64_RELEASE, "BOOTX64.EFI;1"),
        Some(BIOS_AND_EFI),
    );
    let bytes = fs::read(&source).expect("read fixture");
    let truncated = directory.join("truncated.iso");
    write_file(&truncated, &bytes[..17 * 2048]);
    assert!(matches!(
        inspect(&truncated),
        Err(ImageError::IsoStructure { .. })
    ));
}

/// A both-endian field with different halves is corruption, not a value to pick.
#[test]
fn mismatched_both_endian_field_is_rejected() {
    let directory = unique_dir("iso-endian");
    let source = write_test_iso(
        &directory.join("full.iso"),
        "ENDIAN",
        ubuntu_tree(UBUNTU_AMD64_RELEASE, "BOOTX64.EFI;1"),
        Some(BIOS_AND_EFI),
    );
    let mut bytes = fs::read(&source).expect("read fixture");
    // Corrupt the big-endian half of the volume space size.
    bytes[16 * 2048 + 84] ^= 0xFF;
    let path = directory.join("broken.iso");
    write_file(&path, &bytes);
    assert!(matches!(
        inspect(&path),
        Err(ImageError::IsoStructure { .. })
    ));
}

/// A directory record that points back at an already visited directory extent is
/// a loop or an amplification attempt; the walk must stop with a structure error.
#[test]
fn duplicated_directory_extent_is_rejected() {
    let directory = unique_dir("iso-dir-loop");
    let source = write_test_iso(
        &directory.join("loop.iso"),
        "LOOP",
        ubuntu_tree(UBUNTU_AMD64_RELEASE, "BOOTX64.EFI;1"),
        Some(BIOS_AND_EFI),
    );
    let mut bytes = fs::read(&source).expect("read fixture");
    // The `.DISK` record is the third record in the root directory (after `.`
    // and `..`); retarget it at the root extent to create the loop.
    let record = ISO_DATA_START as usize * 2048 + 34 + 34;
    let root_lba = u32::try_from(ISO_DATA_START).expect("root lba");
    bytes[record + 2..record + 6].copy_from_slice(&root_lba.to_le_bytes());
    bytes[record + 6..record + 10].copy_from_slice(&root_lba.to_be_bytes());
    let path = directory.join("broken.iso");
    write_file(&path, &bytes);
    assert!(matches!(
        inspect(&path),
        Err(ImageError::IsoStructure { .. })
    ));
}

/// A release file that is not UTF-8 is not interpreted; the ISO stays visible as
/// an unidentified image instead of being claimed as Ubuntu.
#[test]
fn non_utf8_release_file_degrades_to_unidentified_iso() {
    let directory = unique_dir("iso-non-utf8");
    let source = write_test_iso(
        &directory.join("utf8.iso"),
        "UTF8",
        ubuntu_tree(UBUNTU_AMD64_RELEASE, "BOOTX64.EFI;1"),
        Some(BIOS_AND_EFI),
    );
    let mut bytes = fs::read(&source).expect("read fixture");
    bytes[26 * 2048] = 0xFF;
    bytes[26 * 2048 + 1] = 0xFE;
    let path = directory.join("broken.iso");
    write_file(&path, &bytes);
    let metadata = inspect(&path).expect("ISO structure is valid");
    assert!(!metadata.is_ubuntu());
    assert!(!metadata.bindable());
    assert!(
        metadata
            .warnings
            .iter()
            .any(|warning| warning.contains("not valid UTF-8")),
        "{:?}",
        metadata.warnings
    );
}

/// A tampered El Torito validation entry is a damaged boot structure; the ISO
/// must not be used for installation.
#[test]
fn tampered_boot_catalog_is_rejected() {
    let directory = unique_dir("iso-boot-catalog");
    let source = write_test_iso(
        &directory.join("full.iso"),
        "BOOT CATALOG",
        ubuntu_tree(UBUNTU_AMD64_RELEASE, "BOOTX64.EFI;1"),
        Some(BIOS_AND_EFI),
    );
    let mut bytes = fs::read(&source).expect("read fixture");
    bytes[19 * 2048 + 10] ^= 0xFF;
    let path = directory.join("broken.iso");
    write_file(&path, &bytes);
    assert!(matches!(
        inspect(&path),
        Err(ImageError::IsoStructure { .. })
    ));
}

/// Entry, metadata and depth limits are enforced with limit errors, not by
/// silently returning partial metadata.
#[test]
fn limits_are_enforced() {
    let directory = unique_dir("iso-limits");
    let path = write_test_iso(
        &directory.join("limits.iso"),
        "LIMITS",
        ubuntu_tree(UBUNTU_AMD64_RELEASE, "BOOTX64.EFI;1"),
        Some(BIOS_AND_EFI),
    );

    let entries = inspect_with(
        &path,
        IsoLimits {
            max_entries: 2,
            ..IsoLimits::default()
        },
    );
    assert!(matches!(entries, Err(ImageError::IsoLimit { .. })));

    let metadata = inspect_with(
        &path,
        IsoLimits {
            max_metadata_bytes: 4,
            ..IsoLimits::default()
        },
    );
    assert!(matches!(metadata, Err(ImageError::IsoLimit { .. })));

    let depth = inspect_with(
        &path,
        IsoLimits {
            max_directory_depth: 1,
            ..IsoLimits::default()
        },
    );
    assert!(matches!(depth, Err(ImageError::IsoLimit { .. })));
}

/// A pre-cancelled token stops inspection before any read.
/// Builds one Windows WIM XML document with explicit image fields. The XML is
/// encoded as UTF-16LE + BOM by [`wim_bytes`], matching real Windows media.
fn windows_xml(images: &[(&str, u32, u32, &str, &str, &str)]) -> String {
    let mut xml = String::from("<?xml version=\"1.0\" encoding=\"utf-8\"?><WIM>");
    for (index, (name, arch, build, installation_type, product_type, edition_id)) in
        images.iter().enumerate()
    {
        xml.push_str(&format!(
            "<IMAGE INDEX=\"{}\"><NAME>{name}</NAME><WINDOWS><ARCH>{arch}</ARCH><EDITIONID>{edition_id}</EDITIONID><INSTALLATIONTYPE>{installation_type}</INSTALLATIONTYPE><PRODUCTTYPE>{product_type}</PRODUCTTYPE><VERSION><MAJOR>10</MAJOR><MINOR>0</MINOR><BUILD>{build}</BUILD><UBR>1742</UBR></VERSION></WINDOWS></IMAGE>",
            index + 1
        ));
    }
    xml.push_str("</WIM>");
    xml
}

/// Builds a bounded WIM container whose XML resource is UTF-16LE and stored
/// directly at offset 208 (no compression, matching the supported path).
fn wim_bytes(xml: &str, declared_images: u32) -> Vec<u8> {
    let mut xml_bytes = vec![0xFF, 0xFE];
    for unit in xml.encode_utf16() {
        xml_bytes.extend_from_slice(&unit.to_le_bytes());
    }
    let mut bytes = vec![0_u8; 208 + xml_bytes.len()];
    bytes[0..8].copy_from_slice(b"MSWIM\0\0\0");
    bytes[8..12].copy_from_slice(&208_u32.to_le_bytes());
    bytes[12..16].copy_from_slice(&0x0001_0D00_u32.to_le_bytes());
    bytes[40..42].copy_from_slice(&1_u16.to_le_bytes());
    bytes[42..44].copy_from_slice(&1_u16.to_le_bytes());
    bytes[44..48].copy_from_slice(&declared_images.to_le_bytes());
    let xml_size = u64::try_from(xml_bytes.len()).expect("xml size");
    bytes[72..80].copy_from_slice(&xml_size.to_le_bytes());
    bytes[80..88].copy_from_slice(&208_u64.to_le_bytes());
    bytes[88..96].copy_from_slice(&xml_size.to_le_bytes());
    bytes[208..].copy_from_slice(&xml_bytes);
    bytes
}

/// Builds a Windows-install ISO tree with an install volume and UEFI files.
fn windows_tree(
    install_name: &'static str,
    install: Vec<u8>,
    efi_children: Vec<IsoNode>,
) -> Vec<IsoNode> {
    vec![
        iso_dir("SOURCES", vec![iso_file(install_name, install)]),
        iso_dir("EFI", efi_children),
    ]
}

/// Content-based Windows 11 x64 recognition: WIM XML version/architecture,
/// edition label, EFI boot evidence and digest-independent binding eligibility.
#[test]
fn windows_11_wim_iso_is_recognized_from_content() {
    let directory = unique_dir("iso-windows-wim");
    let xml = windows_xml(&[
        ("Windows 11 Home", 9, 26100, "Client", "WinNT", "Core"),
        (
            "Windows 11 Pro",
            9,
            26100,
            "Client",
            "WinNT",
            "Professional",
        ),
    ]);
    let tree = windows_tree(
        "INSTALL.WIM;1",
        wim_bytes(&xml, 2),
        vec![iso_dir(
            "BOOT",
            vec![iso_file("BOOTX64.EFI;1", vec![0_u8; 512])],
        )],
    );
    let path = write_test_iso(
        &directory.join("debian-renamed.iso"),
        "WINDOWS 11",
        tree,
        Some(EFI_ONLY),
    );
    let metadata = inspect(&path).expect("valid synthetic Windows ISO");
    assert_eq!(metadata.platform, "Windows");
    assert_eq!(metadata.product_version, "Windows 11");
    assert_eq!(metadata.product_build, "26100.1742");
    assert_eq!(metadata.architectures, vec![Architecture::X86_64]);
    assert!(metadata.boot.uefi);
    assert_eq!(
        metadata.efi_boot_file.as_deref(),
        Some("EFI/BOOT/BOOTX64.EFI")
    );
    assert!(metadata.is_windows());
    assert!(metadata.is_windows_11());
    assert!(!metadata.is_ubuntu());
    assert!(metadata.bindable(), "{:?}", metadata.warnings);
    assert!(metadata.warnings.is_empty(), "{:?}", metadata.warnings);
    let windows = metadata.windows.as_ref().expect("windows facts");
    assert_eq!(windows.kind, WindowsWimKind::Wim);
    assert_eq!(windows.entry, "SOURCES/INSTALL.WIM");
    assert_eq!(windows.image_count, 2);
    assert_eq!(windows.editions.len(), 2);
    assert_eq!(windows.edition(), "Windows 11 Home");
    assert_eq!(windows.version.build, 26100);
    assert_eq!(windows.version.ubr, Some(1742));
    assert_eq!(windows.architecture, Architecture::X86_64);
    assert_eq!(metadata.display_name, "Windows 11 · 2 个版本 (26100.1742)");
    assert_eq!(metadata.facts_revision, taovm_images::ISO_FACTS_REVISION);
}

/// ESD media uses the same WIM header/XML container; the tree entry records the
/// ESD variant without claiming a different crypto path or extracting anything.
#[test]
fn windows_11_esd_iso_is_recognized_and_uses_efisys_boot_file() {
    let directory = unique_dir("iso-windows-esd");
    let xml = windows_xml(&[(
        "Windows 11 Pro",
        9,
        22631,
        "Client",
        "WinNT",
        "Professional",
    )]);
    let tree = windows_tree(
        "INSTALL.ESD;1",
        wim_bytes(&xml, 1),
        vec![iso_dir(
            "MICROSOFT",
            vec![iso_dir(
                "BOOT",
                vec![iso_file("EFISYS.BIN;1", vec![0_u8; 512])],
            )],
        )],
    );
    let path = write_test_iso(
        &directory.join("win11.esd.iso"),
        "ESD",
        tree,
        Some(EFI_ONLY),
    );
    let metadata = inspect(&path).expect("valid synthetic ESD ISO");
    let windows = metadata.windows.as_ref().expect("windows facts");
    assert_eq!(windows.kind, WindowsWimKind::Esd);
    assert_eq!(windows.entry, "SOURCES/INSTALL.ESD");
    assert_eq!(metadata.product_version, "Windows 11");
    assert_eq!(metadata.product_build, "22631.1742");
    assert_eq!(
        metadata.efi_boot_file.as_deref(),
        Some("EFI/MICROSOFT/BOOT/EFISYS.BIN")
    );
    assert!(metadata.bindable(), "{:?}", metadata.warnings);
    assert_eq!(metadata.display_name, "Windows 11 Pro (22631.1742)");
}

/// A WIM whose install volume is not a Windows 11 x64 client image stays
/// readable but is never offered for binding.
#[test]
fn windows_non_11_or_wrong_architecture_is_not_bindable() {
    let directory = unique_dir("iso-windows-reject");
    for (label, arch, build, installation_type, product_type, expected_platform) in [
        ("arm64", 12, 26100, "Client", "WinNT", "Windows"),
        ("server", 9, 26100, "Server", "ServerNT", "Windows"),
        ("win10", 9, 19045, "Client", "WinNT", "Windows"),
    ] {
        let xml = windows_xml(&[(
            "Windows Test",
            arch,
            build,
            installation_type,
            product_type,
            "Test",
        )]);
        let tree = windows_tree(
            "INSTALL.WIM;1",
            wim_bytes(&xml, 1),
            vec![iso_dir(
                "BOOT",
                vec![iso_file("BOOTX64.EFI;1", vec![0_u8; 512])],
            )],
        );
        let path = write_test_iso(
            &directory.join(format!("{label}.iso")),
            "WIN",
            tree,
            Some(EFI_ONLY),
        );
        let metadata = inspect(&path).expect("structurally valid ISO");
        assert_eq!(metadata.platform, expected_platform);
        assert!(!metadata.bindable(), "{label} must not be bindable");
        assert!(!metadata.warnings.is_empty(), "{label} needs a warning");
    }
}

/// EFI bootability requires BOTH a validated El Torito EFI entry and a non-empty
/// EFI boot file. A file name alone or a catalog entry alone is not proof.
#[test]
fn windows_bios_only_or_missing_efi_file_is_not_bindable() {
    let directory = unique_dir("iso-windows-bios");
    let xml = windows_xml(&[(
        "Windows 11 Pro",
        9,
        26100,
        "Client",
        "WinNT",
        "Professional",
    )]);
    let tree = windows_tree(
        "INSTALL.WIM;1",
        wim_bytes(&xml, 1),
        vec![iso_dir(
            "BOOT",
            vec![iso_file("BOOTX64.EFI;1", vec![0_u8; 512])],
        )],
    );
    // A BIOS-only El Torito catalog cannot be turned into UEFI by adding a
    // BOOTX64.EFI file to the directory tree.
    let path = write_test_iso(&directory.join("bios.iso"), "WIN", tree, Some(&[0x00]));
    let no_efi = windows_tree(
        "INSTALL.WIM;1",
        wim_bytes(&xml, 1),
        vec![iso_dir(
            "BOOT",
            vec![iso_file("README.TXT;1", b"no efi".to_vec())],
        )],
    );
    let no_efi_path = write_test_iso(&directory.join("no-efi.iso"), "WIN", no_efi, Some(&[0x00]));
    let metadata = inspect(&path).expect("valid ISO with BIOS catalog + EFI file");
    assert!(!metadata.boot.uefi, "file alone must not prove UEFI boot");
    assert_eq!(
        metadata.efi_boot_file.as_deref(),
        Some("EFI/BOOT/BOOTX64.EFI"),
        "the file observation is still recorded for diagnostics"
    );
    assert!(
        !metadata.bindable(),
        "BIOS-only catalog must stay unbindable"
    );
    assert!(
        metadata
            .warnings
            .iter()
            .any(|warning| warning.contains("EFI")),
        "{:?}",
        metadata.warnings
    );
    let blocked = inspect(&no_efi_path).expect("valid ISO without EFI");
    assert!(!blocked.boot.uefi);
    assert!(!blocked.bindable());
    assert!(
        blocked
            .warnings
            .iter()
            .any(|warning| warning.contains("EFI"))
    );
}

/// A mixed ISO carrying both a complete Ubuntu live tree and a valid Windows 11
/// install volume must report the conflict and never become bindable as Windows.
#[test]
fn mixed_ubuntu_and_windows_iso_is_a_binding_conflict() {
    let directory = unique_dir("iso-mixed-ubuntu-windows");
    let xml = windows_xml(&[(
        "Windows 11 Pro",
        9,
        26100,
        "Client",
        "WinNT",
        "Professional",
    )]);
    let tree = vec![
        iso_dir(".DISK", vec![iso_file("INFO.;1", UBUNTU_AMD64_RELEASE)]),
        iso_dir(
            "CASPER",
            vec![
                iso_file("VMLINUZ.;1", vec![1_u8; 64]),
                iso_file("INITRD.;1", vec![2_u8; 64]),
                iso_file("FILESYSTEM.SQUASHFS;1", squashfs_bytes(1_100_000)),
            ],
        ),
        iso_dir(
            "SOURCES",
            vec![iso_file("INSTALL.WIM;1", wim_bytes(&xml, 1))],
        ),
        iso_dir(
            "EFI",
            vec![iso_dir(
                "BOOT",
                vec![iso_file("BOOTX64.EFI;1", vec![0_u8; 512])],
            )],
        ),
    ];
    let path = write_test_iso(&directory.join("mixed.iso"), "MIXED", tree, Some(EFI_ONLY));
    let metadata = inspect(&path).expect("structurally valid mixed ISO");
    assert!(metadata.windows.is_some(), "Windows evidence was parsed");
    assert!(
        metadata.is_ubuntu(),
        "Ubuntu evidence must also be collected"
    );
    assert_eq!(metadata.platform, "ISO 9660（证据冲突）");
    assert!(!metadata.bindable(), "mixed evidence must not be bindable");
    assert!(
        metadata
            .warnings
            .iter()
            .any(|warning| warning.contains("both Ubuntu") && warning.contains("Windows")),
        "{:?}",
        metadata.warnings
    );
}

/// Malformed XML structures must fail closed: trailing roots, nested/misplaced
/// structures, duplicate used fields, comments and DOCTYPE never yield parsed
/// windows facts or a bindable row. Unrelated well-formed metadata is covered by
/// the standard-structure compatibility test below instead.
#[test]
fn windows_xml_structure_is_fail_closed() {
    let directory = unique_dir("iso-windows-xml-structure");
    let base = windows_xml(&[(
        "Windows 11 Pro",
        9,
        26100,
        "Client",
        "WinNT",
        "Professional",
    )]);
    let image_block = format!(
        "<IMAGE INDEX=\"2\"><NAME>Extra</NAME>{}</IMAGE>",
        base.split_once("<IMAGE INDEX=\"1\">")
            .expect("image start")
            .1
            .split_once("</IMAGE>")
            .expect("image end")
            .0
    );
    let nested_image = base.replace("</NAME>", &format!("</NAME>{image_block}"));
    let malformed = [
        (
            "trailing-root",
            format!("{base}<IMAGE INDEX=\"2\"></IMAGE>"),
        ),
        (
            "leading-image",
            format!("<IMAGE INDEX=\"1\"></IMAGE>{base}"),
        ),
        (
            "nested-windows",
            base.replace("<WINDOWS>", "<WINDOWS><WINDOWS>")
                .replace("</WINDOWS>", "</WINDOWS></WINDOWS>"),
        ),
        (
            "duplicate-name",
            base.replace(
                "<NAME>Windows 11 Pro</NAME>",
                "<NAME>Windows 11 Pro</NAME><NAME>Other</NAME>",
            ),
        ),
        (
            "duplicate-arch",
            base.replace("<ARCH>9</ARCH>", "<ARCH>9</ARCH><ARCH>9</ARCH>"),
        ),
        (
            "duplicate-version",
            base.replace(
                "<WINDOWS>",
                "<WINDOWS><VERSION><MAJOR>10</MAJOR><MINOR>0</MINOR><BUILD>1</BUILD></VERSION>",
            ),
        ),
        (
            "nested-name",
            base.replace(
                "<NAME>Windows 11 Pro</NAME>",
                "<NAME><X>Windows 11 Pro</X></NAME>",
            ),
        ),
        ("nested-image", nested_image),
        ("mismatched-close", base.replace("</WINDOWS>", "</WINDOW>")),
        (
            "comment",
            base.replace("<WINDOWS>", "<!--hidden--><WINDOWS>"),
        ),
        ("doctype", format!("<!DOCTYPE WIM>{base}")),
    ];
    for (label, xml) in malformed {
        let tree = windows_tree(
            "INSTALL.WIM;1",
            wim_bytes(&xml, 1),
            vec![iso_dir(
                "BOOT",
                vec![iso_file("BOOTX64.EFI;1", vec![0_u8; 512])],
            )],
        );
        let path = write_test_iso(
            &directory.join(format!("xml-{label}.iso")),
            "WIN",
            tree,
            Some(EFI_ONLY),
        );
        let metadata = inspect(&path).expect("structural ISO remains readable");
        assert!(metadata.windows.is_none(), "{label} must not parse");
        assert_eq!(metadata.platform, "Windows（未识别版本）", "{label}");
        assert!(!metadata.bindable(), "{label} must not bind");
        assert!(
            metadata
                .warnings
                .iter()
                .any(|warning| warning.contains("Windows install")),
            "{label}: {:?}",
            metadata.warnings
        );
    }
}

/// WIM version uses major in bits 16..31, minor in bits 8..15 and patch in
/// bits 0..7; obsolete 1.12 must be rejected instead of masked as >= 1.13.
#[test]
fn windows_wim_version_1_12_is_rejected() {
    let directory = unique_dir("iso-windows-wim-version");
    let xml = windows_xml(&[(
        "Windows 11 Pro",
        9,
        26100,
        "Client",
        "WinNT",
        "Professional",
    )]);
    let mut old = wim_bytes(&xml, 1);
    old[12..16].copy_from_slice(&0x0001_0C00_u32.to_le_bytes());
    let tree = windows_tree(
        "INSTALL.WIM;1",
        old,
        vec![iso_dir(
            "BOOT",
            vec![iso_file("BOOTX64.EFI;1", vec![0_u8; 512])],
        )],
    );
    let path = write_test_iso(&directory.join("old.iso"), "WIN", tree, Some(EFI_ONLY));
    let metadata = inspect(&path).expect("structural ISO remains readable");
    assert!(metadata.windows.is_none(), "WIM 1.12 must not be accepted");
    assert!(!metadata.bindable());
    assert!(
        metadata
            .warnings
            .iter()
            .any(|warning| warning.contains("Windows install"))
    );
}

/// Representative standard WIM metadata: CREATIONTIME/LASTMODIFICATIONTIME have
/// nested HIGHPART/LOWPART, LANGUAGES carries LANGUAGE plus DEFAULT, plus extra
/// display/root/version metadata and a future nested node. The reader must use
/// only its required fields and safely skip unrelated well-formed nodes.
#[test]
fn windows_xml_accepts_standard_wim_metadata_and_skips_unrelated_nodes() {
    let directory = unique_dir("iso-windows-xml-standard");
    let base = windows_xml(&[(
        "Windows 11 Pro",
        9,
        26100,
        "Client",
        "WinNT",
        "Professional",
    )]);
    let xml = base
        .replace(
            "<WIM>",
            "<WIM><TOTALBYTES>123456789</TOTALBYTES><UNRELATEDROOT><X>meta</X></UNRELATEDROOT>",
        )
        .replace(
            "<IMAGE INDEX=\"1\">",
            "<IMAGE INDEX=\"1\"><DESCRIPTION>Windows 11 Pro</DESCRIPTION><DIRCOUNT>123</DIRCOUNT><FILECOUNT>456</FILECOUNT><TOTALBYTES>789</TOTALBYTES><HARDLINKBYTES>10</HARDLINKBYTES><CREATIONTIME><HIGHPART>0x01D9</HIGHPART><LOWPART>0x12345678</LOWPART></CREATIONTIME><LASTMODIFICATIONTIME><HIGHPART>0x01D9</HIGHPART><LOWPART>0x9ABCDEF0</LOWPART></LASTMODIFICATIONTIME><DISPLAYNAME>Windows 11 Pro</DISPLAYNAME><DISPLAYDESCRIPTION>desc</DISPLAYDESCRIPTION><FLAGS>0</FLAGS><EXTRA><NESTED>x</NESTED></EXTRA>",
        )
        .replace(
            "<EDITIONID>Professional</EDITIONID>",
            "<EDITIONID>Professional</EDITIONID><PRODUCTNAME>Microsoft Windows Operating System</PRODUCTNAME><PRODUCTSUITE>Terminal Server</PRODUCTSUITE><COMPANY>Microsoft Corporation</COMPANY><LANGUAGES><LANGUAGE>en-US</LANGUAGE><LANGUAGE>zh-CN</LANGUAGE><DEFAULT>en-US</DEFAULT></LANGUAGES><EXTRAWINDOWS>x</EXTRAWINDOWS>",
        )
        .replace(
            "<UBR>1742</UBR>",
            "<UBR>1742</UBR><SPBUILD>1</SPBUILD><SPLEVEL>0</SPLEVEL><REVISION>0</REVISION><EXTRAVERSION>future</EXTRAVERSION>",
        )
        .replace("</WIM>", "<EXTRA>root metadata</EXTRA></WIM>");
    let tree = windows_tree(
        "INSTALL.WIM;1",
        wim_bytes(&xml, 1),
        vec![iso_dir(
            "BOOT",
            vec![iso_file("BOOTX64.EFI;1", vec![0_u8; 512])],
        )],
    );
    let path = write_test_iso(&directory.join("standard.iso"), "WIN", tree, Some(EFI_ONLY));
    let metadata = inspect(&path).expect("standard WIM XML should be accepted");
    let windows = metadata.windows.as_ref().expect("windows facts");
    assert_eq!(metadata.platform, "Windows");
    assert_eq!(metadata.product_version, "Windows 11");
    assert_eq!(metadata.product_build, "26100.1742");
    assert_eq!(windows.edition(), "Windows 11 Pro");
    assert_eq!(windows.architecture, Architecture::X86_64);
    assert!(metadata.bindable(), "{:?}", metadata.warnings);
    assert!(metadata.warnings.is_empty(), "{:?}", metadata.warnings);
}

/// Real WIM XML commonly carries TOTALBYTES and LANGUAGES lists; bounded known
/// metadata must still parse while the stricter structural checks stay active.
#[test]
fn windows_xml_accepts_known_optional_metadata() {
    let directory = unique_dir("iso-windows-xml-optional");
    let xml = windows_xml(&[(
        "Windows 11 Pro",
        9,
        26100,
        "Client",
        "WinNT",
        "Professional",
    )])
    .replace("<WIM>", "<WIM><TOTALBYTES>123456</TOTALBYTES>")
    .replace(
        "<EDITIONID>Professional</EDITIONID>",
        "<EDITIONID>Professional</EDITIONID><LANGUAGES><LANGUAGE>en-US</LANGUAGE></LANGUAGES>",
    );
    let tree = windows_tree(
        "INSTALL.WIM;1",
        wim_bytes(&xml, 1),
        vec![iso_dir(
            "BOOT",
            vec![iso_file("BOOTX64.EFI;1", vec![0_u8; 512])],
        )],
    );
    let path = write_test_iso(&directory.join("optional.iso"), "WIN", tree, Some(EFI_ONLY));
    let metadata = inspect(&path).expect("valid optional metadata ISO");
    assert!(metadata.windows.is_some(), "{:?}", metadata.warnings);
    assert!(metadata.bindable(), "{:?}", metadata.warnings);
}

/// Broken WIM header/XML degrades to an explicit non-bindable Windows label
/// rather than rejecting an otherwise structurally valid ISO or guessing facts.
#[test]
fn broken_windows_metadata_degrades_without_fabricating_versions() {
    let directory = unique_dir("iso-windows-broken");
    let xml = windows_xml(&[(
        "Windows 11 Pro",
        9,
        26100,
        "Client",
        "WinNT",
        "Professional",
    )]);
    let mut bad_xml = wim_bytes(&xml, 1);
    // Point the XML resource beyond the install volume.
    bad_xml[80..88].copy_from_slice(&u64::MAX.to_le_bytes());
    let tree = windows_tree(
        "INSTALL.WIM;1",
        bad_xml,
        vec![iso_dir(
            "BOOT",
            vec![iso_file("BOOTX64.EFI;1", vec![0_u8; 512])],
        )],
    );
    let path = write_test_iso(&directory.join("broken.iso"), "WIN", tree, Some(EFI_ONLY));
    let metadata = inspect(&path).expect("valid ISO with broken WIM metadata");
    assert_eq!(metadata.platform, "Windows（未识别版本）");
    assert!(metadata.windows.is_none());
    assert!(!metadata.bindable());
    assert!(metadata.product_version.is_empty());
    assert!(metadata.product_build.is_empty());
    assert!(
        metadata
            .warnings
            .iter()
            .any(|warning| warning.contains("Windows install"))
    );
}

/// Real Windows install volumes exceed the 32-bit ISO record limit; the reader
/// must follow multi-extent records across segment boundaries and still read the
/// WIM XML without treating the segments as duplicate directory entries.
#[test]
fn windows_multi_extent_install_wim_is_read_safely() {
    let directory = unique_dir("iso-windows-multi-extent");
    let xml = windows_xml(&[(
        "Windows 11 Pro",
        9,
        26100,
        "Client",
        "WinNT",
        "Professional",
    )]);
    let wim = wim_bytes(&xml, 1);
    let split = 300_usize.min(wim.len());
    let segments = vec![wim[..split].to_vec(), wim[split..].to_vec()];
    let tree = vec![
        iso_dir(
            "SOURCES",
            vec![iso_multi_extent_file("INSTALL.WIM;1", segments)],
        ),
        iso_dir(
            "EFI",
            vec![iso_dir(
                "BOOT",
                vec![iso_file("BOOTX64.EFI;1", vec![0_u8; 512])],
            )],
        ),
    ];
    let path = write_test_iso(&directory.join("multi.iso"), "WIN", tree, Some(EFI_ONLY));
    let metadata = inspect(&path).expect("multi-extent install.wim");
    let windows = metadata.windows.as_ref().expect("windows facts");
    assert_eq!(windows.version.build, 26100);
    assert_eq!(metadata.product_version, "Windows 11");
    assert!(metadata.bindable(), "{:?}", metadata.warnings);
}

/// The XML metadata read has an explicit byte cap; exceeding it rejects the
/// import instead of allocating an unbounded buffer.
#[test]
fn windows_wim_xml_limit_is_enforced() {
    let directory = unique_dir("iso-windows-limit");
    let xml = windows_xml(&[(
        "Windows 11 Pro",
        9,
        26100,
        "Client",
        "WinNT",
        "Professional",
    )]);
    let tree = windows_tree(
        "INSTALL.WIM;1",
        wim_bytes(&xml, 1),
        vec![iso_dir(
            "BOOT",
            vec![iso_file("BOOTX64.EFI;1", vec![0_u8; 512])],
        )],
    );
    let path = write_test_iso(&directory.join("limit.iso"), "WIN", tree, Some(EFI_ONLY));
    let limits = IsoLimits {
        max_wim_xml_bytes: 32,
        ..IsoLimits::default()
    };
    let error = inspect_with(&path, limits).expect_err("XML cap must reject");
    assert!(matches!(error, ImageError::IsoLimit { .. }), "{error}");
}

#[test]
fn cancellation_is_observed_before_reading() {
    let cancel = CancelToken::new();
    cancel.cancel();
    let options = InspectOptions {
        cancel,
        ..InspectOptions::default()
    };
    let error = IsoInspector
        .inspect_iso(Path::new("not-read.iso"), &options, &mut ())
        .expect_err("cancelled");
    assert!(matches!(error, ImageError::Cancelled));
}

// ---------------------------------------------------------------------------
// Catalog integration
// ---------------------------------------------------------------------------

/// Builds a second copy of the same ISO at another path.
fn copy_iso(source: &Path, directory: &Path, name: &str) -> std::path::PathBuf {
    let target = directory.join(name);
    fs::copy(source, &target).expect("copy fixture");
    target
}

/// Import once, reopen the catalog and confirm the ISO facts survived; a second
/// path with the same bytes must share one content row and add a reference.
#[test]
fn iso_import_is_content_addressed_and_survives_reopen() {
    let directory = unique_dir("iso-catalog-reopen");
    let root = directory.join("data");
    let first_path = write_test_iso(
        &directory.join("first.iso"),
        "UBUNTU TEST",
        ubuntu_tree(UBUNTU_AMD64_RELEASE, "BOOTX64.EFI;1"),
        Some(BIOS_AND_EFI),
    );
    let second_path = copy_iso(&first_path, &directory, "second.iso");

    let mut catalog = ImageCatalog::open(&root).expect("open catalog");
    let options = ImportOptions::default();
    let first = catalog
        .import_image(&IsoInspector, &first_path, &options, &mut ())
        .expect("import first ISO");
    assert!(first.hash_computed());
    let first_reference = first.reference();
    assert_eq!(first_reference.format, ImageFormat::Iso);
    assert!(first_reference.metadata.ipsw().is_none());
    let iso = first_reference.metadata.iso().expect("ISO facts");
    assert_eq!(iso.product_version, "24.04.3 LTS");
    assert_eq!(first_reference.trust, TrustState::Unverified);

    let second = catalog
        .import_image(&IsoInspector, &second_path, &options, &mut ())
        .expect("import second copy");
    match &second {
        taovm_images::ImportOutcome::Imported {
            deduplicated,
            reference,
            ..
        } => {
            assert!(*deduplicated, "same bytes must reuse the content row");
            assert_eq!(reference.content_id, first_reference.content_id);
            assert_ne!(reference.ref_id, first_reference.ref_id);
        }
        other => panic!("unexpected outcome: {other:?}"),
    }
    drop(catalog);

    let reopened = ImageCatalog::open(&root).expect("reopen catalog");
    let (references, issues) = reopened.list_references_tolerant().expect("list");
    assert!(issues.is_empty());
    assert_eq!(references.len(), 2);
    assert_eq!(reopened.list_contents().expect("contents").len(), 1);
    for reference in &references {
        let iso = reference.metadata.iso().expect("ISO facts after reopen");
        assert_eq!(reference.format, ImageFormat::Iso);
        assert_eq!(iso.architectures, vec![Architecture::X86_64]);
        assert_eq!(iso.product_build, "20250805");
    }
}

/// A caller-supplied digest is recorded as a comparison, never as an official
/// source, and a mismatch is rejected without writing a row.
#[test]
fn iso_expected_digest_is_checked_and_not_called_official() {
    let directory = unique_dir("iso-catalog-digest");
    let root = directory.join("data");
    let path = write_test_iso(
        &directory.join("digest.iso"),
        "DIGEST",
        ubuntu_tree(UBUNTU_AMD64_RELEASE, "BOOTX64.EFI;1"),
        Some(BIOS_AND_EFI),
    );
    let bytes = fs::read(&path).expect("read fixture");
    let expected = Sha256Digest::from_hex(&sha256(&bytes)).expect("digest");

    let mut catalog = ImageCatalog::open(&root).expect("open catalog");
    let options = ImportOptions {
        expected_sha256: Some(expected),
        ..ImportOptions::default()
    };
    let imported = catalog
        .import_image(&IsoInspector, &path, &options, &mut ())
        .expect("import with expected digest");
    assert_eq!(imported.reference().trust, TrustState::TrustedDigest);
    assert!(imported.reference().verified_at.is_some());

    let wrong = Sha256Digest::from_hex(&"a".repeat(64)).expect("digest");
    let wrong_options = ImportOptions {
        expected_sha256: Some(wrong),
        ..ImportOptions::default()
    };
    let error = catalog
        .import_image_with_references(
            &IsoInspector,
            &copy_iso(&path, &directory, "wrong.iso"),
            &wrong_options,
            &mut (),
            &[],
        )
        .expect_err("mismatch must be rejected");
    assert!(matches!(error, ImageError::DigestMismatch { .. }));
}

/// An ISO must never inherit a reviewed Apple record, even if a synthetic table
/// happens to carry the same digest, size and version strings: the catalog only
/// consults the Apple table for IPSW facts.
#[test]
fn iso_import_is_isolated_from_apple_reference_records() {
    let directory = unique_dir("iso-apple-isolation");
    let root = directory.join("data");
    let path = write_test_iso(
        &directory.join("isolation.iso"),
        "ISOLATION",
        ubuntu_tree(UBUNTU_AMD64_RELEASE, "BOOTX64.EFI;1"),
        Some(BIOS_AND_EFI),
    );
    let bytes = fs::read(&path).expect("read fixture");
    let digest_text: &'static str = Box::leak(sha256(&bytes).to_string().into_boxed_str());
    let reference = AppleReference {
        source_url: "https://example.test/ubuntu.iso",
        product_version: "24.04.3 LTS",
        product_build: "20250805",
        architectures: &[Architecture::X86_64],
        size_bytes: u64::try_from(bytes.len()).expect("size"),
        sha256: digest_text,
    };
    let mut catalog = ImageCatalog::open(&root).expect("open catalog");
    let outcome = catalog
        .import_image_with_references(
            &IsoInspector,
            &path,
            &ImportOptions::default(),
            &mut (),
            &[reference],
        )
        .expect("import ISO");
    assert_eq!(
        outcome.reference().trust,
        TrustState::Unverified,
        "an ISO must not be promoted by an Apple table"
    );
}
