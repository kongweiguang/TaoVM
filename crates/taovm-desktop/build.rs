// @author kongweiguang

//! Link the bundled icon as a PE resource without an SDK tool or build dependency.

use std::{env, io, path::PathBuf};

const ICON: &str = "../../assets/brand/taovm.ico";
const SIZES: [u8; 7] = [16, 24, 32, 48, 64, 128, 0]; // ICO encodes 256 as zero.
const GROUP_ID: u32 = 1; // GPUI's native Windows window class loads this ID.

/// Inspect the Cargo target instead of the host so cross-compilation also embeds the icon.
fn main() -> io::Result<()> {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed={ICON}");
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return Ok(());
    }
    let ico = std::fs::read(ICON)?;
    let (images, group) = icon_resources(&ico)?;
    let mut resources = images;
    resources.push(&group);
    let (name, resource) = if env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
        // GPUI already passes a raw manifest .res (named gpui.lib). LINK can
        // fold several raw .res inputs together, but mixing one with a COFF
        // resource object yields LNK1241. Let LINK do the one COFF conversion.
        ("taovm-icon.res", resource_file(&resources))
    } else {
        // Machine and ADDR32NB relocation for the resource data entry RVA.
        let (machine, relocation) = match env::var("CARGO_CFG_TARGET_ARCH").as_deref() {
            Ok("x86_64") => (0x8664, 0x0003),
            Ok("aarch64") => (0xaa64, 0x0002),
            Ok("x86") => (0x014c, 0x0007),
            _ => {
                return Err(io::Error::other(
                    "TaoVM icon: unsupported Windows architecture",
                ));
            }
        };
        let (directory, data, fixups) = resource_sections(&resources);
        (
            "taovm-icon.obj",
            coff(machine, relocation, &directory, &data, &fixups),
        )
    };
    let path = PathBuf::from(env::var_os("OUT_DIR").expect("Cargo sets OUT_DIR")).join(name);
    std::fs::write(&path, resource)?;
    println!("cargo:rustc-link-arg-bin=taovm-desktop={}", path.display());
    Ok(())
}

/// Split the trusted ICO into RT_ICON image bytes and the matching RT_GROUP_ICON directory.
fn icon_resources(ico: &[u8]) -> io::Result<(Vec<&[u8]>, Vec<u8>)> {
    let invalid =
        || io::Error::other("TaoVM icon: invalid generated ICO, run assets/brand/generate.py");
    let count = SIZES.len();
    if ico.get(..6) != Some(&[0, 0, 1, 0, count as u8, 0]) {
        return Err(invalid());
    }
    let mut group = ico[..6].to_vec();
    let mut images = Vec::with_capacity(count + 1);
    let mut expected_offset = 6 + 16 * count;
    for (i, size) in SIZES.into_iter().enumerate() {
        let start = 6 + 16 * i;
        let entry = ico.get(start..start + 16).ok_or_else(invalid)?;
        if entry[..8] != [size, size, 0, 0, 1, 0, 32, 0] {
            return Err(invalid());
        }
        let len = u32::from_le_bytes(entry[8..12].try_into().unwrap()) as usize;
        let offset = u32::from_le_bytes(entry[12..16].try_into().unwrap()) as usize;
        if offset != expected_offset || len == 0 {
            return Err(invalid());
        }
        expected_offset = offset.checked_add(len).ok_or_else(invalid)?;
        images.push(ico.get(offset..expected_offset).ok_or_else(invalid)?);
        group.extend_from_slice(&entry[..12]);
        word(&mut group, (i + 1) as u16);
    }
    if expected_offset != ico.len() {
        return Err(invalid());
    }
    Ok((images, group))
}

/// Emit a Win32 .res stream so the MSVC linker can merge the icon with GPUI's
/// existing manifest. Every record starts on a DWORD boundary.
fn resource_file(images: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    resource_record(&mut out, 0, 0, &[]); // Mandatory null header.
    if let Some((group, icons)) = images.split_last() {
        for (index, icon) in icons.iter().enumerate() {
            resource_record(&mut out, 3, (index + 1) as u16, icon);
        }
        resource_record(&mut out, 14, GROUP_ID as u16, group);
    }
    out
}

/// Write one numeric type/name resource in the neutral language.
fn resource_record(out: &mut Vec<u8>, kind: u16, id: u16, data: &[u8]) {
    dword(out, data.len() as u32);
    dword(out, 32);
    word(out, 0xffff);
    word(out, kind);
    word(out, 0xffff);
    word(out, id);
    out.extend_from_slice(&[0; 16]); // Version, flags, language, characteristics.
    out.extend_from_slice(data);
    out.resize(out.len().next_multiple_of(4), 0);
}

/// Build the standard type → name → language tree using sorted integer IDs.
/// Resource data entries use section-relative addends until the linker assigns their RVAs.
fn resource_sections(images: &[&[u8]]) -> (Vec<u8>, Vec<u8>, Vec<u32>) {
    const SUBDIRECTORY: u32 = 0x8000_0000;
    const ROOT_SIZE: u32 = 32;
    const ONE_ENTRY_SIZE: u32 = 24;
    const DATA_ENTRY_SIZE: u32 = 16;
    let total = images.len() as u32;
    let icons = total - 1;
    let icon_table = ROOT_SIZE;
    let group_table = icon_table + 16 + 8 * icons;
    let lang_base = group_table + ONE_ENTRY_SIZE;
    let entry_base = lang_base + ONE_ENTRY_SIZE * total;

    let mut tree = Vec::new();
    directory_header(&mut tree, 2);
    resource_entry(&mut tree, 3, SUBDIRECTORY | icon_table); // RT_ICON
    resource_entry(&mut tree, 14, SUBDIRECTORY | group_table); // RT_GROUP_ICON
    directory_header(&mut tree, icons as u16);
    for i in 0..icons {
        resource_entry(
            &mut tree,
            i + 1,
            SUBDIRECTORY | (lang_base + ONE_ENTRY_SIZE * i),
        );
    }
    directory_header(&mut tree, 1);
    resource_entry(
        &mut tree,
        GROUP_ID,
        SUBDIRECTORY | (lang_base + ONE_ENTRY_SIZE * icons),
    );
    for i in 0..total {
        directory_header(&mut tree, 1);
        resource_entry(&mut tree, 0, entry_base + DATA_ENTRY_SIZE * i); // LANG_NEUTRAL
    }

    let mut data = Vec::new();
    let mut fixups = Vec::with_capacity(images.len());
    for image in images {
        fixups.push(tree.len() as u32);
        dword(&mut tree, data.len() as u32);
        dword(&mut tree, image.len() as u32);
        tree.extend_from_slice(&[0; 8]); // Code page, reserved.
        data.extend_from_slice(image);
        data.resize(data.len().next_multiple_of(4), 0);
    }
    (tree, data, fixups)
}

/// Emit the same two-section convention used by cvtres. Both contributions
/// merge into .rsrc, and each RVA relocation refers to the .rsrc$02 symbol.
fn coff(machine: u16, relocation: u16, tree: &[u8], data: &[u8], fixups: &[u32]) -> Vec<u8> {
    const RAW_START: u32 = 20 + 2 * 40;
    let data_start = RAW_START + tree.len() as u32;
    let reloc_start = data_start + data.len() as u32;
    let symbol_start = reloc_start + 10 * fixups.len() as u32;
    let mut out = Vec::new();
    word(&mut out, machine);
    word(&mut out, 2);
    dword(&mut out, 0); // Deterministic timestamp.
    dword(&mut out, symbol_start);
    dword(&mut out, 2); // One symbol plus its section-definition auxiliary record.
    dword(&mut out, 0); // No optional header or file characteristics.
    section_header(
        &mut out,
        b".rsrc$01",
        (tree.len() as u32, RAW_START),
        (fixups.len() as u16, reloc_start),
    );
    section_header(
        &mut out,
        b".rsrc$02",
        (data.len() as u32, data_start),
        (0, 0),
    );
    out.extend_from_slice(tree);
    out.extend_from_slice(data);
    for offset in fixups {
        dword(&mut out, *offset);
        dword(&mut out, 0); // Symbol table index of .rsrc$02.
        word(&mut out, relocation);
    }
    out.extend_from_slice(b".rsrc$02");
    dword(&mut out, 0);
    word(&mut out, 2);
    word(&mut out, 0);
    out.extend_from_slice(&[3, 1]); // IMAGE_SYM_CLASS_STATIC, one auxiliary record.
    dword(&mut out, data.len() as u32);
    out.extend_from_slice(&[0; 14]);
    dword(&mut out, 4); // Empty COFF string table, length includes itself.
    out
}

/// Write a read-only, 4-byte-aligned COFF resource section header.
fn section_header(out: &mut Vec<u8>, name: &[u8; 8], raw: (u32, u32), reloc: (u16, u32)) {
    out.extend_from_slice(name);
    out.extend_from_slice(&[0; 8]); // Virtual size and address belong to the linked image.
    dword(out, raw.0);
    dword(out, raw.1);
    dword(out, reloc.1);
    dword(out, 0);
    word(out, reloc.0);
    word(out, 0);
    dword(out, 0x4030_0040);
}

/// A directory has no named entries or timestamps.
fn directory_header(out: &mut Vec<u8>, entries: u16) {
    out.extend_from_slice(&[0; 14]);
    word(out, entries);
}

/// An integer-keyed resource entry stores a root-relative offset.
fn resource_entry(out: &mut Vec<u8>, id: u32, offset: u32) {
    dword(out, id);
    dword(out, offset);
}

/// PE and COFF use little-endian words on all supported machines.
fn word(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_le_bytes());
}

/// Keep field layout independent of Rust padding and host endianness.
fn dword(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}
