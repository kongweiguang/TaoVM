// @author kongweiguang
//! One-shot macOS Tools media. This is a fixed two-file image, not a directory share.
//!
//! The existing Linux media writer is private and tied to its Linux manifest;
//! the ISO 9660/Rock Ridge layout below follows that writer's bounded flat-root
//! design, but does not reuse or modify its Linux package schema.

use crate::error::{Result, blocked};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use taovm_restore::ErrorCode;
use uuid::Uuid;

const SECTOR: usize = 2048;
const MAX_ARCHIVE: u64 = 128 * 1024 * 1024;
const MAX_INSTALLER: u64 = 1024 * 1024;
const DATE: [u8; 7] = [126, 1, 1, 0, 0, 0, 0];
const VOLUME_DATE: &[u8; 17] = b"2026010100000000\0";

/// Paths and publisher digests are explicitly supplied for one run only.
/// They are never persisted as a selection or passed to QEMU.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MacosToolsInput {
    pub archive: PathBuf,
    pub archive_sha256: String,
    pub installer: PathBuf,
    pub installer_sha256: String,
    pub machine_id: Uuid,
    pub host_fingerprint: String,
    pub tools_port: u16,
}

/// Owns exactly one newly created image. The open handle prevents replacement
/// on Windows while QEMU is using it. An unconfirmed process exit keeps the
/// image on disk, because deleting a potentially live backing file is unsafe.
pub(crate) struct TemporaryToolsMedia {
    path: PathBuf,
    handle: Option<File>,
    identity: Option<File>,
    safe_to_remove: bool,
}

impl TemporaryToolsMedia {
    /// The parent is the existing per-machine temporary directory; no caller
    /// can choose an output path or overwrite an existing file.
    pub(crate) fn create(
        parent: &Path,
        input: &MacosToolsInput,
        cancel: &crate::InstallCancelToken,
    ) -> Result<Self> {
        taovm_restore::fsx::ensure_existing_dir(parent, "Tools media directory")?;
        let archive = read_verified(&input.archive, &input.archive_sha256, MAX_ARCHIVE, cancel)?;
        let installer = read_verified(
            &input.installer,
            &input.installer_sha256,
            MAX_INSTALLER,
            cancel,
        )?;
        verify_bootstrap_binding(&installer, input)?;
        check_cancel(cancel)?;
        let image = build_iso(&archive, &installer);
        check_cancel(cancel)?;
        let path = parent.join(format!("taovm-tools-{}.iso", Uuid::new_v4()));
        let mut file = create_pinned_image(&path)
            .map_err(|e| media_error(format!("cannot create temporary Tools image: {e}")))?;
        // Keep an independent identity handle before releasing the writer. The
        // writer excludes rename/delete, so the opened object cannot be swapped
        // before this identity comparison.
        let identity = File::open(&path)
            .map_err(|e| media_error(format!("cannot open created Tools image: {e}")))?;
        if !taovm_restore::fsx::same_file_handles(&file, &identity)? {
            return Err(media_error("created Tools image identity changed"));
        }
        let write_result = (|| -> Result<()> {
            for chunk in image.chunks(1024 * 1024) {
                check_cancel(cancel)?;
                file.write_all(chunk).map_err(|error| {
                    media_error(format!("cannot write temporary Tools image: {error}"))
                })?;
            }
            check_cancel(cancel)?;
            file.sync_all()
                .map_err(|error| media_error(format!("cannot sync temporary Tools image: {error}")))
        })();
        if let Err(error) = write_result {
            drop(file);
            let _ = taovm_transfer::machine_tree::remove_matching_open_file(&path, &identity);
            return Err(error);
        }
        drop(file);
        let opened = open_image_locked(&path);
        let mut handle = match opened {
            Ok(handle) => handle,
            Err(error) => {
                let _ = taovm_transfer::machine_tree::remove_matching_open_file(&path, &identity);
                return Err(media_error(format!(
                    "cannot lock temporary Tools image: {error}"
                )));
            }
        };
        if !taovm_restore::fsx::same_file_handles(&handle, &identity)? {
            drop(handle);
            let _ = taovm_transfer::machine_tree::remove_matching_open_file(&path, &identity);
            return Err(media_error("Tools image was replaced before locking"));
        }
        let verify_result = (|| -> Result<()> {
            let mut buffer = vec![0; 1024 * 1024];
            let mut offset = 0;
            loop {
                check_cancel(cancel)?;
                let read = handle
                    .read(&mut buffer)
                    .map_err(|e| media_error(format!("cannot read temporary Tools image: {e}")))?;
                if read == 0 {
                    break;
                }
                let end = offset + read;
                if end > image.len() || buffer[..read] != image[offset..end] {
                    return Err(media_error(
                        "temporary Tools image changed while being created",
                    ));
                }
                offset = end;
            }
            if offset != image.len() {
                return Err(media_error("temporary Tools image was truncated"));
            }
            Ok(())
        })();
        if let Err(error) = verify_result {
            drop(handle);
            let _ = taovm_transfer::machine_tree::remove_matching_open_file(&path, &identity);
            return Err(error);
        }
        Ok(Self {
            path,
            handle: Some(handle),
            identity: Some(identity),
            safe_to_remove: true,
        })
    }

    /// Only the internally generated file is ever given to the launch planner.
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// Once a child may use the file, cleanup must wait for confirmed exit.
    pub(crate) fn mark_in_use(&mut self) {
        self.safe_to_remove = false;
    }

    /// The supervisor calls this only after it has actually reaped the child.
    pub(crate) fn confirm_reclaimed(&mut self) {
        self.safe_to_remove = true;
    }
}

/// The trusted bootstrap3 installer pins fixed-format public values in
/// its header. Verify those values against the actual machine and the owning
/// manager's prepared identity/port before the bytes can enter an image.
fn verify_bootstrap_binding(installer: &[u8], input: &MacosToolsInput) -> Result<()> {
    let script =
        std::str::from_utf8(installer).map_err(|_| media_error("installer is not UTF-8"))?;
    if !script.starts_with("#!/bin/bash\n")
        || input.machine_id.is_nil()
        || !taovm_stambha::sha256::is_sha256_hex(&input.host_fingerprint)
        || input.tools_port == 0
    {
        return Err(media_error("installer or prepared host binding is invalid"));
    }
    let require = |name: &str, expected: &str| -> Result<()> {
        let prefix = format!("{name}='");
        let mut values = script.lines().filter_map(|line| line.strip_prefix(&prefix));
        let actual = values.next().and_then(|value| value.strip_suffix('\''));
        if values.next().is_some() || actual != Some(expected) {
            return Err(media_error(format!(
                "installer {name} differs from the prepared machine binding"
            )));
        }
        Ok(())
    };
    require("ARCHIVE_SHA256", &input.archive_sha256.to_ascii_lowercase())?;
    require("MACHINE_ID", &input.machine_id.hyphenated().to_string())?;
    require(
        "HOST_FINGERPRINT",
        &input.host_fingerprint.to_ascii_lowercase(),
    )?;
    require("TOOLS_PORT", &input.tools_port.to_string())?;
    Ok(())
}

impl Drop for TemporaryToolsMedia {
    /// Delete by a separately pinned, identity-checked handle; a replaced path
    /// or an unconfirmed child leaves the file untouched.
    fn drop(&mut self) {
        self.handle.take();
        if self.safe_to_remove
            && let Some(identity) = &self.identity
        {
            let _ = taovm_transfer::machine_tree::remove_matching_open_file(&self.path, identity);
        }
    }
}

/// Excluding Windows delete sharing keeps the just-created object at its path
/// until an independent handle has captured its actual identity.
fn create_pinned_image(path: &Path) -> std::io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.share_mode(1 | 2); // FILE_SHARE_READ | FILE_SHARE_WRITE
    }
    options.open(path)
}

/// Windows share flags exclude write and delete until the session relinquishes
/// the handle. Other platforms are used only for synthetic development tests.
fn open_image_locked(path: &Path) -> std::io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.share_mode(1); // FILE_SHARE_READ
    }
    options.open(path)
}

/// Hash the very bytes copied to the image, not a prior pathname observation.
/// The caller's digest is a trust input; the image cannot authenticate itself.
fn read_verified(
    path: &Path,
    digest: &str,
    limit: u64,
    cancel: &crate::InstallCancelToken,
) -> Result<Vec<u8>> {
    check_cancel(cancel)?;
    if !path.is_absolute() || !taovm_stambha::sha256::is_sha256_hex(digest) {
        return Err(media_error(
            "a source needs an absolute path and a full SHA-256",
        ));
    }
    let meta =
        fs::symlink_metadata(path).map_err(|e| media_error(format!("cannot stat source: {e}")))?;
    if taovm_restore::fsx::is_link_like(&meta)
        || !meta.is_file()
        || meta.len() == 0
        || meta.len() > limit
    {
        return Err(media_error(
            "source must be a nonempty bounded regular file, not a link",
        ));
    }
    let mut data = Vec::new();
    let mut file = File::open(path).map_err(|e| media_error(format!("cannot open source: {e}")))?;
    let mut buffer = vec![0; 1024 * 1024];
    loop {
        check_cancel(cancel)?;
        let read = file
            .read(&mut buffer)
            .map_err(|e| media_error(format!("cannot read source: {e}")))?;
        if read == 0 {
            break;
        }
        if data.len() as u64 + read as u64 > limit {
            return Err(media_error("source grew above its size limit"));
        }
        data.extend_from_slice(&buffer[..read]);
    }
    if data.is_empty()
        || data.len() as u64 > limit
        || !taovm_stambha::sha256::hash_bytes(&data).eq_ignore_ascii_case(digest)
    {
        return Err(media_error(
            "source SHA-256 or size does not match the trusted input",
        ));
    }
    Ok(data)
}

/// Cancellation during media preparation must prevent the subsequent spawn.
pub(crate) fn check_cancel(cancel: &crate::InstallCancelToken) -> Result<()> {
    if cancel.is_cancelled() {
        return Err(blocked(
            ErrorCode::Cancelled,
            "Tools media preparation cancelled",
            "retry the explicit request when ready",
        ));
    }
    Ok(())
}

/// A single error class prevents a failed digest or filesystem operation from
/// ever being treated as a successful media attachment.
fn media_error(message: impl Into<String>) -> taovm_restore::Error {
    blocked(
        ErrorCode::InvalidInput,
        message,
        "check the trusted inputs and retry",
    )
}

/// Build a deterministic flat ISO 9660 + Rock Ridge image. Like the existing
/// Linux writer it uses an 8.3 ISO identifier and an NM entry for each long
/// name; exactly two files are emitted. The command is marked executable.
fn build_iso(archive: &[u8], installer: &[u8]) -> Vec<u8> {
    let archive_lba = 21u32;
    let installer_lba = archive_lba + archive.len().div_ceil(SECTOR) as u32;
    // A very small synthetic payload must still fill 64 KiB: independent ISO
    // readers need that much input to distinguish an ISO from an empty tar.
    let sectors = (installer_lba + installer.len().div_ceil(SECTOR) as u32).max(32);
    let mut image = vec![0; sectors as usize * SECTOR];
    let pvd = &mut image[16 * SECTOR..17 * SECTOR];
    pvd[0] = 1;
    pvd[1..6].copy_from_slice(b"CD001");
    pvd[6] = 1;
    pad(&mut pvd[8..40], b"TAOVM");
    pad(&mut pvd[40..72], b"TAOVM_TOOLS");
    both32(&mut pvd[80..88], sectors);
    both16(&mut pvd[120..124], 1);
    both16(&mut pvd[124..128], 1);
    both16(&mut pvd[128..132], SECTOR as u16);
    both32(&mut pvd[132..140], 10);
    pvd[140..144].copy_from_slice(&18u32.to_le_bytes());
    pvd[148..152].copy_from_slice(&19u32.to_be_bytes());
    pvd[156..190].copy_from_slice(&directory_record(
        &[0],
        20,
        SECTOR as u32,
        true,
        None,
        false,
        false,
    ));
    pad(&mut pvd[190..318], b"TAOVM");
    pad(&mut pvd[318..446], b"TAOVM");
    pad(&mut pvd[446..574], b"TaoVM Tools");
    pad(&mut pvd[574..702], b"TaoVM macOS Tools");
    pvd[702..813].fill(b' ');
    for offset in [813, 830, 847, 864] {
        pvd[offset..offset + 17].copy_from_slice(VOLUME_DATE);
    }
    pvd[881] = 1;
    let end = &mut image[17 * SECTOR..18 * SECTOR];
    end[0] = 255;
    end[1..6].copy_from_slice(b"CD001");
    end[6] = 1;
    for (lba, little) in [(18usize, true), (19, false)] {
        let table = &mut image[lba * SECTOR..(lba + 1) * SECTOR];
        table[0] = 1;
        let extent = if little {
            20u32.to_le_bytes()
        } else {
            20u32.to_be_bytes()
        };
        let parent = if little {
            1u16.to_le_bytes()
        } else {
            1u16.to_be_bytes()
        };
        table[2..6].copy_from_slice(&extent);
        table[6..8].copy_from_slice(&parent);
    }
    let records = [
        directory_record(&[0], 20, SECTOR as u32, true, None, true, false),
        directory_record(&[1], 20, SECTOR as u32, true, None, false, false),
        directory_record(
            b"INSTALL.CMD;1",
            installer_lba,
            installer.len() as u32,
            false,
            Some("Install.command"),
            false,
            true,
        ),
        directory_record(
            b"TOOLS.TGZ;1",
            archive_lba,
            archive.len() as u32,
            false,
            Some("taovm-tools-macos-arm64.tar.gz"),
            false,
            false,
        ),
    ];
    let mut at = 20 * SECTOR;
    for record in records {
        image[at..at + record.len()].copy_from_slice(&record);
        at += record.len();
    }
    let at = archive_lba as usize * SECTOR;
    image[at..at + archive.len()].copy_from_slice(archive);
    let at = installer_lba as usize * SECTOR;
    image[at..at + installer.len()].copy_from_slice(installer);
    image
}

/// Fixed identifiers and names stay well below the 255-byte ISO record limit;
/// the optional SUSP/Rock Ridge fields preserve long names and read-only mode.
fn directory_record(
    id: &[u8],
    lba: u32,
    size: u32,
    dir: bool,
    name: Option<&str>,
    sp: bool,
    executable: bool,
) -> Vec<u8> {
    let mut r = vec![0, 0];
    append32(&mut r, lba);
    append32(&mut r, size);
    r.extend_from_slice(&DATE);
    r.extend_from_slice(&[if dir { 2 } else { 0 }, 0, 0]);
    append16(&mut r, 1);
    r.push(id.len() as u8);
    r.extend_from_slice(id);
    if id.len().is_multiple_of(2) {
        r.push(0);
    }
    // A descriptor root record must be exactly 34 bytes and carries no SUSP.
    if name.is_some() || sp || id == [1] {
        if sp {
            r.extend_from_slice(b"SP\x07\x01\xbe\xef\0");
        }
        r.extend_from_slice(&[b'R', b'R', 5, 1, if name.is_some() { 0x89 } else { 0x81 }]);
        r.extend_from_slice(b"PX\x2c\x01");
        append32(
            &mut r,
            if dir {
                0o040555
            } else if executable {
                0o100555
            } else {
                0o100444
            },
        );
        append32(&mut r, if dir { 2 } else { 1 });
        append32(&mut r, 0);
        append32(&mut r, 0);
        append32(&mut r, lba);
        r.extend_from_slice(b"TF\x1a\x01\x0e");
        for _ in 0..3 {
            r.extend_from_slice(&DATE);
        }
        if let Some(name) = name {
            r.extend_from_slice(&[b'N', b'M', (name.len() + 5) as u8, 1, 0]);
            r.extend_from_slice(name.as_bytes());
        }
        if !r.len().is_multiple_of(2) {
            r.push(0);
        }
    }
    r[0] = r.len() as u8;
    r
}

/// ISO 9660 requires numeric values in both byte orders.
fn both32(out: &mut [u8], v: u32) {
    out[..4].copy_from_slice(&v.to_le_bytes());
    out[4..8].copy_from_slice(&v.to_be_bytes());
}
/// ISO 9660 requires numeric values in both byte orders.
fn both16(out: &mut [u8], v: u16) {
    out[..2].copy_from_slice(&v.to_le_bytes());
    out[2..4].copy_from_slice(&v.to_be_bytes());
}
/// Directory records append both-endian 32-bit fields.
fn append32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
    out.extend_from_slice(&v.to_be_bytes());
}
/// Directory records append both-endian 16-bit fields.
fn append16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_le_bytes());
    out.extend_from_slice(&v.to_be_bytes());
}
/// ISO text identifiers are space padded rather than NUL terminated.
fn pad(out: &mut [u8], text: &[u8]) {
    out.fill(b' ');
    out[..text.len()].copy_from_slice(text);
}

/// Build only synthetic bootstrap3-shaped inputs; no real package or secret is
/// required by runtime, binding or cleanup regressions.
#[cfg(test)]
pub(crate) fn fixture_input(root: &Path, machine_id: Uuid, archive_data: &[u8]) -> MacosToolsInput {
    let archive = root.join("fixture-source.tgz");
    let installer = root.join("fixture-install.command");
    let archive_sha256 = taovm_stambha::sha256::hash_bytes(archive_data);
    let host_fingerprint = "ab".repeat(32);
    let tools_port = 43210;
    let script = format!(
        "#!/bin/bash\nARCHIVE_SHA256='{archive_sha256}'\nMACHINE_ID='{machine_id}'\nHOST_FINGERPRINT='{host_fingerprint}'\nTOOLS_PORT='{tools_port}'\n"
    );
    fs::write(&archive, archive_data).unwrap();
    fs::write(&installer, script.as_bytes()).unwrap();
    MacosToolsInput {
        archive,
        installer,
        archive_sha256,
        installer_sha256: taovm_stambha::sha256::hash_bytes(script.as_bytes()),
        machine_id,
        host_fingerprint,
        tools_port,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Replacing the pathname after the owner handle is released must never
    /// make cleanup delete somebody else's file.
    #[test]
    fn macos_tools_cleanup_never_removes_replaced_file() {
        let root = std::env::temp_dir().join(format!("taovm-mactools-replace-{}", Uuid::new_v4()));
        fs::create_dir(&root).unwrap();
        let input = fixture_input(&root, Uuid::new_v4(), b"archive");
        let mut image =
            TemporaryToolsMedia::create(&root, &input, &crate::InstallCancelToken::new()).unwrap();
        let path = image.path().to_owned();
        image.handle.take();
        fs::rename(&path, root.join("original.iso")).unwrap();
        fs::write(&path, b"unrelated file").unwrap();
        drop(image);
        let remaining = fs::read(&path);
        fs::remove_dir_all(root).unwrap();
        assert_eq!(remaining.unwrap(), b"unrelated file");
    }

    /// Check the externally meaningful ISO records and exact payload bytes;
    /// unrelated content must never enter the image.
    #[test]
    fn fixed_iso_names_and_payloads() {
        let iso = build_iso(b"archive fixture", b"#!/bin/sh\nexit 0\n");
        assert_eq!(&iso[16 * SECTOR + 1..16 * SECTOR + 6], b"CD001");
        let root = &iso[20 * SECTOR..21 * SECTOR];
        assert!(
            root.windows(30)
                .any(|w| w == b"taovm-tools-macos-arm64.tar.gz")
        );
        assert!(root.windows(15).any(|w| w == b"Install.command"));
        assert_eq!(&iso[21 * SECTOR..21 * SECTOR + 15], b"archive fixture");
        assert_eq!(&iso[22 * SECTOR..22 * SECTOR + 17], b"#!/bin/sh\nexit 0\n");
    }

    /// Windows ships libarchive's tar, which independently parses ISO 9660 and
    /// Rock Ridge. This catches malformed extents or names a local writer test
    /// might accidentally agree with.
    #[cfg(windows)]
    #[test]
    fn independent_windows_reader_sees_both_files() {
        let root = std::env::temp_dir().join(format!("taovm-mactools-iso-{}", Uuid::new_v4()));
        fs::create_dir(&root).unwrap();
        let path = root.join("fixture.iso");
        fs::write(&path, build_iso(b"archive fixture", b"installer fixture")).unwrap();
        let tar = PathBuf::from(std::env::var_os("SystemRoot").unwrap())
            .join("System32")
            .join("tar.exe");
        let list = std::process::Command::new(&tar)
            .arg("-tf")
            .arg(&path)
            .output()
            .unwrap();
        assert!(
            list.status.success(),
            "{}",
            String::from_utf8_lossy(&list.stderr)
        );
        let names = String::from_utf8(list.stdout).unwrap();
        assert!(names.contains("Install.command"), "{names}");
        assert!(names.contains("taovm-tools-macos-arm64.tar.gz"), "{names}");
        let content = std::process::Command::new(&tar)
            .arg("-xOf")
            .arg(&path)
            .arg("./Install.command")
            .output()
            .unwrap();
        assert!(
            content.status.success(),
            "{}",
            String::from_utf8_lossy(&content.stderr)
        );
        assert_eq!(content.stdout, b"installer fixture");
        fs::remove_dir_all(root).unwrap();
    }

    /// A mismatch cannot leave an image behind; successful images are deleted
    /// on confirmed cleanup and kept when a child may still hold them.
    #[test]
    fn digest_and_lifetime() {
        let root = std::env::temp_dir().join(format!("taovm-mactools-test-{}", Uuid::new_v4()));
        fs::create_dir(&root).unwrap();
        let mut input = fixture_input(&root, Uuid::new_v4(), b"archive");
        input.archive_sha256 = "0".repeat(64);
        let cancel = crate::InstallCancelToken::new();
        assert!(TemporaryToolsMedia::create(&root, &input, &cancel).is_err());
        assert_eq!(fs::read_dir(&root).unwrap().count(), 2);
        input.archive_sha256 = taovm_stambha::sha256::hash_bytes(b"archive");
        let cancelled = crate::InstallCancelToken::new();
        cancelled.cancel();
        assert_eq!(
            TemporaryToolsMedia::create(&root, &input, &cancelled)
                .err()
                .unwrap()
                .code(),
            ErrorCode::Cancelled
        );
        assert_eq!(fs::read_dir(&root).unwrap().count(), 2);
        let mut image = TemporaryToolsMedia::create(&root, &input, &cancel).unwrap();
        let image_path = image.path().to_owned();
        image.mark_in_use();
        image.confirm_reclaimed();
        drop(image);
        assert!(!image_path.exists());
        let mut image = TemporaryToolsMedia::create(&root, &input, &cancel).unwrap();
        let image_path = image.path().to_owned();
        image.mark_in_use();
        drop(image);
        assert!(image_path.exists());
        fs::remove_file(image_path).unwrap();
        fs::remove_dir_all(root).unwrap();
    }

    /// 显式授权远程登录的可信安装包仍可投递；介质投递本身不会执行系统开关。
    #[test]
    fn macos_tools_allows_explicit_remote_login_package() {
        let root = std::env::temp_dir().join(format!("taovm-mactools-remote-{}", Uuid::new_v4()));
        fs::create_dir(&root).unwrap();
        let mut input = fixture_input(&root, Uuid::new_v4(), b"archive");
        let mut script = fs::read_to_string(&input.installer).unwrap();
        script.push_str("REMOTE_LOGIN='yes'\n");
        fs::write(&input.installer, script.as_bytes()).unwrap();
        input.installer_sha256 = taovm_stambha::sha256::hash_bytes(script.as_bytes());
        let image =
            TemporaryToolsMedia::create(&root, &input, &crate::InstallCancelToken::new()).unwrap();
        drop(image);
        fs::remove_dir_all(root).unwrap();
    }

    /// Two trusted packages can still target different machines or an old host
    /// endpoint; each mismatch must be rejected before creating the image.
    #[test]
    fn macos_tools_rejects_cross_machine_and_stale_endpoints() {
        let root = std::env::temp_dir().join(format!("taovm-mactools-bind-{}", Uuid::new_v4()));
        fs::create_dir(&root).unwrap();
        let good = fixture_input(&root, Uuid::new_v4(), b"archive");
        let cancel = crate::InstallCancelToken::new();
        for bad in [
            MacosToolsInput {
                machine_id: Uuid::new_v4(),
                ..good.clone()
            },
            MacosToolsInput {
                host_fingerprint: "cd".repeat(32),
                ..good.clone()
            },
            MacosToolsInput {
                tools_port: good.tools_port + 1,
                ..good.clone()
            },
        ] {
            assert!(TemporaryToolsMedia::create(&root, &bad, &cancel).is_err());
            assert_eq!(fs::read_dir(&root).unwrap().count(), 2);
        }
        fs::remove_dir_all(root).unwrap();
    }
}
