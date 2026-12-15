// @author kongweiguang
//!
//! 安装启动卷使用绑定运行时的 EFI，而不是把配置文件当作固件。

use crate::cancel::InstallCancelToken;
use crate::error::{Result, blocked};
use crate::trust::TrustedRuntime;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use taovm_images::NoopProgress;
use taovm_restore::ErrorCode;
use taovm_restore::command::LaunchPhase;
use taovm_restore::fsx::{
    ensure_existing_dir, ensure_regular_file, path_absent, same_canonical_path, same_file_handles,
    sha256_file_with_cancel,
};
use taovm_restore::layout::RecoveryLayout;
use taovm_restore::runtime::FIRMWARE_EFI;
use taovm_restore::state::{InstallRecord, MediaFileRole, MediaReceipt};
use uuid::Uuid;

/// 仅在缺少目标时发布经过验证的固件；已有文件不替换，旧介质无需改写回执。
pub(crate) fn ensure_boot_efi(
    layout: &RecoveryLayout,
    record: &InstallRecord,
    media: &MediaReceipt,
    trusted: &TrustedRuntime,
    cancel: &InstallCancelToken,
) -> Result<()> {
    check_media(layout, media, cancel)?;
    let source = checked_source(record, trusted, cancel)?;
    let boot_dir = boot_directory(media, true)?;
    let target = boot_dir.join("BOOTX64.EFI");
    if path_absent(&target)? {
        publish_new(
            &source,
            &target,
            &media.install_dir,
            record,
            trusted,
            cancel,
        )?;
    }
    check_file(&target, record, trusted, cancel, "installed boot EFI")
}

/// 计划生成后只校验，不自动再次补建；防止启动期间被移除或换成未知文件。
pub(crate) fn verify_boot_efi(
    layout: &RecoveryLayout,
    record: &InstallRecord,
    trusted: &TrustedRuntime,
    cancel: &InstallCancelToken,
) -> Result<()> {
    let media = record.media.as_ref().ok_or_else(|| {
        blocked(
            ErrorCode::MediaReceiptMissing,
            "missing media receipt",
            "inspect recovery state",
        )
    })?;
    check_media(layout, media, cancel)?;
    checked_source(record, trusted, cancel)?;
    let target = boot_directory(media, false)?.join("BOOTX64.EFI");
    check_file(&target, record, trusted, cancel, "installed boot EFI")
}

/// 先核对既有配置摘要和可写系统盘硬链接身份，再允许更改启动目录。
fn check_media(
    layout: &RecoveryLayout,
    media: &MediaReceipt,
    cancel: &InstallCancelToken,
) -> Result<()> {
    ensure_existing_dir(&layout.install_dir(), "install directory")?;
    ensure_existing_dir(&media.install_dir, "recorded install directory")?;
    if !same_canonical_path(
        &layout.install_dir(),
        &media.install_dir,
        "install directory",
    )? || media.boot_volume != "installed-boot"
        || !same_canonical_path(
            &layout.install_dir().join("installed-boot"),
            &media.boot_volume_path,
            "installed boot volume",
        )?
    {
        return Err(blocked(
            ErrorCode::MediaReceiptMismatch,
            "boot volume does not match the recovery layout",
            "inspect the original media; do not substitute paths",
        ));
    }
    ensure_existing_dir(&media.boot_volume_path, "installed boot volume")?;
    ensure_existing_dir(&media.boot_volume_path.join("EFI"), "boot EFI directory")?;
    ensure_existing_dir(
        &media.boot_volume_path.join("EFI/stela"),
        "boot configuration directory",
    )?;
    // 上游先读取 choices.cfg；任何大小写形式都不能绕过回执中的 stela.cfg。
    let stela_dir = media.boot_volume_path.join("EFI/stela");
    for entry in fs::read_dir(&stela_dir)
        .map_err(|error| taovm_restore::Error::io("read boot configuration directory", &error))?
    {
        let entry = entry
            .map_err(|error| taovm_restore::Error::io("read boot configuration entry", &error))?;
        if entry
            .file_name()
            .to_string_lossy()
            .eq_ignore_ascii_case("choices.cfg")
        {
            return Err(blocked(
                ErrorCode::PathConflict,
                "unverified choices.cfg would override the recorded boot configuration",
                "preserve the file and inspect the boot volume",
            ));
        }
    }
    let config: Vec<_> = media
        .files
        .iter()
        .filter(|file| file.role == MediaFileRole::BootVolume)
        .collect();
    if config.len() != 1
        || Path::new(&config[0].relative) != Path::new("installed-boot/EFI/stela/stela.cfg")
    {
        return Err(blocked(
            ErrorCode::MediaReceiptMismatch,
            "boot configuration receipt is not the original fixed path",
            "do not replace media identity",
        ));
    }
    media.verify_for_phase_with(LaunchPhase::FirstBoot, &cancel.images(), &mut NoopProgress)?;
    media.verify_installed_identity()
}

/// 每次直接核对源文件与记录中的固定摘要，不能把新观察到的固件当成身份。
fn checked_source(
    record: &InstallRecord,
    trusted: &TrustedRuntime,
    cancel: &InstallCancelToken,
) -> Result<PathBuf> {
    let source = trusted.root.join(FIRMWARE_EFI);
    ensure_existing_dir(&trusted.root.join("firmware"), "runtime firmware directory")?;
    check_file(&source, record, trusted, cancel, "runtime EFI")?;
    Ok(source)
}

/// 摘要与长度同时匹配已批准运行时和原记录；普通文件检查拒绝重解析点。
fn check_file(
    path: &Path,
    record: &InstallRecord,
    trusted: &TrustedRuntime,
    cancel: &InstallCancelToken,
    context: &str,
) -> Result<()> {
    let expected = record.runtime.file(FIRMWARE_EFI).ok_or_else(|| {
        blocked(
            ErrorCode::RuntimeFileMissing,
            "record has no runtime EFI identity",
            "restore the original runtime record",
        )
    })?;
    if expected.bytes == 0
        || !expected
            .sha256
            .eq_ignore_ascii_case(&trusted.firmware.stambha_efi)
    {
        return Err(blocked(
            ErrorCode::RuntimeHashMismatch,
            "runtime EFI identity differs from the bound record",
            "use the original approved runtime",
        ));
    }
    ensure_regular_file(path, context)?;
    let digest = sha256_file_with_cancel(path, None, || cancel.is_cancelled())?;
    if digest.bytes != expected.bytes || !digest.sha256.eq_ignore_ascii_case(&expected.sha256) {
        return Err(blocked(
            ErrorCode::RuntimeHashMismatch,
            format!("{context} does not match the bound runtime EFI"),
            "preserve the existing file and inspect the original runtime",
        ));
    }
    Ok(())
}

/// 逐级检查目录，避免在已存在的链接或重解析点下创建文件。
fn boot_directory(media: &MediaReceipt, create: bool) -> Result<PathBuf> {
    let boot = media.boot_volume_path.join("EFI/BOOT");
    if create && path_absent(&boot)? {
        match fs::create_dir(&boot) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => {
                return Err(taovm_restore::Error::io(
                    "create installed boot directory",
                    &error,
                ));
            }
        }
    }
    ensure_existing_dir(&boot, "installed boot EFI directory")?;
    Ok(boot)
}

/// 使用唯一临时文件和硬链接发布：崩溃或竞争不会覆盖目标或留下半截目标。
fn publish_new(
    source: &Path,
    target: &Path,
    install_dir: &Path,
    record: &InstallRecord,
    trusted: &TrustedRuntime,
    cancel: &InstallCancelToken,
) -> Result<()> {
    // 临时文件放在启动卷外：异常退出留下的文件不会进入虚拟 FAT。
    let temp = install_dir.join(format!(".taovm-efi-{}.tmp", Uuid::new_v4()));
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(&temp)
        .map_err(|error| taovm_restore::Error::io("create temporary boot EFI", &error))?;
    let result = (|| -> Result<()> {
        let mut input = File::open(source)
            .map_err(|error| taovm_restore::Error::io("open runtime EFI", &error))?;
        let mut buffer = vec![0_u8; 1024 * 1024];
        loop {
            if cancel.is_cancelled() {
                return Err(blocked(
                    ErrorCode::Cancelled,
                    "boot EFI copy cancelled",
                    "retry with the same verified media",
                ));
            }
            let count = input
                .read(&mut buffer)
                .map_err(|error| taovm_restore::Error::io("read runtime EFI", &error))?;
            if count == 0 {
                break;
            }
            file.write_all(&buffer[..count])
                .map_err(|error| taovm_restore::Error::io("write temporary boot EFI", &error))?;
        }
        file.sync_all()
            .map_err(|error| taovm_restore::Error::io("sync temporary boot EFI", &error))?;
        check_file(&temp, record, trusted, cancel, "temporary boot EFI")?;
        fs::hard_link(&temp, target).map_err(|error| {
            taovm_restore::Error::io("publish boot EFI without replacing existing files", &error)
        })?;
        Ok(())
    })();
    // Only remove our own temporary file, never a path substituted during the copy.
    let ours = File::open(&temp)
        .ok()
        .and_then(|current| same_file_handles(&file, &current).ok())
        .unwrap_or(false);
    drop(file);
    if ours {
        let _ = fs::remove_file(&temp);
    }
    result
}
