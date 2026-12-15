// @author kongweiguang
//!
//! 每次已安装启动使用独立启动卷，将上游托管参数写入副本而非原始回执。

use crate::cancel::InstallCancelToken;
use crate::error::{Result, blocked};
use crate::trust::TrustedRuntime;
use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use taovm_restore::ErrorCode;
use taovm_restore::command::ProcessCommand;
use taovm_restore::fsx::{
    ensure_existing_dir, is_link_like, same_file_handles, sha256_file_with_cancel,
};
use taovm_restore::layout::RecoveryLayout;
use taovm_restore::state::InstallRecord;
use uuid::Uuid;

const MAX_FILES: usize = 4096;
const MAX_TOTAL_BYTES: u64 = 1024 * 1024 * 1024;
const MAX_CONFIG_BYTES: u64 = 1024 * 1024;

struct OwnedFile {
    path: PathBuf,
    handle: File,
    bytes: u64,
    sha256: String,
}

/// 副本持有每个文件对象的句柄，避免把同名替换文件当成此次生成的内容。
pub(crate) struct BootStage {
    root: PathBuf,
    source: PathBuf,
    files: Vec<OwnedFile>,
    directories: Vec<PathBuf>,
    remove_when_dropped: bool,
}

impl BootStage {
    /// 先验证原介质，再独占创建新目录；任何旧目录或未知文件均不会被覆盖。
    pub(crate) fn create(
        layout: &RecoveryLayout,
        record: &InstallRecord,
        trusted: &TrustedRuntime,
        cancel: &InstallCancelToken,
    ) -> Result<Self> {
        crate::boot_efi::verify_boot_efi(layout, record, trusted, cancel)?;
        let media = record.media.as_ref().ok_or_else(|| {
            blocked(
                ErrorCode::MediaReceiptMissing,
                "missing media receipt",
                "inspect recovery state",
            )
        })?;
        let source = media.boot_volume_path.clone();
        let root = layout
            .recovery_dir()
            .join(format!(".taovm-boot-{}", Uuid::new_v4()));
        fs::create_dir(&root)
            .map_err(|error| taovm_restore::Error::io("create private boot stage", &error))?;
        let mut stage = Self {
            directories: vec![root.clone()],
            root,
            source: source.clone(),
            files: Vec::new(),
            remove_when_dropped: true,
        };
        stage.copy_directory(&source, Path::new(""), cancel, 0, &mut 0)?;
        crate::boot_efi::verify_boot_efi(layout, record, trusted, cancel)?;
        stage.verify(cancel)?;
        Ok(stage)
    }

    /// 原样复制所有普通文件；配置单独生成，绝不硬链接到用户原文件。
    fn copy_directory(
        &mut self,
        source: &Path,
        relative: &Path,
        cancel: &InstallCancelToken,
        depth: usize,
        total: &mut u64,
    ) -> Result<()> {
        if depth > 32 {
            return Err(blocked(
                ErrorCode::InvalidPath,
                "boot volume nesting is too deep",
                "inspect the original boot volume",
            ));
        }
        ensure_existing_dir(source, "source boot directory")?;
        let mut names = BTreeSet::new();
        for item in fs::read_dir(source)
            .map_err(|error| taovm_restore::Error::io("read source boot directory", &error))?
        {
            let item =
                item.map_err(|error| taovm_restore::Error::io("read source boot entry", &error))?;
            let name = item.file_name();
            let name = name.to_str().ok_or_else(|| {
                blocked(
                    ErrorCode::InvalidPath,
                    "boot volume has a non-Unicode name",
                    "inspect the original boot volume",
                )
            })?;
            if !names.insert(name.to_ascii_lowercase()) {
                return Err(blocked(
                    ErrorCode::PathConflict,
                    "boot volume contains case-insensitive duplicate names",
                    "preserve and inspect the original boot volume",
                ));
            }
            let source_path = item.path();
            let rel = relative.join(item.file_name());
            let target = self.root.join(&rel);
            let metadata = fs::symlink_metadata(&source_path)
                .map_err(|error| taovm_restore::Error::io("stat source boot entry", &error))?;
            if is_link_like(&metadata) {
                return Err(blocked(
                    ErrorCode::PathConflict,
                    "boot volume contains a link or reparse point",
                    "preserve and inspect the original boot volume",
                ));
            }
            if metadata.is_dir() {
                fs::create_dir(&target).map_err(|error| {
                    taovm_restore::Error::io("create boot stage directory", &error)
                })?;
                self.directories.push(target);
                self.copy_directory(&source_path, &rel, cancel, depth + 1, total)?;
            } else if metadata.is_file() {
                *total = total.checked_add(metadata.len()).ok_or_else(|| {
                    blocked(
                        ErrorCode::InvalidInput,
                        "boot volume too large",
                        "inspect the original boot volume",
                    )
                })?;
                if self.files.len() >= MAX_FILES || *total > MAX_TOTAL_BYTES {
                    return Err(blocked(
                        ErrorCode::InvalidInput,
                        "boot volume exceeds staging limits",
                        "inspect the original boot volume",
                    ));
                }
                self.copy_file(&source_path, &target, &rel, cancel)?;
            } else {
                return Err(blocked(
                    ErrorCode::PathConflict,
                    "boot volume contains a non-regular entry",
                    "preserve and inspect the original boot volume",
                ));
            }
        }
        Ok(())
    }

    /// 复制后重新计算摘要；源配置只在内存生成副本，不向日志输出身份字段。
    fn copy_file(
        &mut self,
        source: &Path,
        target: &Path,
        relative: &Path,
        cancel: &InstallCancelToken,
    ) -> Result<()> {
        let before = sha256_file_with_cancel(source, None, || cancel.is_cancelled())?;
        let mut out = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(target)
            .map_err(|error| taovm_restore::Error::io("create staged boot file", &error))?;
        let mut expected_config = None;
        let write_result = if is_stela_config(relative) {
            if before.bytes > MAX_CONFIG_BYTES {
                return Err(blocked(
                    ErrorCode::InvalidInput,
                    "boot configuration exceeds size limit",
                    "inspect the original boot volume",
                ));
            }
            let mut source_bytes = Vec::new();
            File::open(source)
                .map_err(|error| taovm_restore::Error::io("open boot configuration", &error))?
                .take(MAX_CONFIG_BYTES + 1)
                .read_to_end(&mut source_bytes)
                .map_err(|error| taovm_restore::Error::io("read boot configuration", &error))?;
            if source_bytes.len() as u64 > MAX_CONFIG_BYTES {
                return Err(blocked(
                    ErrorCode::InvalidInput,
                    "boot configuration exceeds size limit",
                    "inspect the original boot volume",
                ));
            }
            let config = hosted_config(&source_bytes)?;
            expected_config = Some(taovm_restore::fsx::FileDigest {
                bytes: config.len() as u64,
                sha256: taovm_restore::fsx::sha256_bytes(&config),
            });
            out.write_all(&config)
        } else {
            let mut input = File::open(source)
                .map_err(|error| taovm_restore::Error::io("open source boot file", &error))?;
            let mut buffer = vec![0_u8; 1024 * 1024];
            loop {
                if cancel.is_cancelled() {
                    return Err(blocked(
                        ErrorCode::Cancelled,
                        "boot staging cancelled",
                        "retry with the same verified media",
                    ));
                }
                let count = input
                    .read(&mut buffer)
                    .map_err(|error| taovm_restore::Error::io("read source boot file", &error))?;
                if count == 0 {
                    break Ok(());
                }
                if let Err(error) = out.write_all(&buffer[..count]) {
                    break Err(error);
                }
            }
        };
        write_result.map_err(|error| taovm_restore::Error::io("write staged boot file", &error))?;
        out.sync_all()
            .map_err(|error| taovm_restore::Error::io("sync staged boot file", &error))?;
        let after = sha256_file_with_cancel(source, None, || cancel.is_cancelled())?;
        if before != after {
            return Err(blocked(
                ErrorCode::MediaReceiptMismatch,
                "source boot file changed while staging",
                "preserve and inspect the original boot volume",
            ));
        }
        let staged = sha256_file_with_cancel(target, None, || cancel.is_cancelled())?;
        if staged != expected_config.unwrap_or(before) {
            return Err(blocked(
                ErrorCode::MediaReceiptMismatch,
                "staged boot file does not match source",
                "inspect the boot volume and retry",
            ));
        }
        self.files.push(OwnedFile {
            path: target.to_path_buf(),
            handle: out,
            bytes: staged.bytes,
            sha256: staged.sha256,
        });
        Ok(())
    }

    /// 两次校验相同文件对象及摘要，防止计划器或其他写入者替换副本。
    pub(crate) fn verify(&self, cancel: &InstallCancelToken) -> Result<()> {
        let expected: BTreeSet<PathBuf> = self
            .files
            .iter()
            .map(|file| file.path.clone())
            .chain(self.directories.iter().cloned())
            .collect();
        let mut seen = BTreeSet::new();
        self.verify_tree(&self.root, &expected, &mut seen)?;
        if seen != expected {
            return Err(blocked(
                ErrorCode::MediaReceiptMismatch,
                "staged boot entries changed",
                "inspect the staged boot volume",
            ));
        }
        for file in &self.files {
            let opened = File::open(&file.path)
                .map_err(|error| taovm_restore::Error::io("open staged boot file", &error))?;
            if !same_file_handles(&file.handle, &opened)? {
                return Err(blocked(
                    ErrorCode::MediaReceiptMismatch,
                    "staged boot file identity changed",
                    "do not launch a replaced staged file",
                ));
            }
            let digest = sha256_file_with_cancel(&file.path, None, || cancel.is_cancelled())?;
            if digest.bytes != file.bytes || digest.sha256 != file.sha256 {
                return Err(blocked(
                    ErrorCode::MediaReceiptMismatch,
                    "staged boot file content changed",
                    "do not launch changed staged media",
                ));
            }
        }
        Ok(())
    }

    /// 拒绝任何额外文件和重解析点，不让未知启动配置绕过既有校验。
    fn verify_tree(
        &self,
        dir: &Path,
        expected: &BTreeSet<PathBuf>,
        seen: &mut BTreeSet<PathBuf>,
    ) -> Result<()> {
        if !expected.contains(dir) {
            return Err(blocked(
                ErrorCode::PathConflict,
                "unexpected staged boot directory",
                "inspect staged media",
            ));
        }
        ensure_existing_dir(dir, "staged boot directory")?;
        seen.insert(dir.to_path_buf());
        for item in fs::read_dir(dir)
            .map_err(|error| taovm_restore::Error::io("read staged boot directory", &error))?
        {
            let path = item
                .map_err(|error| taovm_restore::Error::io("read staged boot entry", &error))?
                .path();
            let metadata = fs::symlink_metadata(&path)
                .map_err(|error| taovm_restore::Error::io("stat staged boot entry", &error))?;
            if is_link_like(&metadata) || !expected.contains(&path) {
                return Err(blocked(
                    ErrorCode::PathConflict,
                    "unexpected or linked staged boot entry",
                    "inspect staged media",
                ));
            }
            if metadata.is_dir() {
                self.verify_tree(&path, expected, seen)?;
            } else if metadata.is_file() {
                seen.insert(path);
            } else {
                return Err(blocked(
                    ErrorCode::PathConflict,
                    "invalid staged boot entry",
                    "inspect staged media",
                ));
            }
        }
        Ok(())
    }

    /// 仅替换 P09 生成的单一启动卷参数，确保计划器和最终计划使用同一副本。
    pub(crate) fn command(&self, command: &ProcessCommand) -> Result<ProcessCommand> {
        let mut command = command.clone();
        let slots: Vec<_> = command
            .args
            .iter()
            .enumerate()
            .filter_map(|(i, arg)| (arg == "--boot-volume").then_some(i))
            .collect();
        if slots.len() != 1
            || command.args.get(slots[0] + 1).map(Path::new) != Some(self.source.as_path())
        {
            return Err(blocked(
                ErrorCode::MediaReceiptMismatch,
                "boot-plan source does not match the recorded boot volume",
                "do not replace the original launch command",
            ));
        }
        command.args[slots[0] + 1] = self.root.to_string_lossy().into_owned();
        Ok(command)
    }

    /// 只修改内存中的计划校验视图；原回执与持久化记录保持不变。
    pub(crate) fn plan_record(&self, record: &InstallRecord) -> Result<InstallRecord> {
        let mut view = record.clone();
        let media = view.media.as_mut().ok_or_else(|| {
            blocked(
                ErrorCode::MediaReceiptMissing,
                "missing media receipt",
                "inspect recovery state",
            )
        })?;
        media.boot_volume_path = self.root.clone();
        Ok(view)
    }

    /// 不能证明子进程已回收时保留副本，避免运行中的 QEMU 失去启动卷。
    pub(crate) fn retain_until_reclaimed(&mut self) {
        self.remove_when_dropped = false;
    }
    /// 已按句柄确认退出后才允许清理本次可证明归属的文件。
    pub(crate) fn reclaimed(&mut self) {
        self.remove_when_dropped = true;
    }
}

impl Drop for BootStage {
    /// 仅删除对象和摘要都未变化的自有文件；未知文件及非空目录原样保留。
    fn drop(&mut self) {
        if !self.remove_when_dropped {
            return;
        }
        // 任一目录、文件身份或内容不再属于本次快照时，整个现场都保留。
        if self.verify(&InstallCancelToken::new()).is_err() {
            return;
        }
        for file in &self.files {
            let metadata = match fs::symlink_metadata(&file.path) {
                Ok(value) if !is_link_like(&value) && value.is_file() => value,
                _ => continue,
            };
            if metadata.len() != file.bytes {
                continue;
            }
            let same = File::open(&file.path)
                .ok()
                .and_then(|current| same_file_handles(&file.handle, &current).ok())
                .unwrap_or(false);
            let digest = sha256_file_with_cancel(&file.path, None, || false).ok();
            if same
                && digest
                    .is_some_and(|value| value.bytes == file.bytes && value.sha256 == file.sha256)
            {
                let _ = fs::remove_file(&file.path);
            }
        }
        for directory in self.directories.iter().rev() {
            if fs::symlink_metadata(directory)
                .is_ok_and(|metadata| !is_link_like(&metadata) && metadata.is_dir())
            {
                let _ = fs::remove_dir(directory);
            }
        }
    }
}

/// Windows 与 FAT 对名称大小写不敏感，不能漏掉大小写不同的原始配置。
fn is_stela_config(path: &Path) -> bool {
    let parts: Vec<_> = path
        .components()
        .filter_map(|part| part.as_os_str().to_str())
        .collect();
    parts.len() == 3
        && parts[0].eq_ignore_ascii_case("EFI")
        && parts[1].eq_ignore_ascii_case("stela")
        && parts[2].eq_ignore_ascii_case("stela.cfg")
}

/// 沿用原参数并严格拒绝冲突或重复的托管选项，避免静默修改设备或网络身份。
fn hosted_config(raw: &[u8]) -> Result<Vec<u8>> {
    let text = std::str::from_utf8(raw).map_err(|_| {
        blocked(
            ErrorCode::InvalidInput,
            "boot configuration is not UTF-8",
            "preserve and inspect the original boot configuration",
        )
    })?;
    if text.trim_end().contains(['\0', '\r', '\n', '"', '\'', '#']) {
        return Err(blocked(
            ErrorCode::InvalidInput,
            "boot configuration has unsupported syntax",
            "preserve and inspect the original boot configuration",
        ));
    }
    let tokens: Vec<&str> = text.split_whitespace().collect();
    let mut extra = Vec::new();
    for (key, expected) in [
        ("--guest-network", None),
        ("--hosted-reims-base", Some("0x300000000")),
        ("--hosted-reims-irq", Some("auto")),
        ("--hosted-reims-irq-mode", Some("poll")),
    ] {
        let mut count = 0;
        for (index, token) in tokens.iter().enumerate() {
            if *token == key
                || token
                    .strip_prefix(key)
                    .is_some_and(|suffix| suffix.starts_with('='))
            {
                count += 1;
                let value = token
                    .strip_prefix(key)
                    .and_then(|suffix| suffix.strip_prefix('='));
                let valid = match expected {
                    Some(value_expected) => {
                        value.or_else(|| tokens.get(index + 1).copied()) == Some(value_expected)
                    }
                    None => value.is_none(),
                };
                if !valid || count > 1 {
                    return Err(blocked(
                        ErrorCode::InvalidInput,
                        format!("conflicting or duplicate {key} in boot configuration"),
                        "preserve and inspect the original configuration",
                    ));
                }
            }
        }
        if count == 0 {
            extra.push(key);
            if let Some(value) = expected {
                extra.push(value);
            }
        }
    }
    let mut result = text.trim_end().as_bytes().to_vec();
    if !extra.is_empty() {
        result.push(b' ');
        result.extend_from_slice(extra.join(" ").as_bytes());
    }
    result.push(b'\n');
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::hosted_config;

    /// 上游固定值可幂等复用，冲突、重复和带值的网络开关不能静默覆盖。
    #[test]
    fn hosted_options_reject_conflicts_and_do_not_duplicate() {
        let input = b"--storage example --guest-network --hosted-reims-base=0x300000000 --hosted-reims-irq auto --hosted-reims-irq-mode poll\n";
        let output = String::from_utf8(hosted_config(input).unwrap()).unwrap();
        assert_eq!(output.matches("--guest-network").count(), 1);
        assert_eq!(output.matches("--hosted-reims-base").count(), 1);
        for input in [
            "--hosted-reims-base 0x200000000",
            "--hosted-reims-irq auto --hosted-reims-irq=auto",
            "--hosted-reims-irq-mode interrupt",
            "--guest-network=false",
            "--guest-network --guest-network",
        ] {
            assert!(hosted_config(input.as_bytes()).is_err(), "{input}");
        }
    }
}
