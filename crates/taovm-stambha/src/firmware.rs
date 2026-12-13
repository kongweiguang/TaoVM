// @author kongweiguang
//!
//! 引导固件的只读识别。
//!
//! 为什么需要单独一层：Stambha 包内的 `firmware/stambha.efi` 是官方组件；用户机器上
//! 还可能存在一份本机已知的 `stambha-amd-wire3.efi` 样本。二者字节不同、来源不同，
//! 后者只能按"用户覆盖"记录，绝不能因为文件名或目录相似就当成官方固件，也不能被
//! 下一次导入静默覆盖。本模块只读文件并给出哈希/来源；它不复制、不替换、不执行固件。

use crate::error::{Error, Result};
use crate::sha256;
use std::path::Path;

/// 已核对 preview.3 包内官方 EFI 的 SHA-256。
pub const OFFICIAL_STAMBHA_EFI_SHA256: &str =
    "1cc3a69a557b5e1d9d4386204e3e1ff5c809df59f8dcc29189a9b28c48547735";
/// 本机已知的 AMD wire3 样本 SHA-256。来源与许可仍未追溯，只能作为用户覆盖记录。
pub const KNOWN_AMD_WIRE3_EFI_SHA256: &str =
    "099deec47100510ca79146d37c0e9431e8341a549678280e19941cc0cea2a8c5";

/// 固件来源。界面据此区分"官方 EFI"与"本机已知 AMD 样本"，不能只显示文件名。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirmwareOrigin {
    /// 与 preview.3 官方 EFI 哈希一致。
    OfficialRuntime,
    /// 与本机已知 AMD wire3 样本一致；只读复用，实际执行需单独批准。
    KnownAmdWire3Sample,
    /// 哈希不在已知集合中；只记录事实，不声称兼容或可启动。
    Unrecognized,
}

impl FirmwareOrigin {
    /// 稳定标签，用于报告与持久化。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OfficialRuntime => "official_runtime",
            Self::KnownAmdWire3Sample => "known_amd_wire3_sample",
            Self::Unrecognized => "unrecognized",
        }
    }

    /// 面向用户的来源说明；不把 AMD 样本说成已验证方案。
    pub const fn label(self) -> &'static str {
        match self {
            Self::OfficialRuntime => "官方预览包 EFI",
            Self::KnownAmdWire3Sample => "本机已知 AMD wire3 样本",
            Self::Unrecognized => "未识别的用户固件",
        }
    }

    /// 是否允许被记录为用户覆盖。未识别固件不进入机器绑定，避免用户误以为已核对。
    pub const fn can_bind_as_user_override(self) -> bool {
        matches!(self, Self::KnownAmdWire3Sample)
    }
}

/// 一次用户固件只读检查结果。`read_only` 恒为 true，仅表达本组件的承诺。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserFirmware {
    pub origin: FirmwareOrigin,
    pub sha256: String,
    pub size_bytes: u64,
    pub read_only: bool,
}

/// 按哈希分类；大小写不敏感，但返回的哈希统一小写。
pub fn classify_efi_hash(sha256_hex: &str) -> FirmwareOrigin {
    let normalized = sha256_hex.to_ascii_lowercase();
    if normalized == OFFICIAL_STAMBHA_EFI_SHA256 {
        FirmwareOrigin::OfficialRuntime
    } else if normalized == KNOWN_AMD_WIRE3_EFI_SHA256 {
        FirmwareOrigin::KnownAmdWire3Sample
    } else {
        FirmwareOrigin::Unrecognized
    }
}

/// 只读检查一个用户选择/确认的固件文件。
///
/// 设计取舍：先验证哈希格式与上限，再流式读取；不跟随链接（由调用方传入的真实文件
/// 路径负责），不打开写句柄，不把文件复制到运行时目录。未知来源仍返回事实，但
/// `can_bind_as_user_override=false`，由上层拒绝绑定。
pub fn inspect_user_firmware(path: &Path) -> Result<UserFirmware> {
    let metadata = std::fs::symlink_metadata(path)
        .map_err(|error| Error::io(format!("stat {}", path.display()), &error))?;
    if metadata.is_dir() || !metadata.is_file() {
        return Err(Error::verification(format!(
            "user firmware is not a regular file: {}",
            path.display()
        )));
    }
    if crate::fsutil::is_reparse_point(&metadata) {
        return Err(Error::verification(format!(
            "user firmware is a link or reparse point: {}",
            path.display()
        )));
    }
    let (sha256_hex, size) = sha256::hash_file(path, sha256::MAX_HASH_FILE_BYTES)?;
    let origin = classify_efi_hash(&sha256_hex);
    Ok(UserFirmware {
        origin,
        sha256: sha256_hex,
        size_bytes: size,
        read_only: true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 官方与 AMD 样本必须被区分；未知哈希不能被误判成任何已知来源。
    #[test]
    fn classifies_known_and_unknown_firmware() {
        assert_eq!(
            classify_efi_hash(OFFICIAL_STAMBHA_EFI_SHA256),
            FirmwareOrigin::OfficialRuntime
        );
        assert_eq!(
            classify_efi_hash(&KNOWN_AMD_WIRE3_EFI_SHA256.to_ascii_uppercase()),
            FirmwareOrigin::KnownAmdWire3Sample
        );
        assert_eq!(
            classify_efi_hash(&"ab".repeat(32)),
            FirmwareOrigin::Unrecognized
        );
        assert!(!FirmwareOrigin::Unrecognized.can_bind_as_user_override());
        assert!(FirmwareOrigin::KnownAmdWire3Sample.can_bind_as_user_override());
    }

    /// 只读检查不得写入文件；返回的哈希必须与内容一致。
    #[test]
    fn inspects_without_writing() {
        let dir =
            crate::fsutil::unique_dir(&std::env::temp_dir(), "taovm-firmware").expect("temp dir");
        let path = dir.join("user.efi");
        std::fs::write(&path, b"not-a-real-efi").expect("write");
        let before = std::fs::metadata(&path).expect("stat").modified().ok();
        let firmware = inspect_user_firmware(&path).expect("inspect");
        assert_eq!(firmware.origin, FirmwareOrigin::Unrecognized);
        assert_eq!(firmware.sha256, sha256::hash_bytes(b"not-a-real-efi"));
        assert!(firmware.read_only);
        let after = std::fs::metadata(&path).expect("stat").modified().ok();
        assert_eq!(before, after);
        std::fs::remove_dir_all(&dir).ok();
    }
}
