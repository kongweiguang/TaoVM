// @author kongweiguang

//! 显式固件文件只读核验。
//!
//! 只计算 SHA-256、读取 PE/固件卷头并记录大小，不执行、不加载、不复制固件。
//! 用户自备的 EFI（例如检查清单 §2 记录的 `stambha-amd-wire3.efi`）只能按哈希
//! 识别，来源、授权和 AMD 启动兼容性都不能由本模块证明。

use crate::CancelToken;
use crate::error::ProbeError;
use crate::hash::{HashError, hash_file};
use crate::runtime::display_name;
use crate::{FirmwareReport, ProbeState, RuntimeReport};
use std::fs;
use std::io::Read;
use std::path::Path;
use std::time::Instant;

/// 检查清单 §2 记录的 AMD wire3 候选样本。只用于识别，不代表已验证或已授权。
pub(crate) const KNOWN_AMD_WIRE3_SHA256: &str =
    "099deec47100510ca79146d37c0e9431e8341a549678280e19941cc0cea2a8c5";

/// PE/固件卷头最多读 4 KiB，足够覆盖 DOS 头、PE 头和固件卷签名。
const HEADER_LIMIT: u64 = 4096;

/// 解析出的镜像头信息。字段失败保持 None，不影响哈希结论。
#[derive(Debug, Clone, PartialEq, Eq)]
struct ImageInfo {
    format: String,
    machine: Option<String>,
    subsystem: Option<String>,
}

/// 实测一个显式固件路径。哈希成功即 `Available`；兼容性由建议层另行表达。
pub(crate) fn inspect_firmware(
    path: &Path,
    runtime: Option<&RuntimeReport>,
    deadline: Instant,
    cancel: &CancelToken,
) -> Result<FirmwareReport, ProbeError> {
    if cancel.is_cancelled() {
        return Err(ProbeError::Cancelled);
    }
    let requested_name = display_name(path);

    let metadata = match fs::metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(FirmwareReport {
                requested_name,
                state: ProbeState::Unavailable,
                reason: Some("固件文件不存在".to_owned()),
                size_bytes: None,
                sha256: None,
                format: None,
                pe_machine: None,
                pe_subsystem: None,
                matches_runtime_role: None,
                known_sample: None,
            });
        }
        Err(error) => {
            return Ok(FirmwareReport {
                requested_name,
                state: ProbeState::Unknown,
                reason: Some(format!("无法访问固件文件: {error}")),
                size_bytes: None,
                sha256: None,
                format: None,
                pe_machine: None,
                pe_subsystem: None,
                matches_runtime_role: None,
                known_sample: None,
            });
        }
    };
    if !metadata.is_file() {
        return Ok(FirmwareReport {
            requested_name,
            state: ProbeState::Unavailable,
            reason: Some("固件路径不是普通文件".to_owned()),
            size_bytes: None,
            sha256: None,
            format: None,
            pe_machine: None,
            pe_subsystem: None,
            matches_runtime_role: None,
            known_sample: None,
        });
    }

    let digest = match hash_file(path, cancel, deadline) {
        Ok(digest) => digest,
        Err(HashError::Cancelled) => return Err(ProbeError::Cancelled),
        Err(HashError::TimedOut) => {
            return Ok(FirmwareReport {
                requested_name,
                state: ProbeState::Unknown,
                reason: Some("固件哈希计算超时".to_owned()),
                size_bytes: Some(metadata.len()),
                sha256: None,
                format: None,
                pe_machine: None,
                pe_subsystem: None,
                matches_runtime_role: None,
                known_sample: None,
            });
        }
        Err(HashError::Io(error)) => {
            return Ok(FirmwareReport {
                requested_name,
                state: ProbeState::Unknown,
                reason: Some(format!("读取固件失败: {error}")),
                size_bytes: Some(metadata.len()),
                sha256: None,
                format: None,
                pe_machine: None,
                pe_subsystem: None,
                matches_runtime_role: None,
                known_sample: None,
            });
        }
    };

    let info = read_prefix(path).ok().map(|prefix| parse_image(&prefix));
    let matches_runtime_role = runtime
        .filter(|runtime| runtime.state == ProbeState::Available)
        .and_then(|runtime| {
            runtime
                .key_files
                .iter()
                .find(|file| {
                    file.actual_sha256
                        .as_deref()
                        .is_some_and(|actual| actual.eq_ignore_ascii_case(&digest.sha256))
                })
                .map(|file| file.role.clone())
        });
    let known_sample = if digest.sha256 == KNOWN_AMD_WIRE3_SHA256 {
        Some("stambha-amd-wire3".to_owned())
    } else {
        None
    };

    Ok(FirmwareReport {
        requested_name,
        state: ProbeState::Available,
        reason: None,
        size_bytes: Some(digest.size_bytes),
        sha256: Some(digest.sha256),
        format: info.as_ref().map(|info| info.format.clone()),
        pe_machine: info.as_ref().and_then(|info| info.machine.clone()),
        pe_subsystem: info.as_ref().and_then(|info| info.subsystem.clone()),
        matches_runtime_role,
        known_sample,
    })
}

/// 读取文件头。失败不覆盖哈希结论，只意味着格式字段为空。
fn read_prefix(path: &Path) -> std::io::Result<Vec<u8>> {
    let file = fs::File::open(path)?;
    let mut prefix = Vec::new();
    file.take(HEADER_LIMIT).read_to_end(&mut prefix)?;
    Ok(prefix)
}

/// 解析 PE 或 UEFI 固件卷头。
///
/// 约束：只按固定偏移读取有界前缀，不依赖任何第三方解析器；偏移越界时返回
/// `truncated` 而不是 panic。
fn parse_image(bytes: &[u8]) -> ImageInfo {
    if bytes.starts_with(b"MZ") {
        return parse_pe(bytes);
    }
    if bytes
        .get(40..44)
        .is_some_and(|signature| signature == b"_FVH".as_slice())
    {
        return ImageInfo {
            format: "UEFI firmware volume".to_owned(),
            machine: None,
            subsystem: None,
        };
    }
    ImageInfo {
        format: "raw".to_owned(),
        machine: None,
        subsystem: None,
    }
}

/// 解析 DOS 头之后的 PE 头，提取机器类型和子系统。
fn parse_pe(bytes: &[u8]) -> ImageInfo {
    let Some(offset_bytes) = bytes.get(0x3c..0x40) else {
        return ImageInfo {
            format: "DOS MZ (truncated)".to_owned(),
            machine: None,
            subsystem: None,
        };
    };
    let offset = u32::from_le_bytes([
        offset_bytes[0],
        offset_bytes[1],
        offset_bytes[2],
        offset_bytes[3],
    ]) as usize;
    let Some(signature) = bytes.get(offset..offset.saturating_add(4)) else {
        return ImageInfo {
            format: "DOS MZ (PE offset out of range)".to_owned(),
            machine: None,
            subsystem: None,
        };
    };
    if signature != b"PE\0\0".as_slice() {
        return ImageInfo {
            format: "DOS MZ (not PE)".to_owned(),
            machine: None,
            subsystem: None,
        };
    }
    let Some(machine_bytes) = bytes.get(offset.saturating_add(4)..offset.saturating_add(6)) else {
        return ImageInfo {
            format: "PE (truncated)".to_owned(),
            machine: None,
            subsystem: None,
        };
    };
    let machine = u16::from_le_bytes([machine_bytes[0], machine_bytes[1]]);
    let Some(optional_size_bytes) = bytes.get(offset.saturating_add(20)..offset.saturating_add(22))
    else {
        return ImageInfo {
            format: "PE (truncated)".to_owned(),
            machine: Some(machine_label(machine)),
            subsystem: None,
        };
    };
    let optional_size = u16::from_le_bytes([optional_size_bytes[0], optional_size_bytes[1]]);
    let optional = offset.saturating_add(24);
    let magic = bytes
        .get(optional..optional.saturating_add(2))
        .map(|value| u16::from_le_bytes([value[0], value[1]]));
    let format = match magic {
        Some(0x20b) => "PE32+".to_owned(),
        Some(0x10b) => "PE32".to_owned(),
        _ => "PE (unknown optional header)".to_owned(),
    };
    let subsystem = if optional_size >= 70 {
        bytes
            .get(optional.saturating_add(68)..optional.saturating_add(70))
            .map(|value| subsystem_label(u16::from_le_bytes([value[0], value[1]])))
    } else {
        None
    };
    ImageInfo {
        format,
        machine: Some(machine_label(machine)),
        subsystem,
    }
}

/// PE machine 字段转可读标签；未知值保留十六进制。
fn machine_label(machine: u16) -> String {
    match machine {
        0x8664 => "x86_64".to_owned(),
        0xaa64 => "arm64".to_owned(),
        0x014c => "i386".to_owned(),
        0x01c0 => "arm".to_owned(),
        0x01c4 => "armnt".to_owned(),
        0x0200 => "ia64".to_owned(),
        other => format!("unknown(0x{other:04X})"),
    }
}

/// PE subsystem 字段转可读标签；EFI 应用/驱动只说明镜像类型，不证明可启动。
fn subsystem_label(subsystem: u16) -> String {
    match subsystem {
        1 => "native".to_owned(),
        2 => "windows_gui".to_owned(),
        3 => "windows_cui".to_owned(),
        9 => "windows_ce".to_owned(),
        10 => "efi_application".to_owned(),
        11 => "efi_boot_service_driver".to_owned(),
        12 => "efi_runtime_driver".to_owned(),
        13 => "efi_rom".to_owned(),
        other => format!("unknown({other})"),
    }
}

#[cfg(test)]
mod tests {
    use super::{KNOWN_AMD_WIRE3_SHA256, inspect_firmware, parse_image};
    use crate::CancelToken;
    use crate::error::ProbeError;
    use crate::hash::hash_bytes;
    use crate::test_support::TempDir;
    use crate::{ProbeState, RuntimeKeyFile, RuntimeReport};
    use std::time::{Duration, Instant};

    /// 构造最小的 PE32+ EFI 应用头，固定机器类型和子系统解析口径。
    #[test]
    fn parses_pe32_plus_efi_application() {
        let mut bytes = vec![0_u8; 0x200];
        bytes[0..2].copy_from_slice(b"MZ");
        bytes[0x3c..0x40].copy_from_slice(&0x80_u32.to_le_bytes());
        bytes[0x80..0x84].copy_from_slice(b"PE\0\0");
        bytes[0x84..0x86].copy_from_slice(&0x8664_u16.to_le_bytes());
        bytes[0x80 + 20..0x80 + 22].copy_from_slice(&0xf0_u16.to_le_bytes());
        bytes[0x80 + 24..0x80 + 26].copy_from_slice(&0x20b_u16.to_le_bytes());
        bytes[0x80 + 92..0x80 + 94].copy_from_slice(&10_u16.to_le_bytes());
        let info = parse_image(&bytes);
        assert_eq!(info.format, "PE32+");
        assert_eq!(info.machine.as_deref(), Some("x86_64"));
        assert_eq!(info.subsystem.as_deref(), Some("efi_application"));
    }

    /// UEFI 固件卷在偏移 40 处有 `_FVH`，不能误判成 PE。
    #[test]
    fn parses_firmware_volume() {
        let mut bytes = vec![0_u8; 0x100];
        bytes[40..44].copy_from_slice(b"_FVH");
        let info = parse_image(&bytes);
        assert_eq!(info.format, "UEFI firmware volume");
        assert!(info.machine.is_none());
    }

    /// 空文件或随机内容只标记 raw，不 panic。
    #[test]
    fn handles_short_input() {
        assert_eq!(parse_image(b"").format, "raw");
        assert_eq!(parse_image(b"MZ").format, "DOS MZ (truncated)");
    }

    /// 固定检查清单样本哈希，保证识别字符串不被无意改写。
    #[test]
    fn known_sample_hash_is_stable() {
        assert_eq!(KNOWN_AMD_WIRE3_SHA256.len(), 64);
        assert_eq!(
            KNOWN_AMD_WIRE3_SHA256,
            "099deec47100510ca79146d37c0e9431e8341a549678280e19941cc0cea2a8c5"
        );
    }

    /// 真实文件实测：哈希、大小、PE 机器类型/子系统和运行时角色匹配都要落报告。
    #[test]
    fn inspects_a_real_firmware_file() {
        let dir = TempDir::new("firmware-pe");
        let bytes = sample_pe();
        let path = dir.write("stambha.efi", &bytes);
        let digest = hash_bytes(&bytes);
        let runtime = runtime_with_role("stambha_efi", &digest);
        let report = inspect_firmware(
            &path,
            Some(&runtime),
            Instant::now() + Duration::from_secs(10),
            &CancelToken::new(),
        )
        .expect("固件核验不应致命失败");
        assert_eq!(report.state, ProbeState::Available);
        assert_eq!(report.size_bytes, Some(bytes.len() as u64));
        assert_eq!(report.sha256.as_deref(), Some(digest.as_str()));
        assert_eq!(report.format.as_deref(), Some("PE32+"));
        assert_eq!(report.pe_machine.as_deref(), Some("x86_64"));
        assert_eq!(report.pe_subsystem.as_deref(), Some("efi_application"));
        assert_eq!(report.matches_runtime_role.as_deref(), Some("stambha_efi"));
        assert!(report.known_sample.is_none());
    }

    /// 不存在的固件是已确认不可用，不是未知。
    #[test]
    fn missing_firmware_is_unavailable() {
        let dir = TempDir::new("firmware-missing");
        let report = inspect_firmware(
            &dir.path().join("missing.efi"),
            None,
            Instant::now() + Duration::from_secs(10),
            &CancelToken::new(),
        )
        .expect("固件核验不应致命失败");
        assert_eq!(report.state, ProbeState::Unavailable);
        assert!(
            report
                .reason
                .as_deref()
                .is_some_and(|reason| reason.contains("不存在"))
        );
    }

    /// 目录不是固件文件，必须明确拒绝而不是去哈希目录。
    #[test]
    fn directory_is_not_firmware() {
        let dir = TempDir::new("firmware-dir");
        let report = inspect_firmware(
            dir.path(),
            None,
            Instant::now() + Duration::from_secs(10),
            &CancelToken::new(),
        )
        .expect("固件核验不应致命失败");
        assert_eq!(report.state, ProbeState::Unavailable);
    }

    /// 预取消必须直接返回致命错误，不能把未测到当成不可用。
    #[test]
    fn cancelled_firmware_probe() {
        let dir = TempDir::new("firmware-cancel");
        let path = dir.write("stambha.efi", b"MZ");
        let token = CancelToken::new();
        token.cancel();
        let result = inspect_firmware(
            &path,
            None,
            Instant::now() + Duration::from_secs(10),
            &token,
        );
        assert!(matches!(result, Err(ProbeError::Cancelled)));
    }

    /// 期限已过时哈希未完成，状态应为未知而非可用。
    #[test]
    fn expired_deadline_is_unknown() {
        let dir = TempDir::new("firmware-deadline");
        let path = dir.write("stambha.efi", b"MZ");
        let past = Instant::now()
            .checked_sub(Duration::from_secs(1))
            .expect("时间可回退");
        let report =
            inspect_firmware(&path, None, past, &CancelToken::new()).expect("固件核验不应致命失败");
        assert_eq!(report.state, ProbeState::Unknown);
        assert!(
            report
                .reason
                .as_deref()
                .is_some_and(|reason| reason.contains("超时"))
        );
    }

    /// 最小 PE32+ EFI 应用头，供真实文件测试使用。
    fn sample_pe() -> Vec<u8> {
        let mut bytes = vec![0_u8; 0x200];
        bytes[0..2].copy_from_slice(b"MZ");
        bytes[0x3c..0x40].copy_from_slice(&0x80_u32.to_le_bytes());
        bytes[0x80..0x84].copy_from_slice(b"PE\0\0");
        bytes[0x84..0x86].copy_from_slice(&0x8664_u16.to_le_bytes());
        bytes[0x80 + 20..0x80 + 22].copy_from_slice(&0xf0_u16.to_le_bytes());
        bytes[0x80 + 24..0x80 + 26].copy_from_slice(&0x20b_u16.to_le_bytes());
        bytes[0x80 + 92..0x80 + 94].copy_from_slice(&10_u16.to_le_bytes());
        bytes
    }

    /// 构造仅含一个关键文件角色的运行时报告，验证固件对照逻辑。
    fn runtime_with_role(role: &str, sha256: &str) -> RuntimeReport {
        RuntimeReport {
            requested_name: "runtime".to_owned(),
            state: ProbeState::Available,
            reason: None,
            manifest_sha256: Some("00".repeat(32)),
            metadata: None,
            integrity: None,
            key_files: vec![RuntimeKeyFile {
                role: role.to_owned(),
                path: "firmware/stambha.efi".to_owned(),
                declared: true,
                expected_sha256: Some(sha256.to_owned()),
                actual_sha256: Some(sha256.to_owned()),
                size_bytes: Some(1),
                hash_matches: Some(true),
            }],
        }
    }
}
