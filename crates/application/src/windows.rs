// @author kongweiguang
//!
//! Windows 11 x64 来宾能力的只读预检与授权契约。
//!
//! 为什么单独成模块：Windows 11 不是“换个镜像就能启动”的 macOS/Ubuntu 路径。
//! 它要求 UEFI 固件、Secure Boot 策略与 TPM 2.0 同时成立；当前 preview.3 运行时
//! 只包含用于 Ubuntu 的 EDK2 固件，没有经过核验的 Windows 组件。把这些条件放在
//! 一个纯函数里统一计算，界面、CLI/MCP 与将来的安装执行器读同一份结论，任何一层
//! 都不能把“仅已保存配置”显示成“可安装”，也不能通过关闭 Secure Boot 或绕过
//! TPM 让预检变绿。
//!
//! 本模块是纯函数，只计算事实和缺项：不读取用户镜像内容、不启动进程、不写磁盘。
//! 宿主事实来自 P06 只读探测报告（管理器层按需启动固定的只读 PowerShell/Vulkan
//! 探测子进程，并通过取消令牌收敛旧任务）；镜像事实来自镜像库已解析的 WIM/ESD/EFI
//! 元数据；经核验组件只有显式传入 `true` 才成立，生产装配当前固定传入空组件集。

use crate::host::{FirmwareMode, HostReport, Outcome, PlatformSecurityFacts, TpmFacts};
use crate::image::ImageWindowsMedia;
use serde::{Deserialize, Serialize};
use taovm_domain::{
    GuestArch, GuestFamily, GuestProfile, HostPlatform, ImageArch, ImageBinding, ImageTrust,
    MachineId,
};

/// Windows 11 x64 来宾最低逻辑处理器数（Microsoft 官方最低要求）。
pub const WINDOWS_11_MIN_CPU: u16 = 2;
/// Windows 11 x64 来宾最低内存（MiB）。低于此值可以保存配置，但不能声称可安装。
pub const WINDOWS_11_MIN_MEMORY_MIB: u64 = 4_096;
/// Windows 11 x64 来宾最低系统盘容量（GiB）。
pub const WINDOWS_11_MIN_DISK_GIB: u64 = 64;
/// 宿主物理可用内存与可用提交都必须覆盖来宾内存加这个余量。
pub const WINDOWS_HOST_MEMORY_MARGIN_MIB: u64 = 2 * 1024;
/// 宿主数据盘为来宾系统盘之外保留的安装余量（GiB）。
pub const WINDOWS_HOST_DISK_HEADROOM_GIB: u64 = 4;

/// 预检项状态。`Unverified` 与失败分开：没有取得宿主事实时不能假装通过。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WindowsCheckStatus {
    Pass,
    Warn,
    Fail,
    Unverified,
}

impl WindowsCheckStatus {
    /// 稳定的中文标签；颜色之外必须有文字。
    pub const fn label(self) -> &'static str {
        match self {
            Self::Pass => "通过",
            Self::Warn => "警告",
            Self::Fail => "失败",
            Self::Unverified => "未验证",
        }
    }
}

/// 一条预检结论。`remediation` 是下一步，不是重复错误。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowsCheck {
    /// 稳定检查编号（`WIN-xxx`），界面和证据都按编号回读。
    pub id: String,
    pub status: WindowsCheckStatus,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
}

/// 明确缺口。缺少已核验组件时必须同时给出原因与下一步，不能只给一个 false。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowsGap {
    pub id: String,
    pub summary: String,
    pub next_step: String,
}

/// 用户对一次 Windows 安装的显式授权。字段私有且没有默认构造，避免在界面/
/// 调用方之外拼出一份半授权再传给后端。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowsInstallAuthorization {
    windows_license_confirmed: bool,
    trusted_media_confirmed: bool,
    no_bypass_confirmed: bool,
}

impl WindowsInstallAuthorization {
    /// 记录三项用户确认；构造本身不判断对错，后续 `all_confirmed` 决定门禁。
    pub const fn new(
        windows_license_confirmed: bool,
        trusted_media_confirmed: bool,
        no_bypass_confirmed: bool,
    ) -> Self {
        Self {
            windows_license_confirmed,
            trusted_media_confirmed,
            no_bypass_confirmed,
        }
    }

    /// 三项必须同时为真；任一项缺失都不能开始安装。
    pub const fn all_confirmed(self) -> bool {
        self.windows_license_confirmed && self.trusted_media_confirmed && self.no_bypass_confirmed
    }

    /// 供界面逐项显示的固定顺序与文案。
    pub const fn items(self) -> [(bool, &'static str); 3] {
        [
            (
                self.windows_license_confirmed,
                "我已自行确认 Windows 授权、版本与 ISO 来源可信",
            ),
            (
                self.trusted_media_confirmed,
                "我确认安装介质来自可信来源，摘要语义不代表官方签名校验",
            ),
            (
                self.no_bypass_confirmed,
                "我理解需要 UEFI + Secure Boot + TPM 2.0，不会要求关闭或绕过",
            ),
        ]
    }

    /// 未确认项的固定文案；错误提示与界面使用同一组句子。
    pub fn missing_items(self) -> Vec<&'static str> {
        self.items()
            .into_iter()
            .filter_map(|(confirmed, label)| (!confirmed).then_some(label))
            .collect()
    }
}

/// 一次安装请求。授权、机器修订号在读取机器/探测宿主之前校验。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowsInstallRequest {
    pub machine_id: MachineId,
    pub expected_revision: u64,
    pub authorization: WindowsInstallAuthorization,
}

/// 只读探测报告映射出的宿主事实。所有缺失值保持 `None`/三态，不把未测写成
/// 通过；`from_report` 不启动任何进程，只读取调用方已取得的报告。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowsHostFacts {
    pub firmware_mode: FirmwareMode,
    pub secure_boot: Outcome<bool>,
    pub tpm: Outcome<TpmFacts>,
    pub cpu_logical_threads: Option<u32>,
    pub physical_available_mib: Option<u64>,
    pub commit_available_mib: Option<u64>,
    pub commit_limit_mib: Option<u64>,
    pub data_disk_free_bytes: Option<u64>,
    pub whpx_api_present: Option<bool>,
    pub whpx_optional_feature: Option<crate::host::FeatureState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

impl WindowsHostFacts {
    /// 从 P06 报告提取预检所需事实；不可用/未知分区保留原因，不推断能力。
    pub fn from_report(report: &HostReport) -> Self {
        let cpu_logical_threads = report.cpu.value().map(|cpu| cpu.logical_threads);
        let (physical_available_mib, commit_available_mib, commit_limit_mib) = match &report.memory
        {
            Outcome::Available { value } => (
                Some(value.free_physical_bytes / (1024 * 1024)),
                value
                    .available_commit_bytes
                    .map(|bytes| bytes / (1024 * 1024)),
                value.commit_limit_bytes.map(|bytes| bytes / (1024 * 1024)),
            ),
            _ => (None, None, None),
        };
        let data_disk_free_bytes = report.data_disk.value().map(|disk| disk.free_bytes);
        let whpx_api_present = report
            .whpx
            .value()
            .and_then(|whpx| whpx.api_hypervisor_present);
        let whpx_optional_feature = report.whpx.value().and_then(|whpx| whpx.optional_feature);
        let (firmware_mode, secure_boot, tpm, mut notes) = match &report.platform_security {
            Outcome::Available { value } => security_parts(value),
            Outcome::Unavailable { reason } => (
                FirmwareMode::Unknown,
                Outcome::unavailable(reason.clone()),
                Outcome::unavailable(reason.clone()),
                vec![reason.clone()],
            ),
            Outcome::Unknown { reason } => (
                FirmwareMode::Unknown,
                Outcome::unknown(reason.clone()),
                Outcome::unknown(reason.clone()),
                vec![reason.clone()],
            ),
        };
        for (label, outcome) in [
            ("处理器", report.cpu.reason()),
            ("内存", report.memory.reason()),
            ("数据盘", report.data_disk.reason()),
        ] {
            if let Some(reason) = outcome {
                notes.push(format!("{label}事实：{reason}"));
            }
        }
        if let Some(note) = report.whpx.reason() {
            notes.push(format!("WHPX 事实：{note}"));
        }
        Self {
            firmware_mode,
            secure_boot,
            tpm,
            cpu_logical_threads,
            physical_available_mib,
            commit_available_mib,
            commit_limit_mib,
            data_disk_free_bytes,
            whpx_api_present,
            whpx_optional_feature,
            note: if notes.is_empty() {
                None
            } else {
                Some(notes.join("；"))
            },
        }
    }

    /// 测试或未执行探测时的保守事实：所有结果未知，不伪造宿主能力。
    pub fn unmeasured(reason: impl Into<String>) -> Self {
        let reason = reason.into();
        Self {
            firmware_mode: FirmwareMode::Unknown,
            secure_boot: Outcome::unknown(reason.clone()),
            tpm: Outcome::unknown(reason.clone()),
            cpu_logical_threads: None,
            physical_available_mib: None,
            commit_available_mib: None,
            commit_limit_mib: None,
            data_disk_free_bytes: None,
            whpx_api_present: None,
            whpx_optional_feature: None,
            note: Some(reason),
        }
    }
}

/// Splits the measured security section without losing unknown/unavailable states.
fn security_parts(
    facts: &PlatformSecurityFacts,
) -> (FirmwareMode, Outcome<bool>, Outcome<TpmFacts>, Vec<String>) {
    let mut notes = Vec::new();
    if let Some(note) = facts.note.as_ref().filter(|note| !note.is_empty()) {
        notes.push(note.clone());
    }
    (
        facts.firmware_mode,
        facts.secure_boot.clone(),
        facts.tpm.clone(),
        notes,
    )
}

/// 摘要/校验显示状态。必须区分没有选择镜像、已选但尚未计算、只有本地值与
/// 与期望值比对通过；界面不得在未选择镜像时声称“已计算 SHA-256”。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WindowsImageDigestState {
    #[default]
    NotSelected,
    NotComputed,
    LocalDigest,
    Verified,
    /// ISO 只能使用本地摘要或用户期望摘要，内置 Apple 参考记录不适用。
    InvalidReference,
}

impl WindowsImageDigestState {
    /// 稳定、可直接展示的中文文案；每种状态都明确是否选择了镜像、是否
    /// 计算了摘要以及是否与期望值核验过，不把本地值写成官方结论。
    pub const fn label(self) -> &'static str {
        match self {
            Self::NotSelected => "未选择镜像（未计算 SHA-256）",
            Self::NotComputed => "已选择镜像，尚未计算 SHA-256",
            Self::LocalDigest => "已有本地 SHA-256（未与官方校验值比对）",
            Self::Verified => "已核验：与提供的期望 SHA-256 一致（非官方来源）",
            Self::InvalidReference => "ISO 不能使用内置 Apple 参考记录；摘要记录不予采信",
        }
    }
}

/// 镜像库解析出的 Windows 安装镜像证据；摘要状态是历史记录，不代表官方来源。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowsImageEvidence {
    pub name: String,
    pub version: String,
    pub build: String,
    pub architectures: Vec<ImageArch>,
    pub trust: ImageTrust,
    /// 是否有可用的本地 SHA-256 记录；缺失时保持“未计算”，绝不伪造摘要。
    #[serde(default)]
    pub has_local_digest: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media: Option<ImageWindowsMedia>,
    pub boot_uefi: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub efi_boot_file: Option<String>,
    /// 绑定可用且镜像自身通过识别检查；不包含“已安装”含义。
    pub bindable: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bind_note: Option<String>,
}

/// 经核验组件事实。只有可验证的组件来源才能把这些字段设为 true；生产装配
/// 当前传入 [`Self::none`]，因为 preview.3 只有 Ubuntu 的 EDK2，Windows 不能
/// 冒用未验证固件。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowsComponentEvidence {
    pub uefi_firmware_verified: bool,
    pub secure_boot_verified: bool,
    pub tpm2_verified: bool,
    pub install_execution_connected: bool,
}

impl WindowsComponentEvidence {
    /// 当前产品装配的真实事实：没有经核验的 Windows UEFI/Secure Boot/TPM 2.0
    /// 组件，也没有 Windows 安装执行器。任何界面都不能把它显示成可用。
    pub const fn none() -> Self {
        Self {
            uefi_firmware_verified: false,
            secure_boot_verified: false,
            tpm2_verified: false,
            install_execution_connected: false,
        }
    }
}

/// 纯函数预检输入。所有字段都是已经读取到的事实，不在这里触发 I/O。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowsPreflightInput {
    pub machine_id: MachineId,
    pub guest: GuestProfile,
    pub host_platform: HostPlatform,
    pub cpu_count: u16,
    pub memory_mib: u64,
    pub disk_gib: u64,
    pub image: Option<WindowsImageEvidence>,
    pub host: WindowsHostFacts,
    pub components: WindowsComponentEvidence,
}

/// 预检结果。`installable` 只有在镜像、宿主事实、资源、经核验组件、安装执行
/// 适配器与显式授权全部成立时才为 true；缺任何一项都必须明确说明缺口与下一步。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowsPreflightResult {
    pub machine_id: MachineId,
    pub supported: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocker: Option<String>,
    /// 仅已保存配置、尚未达到安装条件时为 true；不能用它代替“已安装”。
    pub configuration_only: bool,
    /// 稳定的安装状态文案；始终明确“未安装”或“尚未执行”。
    pub installation_label: String,
    /// 所有前置证据（含经核验组件、资源与执行适配器）通过；仍需授权才能开始。
    pub prerequisites_met: bool,
    /// 本次请求是否携带完整授权；只读状态查询恒为 false。
    pub install_authorized: bool,
    pub authorization_required: bool,
    pub execution_connected: bool,
    /// 全部前置条件与显式授权同时成立时才为 true。
    pub installable: bool,
    pub image_ready: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_build: Option<String>,
    pub image_trust: ImageTrust,
    /// 区分未选择/未计算/已有本地值/已核验，避免把默认枚举误显示成已计算。
    #[serde(default)]
    pub image_digest_state: WindowsImageDigestState,
    pub image_trust_label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_media: Option<ImageWindowsMedia>,
    /// EFI 证据只在 El Torito EFI 条目与启动文件同时成立时为真；仅用于简短事实展示。
    #[serde(default)]
    pub image_boot_uefi: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_efi_boot_file: Option<String>,
    pub verified_uefi_firmware: bool,
    pub verified_secure_boot: bool,
    pub verified_tpm2: bool,
    pub host_firmware: FirmwareMode,
    pub host_secure_boot: Option<bool>,
    pub host_tpm_present: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_tpm_version: Option<String>,
    pub host_tpm_ready: Option<bool>,
    pub whpx_ready: Option<bool>,
    pub checks: Vec<WindowsCheck>,
    pub gaps: Vec<WindowsGap>,
    pub blocking: Vec<String>,
    pub notes: Vec<String>,
}

impl WindowsPreflightResult {
    /// 不适用于该家族/宿主时的诚实答复：支持为 false、没有任何可安装结论。
    pub fn unavailable(machine_id: MachineId, reason: impl Into<String>) -> Self {
        let reason = reason.into();
        Self {
            machine_id,
            supported: false,
            blocker: Some(reason.clone()),
            configuration_only: true,
            installation_label: format!("不适用：{reason}"),
            prerequisites_met: false,
            install_authorized: false,
            authorization_required: true,
            execution_connected: false,
            installable: false,
            image_ready: false,
            image_name: None,
            image_version: None,
            image_build: None,
            image_trust: ImageTrust::Unverified,
            image_digest_state: WindowsImageDigestState::NotSelected,
            image_trust_label: WindowsImageDigestState::NotSelected.label().to_owned(),
            image_media: None,
            image_boot_uefi: false,
            image_efi_boot_file: None,
            verified_uefi_firmware: false,
            verified_secure_boot: false,
            verified_tpm2: false,
            host_firmware: FirmwareMode::Unknown,
            host_secure_boot: None,
            host_tpm_present: None,
            host_tpm_version: None,
            host_tpm_ready: None,
            whpx_ready: None,
            checks: vec![WindowsCheck {
                id: "WIN-000".to_owned(),
                status: WindowsCheckStatus::Fail,
                summary: reason,
                remediation: Some("选择 Windows 11 x64 来宾并在 Windows x64 宿主上重试".to_owned()),
            }],
            gaps: Vec::new(),
            blocking: Vec::new(),
            notes: vec!["只读状态；未安装、未执行介质、未启动虚拟机".to_owned()],
        }
    }

    /// 摘要状态文案。Windows ISO 永远不属于内置 Apple 参考表。
    pub fn trust_label(&self) -> &str {
        &self.image_trust_label
    }
}

/// 仅规范化 SHA-256 本地值是否存在；不比较文件内容，也不把空值或截断值
/// 当成已计算摘要。
fn windows_has_valid_local_digest(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// 从明确的摘要存在性与信任枚举计算四态；内置 Apple 参考记录对 ISO 是
/// 非法来源声明，单独标为不可采信而不是“已核验”。
pub const fn windows_digest_state(
    has_local_digest: bool,
    trust: ImageTrust,
) -> WindowsImageDigestState {
    if matches!(trust, ImageTrust::ReferenceVerified) {
        WindowsImageDigestState::InvalidReference
    } else if !has_local_digest {
        WindowsImageDigestState::NotComputed
    } else if matches!(trust, ImageTrust::VerifiedDigest) {
        WindowsImageDigestState::Verified
    } else {
        WindowsImageDigestState::LocalDigest
    }
}

/// 从机器绑定推导界面在预检结果到达前后都能使用的摘要状态；未绑定即
/// 未选择，摘要值缺失即未计算。
pub fn windows_digest_state_from_binding(
    binding: Option<&ImageBinding>,
) -> WindowsImageDigestState {
    let Some(binding) = binding else {
        return WindowsImageDigestState::NotSelected;
    };
    windows_digest_state(
        windows_has_valid_local_digest(&binding.content_sha256),
        binding.trust,
    )
}

/// 镜像摘要语义：本地哈希、用户期望摘要一致、与官方来源是不同事实。
/// Windows 没有内置官方参考表，所以 `ReferenceVerified` 对 ISO 只能是错误输入。
pub fn windows_trust_label(trust: ImageTrust) -> String {
    windows_digest_state(true, trust).label().to_owned()
}

/// 是否属于必须通过才能视为前置条件满足的检查。宿主 Secure Boot/TPM 是实际
/// 状态记录，授权是独立门禁；这两类警告不会让结果假称为满足。
fn is_required_check(id: &str) -> bool {
    !matches!(id, "WIN-011" | "WIN-012" | "WIN-050")
}

/// 计算 Windows 11 x64 只读预检。`authorization` 为 `None` 表示只读状态查询，
/// 此时 `installable` 恒为 false；开始安装的调用方必须传入用户逐项确认的授权。
pub fn evaluate_windows_preflight(
    input: &WindowsPreflightInput,
    authorization: Option<WindowsInstallAuthorization>,
) -> WindowsPreflightResult {
    if input.guest.family != GuestFamily::Windows || input.guest.arch != GuestArch::X86_64 {
        return WindowsPreflightResult::unavailable(
            input.machine_id,
            format!(
                "Windows 11 x64 预检只适用于 Windows x86_64 来宾；当前是 {}",
                input.guest
            ),
        );
    }
    if input.host_platform != HostPlatform::WindowsX64 {
        return WindowsPreflightResult::unavailable(
            input.machine_id,
            format!(
                "Windows 11 x64 预检只在 Windows x64 宿主上接入；当前宿主是 {}",
                input.host_platform
            ),
        );
    }
    let mut checks = Vec::new();
    let mut gaps = Vec::new();

    // 1. Guest configuration minimum. Saving a smaller configuration is still
    // allowed by the domain, but it must not be called installable.
    let mut deficits = Vec::new();
    if input.cpu_count < WINDOWS_11_MIN_CPU {
        deficits.push(format!(
            "CPU {} 核（至少 {} 核）",
            input.cpu_count, WINDOWS_11_MIN_CPU
        ));
    }
    if input.memory_mib < WINDOWS_11_MIN_MEMORY_MIB {
        deficits.push(format!(
            "内存 {} MiB（至少 {} MiB）",
            input.memory_mib, WINDOWS_11_MIN_MEMORY_MIB
        ));
    }
    if input.disk_gib < WINDOWS_11_MIN_DISK_GIB {
        deficits.push(format!(
            "磁盘 {} GiB（至少 {} GiB）",
            input.disk_gib, WINDOWS_11_MIN_DISK_GIB
        ));
    }
    checks.push(WindowsCheck {
        id: "WIN-001".to_owned(),
        status: if deficits.is_empty() {
            WindowsCheckStatus::Pass
        } else {
            WindowsCheckStatus::Fail
        },
        summary: if deficits.is_empty() {
            format!(
                "{} 核 · {} MiB · {} GiB",
                input.cpu_count, input.memory_mib, input.disk_gib
            )
        } else {
            format!("来宾配置低于 Windows 11 最低要求：{}", deficits.join("、"))
        },
        remediation: (!deficits.is_empty())
            .then(|| "在配置页提高 CPU/内存/磁盘到最低要求；保存配置仍可保留".to_owned()),
    });

    // 2-5. Image facts. No image content is read here; facts come from the
    // catalog row produced by the bounded ISO inspector.
    let image = input.image.as_ref();
    // A Windows 11 x64 binding must prove exactly x86_64; a hand-built or
    // mixed-architecture input cannot satisfy the contract through `bindable`
    // alone. `image_ready` is also an explicit required prerequisite below.
    let image_x64_only = image.is_some_and(|image| {
        image.architectures.contains(&ImageArch::X86_64)
            && image
                .architectures
                .iter()
                .all(|arch| *arch == ImageArch::X86_64)
    });
    let image_ready = image_x64_only
        && image.is_some_and(|image| {
            image.bindable
                && image.media.as_ref().is_some_and(|media| {
                    media.is_windows_11
                        && !media.format_label.is_empty()
                        && !media.entry.is_empty()
                        && !media.edition.is_empty()
                        && media.version == "Windows 11"
                })
                && image.boot_uefi
                && image.efi_boot_file.is_some()
        });
    checks.push(WindowsCheck {
        id: "WIN-002".to_owned(),
        status: if image_ready {
            WindowsCheckStatus::Pass
        } else {
            WindowsCheckStatus::Fail
        },
        summary: match image {
            Some(image) if image_ready => {
                format!(
                    "已绑定 {} · {} ({}) · x86_64",
                    image.name, image.version, image.build
                )
            }
            Some(_) if !image_x64_only => {
                "绑定的镜像架构不是唯一的 x86_64；不能用于 Windows 11 x64 建机".to_owned()
            }
            Some(image) if image.bindable => image
                .bind_note
                .clone()
                .unwrap_or_else(|| "绑定的镜像缺少 Windows 11 x64 安装卷或 UEFI 启动证据".to_owned()),
            Some(image) => image
                .bind_note
                .clone()
                .unwrap_or_else(|| "绑定的镜像不是可用的 Windows 11 x64 安装 ISO".to_owned()),
            None => "尚未绑定 Windows 11 安装镜像".to_owned(),
        },
        remediation: (!image_ready).then(|| {
            "在镜像库导入或重新校验唯一的 Windows 11 x64 ISO（含 UEFI 证据），并在概览的安装镜像卡片重新绑定"
                .to_owned()
        }),
    });
    let media = image.and_then(|image| image.media.as_ref());
    let media_ok = image_x64_only
        && media.is_some_and(|media| {
            media.is_windows_11
                && !media.format_label.is_empty()
                && !media.entry.is_empty()
                && !media.edition.is_empty()
                && media.version == "Windows 11"
        });
    checks.push(WindowsCheck {
        id: "WIN-003".to_owned(),
        status: if media_ok {
            WindowsCheckStatus::Pass
        } else {
            WindowsCheckStatus::Fail
        },
        summary: match media {
            Some(media) if media_ok => format!(
                "Windows 安装卷：{}（{}）· {} · {} 个版本 · {} · x86_64",
                media.format_label, media.entry, media.version, media.edition_count, media.build
            ),
            Some(media) if !image_x64_only => format!(
                "Windows 安装卷架构不是唯一的 x86_64：{} · {} · {}",
                media.format_label, media.version, media.build
            ),
            Some(media) => format!(
                "Windows 安装卷不是受支持的 Windows 11 x64 客户端镜像：{} · {} · {}",
                media.format_label, media.version, media.build
            ),
            None => "未从 ISO 的 WIM/ESD 元数据识别出 Windows 11 安装卷".to_owned(),
        },
        remediation: (!media_ok).then(|| {
            "选择包含 sources/install.wim 或 install.esd 且版本/架构可验证为 Windows 11 x64 的官方 ISO"
                .to_owned()
        }),
    });
    let efi_ok = image.is_some_and(|image| image.boot_uefi && image.efi_boot_file.is_some());
    checks.push(WindowsCheck {
        id: "WIN-004".to_owned(),
        status: if efi_ok {
            WindowsCheckStatus::Pass
        } else {
            WindowsCheckStatus::Fail
        },
        summary: match image.and_then(|image| image.efi_boot_file.as_deref()) {
            Some(file) if efi_ok => format!("UEFI 启动证据：{file}"),
            _ => "未发现可验证的 UEFI/EFI 启动路径".to_owned(),
        },
        remediation: (!efi_ok).then(|| {
            "换用同时提供 EFI El Torito 入口与 EFI/BOOT/BOOTX64.EFI（或 efisys.bin）的 Windows 11 ISO；不会关闭或旁路 Secure Boot 来迁就介质"
                .to_owned()
        }),
    });
    let trust = image
        .map(|image| image.trust)
        .unwrap_or(ImageTrust::Unverified);
    let digest_state = match image {
        None => WindowsImageDigestState::NotSelected,
        Some(image) => windows_digest_state(image.has_local_digest, image.trust),
    };
    // Local-only SHA-256 is not source evidence. Without a built-in Windows
    // official digest/signature table, only a digest matched against the
    // caller-supplied expected SHA-256 may pass this prerequisite; it is still
    // labeled non-official and remains subject to explicit user confirmation.
    let digest_ok = image
        .is_some_and(|image| image.has_local_digest && image.trust == ImageTrust::VerifiedDigest);
    checks.push(WindowsCheck {
        id: "WIN-005".to_owned(),
        status: if digest_ok {
            WindowsCheckStatus::Pass
        } else {
            WindowsCheckStatus::Fail
        },
        summary: match image {
            Some(_) if trust == ImageTrust::ReferenceVerified => {
                "ISO 记录错误地声称命中内置 Apple 参考记录；不予采信".to_owned()
            }
            Some(image) if !image.has_local_digest => {
                "尚未计算本地 SHA-256，没有可用的摘要记录".to_owned()
            }
            Some(_) if trust == ImageTrust::VerifiedDigest => {
                "摘要状态：导入/校验时与用户提供的期望 SHA-256 一致（非官方来源）".to_owned()
            }
            Some(_) => {
                "仅有本地 SHA-256，未与用户提供的期望摘要比对；不能作为可安装来源证据"
                    .to_owned()
            }
            None => "尚未绑定镜像，没有摘要状态".to_owned(),
        },
        remediation: (!digest_ok).then(|| {
            "在镜像库重新校验 ISO 时填写微软公布的期望 SHA-256 并核对一致；TaoVM 目前不内置 Windows 官方摘要表或签名校验，仅本地摘要不足以通过"
                .to_owned()
        }),
    });

    // 6. Actual host firmware/Secure Boot/TPM facts from the read-only probe.
    checks.push(WindowsCheck {
        id: "WIN-010".to_owned(),
        status: match input.host.firmware_mode {
            FirmwareMode::Uefi => WindowsCheckStatus::Pass,
            FirmwareMode::Bios => WindowsCheckStatus::Fail,
            FirmwareMode::Unknown => WindowsCheckStatus::Unverified,
        },
        summary: match input.host.firmware_mode {
            FirmwareMode::Uefi => "宿主固件：UEFI".to_owned(),
            FirmwareMode::Bios => {
                "宿主固件：BIOS/Legacy，不满足 Windows 11 x64 验收范围".to_owned()
            }
            FirmwareMode::Unknown => "无法确认宿主固件类型".to_owned(),
        },
        remediation: (input.host.firmware_mode != FirmwareMode::Uefi).then(|| {
            "在 UEFI 宿主上重新运行只读预检；TaoVM 不会把 BIOS 伪装成 UEFI 或关闭 Secure Boot"
                .to_owned()
        }),
    });
    let host_sb_summary = match &input.host.secure_boot {
        Outcome::Available { value: true } => (
            "宿主 Secure Boot：已启用".to_owned(),
            WindowsCheckStatus::Pass,
        ),
        Outcome::Available { value: false } => (
            "宿主 Secure Boot：未启用（实际事实；来宾 Secure Boot 仍需经核验策略）".to_owned(),
            WindowsCheckStatus::Warn,
        ),
        Outcome::Unavailable { reason } => (
            format!("宿主 Secure Boot 不可用：{reason}"),
            WindowsCheckStatus::Warn,
        ),
        Outcome::Unknown { reason } => (
            format!("无法确认宿主 Secure Boot：{reason}"),
            WindowsCheckStatus::Unverified,
        ),
    };
    checks.push(WindowsCheck {
        id: "WIN-011".to_owned(),
        status: host_sb_summary.1,
        summary: host_sb_summary.0,
        remediation: None,
    });
    let host_tpm_status = match &input.host.tpm {
        Outcome::Available { value } if value.present && value.is_2_0 && value.ready => (
            format!("宿主 TPM 2.0 已就绪：{}", value.version_label()),
            WindowsCheckStatus::Pass,
        ),
        Outcome::Available { value } if value.present => (
            format!(
                "宿主 TPM 存在但未证明为已启用/已激活的 2.0：{} · enabled={:?} · activated={:?}",
                value.version_label(),
                value.enabled,
                value.activated
            ),
            WindowsCheckStatus::Warn,
        ),
        Outcome::Available { value } => (
            format!("未检测到宿主 TPM（{}）", value.version_label()),
            WindowsCheckStatus::Warn,
        ),
        Outcome::Unavailable { reason } => (
            format!("宿主 TPM 不可用：{reason}"),
            WindowsCheckStatus::Warn,
        ),
        Outcome::Unknown { reason } => (
            format!("无法确认宿主 TPM：{reason}"),
            WindowsCheckStatus::Unverified,
        ),
    };
    checks.push(WindowsCheck {
        id: "WIN-012".to_owned(),
        status: host_tpm_status.1,
        summary: host_tpm_status.0,
        remediation: None,
    });
    let whpx_status = match input.host.whpx_api_present {
        Some(true) => WindowsCheckStatus::Pass,
        Some(false) => WindowsCheckStatus::Fail,
        None => WindowsCheckStatus::Unverified,
    };
    let whpx_summary = match input.host.whpx_api_present {
        Some(true) => "WHPX API 报告 hypervisor 存在".to_owned(),
        Some(false) => "WHPX API 明确报告 hypervisor 不存在".to_owned(),
        None => "未能取得 WHPX API 事实".to_owned(),
    };
    checks.push(WindowsCheck {
        id: "WIN-013".to_owned(),
        status: whpx_status,
        summary: match input.host.whpx_optional_feature {
            Some(feature) => format!("{whpx_summary} · 可选功能：{}", feature.label()),
            None => whpx_summary,
        },
        remediation: (whpx_status != WindowsCheckStatus::Pass)
            .then(|| "在设置·运行环境重新检测 WHPX 与硬件虚拟化；不降级到纯软件模拟".to_owned()),
    });

    // 7. Host resource headroom computed from actual probe facts.
    let host_cpu_ok = match input.host.cpu_logical_threads {
        Some(threads) if threads >= u32::from(input.cpu_count) => (
            WindowsCheckStatus::Pass,
            format!("宿主逻辑线程 {threads} ≥ 来宾 vCPU {}", input.cpu_count),
        ),
        Some(threads) => (
            WindowsCheckStatus::Fail,
            format!("宿主逻辑线程 {threads} 少于来宾 vCPU {}", input.cpu_count),
        ),
        None => (
            WindowsCheckStatus::Unverified,
            "未取得宿主处理器拓扑".to_owned(),
        ),
    };
    checks.push(WindowsCheck {
        id: "WIN-020".to_owned(),
        status: host_cpu_ok.0,
        summary: host_cpu_ok.1,
        remediation: (host_cpu_ok.0 != WindowsCheckStatus::Pass)
            .then(|| "减少来宾 vCPU 或在处理器资源充足的宿主上重试预检".to_owned()),
    });
    let required_memory = input
        .memory_mib
        .saturating_add(WINDOWS_HOST_MEMORY_MARGIN_MIB);
    let memory_known =
        input.host.physical_available_mib.is_some() && input.host.commit_available_mib.is_some();
    let memory_fail = input
        .host
        .physical_available_mib
        .is_some_and(|available| available < required_memory)
        || input
            .host
            .commit_available_mib
            .is_some_and(|available| available < required_memory);
    let memory_status = if memory_fail {
        WindowsCheckStatus::Fail
    } else if memory_known {
        WindowsCheckStatus::Pass
    } else {
        WindowsCheckStatus::Unverified
    };
    checks.push(WindowsCheck {
        id: "WIN-021".to_owned(),
        status: memory_status,
        summary: format!(
            "宿主内存：物理可用 {} MiB · 可用提交 {} MiB · 需要来宾 {} MiB + {} MiB 余量",
            input
                .host
                .physical_available_mib
                .map_or_else(|| "未测".to_owned(), |value| value.to_string()),
            input
                .host
                .commit_available_mib
                .map_or_else(|| "未测".to_owned(), |value| value.to_string()),
            input.memory_mib,
            WINDOWS_HOST_MEMORY_MARGIN_MIB
        ),
        remediation: (memory_status != WindowsCheckStatus::Pass)
            .then(|| "关闭占用内存的程序、降低来宾内存或换足量内存宿主后重新预检".to_owned()),
    });
    let required_disk_bytes = input
        .disk_gib
        .saturating_add(WINDOWS_HOST_DISK_HEADROOM_GIB)
        .saturating_mul(1024 * 1024 * 1024);
    let disk_status = match input.host.data_disk_free_bytes {
        Some(free) if free >= required_disk_bytes => WindowsCheckStatus::Pass,
        Some(_) => WindowsCheckStatus::Fail,
        None => WindowsCheckStatus::Unverified,
    };
    checks.push(WindowsCheck {
        id: "WIN-022".to_owned(),
        status: disk_status,
        summary: match input.host.data_disk_free_bytes {
            Some(free) => format!(
                "数据盘可用 {:.1} GiB；需要来宾 {} GiB + {} GiB 余量",
                free as f64 / (1024.0 * 1024.0 * 1024.0),
                input.disk_gib,
                WINDOWS_HOST_DISK_HEADROOM_GIB
            ),
            None => format!(
                "未取得数据盘可用空间；需要来宾 {} GiB + {} GiB 余量",
                input.disk_gib, WINDOWS_HOST_DISK_HEADROOM_GIB
            ),
        },
        remediation: (disk_status != WindowsCheckStatus::Pass)
            .then(|| "释放数据盘空间或换到有足够空间的卷后重新预检；不会清理用户数据".to_owned()),
    });

    // 8. Verified components. Missing components are explicit gaps with next
    // steps; preview.3's Ubuntu EDK2 is never accepted as Windows firmware.
    let component_checks = [
        (
            "WIN-030",
            input.components.uefi_firmware_verified,
            "经核验的 Windows 11 x64 UEFI 固件",
            "缺少经核验的 Windows 11 x64 UEFI 固件；现有 preview.3 仅包含用于 Ubuntu 的 EDK2，不能冒用为 Windows 固件",
            "当前版本未提供经核验的 Windows UEFI 固件组件；无需勾选授权或重复预检，也不要复用 preview.3 的 EDK2",
        ),
        (
            "WIN-031",
            input.components.secure_boot_verified,
            "经核验的 Windows Secure Boot 策略/变量模板",
            "缺少经核验的 Windows Secure Boot 策略/变量模板；不会关闭 Secure Boot 或绕过签名校验",
            "当前版本未提供经核验的 Secure Boot 策略/变量模板；无需重复预检，也不会关闭 Secure Boot 作为替代",
        ),
        (
            "WIN-032",
            input.components.tpm2_verified,
            "经核验的 TPM 2.0 组件",
            "缺少经核验的 TPM 2.0 组件；不会绕过 TPM 2.0 或删除其要求",
            "当前版本未提供经核验的 TPM 2.0 组件；无需重复预检，也不会绕过或伪造 TPM 2.0",
        ),
    ];
    for (id, verified, label, gap_summary, next_step) in component_checks {
        checks.push(WindowsCheck {
            id: id.to_owned(),
            status: if verified {
                WindowsCheckStatus::Pass
            } else {
                WindowsCheckStatus::Fail
            },
            summary: if verified {
                format!("{label}：已核验")
            } else {
                gap_summary.to_owned()
            },
            remediation: (!verified).then(|| next_step.to_owned()),
        });
        if !verified {
            gaps.push(WindowsGap {
                id: id.to_owned(),
                summary: gap_summary.to_owned(),
                next_step: next_step.to_owned(),
            });
        }
    }
    let execution_ok = input.components.install_execution_connected;
    checks.push(WindowsCheck {
        id: "WIN-040".to_owned(),
        status: if execution_ok {
            WindowsCheckStatus::Pass
        } else {
            WindowsCheckStatus::Fail
        },
        summary: if execution_ok {
            "Windows 11 安装执行适配器已接入".to_owned()
        } else {
            "Windows 11 安装执行尚未接入；当前只能保存配置与做只读预检".to_owned()
        },
        remediation: (!execution_ok).then(|| {
            "当前版本尚未接入 Windows 11 安装执行器；无需勾选授权或重复预检，仅支持保存配置与只读检查"
                .to_owned()
        }),
    });
    if !execution_ok {
        gaps.push(WindowsGap {
            id: "WIN-040".to_owned(),
            summary: "Windows 11 安装执行尚未接入；当前只能保存配置与做只读预检".to_owned(),
            next_step: "当前版本尚未接入 Windows 11 安装执行器；无需勾选授权或重复预检，仅支持保存配置与只读检查"
                .to_owned(),
        });
    }

    // 9. Authorization is a separate gate, not an item that can substitute for
    // missing firmware/Secure Boot/TPM components.
    let install_authorized = authorization.is_some_and(WindowsInstallAuthorization::all_confirmed);
    let missing_auth = authorization
        .map(WindowsInstallAuthorization::missing_items)
        .unwrap_or_else(|| WindowsInstallAuthorization::new(false, false, false).missing_items());
    checks.push(WindowsCheck {
        id: "WIN-050".to_owned(),
        status: if install_authorized {
            WindowsCheckStatus::Pass
        } else {
            WindowsCheckStatus::Warn
        },
        summary: if install_authorized {
            "本次 Windows 安装授权已逐项确认".to_owned()
        } else {
            format!(
                "尚未确认本次 Windows 安装授权（缺 {} 项）",
                missing_auth.len()
            )
        },
        remediation: (!install_authorized)
            .then(|| format!("开始安装前需要逐项确认：{}", missing_auth.join("；"))),
    });

    let prerequisites_met = image_ready
        && checks
            .iter()
            .filter(|check| is_required_check(&check.id))
            .all(|check| check.status == WindowsCheckStatus::Pass);
    let installable = prerequisites_met && install_authorized;
    let configuration_only = !prerequisites_met;
    let installation_label = if installable {
        "安装前置条件已满足（尚未执行；需显式开始安装）".to_owned()
    } else if prerequisites_met {
        "安装前置条件已满足；尚未授权，未安装".to_owned()
    } else {
        "仅已保存配置，未安装（安装前置条件未满足）".to_owned()
    };
    let blocking = checks
        .iter()
        .filter(|check| check.status == WindowsCheckStatus::Fail)
        .map(|check| check.summary.clone())
        .collect();
    let mut notes = vec![
        "只读预检：未执行介质、未读取或改写用户镜像内容、未启动虚拟机".to_owned(),
        "摘要状态来自镜像库记录；Windows 没有内置官方摘要表或签名校验，只有与用户提供的期望 SHA-256 一致（非官方来源）才通过来源前置检查"
            .to_owned(),
        "授权是独立门禁：未逐项确认时不会开始安装，也不会用授权替代缺失的固件/Secure Boot/TPM 2.0 组件"
            .to_owned(),
    ];
    if let Some(note) = input.host.note.as_ref() {
        notes.push(format!("宿主事实：{note}"));
    }

    let host_tpm_present = input.host.tpm.value().map(|tpm| tpm.present);
    let host_tpm_version = input.host.tpm.value().map(TpmFacts::version_label);
    let host_tpm_ready = input.host.tpm.value().map(|tpm| tpm.ready);
    WindowsPreflightResult {
        machine_id: input.machine_id,
        supported: true,
        blocker: None,
        configuration_only,
        installation_label,
        prerequisites_met,
        install_authorized,
        authorization_required: true,
        execution_connected: execution_ok,
        installable,
        image_ready,
        image_name: image.map(|image| image.name.clone()),
        image_version: image.map(|image| image.version.clone()),
        image_build: image.map(|image| image.build.clone()),
        image_trust: trust,
        image_digest_state: digest_state,
        image_trust_label: digest_state.label().to_owned(),
        image_media: image.and_then(|image| image.media.clone()),
        image_boot_uefi: image.is_some_and(|image| image.boot_uefi),
        image_efi_boot_file: image
            .filter(|image| image.boot_uefi)
            .and_then(|image| image.efi_boot_file.clone()),
        verified_uefi_firmware: input.components.uefi_firmware_verified,
        verified_secure_boot: input.components.secure_boot_verified,
        verified_tpm2: input.components.tpm2_verified,
        host_firmware: input.host.firmware_mode,
        host_secure_boot: input.host.secure_boot.value().copied(),
        host_tpm_present,
        host_tpm_version,
        host_tpm_ready,
        whpx_ready: input.host.whpx_api_present,
        checks,
        gaps,
        blocking,
        notes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host::{FeatureState, HostReport, MemoryFacts, Outcome};
    use crate::image::ImageWindowsMedia;
    use taovm_domain::ImageTrust;

    fn windows_media() -> ImageWindowsMedia {
        ImageWindowsMedia {
            format_label: "WIM".to_owned(),
            entry: "SOURCES/INSTALL.WIM".to_owned(),
            edition: "Windows 11 Pro".to_owned(),
            edition_count: 1,
            image_count: 1,
            version: "Windows 11".to_owned(),
            build: "26100.1742".to_owned(),
            is_windows_11: true,
        }
    }

    /// Fully populated synthetic input used to prove each gate can open on its
    /// own facts. Production never supplies the verified-components/execution
    /// true values.
    fn ready_input() -> WindowsPreflightInput {
        WindowsPreflightInput {
            machine_id: MachineId::new_v4(),
            guest: GuestProfile::new(GuestFamily::Windows, GuestArch::X86_64),
            host_platform: HostPlatform::WindowsX64,
            cpu_count: 4,
            memory_mib: 8 * 1024,
            disk_gib: 96,
            image: Some(WindowsImageEvidence {
                name: "windows-11.iso".to_owned(),
                version: "Windows 11".to_owned(),
                build: "26100.1742".to_owned(),
                architectures: vec![ImageArch::X86_64],
                trust: ImageTrust::VerifiedDigest,
                has_local_digest: true,
                media: Some(windows_media()),
                boot_uefi: true,
                efi_boot_file: Some("EFI/BOOT/BOOTX64.EFI".to_owned()),
                bindable: true,
                bind_note: None,
            }),
            host: WindowsHostFacts {
                firmware_mode: FirmwareMode::Uefi,
                secure_boot: Outcome::available(true),
                tpm: Outcome::available(TpmFacts {
                    present: true,
                    enabled: Some(true),
                    activated: Some(true),
                    spec_version: Some("2.0".to_owned()),
                    ready: true,
                    is_2_0: true,
                }),
                cpu_logical_threads: Some(16),
                physical_available_mib: Some(16 * 1024),
                commit_available_mib: Some(20 * 1024),
                commit_limit_mib: Some(32 * 1024),
                data_disk_free_bytes: Some(256 * 1024 * 1024 * 1024),
                whpx_api_present: Some(true),
                whpx_optional_feature: Some(FeatureState::Enabled),
                note: None,
            },
            components: WindowsComponentEvidence {
                uefi_firmware_verified: true,
                secure_boot_verified: true,
                tpm2_verified: true,
                install_execution_connected: true,
            },
        }
    }

    /// Missing authorization never turns a ready machine into an installable
    /// one; all three items are required and the private constructor has no
    /// default bypass.
    #[test]
    fn authorization_requires_all_three_explicit_items() {
        let input = ready_input();
        let partial = WindowsInstallAuthorization::new(true, true, false);
        assert!(!partial.all_confirmed());
        assert_eq!(partial.missing_items().len(), 1);
        let result = evaluate_windows_preflight(&input, Some(partial));
        assert!(result.prerequisites_met);
        assert!(!result.install_authorized);
        assert!(!result.installable);
        assert_eq!(
            result
                .checks
                .iter()
                .find(|check| check.id == "WIN-050")
                .map(|check| check.status),
            Some(WindowsCheckStatus::Warn)
        );
        let full = WindowsInstallAuthorization::new(true, true, true);
        let result = evaluate_windows_preflight(&input, Some(full));
        assert!(result.installable);
        assert!(!result.configuration_only);
    }

    /// Production component evidence is empty: missing verified UEFI/Secure
    /// Boot/TPM 2.0 and install execution must produce explicit gaps mentioning
    /// preview.3's Ubuntu-only EDK2 and actionable next steps.
    #[test]
    fn missing_verified_components_and_execution_produce_gaps() {
        let mut input = ready_input();
        input.components = WindowsComponentEvidence::none();
        let auth = WindowsInstallAuthorization::new(true, true, true);
        let result = evaluate_windows_preflight(&input, Some(auth));
        assert!(!result.prerequisites_met);
        assert!(!result.installable);
        assert!(result.configuration_only);
        assert!(result.installation_label.contains("未安装"));
        assert!(!result.verified_uefi_firmware);
        assert!(!result.verified_secure_boot);
        assert!(!result.verified_tpm2);
        assert!(!result.execution_connected);
        let ids: Vec<&str> = result.gaps.iter().map(|gap| gap.id.as_str()).collect();
        assert!(ids.contains(&"WIN-030"));
        assert!(ids.contains(&"WIN-031"));
        assert!(ids.contains(&"WIN-032"));
        assert!(ids.contains(&"WIN-040"));
        let firmware_gap = result
            .gaps
            .iter()
            .find(|gap| gap.id == "WIN-030")
            .expect("firmware gap");
        assert!(firmware_gap.summary.contains("preview.3"));
        assert!(firmware_gap.summary.contains("EDK2"));
        assert!(
            firmware_gap.next_step.contains("无需"),
            "{}",
            firmware_gap.next_step
        );
        assert!(!firmware_gap.next_step.contains("登记"));
        assert!(!firmware_gap.next_step.contains("导入"));
        for gap in &result.gaps {
            assert!(!gap.next_step.contains("注册"), "{}", gap.next_step);
            assert!(!gap.next_step.contains("登记"), "{}", gap.next_step);
            assert!(!gap.next_step.contains("导入"), "{}", gap.next_step);
        }
        let tpm_gap = result
            .gaps
            .iter()
            .find(|gap| gap.id == "WIN-032")
            .expect("tpm gap");
        assert!(tpm_gap.summary.contains("不会绕过 TPM"));
        assert!(
            result
                .blocking
                .iter()
                .any(|line| line.contains("Secure Boot"))
        );
    }

    /// Resource checks use the guest minimum and actual host probe facts; each
    /// shortfall is a failure with a recovery hint, not a warning that hides it.
    #[test]
    fn guest_and_host_resource_shortfalls_block() {
        let mut input = ready_input();
        input.cpu_count = 1;
        input.memory_mib = 2 * 1024;
        input.disk_gib = 32;
        let result = evaluate_windows_preflight(&input, None);
        let config = result
            .checks
            .iter()
            .find(|check| check.id == "WIN-001")
            .expect("config check");
        assert_eq!(config.status, WindowsCheckStatus::Fail);
        assert!(config.summary.contains("CPU"));
        assert!(config.summary.contains("内存"));
        assert!(config.summary.contains("磁盘"));
        assert!(!result.prerequisites_met);

        let mut host_short = ready_input();
        host_short.host.cpu_logical_threads = Some(2);
        host_short.host.physical_available_mib = Some(1024);
        host_short.host.commit_available_mib = Some(1024);
        host_short.host.data_disk_free_bytes = Some(1024);
        let result = evaluate_windows_preflight(&host_short, None);
        for id in ["WIN-020", "WIN-021", "WIN-022"] {
            assert_eq!(
                result
                    .checks
                    .iter()
                    .find(|check| check.id == id)
                    .map(|check| check.status),
                Some(WindowsCheckStatus::Fail),
                "{id}"
            );
        }
        assert!(!result.prerequisites_met);

        let mut host_unknown = ready_input();
        host_unknown.host = WindowsHostFacts::unmeasured("probe failed");
        let result = evaluate_windows_preflight(&host_unknown, None);
        assert_eq!(
            result
                .checks
                .iter()
                .find(|check| check.id == "WIN-021")
                .map(|check| check.status),
            Some(WindowsCheckStatus::Unverified)
        );
        assert_eq!(
            result
                .checks
                .iter()
                .find(|check| check.id == "WIN-010")
                .map(|check| check.status),
            Some(WindowsCheckStatus::Unverified)
        );
    }

    /// Actual host firmware/Secure Boot/TPM facts are surfaced and never
    /// silently treated as guest verification; digest semantics never call a
    /// local hash official and reject an Apple reference claim on ISO.
    #[test]
    fn host_security_and_digest_semantics_are_honest() {
        let mut input = ready_input();
        input.host.firmware_mode = FirmwareMode::Bios;
        input.host.secure_boot = Outcome::unavailable("BIOS");
        input.host.tpm = Outcome::available(TpmFacts {
            present: false,
            enabled: None,
            activated: None,
            spec_version: None,
            ready: false,
            is_2_0: false,
        });
        input.image.as_mut().unwrap().trust = ImageTrust::Unverified;
        let result = evaluate_windows_preflight(&input, None);
        assert_eq!(result.host_firmware, FirmwareMode::Bios);
        assert_eq!(result.host_secure_boot, None);
        assert_eq!(result.host_tpm_present, Some(false));
        assert_eq!(result.image_trust, ImageTrust::Unverified);
        assert!(result.image_trust_label.contains("未与官方校验值比对"));
        assert_eq!(
            result
                .checks
                .iter()
                .find(|check| check.id == "WIN-010")
                .map(|check| check.status),
            Some(WindowsCheckStatus::Fail)
        );
        assert_eq!(
            result
                .checks
                .iter()
                .find(|check| check.id == "WIN-011")
                .map(|check| check.status),
            Some(WindowsCheckStatus::Warn)
        );

        let mut forged = ready_input();
        forged.image.as_mut().unwrap().trust = ImageTrust::ReferenceVerified;
        let result = evaluate_windows_preflight(&forged, None);
        assert_eq!(result.image_trust, ImageTrust::ReferenceVerified);
        assert!(result.image_trust_label.contains("不能使用内置 Apple"));
        assert_eq!(
            result
                .checks
                .iter()
                .find(|check| check.id == "WIN-005")
                .map(|check| check.status),
            Some(WindowsCheckStatus::Fail)
        );
        assert!(!result.prerequisites_met);
    }

    /// Digest facts must separate absent image, selected without digest, local
    /// hash only and verified expectation; unavailable results never claim a
    /// computed SHA-256, and a forged digest state without local bytes fails.
    #[test]
    fn digest_state_distinguishes_absent_uncomputed_local_and_verified() {
        let unavailable = WindowsPreflightResult::unavailable(MachineId::new_v4(), "不支持");
        assert_eq!(
            unavailable.image_digest_state,
            WindowsImageDigestState::NotSelected
        );
        assert!(unavailable.image_trust_label.contains("未选择"));
        assert!(unavailable.image_trust_label.contains("未计算"));
        assert!(!unavailable.image_trust_label.contains("已计算"));

        let mut no_image = ready_input();
        no_image.image = None;
        let result = evaluate_windows_preflight(&no_image, None);
        assert_eq!(
            result.image_digest_state,
            WindowsImageDigestState::NotSelected
        );
        assert!(result.image_trust_label.contains("未选择"));
        assert!(result.image_trust_label.contains("未计算"));
        assert!(!result.image_trust_label.contains("已计算"));

        let mut uncomputed = ready_input();
        uncomputed.image.as_mut().expect("image").has_local_digest = false;
        let result = evaluate_windows_preflight(&uncomputed, None);
        assert_eq!(
            result.image_digest_state,
            WindowsImageDigestState::NotComputed
        );
        assert!(result.image_trust_label.contains("尚未计算"));
        assert!(!result.image_trust_label.contains("已计算"));
        let source = result
            .checks
            .iter()
            .find(|check| check.id == "WIN-005")
            .expect("source check");
        assert_eq!(source.status, WindowsCheckStatus::Fail);
        assert!(source.summary.contains("尚未计算"));

        let mut local = ready_input();
        local.image.as_mut().expect("image").trust = ImageTrust::Unverified;
        let result = evaluate_windows_preflight(&local, None);
        assert_eq!(
            result.image_digest_state,
            WindowsImageDigestState::LocalDigest
        );
        assert!(result.image_trust_label.contains("已有本地"));
        assert!(!result.image_trust_label.contains("已核验"));

        let verified = evaluate_windows_preflight(&ready_input(), None);
        assert_eq!(
            verified.image_digest_state,
            WindowsImageDigestState::Verified
        );
        assert!(verified.image_trust_label.contains("已核验"));
        assert!(verified.image_trust_label.contains("非官方来源"));

        let mut forged = ready_input();
        forged.image.as_mut().expect("image").has_local_digest = false;
        forged.image.as_mut().expect("image").trust = ImageTrust::VerifiedDigest;
        let result = evaluate_windows_preflight(&forged, None);
        assert_eq!(
            result.image_digest_state,
            WindowsImageDigestState::NotComputed
        );
        assert!(!result.prerequisites_met);
    }

    /// Architecture must be uniquely x86_64 and source digest must match an
    /// expected value; `bindable=true` alone or a local-only SHA-256 cannot make
    /// the machine installable even with every component/authorization set.
    #[test]
    fn architecture_and_source_digest_are_required_for_installable() {
        let full = WindowsInstallAuthorization::new(true, true, true);
        let mut wrong_arch = ready_input();
        {
            let image = wrong_arch.image.as_mut().expect("image");
            image.architectures = vec![ImageArch::Arm64];
            // Even if an external caller hand-sets bindable, the contract must
            // still refuse to call this image ready/installable.
            image.bindable = true;
        }
        let result = evaluate_windows_preflight(&wrong_arch, Some(full));
        assert!(!result.image_ready);
        assert!(!result.prerequisites_met);
        assert!(!result.installable);
        for id in ["WIN-002", "WIN-003"] {
            let check = result
                .checks
                .iter()
                .find(|check| check.id == id)
                .expect("image check");
            assert_eq!(check.status, WindowsCheckStatus::Fail, "{id}");
            assert!(check.summary.contains("x86_64"), "{id}: {}", check.summary);
        }

        let mut local_only = ready_input();
        local_only.image.as_mut().expect("image").trust = ImageTrust::Unverified;
        let result = evaluate_windows_preflight(&local_only, Some(full));
        assert!(result.image_ready, "content facts are still known");
        assert!(!result.prerequisites_met);
        assert!(!result.installable);
        let source = result
            .checks
            .iter()
            .find(|check| check.id == "WIN-005")
            .expect("source check");
        assert_eq!(source.status, WindowsCheckStatus::Fail);
        assert!(source.summary.contains("本地 SHA-256"));
        assert!(
            source
                .remediation
                .as_deref()
                .is_some_and(|hint| hint.contains("期望 SHA-256"))
        );

        let trusted = evaluate_windows_preflight(&ready_input(), Some(full));
        assert!(trusted.image_ready);
        assert!(trusted.prerequisites_met);
        assert!(trusted.installable);
    }

    /// Unsupported guest/host combinations fail closed without pretending the
    /// machine can be installed.
    #[test]
    fn unsupported_guest_or_host_is_not_installable() {
        let mut input = ready_input();
        input.guest = GuestProfile::new(GuestFamily::Linux, GuestArch::X86_64);
        let result = evaluate_windows_preflight(&input, None);
        assert!(!result.supported);
        assert!(!result.installable);
        assert!(!result.prerequisites_met);
        assert!(result.blocker.is_some());

        let mut input = ready_input();
        input.host_platform = HostPlatform::LinuxX64;
        let result = evaluate_windows_preflight(&input, None);
        assert!(!result.supported);
        assert!(!result.installable);
    }

    /// Report mapping preserves tri-state unknowns and physical/commit values.
    #[test]
    fn host_facts_map_from_report_without_fabricating_values() {
        let report = HostReport {
            schema: "taovm.host-probe/1".to_owned(),
            generated_at_unix_ms: 0,
            duration_ms: 0,
            host: Outcome::unknown("未测"),
            cpu: Outcome::available(crate::host::CpuFacts {
                name: "CPU".to_owned(),
                vendor: "Vendor".to_owned(),
                sockets: 1,
                physical_cores: 8,
                logical_threads: 16,
                max_clock_mhz: None,
                architecture: Some("x86_64".to_owned()),
                virtualization_firmware_enabled: Some(true),
            }),
            memory: Outcome::available(MemoryFacts {
                total_bytes: 16 * 1024 * 1024 * 1024,
                free_physical_bytes: 8 * 1024 * 1024 * 1024,
                commit_limit_bytes: Some(24 * 1024 * 1024 * 1024),
                available_commit_bytes: Some(12 * 1024 * 1024 * 1024),
            }),
            data_disk: Outcome::unknown("未测"),
            whpx: Outcome::available(crate::host::WhpxFacts {
                hypervisor_present: Some(true),
                optional_feature: Some(FeatureState::Disabled),
                api_call_succeeded: true,
                api_hresult: None,
                api_hypervisor_present: Some(true),
                api_dll_present: true,
                api_dll_version: None,
                virtualization_firmware_enabled: Some(true),
                note: None,
            }),
            platform_security: Outcome::available(PlatformSecurityFacts {
                firmware_mode: FirmwareMode::Uefi,
                secure_boot: Outcome::available(true),
                tpm: Outcome::available(TpmFacts {
                    present: true,
                    enabled: Some(true),
                    activated: Some(true),
                    spec_version: Some("2.0".to_owned()),
                    ready: true,
                    is_2_0: true,
                }),
                note: None,
            }),
            graphics: crate::host::GraphicsFacts {
                adapters: Outcome::unknown("未测"),
                vulkan_loader: Outcome::unknown("未测"),
                vulkan: Outcome::unknown("未测"),
            },
            network: crate::host::NetworkFacts {
                adapters: Outcome::unknown("未测"),
                npcap: Outcome::unknown("未测"),
                bridge: Outcome::unknown("未测"),
                nat: crate::host::NatFacts {
                    requires_host_adapter: false,
                    requires_npcap: false,
                },
            },
            runtime: None,
            firmware: Vec::new(),
            advisories: Vec::new(),
            notes: Vec::new(),
        };
        let facts = WindowsHostFacts::from_report(&report);
        assert_eq!(facts.firmware_mode, FirmwareMode::Uefi);
        assert_eq!(facts.secure_boot, Outcome::available(true));
        assert_eq!(facts.cpu_logical_threads, Some(16));
        assert_eq!(facts.physical_available_mib, Some(8 * 1024));
        assert_eq!(facts.commit_available_mib, Some(12 * 1024));
        assert_eq!(facts.data_disk_free_bytes, None);
        assert_eq!(facts.whpx_api_present, Some(true));
        assert_eq!(facts.whpx_optional_feature, Some(FeatureState::Disabled));
    }
}
