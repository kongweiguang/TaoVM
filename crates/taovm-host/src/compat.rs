// @author kongweiguang

//! 兼容性建议。
//!
//! 建议只从本次实测事实和检查清单的已知阈值/样本推导，不能替代实机启动验证。
//! 设计上把“已确认阻断”与“未知/需复核”分开：`Blocking` 用于已经足以阻止对应
//! 安装路径的条件（例如 WHPX 明确不可用、剩余空间低于恢复最低值），`Unknown`
//! 只产生 `Warning`，避免把缺少证据说成不可用。

use crate::{
    Advisory, AdvisorySeverity, CpuFacts, DiskFacts, FeatureState, FirmwareReport, GraphicsFacts,
    HostFacts, MemoryFacts, NetworkFacts, Outcome, RuntimeReport, WhpxFacts,
};

/// 1 GiB，用于把字节数转成易读阈值。
const GIB: u64 = 1024 * 1024 * 1024;

/// 检查清单 B3：IPSW 恢复最低 12 GiB。
const MACOS_RESTORE_MIN_MEMORY: u64 = 12 * GIB;

/// 检查清单 B7：数据目录恢复最低 86 GiB。
const MACOS_RESTORE_MIN_DISK: u64 = 86 * GIB;

/// 检查清单 B7：下载场景建议 112 GiB。
const MACOS_DOWNLOAD_RECOMMENDED_DISK: u64 = 112 * GIB;

/// 生成建议所需的只读事实引用。各分区保持三态，建议层不自行补值。
pub(crate) struct CompatInput<'a> {
    pub host: &'a Outcome<HostFacts>,
    pub cpu: &'a Outcome<CpuFacts>,
    pub memory: &'a Outcome<MemoryFacts>,
    pub data_disk: &'a Outcome<DiskFacts>,
    pub whpx: &'a Outcome<WhpxFacts>,
    pub graphics: &'a GraphicsFacts,
    pub network: &'a NetworkFacts,
    pub runtime: Option<&'a RuntimeReport>,
    pub firmware: &'a [FirmwareReport],
}

/// 按稳定的建议代码顺序生成建议，方便 UI 固定排序与测试断言。
pub(crate) fn build_advisories(input: &CompatInput<'_>) -> Vec<Advisory> {
    let mut advisories = Vec::new();
    host_advisories(input.host, &mut advisories);
    cpu_advisories(input.cpu, &mut advisories);
    whpx_advisories(input.whpx, &mut advisories);
    resource_advisories(input.memory, input.data_disk, &mut advisories);
    graphics_advisories(input.graphics, &mut advisories);
    network_advisories(input.network, &mut advisories);
    runtime_advisories(input.runtime, &mut advisories);
    firmware_advisories(input.runtime, input.firmware, &mut advisories);
    advisories
}

/// OS 构建号低于 Windows 11 时提示口径差异；不因此推断 WHPX 不可用。
fn host_advisories(host: &Outcome<HostFacts>, out: &mut Vec<Advisory>) {
    let Some(host) = host.value() else {
        return;
    };
    let Some(build) = host.os_build else {
        return;
    };
    if build < 22000 {
        warning(
            out,
            "os.not_windows11",
            format!(
                "宿主构建号 {build} 早于 Windows 11 (22000)；本阶段只在 Windows 11 x64 上实测，其他版本需单独验收。"
            ),
            &["本次实测 OS 构建号"],
        );
    }
}

/// CPU 建议：Ryzen 路径与固件虚拟化开关。
fn cpu_advisories(cpu: &Outcome<CpuFacts>, out: &mut Vec<Advisory>) {
    let Some(cpu) = cpu.value() else {
        return;
    };
    let vendor = cpu.vendor.to_ascii_lowercase();
    let name = cpu.name.to_ascii_lowercase();
    if vendor.contains("authenticamd") && name.contains("ryzen") {
        info(
            out,
            "cpu.amd_ryzen",
            format!(
                "已识别 {}（{} 物理核 / {} 逻辑线程）。AMD 路径依赖 WHPX 与实际固件组合；本探测不证明 macOS ARM 可启动。",
                cpu.name, cpu.physical_cores, cpu.logical_threads
            ),
            &["本次实测 CPU", "P02 清单 A1"],
        );
    }
    if cpu.virtualization_firmware_enabled == Some(false) {
        blocking(
            out,
            "cpu.virtualization_disabled",
            "CPU 固件报告虚拟化未启用；需在 UEFI/BIOS 开启 SVM 后重启。探测不会修改固件设置。"
                .to_owned(),
            &["Win32_Processor.VirtualizationFirmwareEnabled 实测为 false"],
        );
    }
}

/// WHPX 建议：API 可用只说明能力查询成功，不等于虚拟机可启动。
fn whpx_advisories(whpx: &Outcome<WhpxFacts>, out: &mut Vec<Advisory>) {
    match whpx {
        Outcome::Available { value } => {
            let hresult = value.api_hresult.as_deref().unwrap_or("未知");
            info(
                out,
                "whpx.available",
                format!(
                    "WHvGetCapability(HypervisorPresent) 调用成功（{hresult}，hypervisor={}）。未创建 WHPX 分区，因此不构成启动验证。",
                    value
                        .api_hypervisor_present
                        .map(|present| present.to_string())
                        .unwrap_or_else(|| "未知".to_owned())
                ),
                &["WHvGetCapability 本次实测", "未启动任何虚拟机"],
            );
            if let Some(note) = &value.note
                && (matches!(
                    value.optional_feature,
                    Some(FeatureState::Disabled | FeatureState::Absent)
                ) || note.contains("HypervisorPresent"))
            {
                info(
                    out,
                    "whpx.evidence_conflict",
                    note.clone(),
                    &["静态元数据与 API 实测对照"],
                );
            }
        }
        Outcome::Unavailable { reason } => {
            blocking(
                out,
                "whpx.unavailable",
                format!(
                    "WHPX 不可用：{reason}。启用 Windows Hypervisor Platform 并重启需要管理员操作，本探测不会执行。"
                ),
                &["WHvGetCapability/静态信息实测"],
            );
        }
        Outcome::Unknown { reason } => {
            warning(
                out,
                "whpx.unknown",
                format!(
                    "WHPX 可用性未知：{reason}。不把操作系统类型或虚拟化固件开关当作可用依据。"
                ),
                &["缺少 WHvGetCapability 或等价证据"],
            );
        }
    }
}

/// 内存与数据盘阈值建议。低于恢复最低值直接阻断；低于下载建议值只警告。
fn resource_advisories(
    memory: &Outcome<MemoryFacts>,
    disk: &Outcome<DiskFacts>,
    out: &mut Vec<Advisory>,
) {
    if let Some(memory) = memory.value()
        && memory.total_bytes < MACOS_RESTORE_MIN_MEMORY
    {
        blocking(
            out,
            "memory.below_macos_restore_minimum",
            format!(
                "物理内存 {} GiB，低于检查清单记录的 IPSW 恢复最低 12 GiB；建机前应阻断。",
                format_gib(memory.total_bytes)
            ),
            &["P02 清单 B3", "本次实测 TotalVisibleMemorySize"],
        );
    }
    match disk {
        Outcome::Available { value } => {
            if value.free_bytes < MACOS_RESTORE_MIN_DISK {
                blocking(
                    out,
                    "disk.below_restore_minimum",
                    format!(
                        "数据盘 {} 剩余 {} GiB，低于检查清单记录的恢复最低 86 GiB；不得启动恢复。请更换数据目录或释放空间，探测不清理用户数据。",
                        value.root,
                        format_gib(value.free_bytes)
                    ),
                    &["P02 清单 B7", "本次实测数据盘剩余空间"],
                );
            } else if value.free_bytes < MACOS_DOWNLOAD_RECOMMENDED_DISK {
                warning(
                    out,
                    "disk.below_download_recommendation",
                    format!(
                        "数据盘 {} 剩余 {} GiB，满足恢复最低 86 GiB，但低于下载场景建议 112 GiB；安装峰值、构建缓存与系统余量需重新核算。",
                        value.root,
                        format_gib(value.free_bytes)
                    ),
                    &["P02 清单 B7", "本次实测数据盘剩余空间"],
                );
            }
        }
        Outcome::Unknown { reason } => {
            warning(
                out,
                "disk.unknown",
                format!("数据盘剩余空间未知：{reason}。无法执行 86 GiB 恢复门禁。"),
                &["P02 清单 B7"],
            );
        }
        Outcome::Unavailable { reason } => {
            warning(
                out,
                "disk.unavailable",
                format!("数据盘不可用于本路径：{reason}。"),
                &["P02 清单 B7"],
            );
        }
    }
}

/// GPU/Vulkan 建议：只把实际枚举到的物理设备当成事实，不把注册表登记当能力。
fn graphics_advisories(graphics: &GraphicsFacts, out: &mut Vec<Advisory>) {
    if let Outcome::Available { value: adapters } = &graphics.adapters {
        let physical: Vec<&str> = adapters
            .iter()
            .filter(|adapter| adapter.kind == crate::GpuKind::Physical)
            .map(|adapter| adapter.name.as_str())
            .collect();
        let virtuals: Vec<&str> = adapters
            .iter()
            .filter(|adapter| adapter.kind == crate::GpuKind::Virtual)
            .map(|adapter| adapter.name.as_str())
            .collect();
        let failed: Vec<&str> = adapters
            .iter()
            .filter(|adapter| {
                adapter.kind == crate::GpuKind::Physical
                    && (adapter
                        .status
                        .as_deref()
                        .is_some_and(|status| !status.eq_ignore_ascii_case("OK"))
                        || adapter.config_manager_error.is_some_and(|code| code != 0))
            })
            .map(|adapter| adapter.name.as_str())
            .collect();
        if physical.is_empty() {
            warning(
                out,
                "gpu.no_physical_adapter",
                "未检测到物理显示适配器；GPU 加速路径没有可用的物理候选。".to_owned(),
                &["Win32_VideoController 本次实测"],
            );
        }
        if !virtuals.is_empty() {
            info(
                out,
                "gpu.virtual_display_adapters",
                format!(
                    "检测到 {} 个虚拟/远程显示适配器（{}）；它们不是 vGPU 候选，但可能影响显示设备枚举顺序。",
                    virtuals.len(),
                    join_names(&virtuals)
                ),
                &["Win32_VideoController + PNP 设备路径"],
            );
        }
        if let (Outcome::Available { value: loader }, Outcome::Available { value: vk }) =
            (&graphics.vulkan_loader, &graphics.vulkan)
            && loader.registered_icd_manifests.is_empty()
        {
            info(
                out,
                "vulkan.implicit_icd",
                format!(
                    "Khronos 注册表没有显式 ICD 登记，但 Vulkan loader 仍实际枚举到 {} 个设备；以实际枚举为准，注册表只作辅助证据。",
                    vk.devices.len()
                ),
                &[
                    "HKLM\\SOFTWARE\\Khronos\\Vulkan\\Drivers",
                    "vkEnumeratePhysicalDevices 实测",
                ],
            );
        }
        if !failed.is_empty() {
            warning(
                out,
                "gpu.adapter_error",
                format!(
                    "物理显示适配器处于错误状态：{}。驱动问题会直接影响图形路径。",
                    join_names(&failed)
                ),
                &["Win32_VideoController Status/ConfigManagerErrorCode"],
            );
        }
    } else if let Outcome::Unknown { reason } = &graphics.adapters {
        warning(
            out,
            "gpu.adapters_unknown",
            format!("显示适配器信息未知：{reason}。"),
            &["Win32_VideoController 查询失败"],
        );
    }

    match &graphics.vulkan_loader {
        Outcome::Unavailable { reason } => {
            warning(
                out,
                "vulkan.loader_missing",
                format!("Vulkan loader 不可用：{reason}。"),
                &["System32\\vulkan-1.dll 实测"],
            );
        }
        Outcome::Unknown { reason } => {
            warning(
                out,
                "vulkan.loader_unknown",
                format!("Vulkan loader 状态未知：{reason}。"),
                &["System32\\vulkan-1.dll 查询失败"],
            );
        }
        Outcome::Available { .. } => {}
    }

    match &graphics.vulkan {
        Outcome::Available { value } => {
            let names: Vec<&str> = value
                .devices
                .iter()
                .map(|device| device.name.as_str())
                .collect();
            info(
                out,
                "vulkan.devices_enumerated",
                format!(
                    "Vulkan loader 实际枚举到 {} 个物理设备（{}）。本次只创建实例并读取属性，未创建逻辑设备、未渲染；不证明 vGPU/Metal2Vulkan 链路可启动 macOS。",
                    value.devices.len(),
                    join_names(&names)
                ),
                &["vkCreateInstance + vkEnumeratePhysicalDevices 本次实测"],
            );
        }
        Outcome::Unavailable { reason } => {
            warning(
                out,
                "vulkan.unavailable",
                format!("Vulkan 物理设备不可用：{reason}。"),
                &["Vulkan loader 本次实测"],
            );
        }
        Outcome::Unknown { reason } => {
            warning(
                out,
                "vulkan.unknown",
                format!("Vulkan 物理设备未知：{reason}。"),
                &["Vulkan loader 本次实测"],
            );
        }
    }
}

/// 网络建议：桥接需要 Up 物理网卡与 Npcap；NAT 依赖声明由报告单独说明。
fn network_advisories(network: &NetworkFacts, out: &mut Vec<Advisory>) {
    if let Outcome::Unknown { reason } = &network.adapters {
        warning(
            out,
            "network.adapters_unknown",
            format!("物理网卡信息未知：{reason}。"),
            &["Get-NetAdapter/Win32_NetworkAdapter 查询失败"],
        );
    }
    if let Outcome::Available { value } = &network.npcap {
        if !value.installed {
            warning(
                out,
                "npcap.not_installed",
                "未检测到 Npcap；桥接网络需要 Npcap 驱动与抓包库，NAT 不需要。".to_owned(),
                &["Npcap 驱动/服务/库文件本次实测"],
            );
        }
    } else if let Outcome::Unknown { reason } = &network.npcap {
        warning(
            out,
            "npcap.unknown",
            format!("Npcap 状态未知：{reason}。"),
            &["Npcap 注册表/文件/服务查询失败"],
        );
    }

    match &network.bridge {
        Outcome::Available { value } => {
            info(
                out,
                "network.bridge_prerequisites",
                format!(
                    "桥接前置条件已满足：物理网卡 {} 处于 Up，Npcap {}。桥接连通性未在本次探测中建立。",
                    join_names(
                        &value
                            .candidate_adapters
                            .iter()
                            .map(String::as_str)
                            .collect::<Vec<_>>()
                    ),
                    value.npcap_version.as_deref().unwrap_or("版本未知")
                ),
                &["Get-NetAdapter 状态", "Npcap 文件版本"],
            );
            // Wi-Fi 上做二层桥接通常不可用；只提示，不改变已测到的“前置条件”。
            let all_wireless = value.candidate_adapters.iter().all(|name| {
                network
                    .adapters
                    .value()
                    .and_then(|nics| nics.iter().find(|nic| &nic.name == name))
                    .and_then(|nic| nic.media.as_deref())
                    .is_some_and(|media| media.contains("802.11"))
            });
            if all_wireless {
                warning(
                    out,
                    "network.wireless_bridge",
                    "桥接候选仅包含 Wi-Fi 物理网卡；QEMU 二层桥接在 Wi-Fi 上通常不可用，优先使用有线网卡。".to_owned(),
                    &["Get-NetAdapter PhysicalMediaType 实测"],
                );
            }
        }
        Outcome::Unavailable { reason } => {
            warning(
                out,
                "network.bridge_unavailable",
                format!("桥接不可用：{reason}。"),
                &["物理网卡 + Npcap 联合判定"],
            );
        }
        Outcome::Unknown { reason } => {
            warning(
                out,
                "network.bridge_unknown",
                format!("桥接前置条件未知：{reason}。"),
                &["物理网卡 + Npcap 联合判定"],
            );
        }
    }
}

/// 运行时建议：完整性失败按阻断处理，因为无法证明包内容与清单一致。
fn runtime_advisories(runtime: Option<&RuntimeReport>, out: &mut Vec<Advisory>) {
    let Some(runtime) = runtime else {
        return;
    };
    match runtime.state {
        crate::ProbeState::Available => {
            let metadata = runtime.metadata.as_ref();
            let checked = runtime
                .integrity
                .as_ref()
                .map(|integrity| integrity.checked)
                .unwrap_or(0);
            info(
                out,
                "runtime.verified",
                format!(
                    "运行时清单与 {checked} 个文件哈希一致（kind={}，commit={}）。未执行引擎。",
                    metadata
                        .map(|metadata| metadata.kind.as_str())
                        .unwrap_or("未知"),
                    metadata
                        .map(|metadata| metadata.commit.as_str())
                        .unwrap_or("未知")
                ),
                &["manifest.json 与逐文件 SHA-256 本次实测"],
            );
        }
        crate::ProbeState::Unavailable => {
            blocking(
                out,
                "runtime.unavailable",
                format!(
                    "运行时不可用：{}。不得用未通过完整性核验的运行时启动。",
                    runtime.reason.as_deref().unwrap_or("原因未记录")
                ),
                &["运行时目录只读核验"],
            );
        }
        crate::ProbeState::Unknown => {
            warning(
                out,
                "runtime.unknown",
                format!(
                    "运行时状态未知：{}。",
                    runtime.reason.as_deref().unwrap_or("原因未记录")
                ),
                &["运行时目录只读核验未完成"],
            );
        }
    }

    let Some(metadata) = runtime.metadata.as_ref() else {
        return;
    };
    if !metadata.platform.eq_ignore_ascii_case("windows-x86_64") {
        warning(
            out,
            "runtime.platform_mismatch",
            format!(
                "运行时清单平台为 {}，当前探测目标是 Windows x64；不能直接用于本机启动。",
                if metadata.platform.is_empty() {
                    "(未报告)"
                } else {
                    metadata.platform.as_str()
                }
            ),
            &["manifest.platform 本次读取"],
        );
    }
    if let Some(declared) = metadata.declared_file_count
        && declared != metadata.listed_file_count
        && declared != metadata.listed_file_count.saturating_add(1)
    {
        info(
            out,
            "runtime.file_count_metadata",
            format!(
                "清单 file_count={declared}，哈希表条目={}；两者既不是相等也不差 1（清单自身），需核对清单生成口径。",
                metadata.listed_file_count
            ),
            &["manifest.file_count 与 sha256 表条目数"],
        );
    }
    if let (Some(declared), Some(integrity)) =
        (metadata.declared_raw_bytes, runtime.integrity.as_ref())
        && integrity.complete
    {
        // 兼容两种清单口径：raw_bytes 含或不含 manifest.json 自身。
        let with_manifest = integrity
            .verified_bytes
            .saturating_add(metadata.manifest_size_bytes);
        if declared != integrity.verified_bytes && declared != with_manifest {
            warning(
                out,
                "runtime.bytes_mismatch",
                format!(
                    "清单 raw_bytes={declared}，逐文件实测 {} 字节（含清单应为 {with_manifest}）；两种口径都不一致，需复核清单生成。",
                    integrity.verified_bytes
                ),
                &[
                    "manifest.raw_bytes 与实测文件大小",
                    "preview.3 口径含 manifest.json",
                ],
            );
        }
    }
}

/// 固件建议：区分包内固件、已知 AMD 样本和未知用户覆盖。
fn firmware_advisories(
    runtime: Option<&RuntimeReport>,
    firmware: &[FirmwareReport],
    out: &mut Vec<Advisory>,
) {
    if runtime.is_some() && firmware.is_empty() {
        info(
            out,
            "firmware.not_requested",
            "未单独传入固件路径；运行时包内固件的哈希已包含在运行时完整性校验中。".to_owned(),
            &["P02 清单 §5 的固件三件套"],
        );
    }
    for report in firmware {
        let label = report.requested_name.clone();
        if report.state != crate::ProbeState::Available {
            warning(
                out,
                "firmware.unreadable",
                format!(
                    "固件 {label} 未完成哈希实测：{}。",
                    report.reason.as_deref().unwrap_or("原因未记录")
                ),
                &["显式固件路径只读实测"],
            );
            continue;
        }
        if report.known_sample.is_some() {
            warning(
                out,
                "firmware.known_amd_sample",
                format!(
                    "固件 {label} 命中检查清单 §2 的 stambha-amd-wire3 样本哈希。样本来源、补丁版本与授权未追溯，不能视为已验证的 AMD 兼容方案；只能按哈希锁定，本次未执行该文件。"
                ),
                &["P02 清单 §2", "本次 SHA-256 实测"],
            );
        } else if let Some(role) = &report.matches_runtime_role {
            let role_note = if role == "stambha_efi" {
                "是否为 AMD 兼容版本仍需实机启动验证"
            } else {
                "内容与运行时清单一致；仍不能证明启动链"
            };
            info(
                out,
                "firmware.matches_runtime",
                format!("固件 {label} 与运行时关键文件 {role} 哈希一致；{role_note}。"),
                &["本次 SHA-256 与运行时实测文件对照"],
            );
        } else {
            warning(
                out,
                "firmware.user_override_unverified",
                format!(
                    "固件 {label} 与运行时固件哈希不同，且不在检查清单已知样本内；按用户自备覆盖处理，来源与兼容性未验证，本次未执行。"
                ),
                &["本次 SHA-256 实测", "未命中已知样本"],
            );
        }
    }
}

/// 追加信息级建议。
fn info(out: &mut Vec<Advisory>, code: &str, message: impl Into<String>, basis: &[&str]) {
    out.push(advisory(AdvisorySeverity::Info, code, message, basis));
}

/// 追加警告级建议。
fn warning(out: &mut Vec<Advisory>, code: &str, message: impl Into<String>, basis: &[&str]) {
    out.push(advisory(AdvisorySeverity::Warning, code, message, basis));
}

/// 追加阻断级建议。
fn blocking(out: &mut Vec<Advisory>, code: &str, message: impl Into<String>, basis: &[&str]) {
    out.push(advisory(AdvisorySeverity::Blocking, code, message, basis));
}

/// 统一构造建议，避免各处遗漏 severity/basis 字段。
fn advisory(
    severity: AdvisorySeverity,
    code: &str,
    message: impl Into<String>,
    basis: &[&str],
) -> Advisory {
    Advisory {
        severity,
        code: code.to_owned(),
        message: message.into(),
        basis: basis.iter().map(|item| (*item).to_owned()).collect(),
    }
}

/// 字节转 GiB 文本，保留一位小数；只用于展示，不参与阈值判断。
fn format_gib(bytes: u64) -> String {
    format!("{:.1}", bytes as f64 / GIB as f64)
}

/// 名称列表最多展示 4 个，避免长列表淹没建议正文。
fn join_names(names: &[&str]) -> String {
    const LIMIT: usize = 4;
    let shown = names.iter().take(LIMIT).copied().collect::<Vec<_>>();
    let mut text = shown.join("、");
    if names.len() > LIMIT {
        text.push_str(&format!(" 等 {} 个", names.len()));
    }
    if text.is_empty() {
        text.push_str("(无)");
    }
    text
}

#[cfg(test)]
mod tests {
    use super::{CompatInput, build_advisories};
    use crate::{
        AdvisorySeverity, CpuFacts, DiskFacts, DiskSource, FirmwareReport, GraphicsFacts,
        HostFacts, MemoryFacts, NetworkFacts, Outcome, ProbeState, VulkanDevice, VulkanFacts,
        VulkanLoader, WhpxFacts,
    };

    /// 构造一个全部为空/未知的输入，测试只覆盖目标规则，避免无关建议干扰。
    fn assert_has(input: &CompatInput<'_>, code: &str, severity: AdvisorySeverity) {
        let advisories = build_advisories(input);
        assert!(
            advisories
                .iter()
                .any(|advisory| advisory.code == code && advisory.severity == severity),
            "缺少建议 {code}/{severity:?}: {advisories:#?}"
        );
    }

    /// WHPX 明确不可用时必须是阻断级，不能降级成普通提示。
    #[test]
    fn whpx_unavailable_is_blocking() {
        let whpx = Outcome::<WhpxFacts>::unavailable("hypervisor 未运行");
        let input = empty_input(&whpx);
        assert_has(&input, "whpx.unavailable", AdvisorySeverity::Blocking);
    }

    /// WHPX 未知只能是警告，并明确不把 OS 类型当依据。
    #[test]
    fn whpx_unknown_is_warning() {
        let whpx = Outcome::<WhpxFacts>::unknown("API 不可调用");
        let input = empty_input(&whpx);
        assert_has(&input, "whpx.unknown", AdvisorySeverity::Warning);
    }

    /// 内存低于检查清单的 12 GiB 恢复最低值必须是阻断级。
    #[test]
    fn memory_below_minimum_is_blocking() {
        let whpx = Outcome::<WhpxFacts>::unknown("未测");
        let memory = Outcome::available(MemoryFacts {
            total_bytes: 8 * 1024 * 1024 * 1024,
            free_physical_bytes: 4 * 1024 * 1024 * 1024,
            commit_limit_bytes: None,
            available_commit_bytes: None,
        });
        let mut fields = empty_input_fields(&whpx);
        fields.memory = &memory;
        let input = fields;
        assert_has(
            &input,
            "memory.below_macos_restore_minimum",
            AdvisorySeverity::Blocking,
        );
    }

    /// 剩余空间低于恢复最低值必须阻断，高于最低但低于下载建议只警告。
    #[test]
    fn disk_thresholds_are_distinct() {
        let whpx = Outcome::<WhpxFacts>::unknown("未测");
        let disk = Outcome::available(DiskFacts {
            root: "D:".to_owned(),
            total_bytes: 2 * 1024 * 1024 * 1024 * 1024,
            free_bytes: 80 * 1024 * 1024 * 1024,
            file_system: Some("NTFS".to_owned()),
            source: DiskSource::Explicit,
        });
        let input = CompatInput {
            data_disk: &disk,
            ..empty_input_fields(&whpx)
        };
        assert_has(
            &input,
            "disk.below_restore_minimum",
            AdvisorySeverity::Blocking,
        );

        let disk = Outcome::available(DiskFacts {
            root: "D:".to_owned(),
            total_bytes: 2 * 1024 * 1024 * 1024 * 1024,
            free_bytes: 100 * 1024 * 1024 * 1024,
            file_system: Some("NTFS".to_owned()),
            source: DiskSource::Explicit,
        });
        let input = CompatInput {
            data_disk: &disk,
            ..empty_input_fields(&whpx)
        };
        assert_has(
            &input,
            "disk.below_download_recommendation",
            AdvisorySeverity::Warning,
        );
    }

    /// 已知 AMD 样本只产生警告，不能因为哈希命中就宣称兼容。
    #[test]
    fn known_amd_sample_is_warning_only() {
        let whpx = Outcome::<WhpxFacts>::unknown("未测");
        let firmware = vec![FirmwareReport {
            requested_name: "stambha-amd-wire3.efi".to_owned(),
            state: ProbeState::Available,
            reason: None,
            size_bytes: Some(37_882_880),
            sha256: Some(
                "099deec47100510ca79146d37c0e9431e8341a549678280e19941cc0cea2a8c5".to_owned(),
            ),
            format: Some("PE32+".to_owned()),
            pe_machine: Some("x86_64".to_owned()),
            pe_subsystem: Some("efi_application".to_owned()),
            matches_runtime_role: None,
            known_sample: Some("stambha-amd-wire3".to_owned()),
        }];
        let mut fields = empty_input_fields(&whpx);
        fields.firmware = &firmware;
        let input = fields;
        assert_has(
            &input,
            "firmware.known_amd_sample",
            AdvisorySeverity::Warning,
        );
    }

    /// 实际枚举到 Vulkan 设备时应给出信息级说明，同时保留“不等于可启动”的边界。
    #[test]
    fn vulkan_devices_are_reported() {
        let whpx = Outcome::<WhpxFacts>::unknown("未测");
        let graphics = GraphicsFacts {
            adapters: Outcome::available(Vec::new()),
            vulkan_loader: Outcome::available(VulkanLoader {
                present: true,
                version: Some("1.4.341.0".to_owned()),
                registered_icd_manifests: Vec::new(),
            }),
            vulkan: Outcome::available(VulkanFacts {
                create_result: 0,
                enumerate_result: 0,
                devices: vec![VulkanDevice {
                    name: "NVIDIA GeForce RTX 5080".to_owned(),
                    device_type: "discrete_gpu".to_owned(),
                    vendor_id: Some(0x10de),
                    device_id: Some(0x2c02),
                    api_version: Some("1.4.341".to_owned()),
                    driver_version: Some("610.352.0".to_owned()),
                    driver_version_raw: Some(0x2616_0000),
                }],
            }),
        };
        let mut fields = empty_input_fields(&whpx);
        fields.graphics = &graphics;
        let input = fields;
        assert_has(&input, "vulkan.devices_enumerated", AdvisorySeverity::Info);
    }

    /// 空输入构造器：所有事实分区为未知或空，避免各测试重复搭建。
    fn empty_input(whpx: &Outcome<WhpxFacts>) -> CompatInput<'_> {
        empty_input_fields(whpx)
    }

    /// 只构造一次基础字段，测试通过结构更新覆盖目标字段。
    fn empty_input_fields<'a>(whpx: &'a Outcome<WhpxFacts>) -> CompatInput<'a> {
        // 用静态空事实避免在测试函数内借用局部临时值。
        static HOST: std::sync::OnceLock<Outcome<HostFacts>> = std::sync::OnceLock::new();
        static CPU: std::sync::OnceLock<Outcome<CpuFacts>> = std::sync::OnceLock::new();
        static MEMORY: std::sync::OnceLock<Outcome<MemoryFacts>> = std::sync::OnceLock::new();
        static DISK: std::sync::OnceLock<Outcome<DiskFacts>> = std::sync::OnceLock::new();
        static GRAPHICS: std::sync::OnceLock<GraphicsFacts> = std::sync::OnceLock::new();
        static NETWORK: std::sync::OnceLock<NetworkFacts> = std::sync::OnceLock::new();
        let host = HOST.get_or_init(|| Outcome::unknown("未测"));
        let cpu = CPU.get_or_init(|| Outcome::unknown("未测"));
        let memory = MEMORY.get_or_init(|| Outcome::unknown("未测"));
        let disk = DISK.get_or_init(|| Outcome::unknown("未测"));
        let graphics = GRAPHICS.get_or_init(|| GraphicsFacts {
            adapters: Outcome::unknown("未测"),
            vulkan_loader: Outcome::unknown("未测"),
            vulkan: Outcome::unknown("未测"),
        });
        let network = NETWORK.get_or_init(|| NetworkFacts {
            adapters: Outcome::unknown("未测"),
            npcap: Outcome::unknown("未测"),
            bridge: Outcome::unknown("未测"),
            nat: crate::NatFacts {
                requires_host_adapter: false,
                requires_npcap: false,
            },
        });
        CompatInput {
            host,
            cpu,
            memory,
            data_disk: disk,
            whpx,
            graphics,
            network,
            runtime: None,
            firmware: &[],
        }
    }
}
