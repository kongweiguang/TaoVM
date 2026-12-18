// @author kongweiguang

//! Presentation state for the read-only host environment probe.
//!
//! The view never runs the probe itself. `SettingsView` hands an explicit request
//! to `WorkbenchBackend::probe_host_environment` on GPUI's background executor
//! and feeds the result into [`HostEnvironmentState`]. Splitting the state from
//! the rendering keeps four reviewed behaviors testable without a window:
//!
//! - a generation counter, so a slow refresh cannot overwrite a newer result;
//! - the previous report stays visible while a refresh runs, explicitly labeled
//!   as refreshing instead of being presented as current;
//! - cancellation is a request: the status stays `正在检测`/`正在取消` until the
//!   worker actually returns;
//! - a failure keeps the classified reason and code, so retry is a user choice.
//!
//! Rows are built by pure functions as well, because the requirement "WHPX API
//! and the Windows optional feature are shown separately" is a data contract, not
//! a drawing detail.

use crate::{error::UiError, settings::SettingsSection};
use taovm_application::CancelToken;
use taovm_application::ServiceErrorCode;
use taovm_application::host::{
    AdvisorySeverity, BridgeFacts, CpuFacts, DiskFacts, FeatureState, FirmwareReport, GpuAdapter,
    HostFacts, HostProbeRequest, HostReport, IntegrityReport, MemoryFacts, NicFacts, NpcapFacts,
    Outcome, ProbeState, RuntimeKeyFile, RuntimeMetadata, RuntimeReport, VulkanDevice,
    VulkanLoader, WhpxFacts,
};

/// Worker lifecycle.
///
/// Cancellation is a first-class terminal state, not a failure: the user asked to
/// stop, nothing was changed, and the page must not show a red error or imply a
/// mistake. A cancelled run can be retried with the ordinary "重新检测" action.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ProbeStatus {
    Idle,
    Running,
    Ready,
    Failed,
    Cancelled,
}

/// Probe state owned by the settings window. It holds no session or path I/O;
/// the backend owns both.
#[derive(Debug)]
pub(super) struct HostEnvironmentState {
    generation: u64,
    status: ProbeStatus,
    report: Option<HostReport>,
    error: Option<UiError>,
    cancel: Option<CancelToken>,
    cancel_requested: bool,
}

impl Default for HostEnvironmentState {
    /// First run: no report, no worker, no error. The page shows an explicit
    /// "尚未检测" state instead of an empty success.
    fn default() -> Self {
        Self {
            generation: 0,
            status: ProbeStatus::Idle,
            report: None,
            error: None,
            cancel: None,
            cancel_requested: false,
        }
    }
}

impl HostEnvironmentState {
    /// Current lifecycle.
    pub(super) fn status(&self) -> ProbeStatus {
        self.status
    }

    /// Last successful report. A refresh keeps it until the new result arrives.
    pub(super) fn report(&self) -> Option<&HostReport> {
        self.report.as_ref()
    }

    /// Classified failure of the most recent run.
    pub(super) fn error(&self) -> Option<&UiError> {
        self.error.as_ref()
    }

    /// Whether a worker is still expected to produce a result.
    pub(super) fn is_running(&self) -> bool {
        self.status() == ProbeStatus::Running
    }

    /// Whether the cancel button should be offered. It is hidden as soon as a
    /// cancellation was requested, so repeated clicks cannot queue more work.
    pub(super) fn can_cancel(&self) -> bool {
        self.is_running() && !self.cancel_requested
    }

    /// Start one run. The generation invalidates an older worker that finishes
    /// late; the previous report is retained so the page does not blink.
    pub(super) fn begin(&mut self, cancel: CancelToken) -> u64 {
        self.generation = self.generation.wrapping_add(1);
        self.status = ProbeStatus::Running;
        self.error = None;
        self.cancel_requested = false;
        self.cancel = Some(cancel);
        self.generation
    }

    /// Apply a worker result. Returns `false` for a stale generation so the
    /// caller does not repaint on behalf of an abandoned run.
    pub(super) fn apply(&mut self, generation: u64, result: Result<HostReport, UiError>) -> bool {
        if generation != self.generation {
            return false;
        }
        self.cancel = None;
        self.cancel_requested = false;
        match result {
            Ok(report) => {
                self.report = Some(report);
                self.error = None;
                self.status = ProbeStatus::Ready;
            }
            // A user-requested stop is not an error: keep no error payload, so
            // the page can show a neutral "已取消，未更改设置" panel.
            Err(error) if error.code.as_ref() == ServiceErrorCode::Cancelled.as_str() => {
                self.error = None;
                self.status = ProbeStatus::Cancelled;
            }
            Err(error) => {
                self.error = Some(error);
                self.status = ProbeStatus::Failed;
            }
        }
        true
    }

    /// Ask the worker to stop. The probe checks the token between stages and
    /// between hash chunks, so this returns quickly without pretending the run
    /// already ended.
    pub(super) fn request_cancel(&mut self) -> bool {
        if !self.can_cancel() {
            return false;
        }
        if let Some(cancel) = &self.cancel {
            cancel.cancel();
            self.cancel_requested = true;
            return true;
        }
        false
    }

    /// Status text for the settings header. "正在取消" is deliberately distinct
    /// from "已取消".
    pub(super) fn status_label(&self) -> &'static str {
        match self.status {
            ProbeStatus::Idle => "尚未检测",
            ProbeStatus::Running if self.cancel_requested => "正在取消",
            ProbeStatus::Running => "正在检测",
            ProbeStatus::Ready => "检测完成",
            ProbeStatus::Failed => "检测失败",
            ProbeStatus::Cancelled => "已取消",
        }
    }

    /// Test-only accessor for the generation a worker would echo back. Keeping
    /// it behind `cfg(test)` avoids widening the production surface.
    #[cfg(test)]
    fn generation_for_test(&self) -> u64 {
        self.generation
    }
}

/// Only the Runtime category owns the host probe. Diagnostics links to this page
/// instead of rendering a second set of controls with the same element ids.
/// Failure, cancellation and "already ready" never auto-run, so a cancelled or
/// failed PowerShell call cannot restart itself on every frame.
pub(super) fn should_auto_start(section: SettingsSection, state: &HostEnvironmentState) -> bool {
    section == SettingsSection::Runtime && state.status() == ProbeStatus::Idle
}

/// Build the explicit request from the two settings fields.
///
/// The current surface takes one runtime directory and one firmware file; the
/// contract already accepts a list so CLI/MCP can pass several later. Empty
/// values mean "do not inspect", never "scan for me".
pub(super) fn request_from_inputs(runtime_dir: &str, firmware: &str) -> HostProbeRequest {
    let mut request = HostProbeRequest::new();
    let runtime_dir = runtime_dir.trim();
    if !runtime_dir.is_empty() {
        request = request.with_runtime_dir(runtime_dir);
    }
    let firmware = firmware.trim();
    if !firmware.is_empty() {
        request = request.with_firmware(firmware);
    }
    request
}

/// Row tone. It is a semantic token, not a color: the renderer maps it to the
/// theme so light/dark stay consistent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RowTone {
    Neutral,
    Success,
    Warning,
    Danger,
    Muted,
}

/// One displayed fact. `note` carries the reason or evidence and is never
/// dropped for an unavailable/unknown row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Row {
    pub label: String,
    pub value: String,
    pub note: Option<String>,
    pub tone: RowTone,
    pub mono: bool,
}

impl Row {
    /// Neutral row with no evidence yet.
    fn new(label: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            label: label.into(),
            value: value.into(),
            note: None,
            tone: RowTone::Neutral,
            mono: false,
        }
    }

    /// Monospace row for hashes and paths.
    fn mono(mut self) -> Self {
        self.mono = true;
        self
    }

    /// Attach the reason/evidence under the value.
    fn note(mut self, note: impl Into<String>) -> Self {
        self.note = Some(note.into());
        self
    }

    /// Override the semantic tone.
    fn tone(mut self, tone: RowTone) -> Self {
        self.tone = tone;
        self
    }
}

/// One titled block in the settings page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct RowGroup {
    pub title: &'static str,
    pub rows: Vec<Row>,
}

/// Build every visible group from one report.
///
/// Order is stable so a screenshot diff and a test failure point at the same row:
/// system, processor, memory, disk, WHPX, graphics, network, runtime, firmware,
/// advisories. The probe's own `notes` are rendered by the section rather than
/// forced into a row, because they describe the probe's boundaries.
pub(super) fn row_groups(report: &HostReport) -> Vec<RowGroup> {
    vec![
        host_group(report),
        cpu_group(report),
        memory_group(report),
        disk_group(report),
        whpx_group(report),
        graphics_group(report),
        network_group(report),
        runtime_group(report),
        firmware_group(report),
        advisory_group(report),
    ]
}

/// Operating-system facts. A missing section keeps the tri-state reason.
fn host_group(report: &HostReport) -> RowGroup {
    let mut rows = Vec::new();
    match &report.host {
        Outcome::Available { value } => {
            rows.push(host_row(value));
            rows.push(Row::new(
                "架构",
                format!("{} · 进程 {}", value.os_arch, value.process_arch),
            ));
            rows.push(powershell_row(value));
        }
        other => rows.push(outcome_row("操作系统", other)),
    }
    RowGroup {
        title: "系统",
        rows,
    }
}

/// One OS row with build/UBR/display version as evidence.
fn host_row(value: &HostFacts) -> Row {
    let caption = format!("{} {}", value.os_caption, value.os_version);
    let caption = caption.trim();
    let mut evidence = Vec::new();
    if let Some(build) = value.os_build {
        evidence.push(format!("构建 {build}"));
    }
    if let Some(ubr) = value.os_update_build_revision {
        evidence.push(format!("UBR {ubr}"));
    }
    if let Some(display) = &value.os_display_version
        && !display.trim().is_empty()
    {
        evidence.push(format!("显示版本 {display}"));
    }
    let row = Row::new("操作系统", caption);
    if evidence.is_empty() {
        row
    } else {
        row.note(evidence.join(" · "))
    }
}

/// PowerShell is part of the evidence: its version explains 5.1/7.x differences,
/// and the source label tells the user whether the reviewed 5.1 fallback ran.
fn powershell_row(value: &HostFacts) -> Row {
    let host = value.powershell_host.as_deref().unwrap_or("未报告");
    let mut text = host.to_owned();
    if let Some(version) = &value.powershell_version
        && !version.trim().is_empty()
    {
        text.push(' ');
        text.push_str(version);
    }
    let mut evidence = Vec::new();
    if let Some(source) = value.powershell_source {
        evidence.push(source.label().to_owned());
        if source.is_fallback() {
            evidence.push("未找到受信任的 PowerShell 7".to_owned());
        }
    }
    if let Some(edition) = &value.powershell_edition
        && !edition.trim().is_empty()
    {
        evidence.push(format!("{edition} 版"));
    }
    let row = Row::new("PowerShell", text).mono();
    if evidence.is_empty() {
        row
    } else {
        row.note(evidence.join(" · "))
    }
}

/// Processor topology. The firmware virtualization switch is shown separately
/// because a disabled switch is actionable while a vendor name is not.
fn cpu_group(report: &HostReport) -> RowGroup {
    let mut rows = Vec::new();
    match &report.cpu {
        Outcome::Available { value } => {
            rows.push(cpu_row(value));
            rows.push(cpu_topology_row(value));
            if let Some(clock) = value.max_clock_mhz {
                rows.push(Row::new("最大频率", format!("{clock} MHz")));
            }
            rows.push(firmware_virtualization_row(
                value.virtualization_firmware_enabled,
            ));
        }
        other => rows.push(outcome_row("处理器", other)),
    }
    RowGroup {
        title: "处理器",
        rows,
    }
}

/// Processor name plus vendor/socket evidence.
fn cpu_row(value: &CpuFacts) -> Row {
    let row = Row::new("型号", value.name.clone());
    let mut evidence = vec![value.vendor.clone()];
    if let Some(architecture) = &value.architecture
        && !architecture.trim().is_empty()
    {
        evidence.push(architecture.clone());
    }
    if value.sockets > 1 {
        evidence.push(format!("{} 路", value.sockets));
    }
    row.note(evidence.join(" · "))
}

/// Physical cores and logical threads are separate numbers on purpose; the
/// wizard needs both for its recommendation.
fn cpu_topology_row(value: &CpuFacts) -> Row {
    Row::new(
        "核心 / 线程",
        format!("{} / {}", value.physical_cores, value.logical_threads),
    )
}

/// CPU firmware virtualization switch. `None` means the query did not report it,
/// which is not the same as disabled.
fn firmware_virtualization_row(enabled: Option<bool>) -> Row {
    match enabled {
        Some(true) => Row::new("CPU 固件虚拟化", "已启用").tone(RowTone::Success),
        Some(false) => Row::new("CPU 固件虚拟化", "未启用")
            .tone(RowTone::Danger)
            .note("需在 UEFI/BIOS 开启 SVM/VT-x 后重启；探测不会修改固件设置。"),
        None => Row::new("CPU 固件虚拟化", "未报告").tone(RowTone::Warning),
    }
}

/// Memory total, currently free RAM and the commit headroom.
///
/// Free physical memory and available commit are different facts: Windows can
/// refuse a VM allocation because of the commit limit even when RAM looks free.
/// They are shown as separate rows so the restore preflight gate has visible
/// evidence instead of a single ambiguous number.
fn memory_group(report: &HostReport) -> RowGroup {
    let mut rows = Vec::new();
    match &report.memory {
        Outcome::Available { value } => {
            rows.push(memory_row(value));
            rows.push(Row::new("当前空闲", format_gib(value.free_physical_bytes)));
            match (value.commit_limit_bytes, value.available_commit_bytes) {
                (Some(limit), Some(available)) => {
                    rows.push(
                        Row::new("提交上限", format_gib(limit))
                            .note("系统报告的提交上限；不是物理内存总量"),
                    );
                    rows.push(
                        Row::new("可用提交", format_gib(available))
                            .note("分配虚拟机内存时会与物理可用量分别核对"),
                    );
                }
                _ => rows.push(
                    Row::new("提交上限", "未报告")
                        .tone(RowTone::Warning)
                        .note("恢复预检不会据此假定内存足够；重启探测可重试"),
                ),
            }
        }
        other => rows.push(outcome_row("物理内存", other)),
    }
    RowGroup {
        title: "内存",
        rows,
    }
}

/// Total physical memory with the free amount in the evidence line.
fn memory_row(value: &MemoryFacts) -> Row {
    Row::new("物理内存", format_gib(value.total_bytes)).note(format!(
        "空闲 {} · 空闲量是当前可用物理内存，不等同于提交可用量",
        format_gib(value.free_physical_bytes)
    ))
}

/// Data-disk capacity. The free value is the checklist input for the 86/112 GiB
/// gates, so it is never rounded up to hide a borderline case.
fn disk_group(report: &HostReport) -> RowGroup {
    let mut rows = Vec::new();
    match &report.data_disk {
        Outcome::Available { value } => {
            rows.push(disk_row(value));
            rows.push(
                Row::new("剩余空间", format_gib(value.free_bytes)).note(format!(
                    "来源：{}；检查清单阈值只作建议，恢复前仍需重新核算",
                    value.source.label()
                )),
            );
            if let Some(file_system) = &value.file_system
                && !file_system.trim().is_empty()
            {
                rows.push(Row::new("文件系统", file_system.clone()));
            }
        }
        other => rows.push(outcome_row("数据盘", other)),
    }
    RowGroup {
        title: "数据盘",
        rows,
    }
}

/// Disk root and total size.
fn disk_row(value: &DiskFacts) -> Row {
    let root = if value.root.trim().is_empty() {
        "(未报告)"
    } else {
        value.root.as_str()
    };
    Row::new("数据盘", root.to_owned()).note(format!("总容量 {}", format_gib(value.total_bytes)))
}

/// WHPX evidence. The API result and the Windows optional-feature metadata keep
/// separate rows; a conflict is shown as its own warning row instead of being
/// resolved silently.
fn whpx_group(report: &HostReport) -> RowGroup {
    let mut rows = Vec::new();
    match &report.whpx {
        Outcome::Available { value } => {
            rows.extend(whpx_evidence_rows(value));
        }
        other => {
            rows.push(outcome_row("WHPX API", other));
            rows.push(
                Row::new("Windows 可选功能", "未取得")
                    .tone(RowTone::Warning)
                    .note("WHPX 结论缺少可用证据；不把操作系统类型当成能力依据。"),
            );
        }
    }
    RowGroup {
        title: "硬件加速（WHPX）",
        rows,
    }
}

/// API, hypervisor, optional feature, DLL and firmware-switch rows. The optional
/// feature row explicitly says it is static metadata so it cannot be mistaken for
/// a live capability.
fn whpx_evidence_rows(value: &WhpxFacts) -> Vec<Row> {
    let mut rows = Vec::new();
    let hresult = value.api_hresult.as_deref().unwrap_or("未返回 HRESULT");
    // "调用成功" describes the evidence, not a promise that a VM can start; the
    // advisory list keeps the "not a start verification" boundary.
    let api = Row::new("WHPX API", format!("调用成功（{hresult}）")).tone(RowTone::Success);
    rows.push(api);
    rows.push(match value.api_hypervisor_present {
        Some(true) => Row::new("Hypervisor", "存在").tone(RowTone::Success),
        Some(false) => Row::new("Hypervisor", "未运行").tone(RowTone::Danger),
        None => Row::new("Hypervisor", "未报告").tone(RowTone::Warning),
    });
    rows.push(match value.optional_feature {
        Some(feature) => Row::new("Windows 可选功能", feature.label())
            .tone(match feature {
                FeatureState::Enabled => RowTone::Success,
                FeatureState::Disabled | FeatureState::Absent | FeatureState::Unknown => {
                    RowTone::Warning
                }
            })
            .note("HypervisorPlatform 静态状态，仅作辅助证据；以 WHvGetCapability 为准。"),
        None => Row::new("Windows 可选功能", "未报告")
            .tone(RowTone::Warning)
            .note("Win32_OptionalFeature 未返回 HypervisorPlatform 状态。"),
    });
    rows.push(match (&value.api_dll_present, &value.api_dll_version) {
        (true, Some(version)) => {
            Row::new("API DLL", "已找到").note(format!("FileVersion {version}"))
        }
        (true, None) => Row::new("API DLL", "已找到").note("文件版本未报告"),
        (false, _) => Row::new("API DLL", "未找到")
            .tone(RowTone::Danger)
            .note("未找到 WinHvPlatform.dll；Windows Hypervisor Platform 可能未启用或未安装。"),
    });
    rows.push(firmware_virtualization_row(
        value.virtualization_firmware_enabled,
    ));
    if let Some(note) = &value.note
        && !note.trim().is_empty()
    {
        rows.push(
            Row::new("证据冲突", "存在差异")
                .tone(RowTone::Warning)
                .note(note.clone()),
        );
    }
    rows
}

/// Display adapters, Vulkan loader and enumerated devices. Registered ICD
/// manifests are evidence only; the device list comes from enumeration.
fn graphics_group(report: &HostReport) -> RowGroup {
    let mut rows = Vec::new();
    match &report.graphics.adapters {
        Outcome::Available { value } => {
            for adapter in value {
                rows.push(gpu_row(adapter));
            }
        }
        other => rows.push(outcome_row("显示适配器", other)),
    }
    match &report.graphics.vulkan_loader {
        Outcome::Available { value } => rows.push(vulkan_loader_row(value)),
        other => rows.push(outcome_row("Vulkan loader", other)),
    }
    match &report.graphics.vulkan {
        Outcome::Available { value } => {
            for device in &value.devices {
                rows.push(vulkan_device_row(device));
            }
        }
        other => rows.push(outcome_row("Vulkan 设备", other)),
    }
    RowGroup {
        title: "图形与 Vulkan",
        rows,
    }
}

/// One adapter row. An error status or configuration-manager error is visible
/// because a broken adapter invalidates the GPU path regardless of its name.
fn gpu_row(adapter: &GpuAdapter) -> Row {
    let row = Row::new(
        adapter.name.clone(),
        format!("{} · {}", adapter.kind.label(), adapter.vendor),
    );
    let mut evidence = Vec::new();
    if let Some(version) = &adapter.driver_version
        && !version.trim().is_empty()
    {
        evidence.push(format!("驱动 {version}"));
    }
    if let Some(date) = &adapter.driver_date
        && !date.trim().is_empty()
    {
        evidence.push(format!("日期 {date}"));
    }
    if let Some(status) = &adapter.status
        && !status.eq_ignore_ascii_case("OK")
    {
        evidence.push(format!("状态 {status}"));
    }
    if let Some(code) = adapter.config_manager_error
        && code != 0
    {
        evidence.push(format!("设备错误码 {code}"));
    }
    let faulty = adapter
        .status
        .as_deref()
        .is_some_and(|status| !status.eq_ignore_ascii_case("OK"))
        || adapter.config_manager_error.is_some_and(|code| code != 0);
    let row = if faulty {
        row.tone(RowTone::Warning)
    } else {
        row
    };
    if evidence.is_empty() {
        row
    } else {
        row.note(evidence.join(" · "))
    }
}

/// Loader presence/version row. When the registry has no ICD entry but devices
/// were enumerated, the row says the enumeration is authoritative.
fn vulkan_loader_row(loader: &VulkanLoader) -> Row {
    let state = if loader.present {
        "已找到"
    } else {
        "未找到"
    };
    let row = Row::new("Vulkan loader", state).tone(if loader.present {
        RowTone::Success
    } else {
        RowTone::Danger
    });
    let mut evidence = Vec::new();
    if let Some(version) = &loader.version
        && !version.trim().is_empty()
    {
        evidence.push(format!("FileVersion {version}"));
    }
    if loader.registered_icd_manifests.is_empty() {
        evidence.push("注册表无显式 ICD 登记；以实际枚举为准".to_owned());
    } else {
        evidence.push(format!(
            "注册 ICD {} 项",
            loader.registered_icd_manifests.len()
        ));
    }
    row.note(evidence.join(" · "))
}

/// One enumerated Vulkan device. The driver version here is the Vulkan encoding,
/// so the note keeps the raw value and directs to the adapter row for the package
/// version.
fn vulkan_device_row(device: &VulkanDevice) -> Row {
    let mut value = device.device_type.clone();
    if let Some(api) = &device.api_version
        && !api.trim().is_empty()
    {
        value.push_str(" · API ");
        value.push_str(api);
    }
    let row = Row::new(device.name.clone(), value);
    let mut evidence = Vec::new();
    if let (Some(vendor), Some(device_id)) = (device.vendor_id, device.device_id) {
        evidence.push(format!("VID {vendor:04X} · DID {device_id:04X}"));
    }
    if let Some(version) = &device.driver_version
        && !version.trim().is_empty()
    {
        evidence.push(format!("Vulkan 驱动编码 {version}（不是驱动包版本）"));
    }
    if evidence.is_empty() {
        row
    } else {
        row.note(evidence.join(" · "))
    }
}

/// Network prerequisites. NAT, bridge, Npcap and physical adapters are separate
/// rows because they have different dependencies and different failure steps.
fn network_group(report: &HostReport) -> RowGroup {
    let mut rows = vec![
        Row::new("NAT", "QEMU 用户态网络")
            .note("不依赖宿主网卡或 Npcap；本次探测未建立网络，连通性未验证。"),
    ];
    match &report.network.bridge {
        Outcome::Available { value } => rows.push(bridge_row(value)),
        other => rows.push(outcome_row("桥接", other)),
    }
    match &report.network.npcap {
        Outcome::Available { value } => rows.push(npcap_row(value)),
        other => rows.push(outcome_row("Npcap", other)),
    }
    match &report.network.adapters {
        Outcome::Available { value } => {
            for nic in value {
                rows.push(nic_row(nic));
            }
        }
        other => rows.push(outcome_row("物理网卡", other)),
    }
    RowGroup {
        title: "网络",
        rows,
    }
}

/// Bridge prerequisites row. Connectivity is explicitly not implied.
fn bridge_row(value: &BridgeFacts) -> Row {
    let candidates = if value.candidate_adapters.is_empty() {
        "(无)".to_owned()
    } else {
        value.candidate_adapters.join("、")
    };
    Row::new("桥接", "前置条件满足")
        .tone(RowTone::Success)
        .note(format!(
            "候选网卡 {candidates} · Npcap {}；本次未建立二层桥接",
            value.npcap_version.as_deref().unwrap_or("版本未知")
        ))
}

/// Npcap row. `installed` requires both the driver and `wpcap.dll`; service
/// state is shown separately in the evidence.
fn npcap_row(value: &NpcapFacts) -> Row {
    let row = Row::new(
        "Npcap",
        if value.installed {
            "已安装"
        } else {
            "未安装"
        },
    )
    .tone(if value.installed {
        RowTone::Success
    } else {
        RowTone::Warning
    });
    let mut evidence = Vec::new();
    evidence.push(format!(
        "驱动{} · 库{} · Packet.dll{}",
        present(value.driver_present),
        present(value.library_present),
        present(value.packet_dll_present)
    ));
    if let Some(version) = &value.library_version
        && !version.trim().is_empty()
    {
        evidence.push(format!("库版本 {version}"));
    }
    if let Some(status) = &value.service_status {
        evidence.push(format!("服务 {status}"));
    }
    row.note(evidence.join(" · "))
}

/// One physical adapter. MAC/IP are intentionally not part of the facts.
fn nic_row(nic: &NicFacts) -> Row {
    let mut value = if nic.virtual_adapter {
        "虚拟适配器".to_owned()
    } else {
        nic.status.clone()
    };
    for part in [&nic.link_speed, &nic.media] {
        if let Some(part) = part
            && !part.trim().is_empty()
        {
            value.push_str(" · ");
            value.push_str(part);
        }
    }
    let row = Row::new(nic.name.clone(), value).tone(if nic.virtual_adapter {
        RowTone::Muted
    } else {
        RowTone::Neutral
    });
    let mut evidence = Vec::new();
    if !nic.description.trim().is_empty() {
        evidence.push(nic.description.clone());
    }
    if let Some(version) = &nic.driver_version
        && !version.trim().is_empty()
    {
        evidence.push(format!("驱动 {version}"));
    }
    if let Some(provider) = &nic.driver_provider
        && !provider.trim().is_empty()
    {
        evidence.push(provider.clone());
    }
    if evidence.is_empty() {
        row
    } else {
        row.note(evidence.join(" · "))
    }
}

/// Runtime package: explicit-path instruction when unset, otherwise state,
/// version, manifest hash, integrity counters and per-role key files.
fn runtime_group(report: &HostReport) -> RowGroup {
    let Some(runtime) = &report.runtime else {
        return RowGroup {
            title: "运行时",
            rows: vec![
                Row::new("运行时", "未指定")
                    .tone(RowTone::Muted)
                    .note("在下方填写运行时目录后重新检测；默认不扫描旧环境，只读取显式路径。"),
            ],
        };
    };
    let mut rows = vec![runtime_state_row(runtime)];
    if let Some(metadata) = &runtime.metadata {
        rows.push(runtime_metadata_row(metadata));
        if let Some(qemu) = &metadata.qemu_version
            && !qemu.trim().is_empty()
        {
            rows.push(Row::new("QEMU", qemu.clone()).mono());
        }
    }
    if let Some(hash) = &runtime.manifest_sha256 {
        rows.push(Row::new("manifest.json SHA-256", hash.clone()).mono());
    }
    if let Some(integrity) = &runtime.integrity {
        rows.push(integrity_row(integrity));
    }
    for key in &runtime.key_files {
        rows.push(key_file_row(key));
    }
    RowGroup {
        title: "运行时",
        rows,
    }
}

/// Runtime conclusion row with the mandatory reason when not available.
///
/// `Available` is rendered as "校验通过" rather than "可用": a verified package
/// is not a runnable engine, and the UI must not imply that a VM can start.
fn runtime_state_row(runtime: &RuntimeReport) -> Row {
    let value = if runtime.state == ProbeState::Available {
        "校验通过"
    } else {
        runtime.state.label()
    };
    let mut row = Row::new("状态", value)
        .tone(tone_for(runtime.state))
        .note(format!("目录末级名称：{}", runtime.requested_name));
    if let Some(reason) = &runtime.reason {
        row = row.note(format!("{}；{}", runtime.requested_name, reason));
    }
    row
}

/// Stable manifest fields. Commit and API version are the version identity used
/// by the future runtime lock, so they must be visible before binding.
fn runtime_metadata_row(metadata: &RuntimeMetadata) -> Row {
    let row = Row::new("包", format!("{} {}", metadata.kind, metadata.commit));
    let mut evidence = vec![format!("API {}", metadata.runtime_api)];
    if !metadata.platform.trim().is_empty() {
        evidence.push(format!("平台 {}", metadata.platform));
    }
    if let Some(channel) = &metadata.channel
        && !channel.trim().is_empty()
    {
        evidence.push(format!("通道 {channel}"));
    }
    if !metadata.name.trim().is_empty() {
        evidence.insert(0, metadata.name.clone());
    }
    row.note(evidence.join(" · "))
}

/// Integrity counters with the first problem classes. Details stay bounded by the
/// adapter (20 entries) and the note states whether the list was truncated.
fn integrity_row(integrity: &IntegrityReport) -> Row {
    let row = Row::new(
        "完整性",
        format!(
            "已校验 {} 个文件 · {}",
            integrity.checked,
            if integrity.complete {
                "完整"
            } else {
                "未通过"
            }
        ),
    )
    .tone(if integrity.complete {
        RowTone::Success
    } else {
        RowTone::Danger
    });
    let mut evidence = Vec::new();
    if !integrity.missing.is_empty() {
        evidence.push(format!("缺失 {}", integrity.missing.len()));
    }
    if !integrity.mismatched.is_empty() {
        evidence.push(format!("哈希不符 {}", integrity.mismatched.len()));
    }
    if !integrity.unreadable.is_empty() {
        evidence.push(format!("不可读 {}", integrity.unreadable.len()));
    }
    if !integrity.rejected_paths.is_empty() {
        evidence.push(format!("路径被拒绝 {}", integrity.rejected_paths.len()));
    }
    if integrity.truncated {
        evidence.push("明细已截断".to_owned());
    }
    evidence.push(format!("实测 {} 字节", integrity.verified_bytes));
    row.note(evidence.join(" · "))
}

/// One key file role. A declared-but-missing file is `缺失`; a manifest without
/// the role is `未声明` and equally blocks the runtime.
fn key_file_row(key: &RuntimeKeyFile) -> Row {
    let (value, tone) = if !key.declared {
        ("未声明", RowTone::Danger)
    } else {
        match key.hash_matches {
            Some(true) => ("一致", RowTone::Success),
            Some(false) => ("不一致", RowTone::Danger),
            None => ("未测", RowTone::Warning),
        }
    };
    let row = Row::new(format!("关键文件 · {}", key.role), value).tone(tone);
    let mut evidence = vec![key.path.clone()];
    if let Some(expected) = &key.expected_sha256 {
        evidence.push(format!("期望 {}", short_hash(expected)));
    }
    if let Some(actual) = &key.actual_sha256 {
        evidence.push(format!("实测 {}", short_hash(actual)));
    }
    row.note(evidence.join(" · "))
}

/// Firmware: explicit-path instruction when unset, otherwise hash, format and
/// relationship to the runtime. A known sample is explicitly *not* presented as
/// a supported or licensed firmware.
fn firmware_group(report: &HostReport) -> RowGroup {
    if report.firmware.is_empty() {
        return RowGroup {
            title: "固件",
            rows: vec![
                Row::new("固件", "未指定")
                    .tone(RowTone::Muted)
                    .note("填写 .efi 路径后重新检测；只读取该文件，不扫描旧环境，也不执行固件。"),
            ],
        };
    }
    let mut rows = Vec::new();
    for firmware in &report.firmware {
        rows.extend(firmware_rows(firmware));
    }
    RowGroup {
        title: "固件",
        rows,
    }
}

/// Rows for one explicit firmware file.
fn firmware_rows(firmware: &FirmwareReport) -> Vec<Row> {
    let mut rows = Vec::new();
    // A computed hash is a measurement, not proof that the firmware can boot.
    let value = if firmware.state == ProbeState::Available {
        "已实测"
    } else {
        firmware.state.label()
    };
    let mut state = Row::new(firmware.requested_name.clone(), value).tone(tone_for(firmware.state));
    if let Some(reason) = &firmware.reason {
        state = state.note(reason.clone());
    } else if let Some(size) = firmware.size_bytes {
        let mut evidence = vec![format!("{} 字节", size)];
        if let Some(format) = &firmware.format {
            evidence.push(format.clone());
        }
        if let (Some(machine), Some(subsystem)) = (&firmware.pe_machine, &firmware.pe_subsystem) {
            evidence.push(format!("{machine} · {subsystem}"));
        }
        state = state.note(evidence.join(" · "));
    }
    rows.push(state);
    if let Some(hash) = &firmware.sha256 {
        rows.push(Row::new("SHA-256", hash.clone()).mono());
    }
    if let Some(role) = &firmware.matches_runtime_role {
        rows.push(
            Row::new("关联运行时", role.clone())
                .tone(RowTone::Success)
                .note("与运行时清单中的同角色文件哈希一致；仍不能证明启动链可用。"),
        );
    }
    if let Some(sample) = &firmware.known_sample {
        rows.push(
            Row::new("已知样本", sample.clone())
                .tone(RowTone::Warning)
                .note("只按哈希识别；来源、补丁版本与授权未追溯，不能视为已验证兼容方案。"),
        );
    } else if firmware.state == ProbeState::Available && firmware.matches_runtime_role.is_none() {
        rows.push(
            Row::new("关联运行时", "无")
                .tone(RowTone::Warning)
                .note("与运行时固件哈希不同，按用户自备覆盖处理，来源与兼容性未验证。"),
        );
    }
    rows
}

/// Compatibility advice. Blocking advice is the only severity that should stop an
/// installation path; the count row makes that visible without expanding detail.
fn advisory_group(report: &HostReport) -> RowGroup {
    let (blocking, warning, info) = report.advisory_counts();
    let summary = Row::new(
        "汇总",
        format!("阻断 {blocking} · 警告 {warning} · 信息 {info}"),
    )
    .tone(if blocking > 0 {
        RowTone::Danger
    } else if warning > 0 {
        RowTone::Warning
    } else {
        RowTone::Success
    });
    let mut rows = vec![summary];
    for advisory in &report.advisories {
        let tone = match advisory.severity {
            AdvisorySeverity::Blocking => RowTone::Danger,
            AdvisorySeverity::Warning => RowTone::Warning,
            AdvisorySeverity::Info => RowTone::Neutral,
        };
        rows.push(
            Row::new(advisory.severity.label(), advisory.code.clone())
                .mono()
                .tone(tone)
                .note(format!(
                    "{}（依据：{}）",
                    advisory.message,
                    advisory.basis.join("、")
                )),
        );
    }
    RowGroup {
        title: "兼容性建议",
        rows,
    }
}

/// Tri-state row used when a section has no available value.
fn outcome_row<T>(label: impl Into<String>, outcome: &Outcome<T>) -> Row {
    let mut row = Row::new(label, outcome.state().label()).tone(tone_for(outcome.state()));
    if let Some(reason) = outcome.reason() {
        row = row.note(reason.to_owned());
    }
    row
}

/// Map a tri-state conclusion to a row tone. Unknown is a warning, not a failure.
fn tone_for(state: ProbeState) -> RowTone {
    match state {
        ProbeState::Available => RowTone::Success,
        ProbeState::Unavailable => RowTone::Danger,
        ProbeState::Unknown => RowTone::Warning,
    }
}

/// GiB with one decimal. Only display: threshold comparisons stay in the adapter.
pub(super) fn format_gib(bytes: u64) -> String {
    format!("{:.1} GiB", bytes as f64 / (1024.0 * 1024.0 * 1024.0))
}

/// 已找到 / 未找到 evidence fragment.
fn present(value: bool) -> &'static str {
    if value { "已找到" } else { "未找到" }
}

/// Show the first 12 hex characters of a hash in evidence; the full manifest hash
/// is already a separate row and key-file details would otherwise wrap heavily.
fn short_hash(hash: &str) -> String {
    let mut short: String = hash.chars().take(12).collect();
    if hash.chars().count() > 12 {
        short.push('…');
    }
    short
}

#[cfg(test)]
mod tests {
    use super::*;
    use taovm_application::ServiceError;
    use taovm_application::host::{
        Advisory, DiskSource, GraphicsFacts, NatFacts, NetworkFacts, PowerShellHost,
    };

    /// Minimal report with every section unknown; tests override only the section
    /// under test so a failure names one rule.
    fn report() -> HostReport {
        HostReport {
            schema: taovm_application::host::REPORT_SCHEMA.to_owned(),
            generated_at_unix_ms: 1,
            duration_ms: 2,
            host: Outcome::unknown("未测"),
            cpu: Outcome::unknown("未测"),
            memory: Outcome::unknown("未测"),
            data_disk: Outcome::unknown("未测"),
            whpx: Outcome::unknown("未测"),
            graphics: GraphicsFacts {
                adapters: Outcome::unknown("未测"),
                vulkan_loader: Outcome::unknown("未测"),
                vulkan: Outcome::unknown("未测"),
            },
            network: NetworkFacts {
                adapters: Outcome::unknown("未测"),
                npcap: Outcome::unknown("未测"),
                bridge: Outcome::unknown("未测"),
                nat: NatFacts {
                    requires_host_adapter: false,
                    requires_npcap: false,
                },
            },
            runtime: None,
            firmware: Vec::new(),
            platform_security: Outcome::unknown("未测"),
            advisories: Vec::new(),
            notes: Vec::new(),
        }
    }

    /// The API conclusion and the Windows optional-feature metadata must be two
    /// rows: one is live evidence, the other is static and may conflict.
    #[test]
    fn whpx_api_and_optional_feature_stay_separate() {
        let mut report = report();
        report.whpx = Outcome::available(WhpxFacts {
            hypervisor_present: Some(true),
            optional_feature: Some(FeatureState::Disabled),
            api_call_succeeded: true,
            api_hresult: Some("0x00000000".to_owned()),
            api_hypervisor_present: Some(true),
            api_dll_present: true,
            api_dll_version: Some("10.0".to_owned()),
            virtualization_firmware_enabled: Some(true),
            note: Some("静态元数据显示 HypervisorPlatform 为 Disabled，但 API 返回成功".to_owned()),
        });
        let groups = row_groups(&report);
        let whpx = groups
            .iter()
            .find(|group| group.title == "硬件加速（WHPX）")
            .expect("whpx group");
        assert!(
            whpx.rows
                .iter()
                .any(|row| row.label == "WHPX API" && row.value.contains("调用成功"))
        );
        let feature = whpx
            .rows
            .iter()
            .find(|row| row.label == "Windows 可选功能")
            .expect("optional feature row");
        assert_eq!(feature.value, "已禁用");
        assert!(
            feature
                .note
                .as_deref()
                .is_some_and(|note| note.contains("静态"))
        );
        let conflict = whpx
            .rows
            .iter()
            .find(|row| row.label == "证据冲突")
            .expect("conflict row");
        assert_eq!(conflict.tone, RowTone::Warning);
        assert!(
            conflict
                .note
                .as_deref()
                .is_some_and(|note| note.contains("Disabled"))
        );
        assert!(whpx.rows.iter().any(|row| row.label == "Hypervisor"));
    }

    /// Memory and disk must show both capacity and free space with units; the
    /// wizard and the restore gate read different numbers.
    #[test]
    fn memory_and_disk_show_capacity_and_free_space() {
        let mut report = report();
        report.memory = Outcome::available(MemoryFacts {
            total_bytes: 64 * 1024 * 1024 * 1024,
            free_physical_bytes: 32 * 1024 * 1024 * 1024,
            commit_limit_bytes: Some(96 * 1024 * 1024 * 1024),
            available_commit_bytes: Some(48 * 1024 * 1024 * 1024),
        });
        report.data_disk = Outcome::available(DiskFacts {
            root: "C:".to_owned(),
            total_bytes: 2 * 1024 * 1024 * 1024 * 1024,
            free_bytes: 90 * 1024 * 1024 * 1024,
            file_system: Some("NTFS".to_owned()),
            source: DiskSource::Explicit,
        });
        let groups = row_groups(&report);
        let memory = groups
            .iter()
            .find(|group| group.title == "内存")
            .expect("memory group");
        assert_eq!(memory.rows[0].value, "64.0 GiB");
        assert_eq!(memory.rows[1].value, "32.0 GiB");
        // Physical availability and commit headroom are separate rows: the
        // restore gate checks both and must not hide one behind the other.
        assert!(
            memory
                .rows
                .iter()
                .any(|row| { row.label == "提交上限" && row.value == "96.0 GiB" })
        );
        assert!(
            memory
                .rows
                .iter()
                .any(|row| { row.label == "可用提交" && row.value == "48.0 GiB" })
        );
        let disk = groups
            .iter()
            .find(|group| group.title == "数据盘")
            .expect("disk group");
        assert_eq!(disk.rows[0].value, "C:");
        assert_eq!(disk.rows[1].value, "90.0 GiB");
        assert!(
            disk.rows[1]
                .note
                .as_deref()
                .is_some_and(|note| note.contains("显式数据目录"))
        );
    }

    /// Without an explicit runtime the page must say so and explain that no old
    /// environment is scanned; an unavailable runtime must keep its reason.
    #[test]
    fn runtime_instruction_and_failure_reason_are_visible() {
        let report = report();
        let groups = row_groups(&report);
        let runtime = groups
            .iter()
            .find(|group| group.title == "运行时")
            .expect("runtime group");
        assert_eq!(runtime.rows[0].value, "未指定");
        assert!(
            runtime.rows[0]
                .note
                .as_deref()
                .is_some_and(|note| note.contains("不扫描旧环境"))
        );

        let mut failed = report;
        failed.runtime = Some(RuntimeReport {
            requested_name: "preview.3".to_owned(),
            state: ProbeState::Unavailable,
            reason: Some("完整性校验未通过: 缺失 1 个".to_owned()),
            manifest_sha256: None,
            metadata: None,
            integrity: None,
            key_files: Vec::new(),
        });
        let groups = row_groups(&failed);
        let runtime = groups
            .iter()
            .find(|group| group.title == "运行时")
            .expect("runtime group");
        assert_eq!(runtime.rows[0].tone, RowTone::Danger);
        assert_eq!(runtime.rows[0].value, "不可用");
        assert!(
            runtime.rows[0]
                .note
                .as_deref()
                .is_some_and(|note| note.contains("缺失 1 个"))
        );
    }

    /// A runtime with metadata and key files must show the commit, manifest hash
    /// and per-role match state; this is the hash contract for the runtime lock.
    #[test]
    fn runtime_metadata_hashes_and_key_files_are_shown() {
        let mut report = report();
        report.runtime = Some(RuntimeReport {
            requested_name: "preview.3".to_owned(),
            state: ProbeState::Available,
            reason: None,
            manifest_sha256: Some("ab".repeat(32)),
            metadata: Some(RuntimeMetadata {
                schema_version: 2,
                name: "stambha-hosted".to_owned(),
                kind: "stambha-hosted".to_owned(),
                runtime_api: "0.1.0".to_owned(),
                commit: "stambha-arm64-preview.3".to_owned(),
                full_commit: None,
                platform: "windows-x86_64".to_owned(),
                qemu_version: Some("QEMU 11.1.90".to_owned()),
                channel: Some("alpha".to_owned()),
                license: None,
                capabilities: Vec::new(),
                declared_file_count: Some(941),
                listed_file_count: 940,
                manifest_size_bytes: 100,
                declared_raw_bytes: None,
            }),
            integrity: Some(IntegrityReport {
                checked: 940,
                verified_bytes: 1,
                missing: Vec::new(),
                mismatched: Vec::new(),
                unreadable: Vec::new(),
                rejected_paths: Vec::new(),
                truncated: false,
                complete: true,
            }),
            key_files: vec![RuntimeKeyFile {
                role: "stambha_efi".to_owned(),
                path: "firmware/stambha.efi".to_owned(),
                declared: true,
                expected_sha256: Some("cd".repeat(32)),
                actual_sha256: Some("cd".repeat(32)),
                size_bytes: Some(1),
                hash_matches: Some(true),
            }],
        });
        let groups = row_groups(&report);
        let runtime = groups
            .iter()
            .find(|group| group.title == "运行时")
            .expect("runtime group");
        assert!(
            runtime
                .rows
                .iter()
                .any(|row| row.label == "包" && row.value.contains("preview.3"))
        );
        assert!(
            runtime
                .rows
                .iter()
                .any(|row| row.label == "manifest.json SHA-256" && row.mono)
        );
        assert!(
            runtime
                .rows
                .iter()
                .any(|row| row.label == "完整性" && row.value.contains("整"))
        );
        let key = runtime
            .rows
            .iter()
            .find(|row| row.label == "关键文件 · stambha_efi")
            .expect("key file row");
        assert_eq!(key.value, "一致");
        assert!(
            key.note
                .as_deref()
                .is_some_and(|note| note.contains("期望") && note.contains("实测"))
        );
    }

    /// A known AMD sample must be identified by hash without being presented as
    /// a compatible or licensed firmware.
    #[test]
    fn known_firmware_sample_is_not_presented_as_support() {
        let mut report = report();
        report.firmware = vec![FirmwareReport {
            requested_name: "stambha-amd-wire3.efi".to_owned(),
            state: ProbeState::Available,
            reason: None,
            size_bytes: Some(37_882_880),
            sha256: Some("09".repeat(32)),
            format: Some("PE32+".to_owned()),
            pe_machine: Some("x86_64".to_owned()),
            pe_subsystem: Some("efi_application".to_owned()),
            matches_runtime_role: None,
            known_sample: Some("stambha-amd-wire3".to_owned()),
        }];
        let groups = row_groups(&report);
        let firmware = groups
            .iter()
            .find(|group| group.title == "固件")
            .expect("firmware group");
        let sample = firmware
            .rows
            .iter()
            .find(|row| row.label == "已知样本")
            .expect("known sample row");
        assert_eq!(sample.tone, RowTone::Warning);
        assert!(
            sample
                .note
                .as_deref()
                .is_some_and(|note| note.contains("不能视为已验证兼容"))
        );
        assert!(
            firmware
                .rows
                .iter()
                .any(|row| row.label == "SHA-256" && row.mono)
        );
    }

    /// The PowerShell row must name a Store/MSI install and explicitly label the
    /// 5.1 fallback instead of presenting it as an ordinary result.
    #[test]
    fn powershell_source_labels_store_and_fallback() {
        let mut store = report();
        store.host = Outcome::available(host_facts(
            PowerShellHost::Pwsh7Store,
            r"C:\Program Files\WindowsApps\Microsoft.PowerShell_7.7.0.0_x64__8wekyb3d8bbwe\pwsh.exe",
        ));
        let groups = row_groups(&store);
        let host = groups
            .iter()
            .find(|group| group.title == "系统")
            .expect("host group");
        let row = host
            .rows
            .iter()
            .find(|row| row.label == "PowerShell")
            .expect("powershell row");
        assert!(
            row.note
                .as_deref()
                .is_some_and(|note| note.contains("Microsoft Store")),
            "{row:#?}"
        );

        let mut fallback = report();
        fallback.host = Outcome::available(host_facts(
            PowerShellHost::WindowsPowerShell51,
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        ));
        let groups = row_groups(&fallback);
        let host = groups
            .iter()
            .find(|group| group.title == "系统")
            .expect("host group");
        let row = host
            .rows
            .iter()
            .find(|row| row.label == "PowerShell")
            .expect("powershell row");
        let note = row.note.as_deref().expect("fallback note");
        assert!(note.contains("回退"), "{note}");
        assert!(note.contains("未找到受信任的 PowerShell 7"), "{note}");
    }

    /// Minimal host facts for the source-label test.
    fn host_facts(source: PowerShellHost, host: &str) -> HostFacts {
        HostFacts {
            os_caption: "Windows 11".to_owned(),
            os_version: "10.0.26100".to_owned(),
            os_build: Some(26100),
            os_update_build_revision: None,
            os_display_version: None,
            os_arch: "64 位".to_owned(),
            process_arch: "x86_64".to_owned(),
            powershell_host: Some(host.to_owned()),
            powershell_source: Some(source),
            powershell_version: Some("7.7.0".to_owned()),
            powershell_edition: Some("Core".to_owned()),
        }
    }

    /// A stale worker must not replace a newer report. This is the reviewed race
    /// between a cancelled refresh and a restarted one.
    #[test]
    fn stale_generation_is_ignored() {
        let mut state = HostEnvironmentState::default();
        let first = state.begin(CancelToken::new());
        let second = state.begin(CancelToken::new());
        assert!(!state.apply(first, Ok(report())));
        assert!(state.report().is_none());
        assert_eq!(state.status(), ProbeStatus::Running);
        assert!(state.apply(second, Ok(report())));
        assert_eq!(state.status(), ProbeStatus::Ready);
        assert!(state.report().is_some());
    }

    /// Cancellation is a request. The page keeps "正在取消" until the worker
    /// returns, then shows the neutral cancelled state without an error payload.
    /// A cancelled run can be restarted and reach a normal result.
    #[test]
    fn cancel_becomes_a_neutral_terminal_state_and_can_restart() {
        let mut state = HostEnvironmentState::default();
        state.begin(CancelToken::new());
        assert_eq!(state.status_label(), "正在检测");
        assert!(state.request_cancel());
        assert!(!state.request_cancel());
        assert_eq!(state.status_label(), "正在取消");
        assert!(!state.can_cancel());
        let generation = state.generation_for_test();
        assert!(state.apply(generation, Err(UiError::from(ServiceError::cancelled()))));
        assert_eq!(state.status(), ProbeStatus::Cancelled);
        assert_eq!(state.status_label(), "已取消");
        assert!(state.error().is_none());
        assert!(!state.is_running());
        assert!(!should_auto_start(SettingsSection::Runtime, &state));

        // Retry after a cancellation: a new generation starts cleanly.
        let retry = state.begin(CancelToken::new());
        assert_eq!(state.status(), ProbeStatus::Running);
        assert_eq!(state.status_label(), "正在检测");
        assert!(state.apply(retry, Ok(report())));
        assert_eq!(state.status(), ProbeStatus::Ready);
    }

    /// A real failure keeps its classified code and reason; it is not folded into
    /// the neutral cancelled state.
    #[test]
    fn failures_keep_their_error() {
        let mut state = HostEnvironmentState::default();
        let generation = state.begin(CancelToken::new());
        let error = UiError::new("TAOVM_APP_HOST_PROBE_TIMEOUT", "探测超时", None::<String>);
        assert!(state.apply(generation, Err(error)));
        assert_eq!(state.status(), ProbeStatus::Failed);
        assert_eq!(state.status_label(), "检测失败");
        assert_eq!(
            state.error().map(|error| error.code.to_string()),
            Some("TAOVM_APP_HOST_PROBE_TIMEOUT".to_owned())
        );
    }

    /// The probe is started only by Runtime and only once; Diagnostics never
    /// owns a duplicate probe, and failure needs an explicit retry.
    #[test]
    fn auto_start_is_scoped_and_one_shot() {
        let mut state = HostEnvironmentState::default();
        assert!(!should_auto_start(SettingsSection::General, &state));
        assert!(!should_auto_start(SettingsSection::Diagnostics, &state));
        assert!(should_auto_start(SettingsSection::Runtime, &state));
        state.begin(CancelToken::new());
        assert!(!should_auto_start(SettingsSection::Runtime, &state));
        let generation = state.generation_for_test();
        state.apply(generation, Err(UiError::from(ServiceError::cancelled())));
        assert!(!should_auto_start(SettingsSection::Runtime, &state));
        assert!(!should_auto_start(SettingsSection::Diagnostics, &state));
    }

    /// Text fields become explicit request entries; blank values never turn into
    /// a scan or a `""` path.
    #[test]
    fn request_inputs_are_trimmed_and_optional() {
        let empty = request_from_inputs("  ", "\n");
        assert!(empty.inspects_no_asset());
        let filled = request_from_inputs(
            " D:\\TaoVM\\runtimes\\preview.3 ",
            " D:\\firmware\\stambha.efi ",
        );
        assert_eq!(
            filled.runtime_dir.as_deref(),
            Some("D:\\TaoVM\\runtimes\\preview.3")
        );
        assert_eq!(filled.firmware_paths, vec!["D:\\firmware\\stambha.efi"]);
    }

    /// A blocking advisory must color the summary as blocking and keep the code
    /// visible; an informational one must not.
    #[test]
    fn advisory_summary_reflects_the_highest_severity() {
        let mut report = report();
        report.advisories = vec![
            Advisory {
                severity: AdvisorySeverity::Info,
                code: "cpu.amd_ryzen".to_owned(),
                message: "已识别 Ryzen".to_owned(),
                basis: vec!["实测".to_owned()],
            },
            Advisory {
                severity: AdvisorySeverity::Blocking,
                code: "disk.below_restore_minimum".to_owned(),
                message: "空间不足".to_owned(),
                basis: vec!["实测".to_owned()],
            },
        ];
        let groups = row_groups(&report);
        let advisories = groups
            .iter()
            .find(|group| group.title == "兼容性建议")
            .expect("advisory group");
        assert_eq!(advisories.rows[0].value, "阻断 1 · 警告 0 · 信息 1");
        assert_eq!(advisories.rows[0].tone, RowTone::Danger);
        assert!(
            advisories
                .rows
                .iter()
                .any(|row| row.value == "disk.below_restore_minimum" && row.mono)
        );
    }
}
