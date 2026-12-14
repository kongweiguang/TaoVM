// @author kongweiguang

//! Host environment contract shared by the workbench, CLI and future MCP.
//!
//! Design reason: the UI, the CLI and later the MCP entry point must read the
//! same "is this machine able to run the planned system" report. Keeping the
//! report types in the application layer (instead of in the probe crate) is what
//! makes the layering enforceable:
//!
//! - the view depends only on `taovm-application`, so it cannot spawn a process
//!   or hash a runtime file by accident;
//! - the probe adapter (`taovm-host`) implements the reading and depends on this
//!   contract, like every other adapter;
//! - the manager is the only assembly point, so the probe runs on a background
//!   executor and never inside a render callback.
//!
//! Three conclusion states are kept apart on purpose. `Available` carries a
//! measured value, `Unavailable` means the capability was actually confirmed
//! missing, and `Unknown` means this probe could not confirm it. Collapsing them
//! into a boolean or `Option` would make a missing measurement look like a
//! proven failure, and an operating-system name look like a capability.
//!
//! Privacy: reports never contain host names, user names, MAC/IP addresses,
//! credentials or volume serial numbers. Only the last path component of an
//! explicitly supplied runtime/firmware asset is echoed back by the probe itself.
//!
//! The local report still carries the trusted PowerShell executable path and the
//! data volume root so the settings page can diagnose a fallback install. Those
//! are host context: [`HostReport::control_view`] is the redacted copy that crosses
//! the CLI/MCP control channel, where a path could otherwise reach an AI
//! transcript. The view keeps the measured facts and the final path components.

use serde::{Deserialize, Serialize};

/// Report format version. Additive fields keep the major version; a breaking
/// reshape must bump it so a stored or logged report is not misread.
pub const REPORT_SCHEMA: &str = "taovm.host-probe/1";

/// Upper bound for explicitly supplied firmware files. The settings window only
/// takes one, but the CLI/MCP request shape is a list; a hand-written request
/// must not turn into unbounded hashing.
pub const MAX_FIRMWARE_PATHS: usize = 16;

/// What one read-only probe should inspect beyond the machine facts.
///
/// Empty values mean "do not inspect": the product never scans a previous
/// environment or a runtime directory the caller did not name. Paths must be
/// absolute; the adapter rejects a relative or empty path instead of resolving it
/// against the process working directory.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct HostProbeRequest {
    /// Explicit runtime package directory. `None`/empty skips runtime integrity.
    pub runtime_dir: Option<String>,
    /// Explicit firmware files. An empty list skips firmware hashing.
    pub firmware_paths: Vec<String>,
}

impl HostProbeRequest {
    /// Build the default request: inspect the machine, read no user asset.
    pub fn new() -> Self {
        Self::default()
    }

    /// Set (or clear, with an empty value) the explicit runtime directory.
    pub fn with_runtime_dir(mut self, runtime_dir: impl Into<String>) -> Self {
        self.runtime_dir = Some(runtime_dir.into());
        self
    }

    /// Append one explicit firmware path.
    pub fn with_firmware(mut self, firmware: impl Into<String>) -> Self {
        self.firmware_paths.push(firmware.into());
        self
    }

    /// Normalize user-edited values without guessing what the user meant.
    ///
    /// Constraints: leading/trailing whitespace is treated as an input mistake
    /// (the first-phase probe host is Windows, where the filesystem ignores it);
    /// empty entries are dropped instead of producing a bogus `""` path;
    /// duplicates are removed so one file is not hashed twice. Comparison is
    /// ASCII-case-insensitive because Windows paths are; a case-sensitive volume
    /// is out of this phase's scope. Values are *not* otherwise rewritten (no
    /// canonicalization, no separator changes) because this state may come from a
    /// hand-edited preferences file and the adapter must still report exactly what
    /// the user asked for.
    pub fn normalize(&mut self) {
        self.runtime_dir = self
            .runtime_dir
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_owned);

        let mut firmware = Vec::with_capacity(self.firmware_paths.len());
        for path in self.firmware_paths.drain(..) {
            let path = path.trim();
            if path.is_empty() {
                continue;
            }
            if firmware
                .iter()
                .any(|existing: &String| existing.eq_ignore_ascii_case(path))
            {
                continue;
            }
            firmware.push(path.to_owned());
        }
        self.firmware_paths = firmware;
    }

    /// Whether this request inspects no runtime and no firmware.
    pub fn inspects_no_asset(&self) -> bool {
        self.runtime_dir.is_none() && self.firmware_paths.is_empty()
    }
}

/// Tri-state conclusion. `Unavailable` is a confirmed absence; `Unknown` means
/// the probe lacked evidence and the reason must be shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeState {
    Available,
    Unavailable,
    Unknown,
}

impl ProbeState {
    /// 界面与诊断共用的稳定中文标签。
    pub const fn label(self) -> &'static str {
        match self {
            Self::Available => "可用",
            Self::Unavailable => "不可用",
            Self::Unknown => "未知",
        }
    }
}

/// Three-state result with a mandatory reason when not available.
///
/// `Option<T>` plus a boolean was rejected: it cannot distinguish "not measured"
/// from "confirmed missing", and it invites the UI to render `None` as a failure
/// without the reason the user needs to act on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum Outcome<T> {
    Available { value: T },
    Unavailable { reason: String },
    Unknown { reason: String },
}

impl<T> Outcome<T> {
    /// Record a measured value.
    pub fn available(value: T) -> Self {
        Self::Available { value }
    }

    /// Record a confirmed absence; the reason is shown to the user verbatim.
    pub fn unavailable(reason: impl Into<String>) -> Self {
        Self::Unavailable {
            reason: reason.into(),
        }
    }

    /// Record an inconclusive measurement and the missing evidence.
    pub fn unknown(reason: impl Into<String>) -> Self {
        Self::Unknown {
            reason: reason.into(),
        }
    }

    /// Three-state label, used by the UI to color and sort rows consistently.
    pub fn state(&self) -> ProbeState {
        match self {
            Self::Available { .. } => ProbeState::Available,
            Self::Unavailable { .. } => ProbeState::Unavailable,
            Self::Unknown { .. } => ProbeState::Unknown,
        }
    }

    /// Reason for an unavailable/unknown result; `None` when available.
    pub fn reason(&self) -> Option<&str> {
        match self {
            Self::Available { .. } => None,
            Self::Unavailable { reason } | Self::Unknown { reason } => Some(reason),
        }
    }

    /// Value only when the conclusion is `Available`.
    pub fn value(&self) -> Option<&T> {
        match self {
            Self::Available { value } => Some(value),
            Self::Unavailable { .. } | Self::Unknown { .. } => None,
        }
    }
}

/// Top-level report. Every section degrades independently: one failed query
/// must not erase the facts that were measured.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HostReport {
    pub schema: String,
    pub generated_at_unix_ms: u64,
    pub duration_ms: u64,
    pub host: Outcome<HostFacts>,
    pub cpu: Outcome<CpuFacts>,
    pub memory: Outcome<MemoryFacts>,
    pub data_disk: Outcome<DiskFacts>,
    pub whpx: Outcome<WhpxFacts>,
    /// Read-only host firmware/Secure Boot/TPM facts collected by the fixed
    /// probe script. Missing in older reports decodes as `Unknown`, never as
    /// an available capability. These are host facts; they do not prove that a
    /// guest firmware/TPM component is verified.
    #[serde(default = "unobserved_platform_security")]
    pub platform_security: Outcome<PlatformSecurityFacts>,
    pub graphics: GraphicsFacts,
    pub network: NetworkFacts,
    pub runtime: Option<RuntimeReport>,
    pub firmware: Vec<FirmwareReport>,
    pub advisories: Vec<Advisory>,
    pub notes: Vec<String>,
}

/// Default for reports produced before the platform-security section existed.
fn unobserved_platform_security() -> Outcome<PlatformSecurityFacts> {
    Outcome::unknown("未提供平台安全探测结果")
}

impl HostReport {
    /// Counts used by the settings summary. Blocking is kept separate because it
    /// is the only severity that should stop an installation path.
    pub fn advisory_counts(&self) -> (usize, usize, usize) {
        let mut blocking = 0;
        let mut warning = 0;
        let mut info = 0;
        for advisory in &self.advisories {
            match advisory.severity {
                AdvisorySeverity::Blocking => blocking += 1,
                AdvisorySeverity::Warning => warning += 1,
                AdvisorySeverity::Info => info += 1,
            }
        }
        (blocking, warning, info)
    }

    /// Redacted copy for the control channel (CLI/MCP clients).
    ///
    /// Why: the local settings page needs the exact measured text, including the
    /// trusted PowerShell path and the data volume, to explain a fallback install.
    /// The control channel publishes to local clients whose results may be copied
    /// into an AI transcript, where a directory layout is user context — the same
    /// rule `machine_view` follows for share and image paths. This method is the
    /// one boundary that removes them; the original report is never mutated.
    ///
    /// Rules:
    /// * path-valued fields keep only the final component (PowerShell executable,
    ///   Vulkan ICD manifests, runtime/firmware file paths);
    /// * the data volume root becomes a placeholder while capacity facts stay;
    /// * free-text reasons, notes, advisory evidence and WHPX notes have absolute
    ///   path runs masked, because a failed probe embeds the interpreter path.
    pub fn control_view(&self) -> Self {
        let mut view = self.clone();
        view.host = redact_outcome(view.host, |host| {
            host.powershell_host = host.powershell_host.as_deref().and_then(display_name);
        });
        view.cpu = redact_outcome(view.cpu, |_| {});
        view.memory = redact_outcome(view.memory, |_| {});
        view.data_disk = redact_outcome(view.data_disk, |disk| {
            disk.root = VOLUME_PLACEHOLDER.to_owned();
        });
        view.whpx = redact_outcome(view.whpx, |whpx| {
            whpx.note = whpx.note.as_deref().map(mask_absolute_paths);
        });
        view.platform_security = redact_outcome(view.platform_security, |security| {
            security.note = security.note.as_deref().map(mask_absolute_paths);
            for outcome in [&mut security.secure_boot] {
                match outcome {
                    Outcome::Available { .. } => {}
                    Outcome::Unavailable { reason } | Outcome::Unknown { reason } => {
                        *reason = mask_absolute_paths(reason);
                    }
                }
            }
            if let Outcome::Unavailable { reason } | Outcome::Unknown { reason } = &mut security.tpm
            {
                *reason = mask_absolute_paths(reason);
            }
        });
        view.graphics.adapters = redact_outcome(view.graphics.adapters, |_| {});
        view.graphics.vulkan_loader = redact_outcome(view.graphics.vulkan_loader, |loader| {
            loader.registered_icd_manifests = loader
                .registered_icd_manifests
                .iter()
                .map(|manifest| {
                    display_name(manifest.as_str()).unwrap_or_else(|| PATH_PLACEHOLDER.to_owned())
                })
                .collect();
        });
        view.graphics.vulkan = redact_outcome(view.graphics.vulkan, |_| {});
        view.network.adapters = redact_outcome(view.network.adapters, |_| {});
        view.network.npcap = redact_outcome(view.network.npcap, |_| {});
        view.network.bridge = redact_outcome(view.network.bridge, |_| {});
        if let Some(runtime) = view.runtime.as_mut() {
            runtime.reason = runtime.reason.as_deref().map(mask_absolute_paths);
            for key_file in &mut runtime.key_files {
                key_file.path = redact_path_text(&key_file.path);
            }
            if let Some(integrity) = runtime.integrity.as_mut() {
                integrity.missing = integrity
                    .missing
                    .iter()
                    .map(|path| redact_path_text(path.as_str()))
                    .collect();
                integrity.unreadable = integrity
                    .unreadable
                    .iter()
                    .map(|path| redact_path_text(path.as_str()))
                    .collect();
                integrity.rejected_paths = integrity
                    .rejected_paths
                    .iter()
                    .map(|path| redact_path_text(path.as_str()))
                    .collect();
                for mismatch in &mut integrity.mismatched {
                    mismatch.path = redact_path_text(&mismatch.path);
                }
            }
        }
        for firmware in &mut view.firmware {
            firmware.reason = firmware.reason.as_deref().map(mask_absolute_paths);
        }
        for advisory in &mut view.advisories {
            advisory.message = mask_absolute_paths(&advisory.message);
            advisory.basis = advisory
                .basis
                .iter()
                .map(|item| mask_absolute_paths(item.as_str()))
                .collect();
        }
        view.notes = view
            .notes
            .iter()
            .map(|note| mask_absolute_paths(note.as_str()))
            .collect();
        view
    }
}

/// Placeholder for a removed absolute path in the control-channel report.
const PATH_PLACEHOLDER: &str = "<路径>";
/// Placeholder for the data volume root; capacity facts remain visible.
const VOLUME_PLACEHOLDER: &str = "<数据卷>";

/// Last non-empty component of a path-like string, without touching the file
/// system. Returns the input unchanged when it has no separator (e.g. `pwsh.exe`).
fn display_name(path: &str) -> Option<String> {
    path.rsplit(['\\', '/'])
        .find(|part| !part.is_empty())
        .map(str::to_owned)
}

/// Whether a token starts with an unambiguous Windows absolute root.
///
/// Why not a general path parser: this runs on probe diagnostics, and only an
/// absolute root identifies a host layout. A relative fragment carries no host
/// context by itself, so masking it would damage the message without a benefit.
fn is_absolute_root(token: &str) -> bool {
    // Free text may wrap a path in quotes or brackets; the root check must not be
    // defeated by one leading punctuation character.
    let token = token.trim_start_matches(['"', '\'', '(', '（', '[', '「', '“', '<']);
    let bytes = token.as_bytes();
    if bytes.len() == 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return true;
    }
    if bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return bytes[2] == b'\\' || bytes[2] == b'/';
    }
    token.starts_with("\\\\")
}

/// Mask absolute-path runs in free text.
///
/// Tokens are split on spaces so surrounding prose is kept. When a token starts
/// with an absolute root, following tokens that still look path-like (contain a
/// separator) are masked as well, so `C:\Program Files\PowerShell\7\pwsh.exe`
/// does not leave a `Files\PowerShell\7\pwsh.exe` fragment. No absolute path
/// survives; ordinary prose stays intact.
fn mask_absolute_paths(text: &str) -> String {
    let mut output = String::with_capacity(text.len());
    let mut inside_absolute_path = false;
    for (index, token) in text.split(' ').enumerate() {
        if index > 0 {
            output.push(' ');
        }
        let continuation = inside_absolute_path && (token.contains('\\') || token.contains('/'));
        if is_absolute_root(token) || continuation {
            output.push_str(PATH_PLACEHOLDER);
            inside_absolute_path = true;
        } else {
            output.push_str(token);
            inside_absolute_path = false;
        }
    }
    output
}

/// A structured path in the control view.
///
/// Absolute paths keep only the final component; relative manifest paths are kept
/// unless they contain an absolute run (which the generic mask handles).
fn redact_path_text(path: &str) -> String {
    if is_absolute_root(path) {
        display_name(path).unwrap_or_else(|| PATH_PLACEHOLDER.to_owned())
    } else {
        mask_absolute_paths(path)
    }
}

/// Apply a field redaction to an available value and mask absolute paths in the
/// reason of an unavailable/unknown result. Measurement state is preserved.
fn redact_outcome<T>(outcome: Outcome<T>, redact: impl FnOnce(&mut T)) -> Outcome<T> {
    match outcome {
        Outcome::Available { mut value } => {
            redact(&mut value);
            Outcome::Available { value }
        }
        Outcome::Unavailable { reason } => Outcome::Unavailable {
            reason: mask_absolute_paths(&reason),
        },
        Outcome::Unknown { reason } => Outcome::Unknown {
            reason: mask_absolute_paths(&reason),
        },
    }
}

/// Which trusted PowerShell installation ran the fixed probe scripts.
///
/// The adapter never resolves `pwsh.exe` through `PATH`, the process working
/// directory or a per-user app execution alias: those can be replaced by an
/// untrusted file. It only accepts a standard MSI install, the official
/// Microsoft Store package (publisher checked) or the system Windows PowerShell
/// 5.1 as a clearly labeled fallback.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PowerShellHost {
    /// Standard MSI installation under `Program Files`.
    #[serde(rename = "pwsh7_msi")]
    Pwsh7Msi,
    /// Official Microsoft Store package, validated by publisher id and path.
    #[serde(rename = "pwsh7_store")]
    Pwsh7Store,
    /// System Windows PowerShell 5.1 used when no trusted PowerShell 7 exists.
    #[serde(rename = "windows_powershell_51")]
    WindowsPowerShell51,
}

impl PowerShellHost {
    /// 界面与诊断共用的稳定中文标签。
    pub const fn label(self) -> &'static str {
        match self {
            Self::Pwsh7Msi => "PowerShell 7（MSI）",
            Self::Pwsh7Store => "PowerShell 7（Microsoft Store）",
            Self::WindowsPowerShell51 => "Windows PowerShell 5.1（回退）",
        }
    }

    /// Whether this is the reviewed fallback that the UI must label explicitly.
    pub const fn is_fallback(self) -> bool {
        matches!(self, Self::WindowsPowerShell51)
    }
}

/// Operating-system and probe-host facts. `process_arch` is the architecture of
/// this process, not an operating-system capability.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostFacts {
    pub os_caption: String,
    pub os_version: String,
    pub os_build: Option<u32>,
    pub os_update_build_revision: Option<u32>,
    pub os_display_version: Option<String>,
    pub os_arch: String,
    pub process_arch: String,
    pub powershell_host: Option<String>,
    /// Which trusted installation the path belongs to. Missing in reports from
    /// before this field existed; the UI then says the source was not reported.
    #[serde(default)]
    pub powershell_source: Option<PowerShellHost>,
    pub powershell_version: Option<String>,
    pub powershell_edition: Option<String>,
}

/// Processor topology. Multi-socket systems are summed; names are de-duplicated
/// and joined with ` / `.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CpuFacts {
    pub name: String,
    pub vendor: String,
    pub sockets: u32,
    pub physical_cores: u32,
    pub logical_threads: u32,
    pub max_clock_mhz: Option<u32>,
    pub architecture: Option<String>,
    pub virtualization_firmware_enabled: Option<bool>,
}

/// Physical memory facts. `free_physical_bytes` is currently free RAM, not the
/// available commit charge. The commit values are reported separately because
/// Windows can refuse a VM allocation even when free physical memory looks
/// sufficient; they come from the same `Win32_OperatingSystem` query as the
/// physical totals and are absent on reports written before this field existed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryFacts {
    pub total_bytes: u64,
    pub free_physical_bytes: u64,
    /// System commit limit (virtual memory) in bytes, when reported.
    #[serde(default)]
    pub commit_limit_bytes: Option<u64>,
    /// Available commit charge in bytes, when reported.
    #[serde(default)]
    pub available_commit_bytes: Option<u64>,
}

/// Capacity of the volume that holds the requested data directory. Only that
/// volume is queried; other volumes are not enumerated.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskFacts {
    pub root: String,
    pub total_bytes: u64,
    pub free_bytes: u64,
    pub file_system: Option<String>,
    pub source: DiskSource,
}

/// Where the measured data directory came from, so a repeated run can tell an
/// explicit path from the process working directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiskSource {
    Explicit,
    CurrentDirectory,
}

impl DiskSource {
    /// 界面与诊断共用的稳定中文标签。
    pub const fn label(self) -> &'static str {
        match self {
            Self::Explicit => "显式数据目录",
            Self::CurrentDirectory => "当前工作目录",
        }
    }
}

/// WHPX evidence. API results outrank static metadata; a conflict is preserved
/// in `note` instead of being silently resolved in favor of one source.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WhpxFacts {
    /// `Win32_ComputerSystem.HypervisorPresent`, auxiliary evidence only.
    pub hypervisor_present: Option<bool>,
    /// `Win32_OptionalFeature` HypervisorPlatform state, static metadata only.
    pub optional_feature: Option<FeatureState>,
    /// Whether `WHvGetCapability` was actually invoked.
    pub api_call_succeeded: bool,
    /// HRESULT as hexadecimal text, for example `0x00000000`.
    pub api_hresult: Option<String>,
    /// `WHvCapabilityCodeHypervisorPresent` result.
    pub api_hypervisor_present: Option<bool>,
    pub api_dll_present: bool,
    pub api_dll_version: Option<String>,
    /// CPU firmware switch from `Win32_Processor.VirtualizationFirmwareEnabled`.
    pub virtualization_firmware_enabled: Option<bool>,
    /// Evidence conflict or API error, preserved verbatim for diagnostics.
    pub note: Option<String>,
}

/// Host firmware mode measured by `GetFirmwareType` (or derived from the same
/// system query). It is a host fact and never a claim about a guest firmware.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FirmwareMode {
    Uefi,
    Bios,
    Unknown,
}

impl FirmwareMode {
    /// 界面与诊断共用的稳定中文标签。
    pub const fn label(self) -> &'static str {
        match self {
            Self::Uefi => "UEFI",
            Self::Bios => "BIOS / Legacy",
            Self::Unknown => "未知",
        }
    }
}

/// Host TPM facts from the read-only `Win32_Tpm` CIM class. Missing individual
/// fields remain `None`; `ready` requires measured enabled+activated=true and
/// `is_2_0` only accepts a reported specification token equal to `2.0`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TpmFacts {
    pub present: bool,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub activated: Option<bool>,
    #[serde(default)]
    pub spec_version: Option<String>,
    pub ready: bool,
    pub is_2_0: bool,
}

impl TpmFacts {
    /// Compact display text; never upgrades an unknown version to 2.0.
    pub fn version_label(&self) -> String {
        if !self.present {
            return "未检测到".to_owned();
        }
        match self.spec_version.as_deref() {
            Some(version) if !version.trim().is_empty() => version.trim().to_owned(),
            _ => "版本未知".to_owned(),
        }
    }
}

/// Host UEFI/Secure Boot/TPM facts. Secure Boot is an `Outcome<bool>` because
/// "not supported on legacy firmware" is not the same as "disabled"; TPM is
/// an `Outcome<TpmFacts>` so a failed query is not mistaken for absence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlatformSecurityFacts {
    pub firmware_mode: FirmwareMode,
    pub secure_boot: Outcome<bool>,
    pub tpm: Outcome<TpmFacts>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// Windows optional feature state. `Unknown` covers a failed query.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FeatureState {
    Enabled,
    Disabled,
    Absent,
    Unknown,
}

impl FeatureState {
    /// 界面与诊断共用的稳定中文标签。
    pub const fn label(self) -> &'static str {
        match self {
            Self::Enabled => "已启用",
            Self::Disabled => "已禁用",
            Self::Absent => "不存在",
            Self::Unknown => "未知",
        }
    }
}

/// Display adapters and Vulkan facts. Each part is tri-state so a Vulkan failure
/// does not discard the adapter list.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GraphicsFacts {
    pub adapters: Outcome<Vec<GpuAdapter>>,
    pub vulkan_loader: Outcome<VulkanLoader>,
    pub vulkan: Outcome<VulkanFacts>,
}

/// One display adapter. `pnp_id` is only used to classify physical/virtual and is
/// not part of the report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GpuAdapter {
    pub name: String,
    pub vendor: String,
    pub kind: GpuKind,
    pub driver_version: Option<String>,
    pub driver_date: Option<String>,
    pub status: Option<String>,
    pub config_manager_error: Option<u32>,
}

/// Adapter class. Remote-desktop and streamed virtual adapters are not vGPU
/// candidates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GpuKind {
    Physical,
    Virtual,
    Software,
    Unknown,
}

impl GpuKind {
    /// 界面与诊断共用的稳定中文标签。
    pub const fn label(self) -> &'static str {
        match self {
            Self::Physical => "物理",
            Self::Virtual => "虚拟",
            Self::Software => "软件",
            Self::Unknown => "未分类",
        }
    }
}

/// Vulkan loader facts. Registered ICD manifests are registry entries, not proof
/// that a device can be enumerated.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VulkanLoader {
    pub present: bool,
    pub version: Option<String>,
    pub registered_icd_manifests: Vec<String>,
}

/// Actual Vulkan enumeration. An instance is created and physical devices are
/// listed; no logical device is created and nothing is rendered.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VulkanFacts {
    pub create_result: i32,
    pub enumerate_result: i32,
    pub devices: Vec<VulkanDevice>,
}

/// Physical device properties. `driver_version` is the Vulkan vendor encoding,
/// not the driver package version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VulkanDevice {
    pub name: String,
    pub device_type: String,
    pub vendor_id: Option<u32>,
    pub device_id: Option<u32>,
    pub api_version: Option<String>,
    pub driver_version: Option<String>,
    pub driver_version_raw: Option<u32>,
}

/// Network prerequisites. NAT is QEMU user-mode networking and needs neither a
/// host adapter nor Npcap; bridging needs both.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkFacts {
    pub adapters: Outcome<Vec<NicFacts>>,
    pub npcap: Outcome<NpcapFacts>,
    pub bridge: Outcome<BridgeFacts>,
    pub nat: NatFacts,
}

/// Physical adapter facts. MAC, IP, gateway and DNS are deliberately absent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NicFacts {
    pub name: String,
    pub description: String,
    pub status: String,
    pub media: Option<String>,
    pub link_speed: Option<String>,
    pub virtual_adapter: bool,
    pub driver_version: Option<String>,
    pub driver_provider: Option<String>,
}

/// Npcap install facts. `installed` requires both the driver and `wpcap.dll`;
/// the service state is reported separately.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NpcapFacts {
    pub installed: bool,
    pub driver_present: bool,
    pub library_present: bool,
    pub packet_dll_present: bool,
    pub service_present: bool,
    pub service_status: Option<String>,
    pub driver_version: Option<String>,
    pub library_version: Option<String>,
    pub winpcap_compat_present: bool,
}

/// Bridge prerequisites when satisfied. Candidates are Up, non-virtual,
/// physical adapters only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgeFacts {
    pub candidate_adapters: Vec<String>,
    pub npcap_version: Option<String>,
}

/// NAT dependency declaration. This is an implementation constraint, not a
/// connectivity result from this probe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NatFacts {
    pub requires_host_adapter: bool,
    pub requires_npcap: bool,
}

/// Read-only runtime package report. Parsed metadata and partial verification are
/// kept even when the package is finally judged unavailable.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RuntimeReport {
    /// Last path component only; the caller keeps the full path.
    pub requested_name: String,
    pub state: ProbeState,
    pub reason: Option<String>,
    pub manifest_sha256: Option<String>,
    pub metadata: Option<RuntimeMetadata>,
    pub integrity: Option<IntegrityReport>,
    pub key_files: Vec<RuntimeKeyFile>,
}

/// Stable manifest fields. `listed_file_count` counts hash-table entries and
/// normally excludes the manifest itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeMetadata {
    pub schema_version: u32,
    pub name: String,
    pub kind: String,
    pub runtime_api: String,
    pub commit: String,
    pub full_commit: Option<String>,
    pub platform: String,
    pub qemu_version: Option<String>,
    pub channel: Option<String>,
    pub license: Option<String>,
    pub capabilities: Vec<String>,
    pub declared_file_count: Option<u64>,
    pub listed_file_count: u64,
    /// Manifest byte size. The preview.3 `raw_bytes` figures include it, so it
    /// must be added back before comparing a total.
    pub manifest_size_bytes: u64,
    pub declared_raw_bytes: Option<u64>,
}

/// Key file declared by the manifest plus the measured hash. `declared=false`
/// means the manifest has no entry for this role.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeKeyFile {
    pub role: String,
    pub path: String,
    pub declared: bool,
    pub expected_sha256: Option<String>,
    pub actual_sha256: Option<String>,
    pub size_bytes: Option<u64>,
    pub hash_matches: Option<bool>,
}

/// Integrity counters and problem details. Details are capped at 20 entries and
/// `truncated` records that the list was cut.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntegrityReport {
    pub checked: u64,
    /// Measured bytes over all verified files, excluding `manifest.json`.
    pub verified_bytes: u64,
    pub missing: Vec<String>,
    pub mismatched: Vec<HashMismatch>,
    pub unreadable: Vec<String>,
    pub rejected_paths: Vec<String>,
    pub truncated: bool,
    /// Every listed entry passed and nothing was missing, unreadable or escaped.
    pub complete: bool,
}

/// Expected and actual hash of one file, lowercase hexadecimal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HashMismatch {
    pub path: String,
    pub expected: String,
    pub actual: String,
}

/// Measured explicit firmware file. A successful hash is `Available`;
/// compatibility is expressed by advisories, never by this state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirmwareReport {
    /// Last path component only; the caller keeps the full path.
    pub requested_name: String,
    pub state: ProbeState,
    pub reason: Option<String>,
    pub size_bytes: Option<u64>,
    pub sha256: Option<String>,
    pub format: Option<String>,
    pub pe_machine: Option<String>,
    pub pe_subsystem: Option<String>,
    /// Runtime key role with an identical hash, for example `stambha_efi`.
    pub matches_runtime_role: Option<String>,
    /// Known sample name when the hash matches the P02 checklist sample. This is
    /// identification only, not proof of compatibility or licensing.
    pub known_sample: Option<String>,
}

/// Compatibility advice for the UI/CLI. `code` is stable; `message` is already
/// user-facing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Advisory {
    pub severity: AdvisorySeverity,
    pub code: String,
    pub message: String,
    pub basis: Vec<String>,
}

/// Advice severity. `Blocking` means the checklist evidence already justifies
/// stopping the corresponding installation path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdvisorySeverity {
    Info,
    Warning,
    Blocking,
}

impl AdvisorySeverity {
    /// 界面与诊断共用的稳定中文标签。
    pub const fn label(self) -> &'static str {
        match self {
            Self::Info => "信息",
            Self::Warning => "警告",
            Self::Blocking => "阻断",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The three conclusions must stay distinguishable; rendering `Unknown` as a
    /// failure is the reviewed bug this type prevents.
    #[test]
    fn outcome_states_stay_distinct() {
        let available = Outcome::available(7_u32);
        let unavailable = Outcome::<u32>::unavailable("缺少设备");
        let unknown = Outcome::<u32>::unknown("查询失败");
        assert_eq!(available.state(), ProbeState::Available);
        assert_eq!(unavailable.state(), ProbeState::Unavailable);
        assert_eq!(unknown.state(), ProbeState::Unknown);
        assert_eq!(available.value(), Some(&7));
        assert_eq!(unavailable.reason(), Some("缺少设备"));
        assert_eq!(unknown.reason(), Some("查询失败"));
    }

    /// A stored report must round-trip so diagnostics can be logged and re-read
    /// without losing the tri-state shape or the reasons.
    #[test]
    fn report_round_trips_through_json() {
        let report = HostReport {
            schema: REPORT_SCHEMA.to_owned(),
            generated_at_unix_ms: 1,
            duration_ms: 2,
            host: Outcome::unavailable("未测"),
            cpu: Outcome::unknown("未测"),
            memory: Outcome::available(MemoryFacts {
                total_bytes: 1,
                free_physical_bytes: 0,
                commit_limit_bytes: None,
                available_commit_bytes: None,
            }),
            data_disk: Outcome::available(DiskFacts {
                root: "D:".to_owned(),
                total_bytes: 2,
                free_bytes: 1,
                file_system: None,
                source: DiskSource::Explicit,
            }),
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
            advisories: vec![Advisory {
                severity: AdvisorySeverity::Blocking,
                code: "disk.below_restore_minimum".to_owned(),
                message: "空间不足".to_owned(),
                basis: vec!["实测".to_owned()],
            }],
            notes: vec!["只读".to_owned()],
        };
        let encoded = serde_json::to_string(&report).expect("报告序列化");
        let decoded: HostReport = serde_json::from_str(&encoded).expect("报告反序列化");
        assert_eq!(decoded, report);
        assert_eq!(decoded.advisory_counts(), (1, 0, 0));
    }

    /// The PowerShell source is part of the persisted report; its wire names are
    /// part of the contract and must stay stable across UI/CLI/MCP.
    #[test]
    fn powershell_source_wire_names_are_stable() {
        let wire = |kind: PowerShellHost| serde_json::to_string(&kind).expect("序列化");
        assert_eq!(wire(PowerShellHost::Pwsh7Msi), "\"pwsh7_msi\"");
        assert_eq!(wire(PowerShellHost::Pwsh7Store), "\"pwsh7_store\"");
        assert_eq!(
            wire(PowerShellHost::WindowsPowerShell51),
            "\"windows_powershell_51\""
        );
        assert!(PowerShellHost::WindowsPowerShell51.is_fallback());
        assert!(!PowerShellHost::Pwsh7Store.is_fallback());
    }

    /// Request normalization trims, drops empty entries and de-duplicates without
    /// rewriting the path itself; the adapter must report exactly what was asked.
    #[test]
    fn request_normalization_is_conservative() {
        let mut request = HostProbeRequest {
            runtime_dir: Some("  D:\\TaoVM\\runtime  ".to_owned()),
            firmware_paths: vec![
                "  ".to_owned(),
                "D:\\f\\a.efi".to_owned(),
                "d:\\f\\A.EFI".to_owned(),
                " D:\\f\\b.efi ".to_owned(),
            ],
        };
        request.normalize();
        assert_eq!(request.runtime_dir.as_deref(), Some("D:\\TaoVM\\runtime"));
        assert_eq!(
            request.firmware_paths,
            vec!["D:\\f\\a.efi".to_owned(), "D:\\f\\b.efi".to_owned()]
        );
        assert!(!request.inspects_no_asset());

        let mut empty = HostProbeRequest::new().with_runtime_dir("   ");
        empty.normalize();
        assert!(empty.inspects_no_asset());
    }

    /// The control-channel view must remove host paths but keep measurements and
    /// provenance.
    ///
    /// Why: `host_capabilities` is published to CLI/MCP clients and may be copied
    /// into an AI transcript. The PowerShell executable path, the data volume root
    /// and the Vulkan ICD manifest paths are host context; the settings page keeps
    /// the original report so a fallback install remains diagnosable.
    #[test]
    fn control_view_removes_host_paths_but_keeps_measurements() {
        let report = HostReport {
            schema: REPORT_SCHEMA.to_owned(),
            generated_at_unix_ms: 1,
            duration_ms: 2,
            host: Outcome::available(HostFacts {
                os_caption: "Windows 11".to_owned(),
                os_version: "10.0".to_owned(),
                os_build: Some(26_100),
                os_update_build_revision: None,
                os_display_version: None,
                os_arch: "64-bit".to_owned(),
                process_arch: "x86_64".to_owned(),
                powershell_host: Some("C:\\Program Files\\PowerShell\\7\\pwsh.exe".to_owned()),
                powershell_source: Some(PowerShellHost::Pwsh7Msi),
                powershell_version: Some("7.7.0".to_owned()),
                powershell_edition: Some("Core".to_owned()),
            }),
            cpu: Outcome::unavailable("未测"),
            memory: Outcome::unknown("C:\\Windows\\System32 读取失败"),
            data_disk: Outcome::available(DiskFacts {
                root: "D:".to_owned(),
                total_bytes: 2,
                free_bytes: 1,
                file_system: Some("NTFS".to_owned()),
                source: DiskSource::Explicit,
            }),
            whpx: Outcome::unknown(
                "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe 超时",
            ),
            graphics: GraphicsFacts {
                adapters: Outcome::available(Vec::new()),
                vulkan_loader: Outcome::available(VulkanLoader {
                    present: true,
                    version: Some("1.4".to_owned()),
                    registered_icd_manifests: vec![
                        "C:\\Windows\\System32\\DriverStore\\FileRepository\\igvk64.json"
                            .to_owned(),
                    ],
                }),
                vulkan: Outcome::unknown("未枚举"),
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
            platform_security: Outcome::unknown("见 C:\\Windows\\System32 安全探测"),
            advisories: vec![Advisory {
                severity: AdvisorySeverity::Info,
                code: "test".to_owned(),
                message: "见 C:\\Program Files\\PowerShell\\7\\pwsh.exe".to_owned(),
                basis: vec!["路径 C:\\Windows\\System32 不应外传".to_owned()],
            }],
            notes: vec![
                "只读探测".to_owned(),
                "无法启动 C:\\Program Files\\PowerShell\\7\\pwsh.exe".to_owned(),
            ],
        };

        let view = report.control_view();
        assert_eq!(
            view.host
                .value()
                .and_then(|host| host.powershell_host.as_deref()),
            Some("pwsh.exe")
        );
        assert_eq!(
            view.data_disk.value().map(|disk| disk.root.as_str()),
            Some("<数据卷>")
        );
        let loader = view.graphics.vulkan_loader.value().expect("loader");
        assert_eq!(
            loader.registered_icd_manifests,
            vec!["igvk64.json".to_owned()]
        );
        assert!(
            view.notes
                .iter()
                .all(|note| !note.contains("C:\\") && !note.contains("Files\\PowerShell")),
            "notes still contain a path: {:?}",
            view.notes
        );
        assert!(view.notes.iter().any(|note| note.contains("<路径>")));
        assert!(!view.memory.reason().unwrap_or_default().contains("C:\\"));
        assert!(!view.whpx.reason().unwrap_or_default().contains("C:\\"));
        assert!(
            !view
                .platform_security
                .reason()
                .unwrap_or_default()
                .contains("C:\\")
        );
        assert!(!view.advisories[0].message.contains("C:\\"));
        assert!(
            view.advisories[0]
                .basis
                .iter()
                .all(|item| !item.contains("C:\\"))
        );
        // Measurements and provenance survive the redaction.
        assert_eq!(view.data_disk.value().map(|disk| disk.total_bytes), Some(2));
        assert_eq!(
            view.host.value().and_then(|host| host.powershell_source),
            Some(PowerShellHost::Pwsh7Msi)
        );
        // The local report is not mutated: the UI keeps the exact path.
        assert!(report.notes[1].contains("C:\\Program Files"));
        assert_eq!(
            report
                .host
                .value()
                .and_then(|host| host.powershell_host.as_deref()),
            Some("C:\\Program Files\\PowerShell\\7\\pwsh.exe")
        );
    }
}
