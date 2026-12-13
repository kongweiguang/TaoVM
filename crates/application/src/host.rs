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
//! explicitly supplied runtime/firmware asset is echoed back.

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
    pub graphics: GraphicsFacts,
    pub network: NetworkFacts,
    pub runtime: Option<RuntimeReport>,
    pub firmware: Vec<FirmwareReport>,
    pub advisories: Vec<Advisory>,
    pub notes: Vec<String>,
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
}
