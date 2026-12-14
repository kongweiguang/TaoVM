// @author kongweiguang

//! 固定 PowerShell 脚本与原始结果解析。
//!
//! 脚本只使用系统自带只读接口（CIM、注册表、文件版本信息）以及几个明确的能力
//! 查询：`WHvGetCapability(HypervisorPresent)`、`GetFirmwareType`、
//! `Confirm-SecureBootUEFI`（失败时读取只读状态键）、`Win32_Tpm` 与 Vulkan 物理设备枚举。
//! 所有路径都由 Rust 通过环境变量传入，脚本不做字符串拼接执行，也不运行运行时或
//! 固件中的任何二进制。系统事实、平台安全和 Vulkan 是独立固定脚本，分别运行在子进程
//! 中：每个分区独立 try/catch，单点失败只降级为 `Unknown`；拆分还让每个
//! `-EncodedCommand` 保持在 Windows 命令行长度上限内。

use crate::{
    BridgeFacts, CpuFacts, DiskFacts, DiskSource, FeatureState, FirmwareMode, GpuAdapter, GpuKind,
    GraphicsFacts, HostFacts, MemoryFacts, NatFacts, NetworkFacts, NicFacts, NpcapFacts, Outcome,
    PlatformSecurityFacts, PowerShellHost, TpmFacts, VulkanDevice, VulkanFacts, VulkanLoader,
    WhpxFacts,
};
use serde::{Deserialize, Deserializer};

/// 系统事实脚本。输出单个 JSON 对象，每个分区形如 `{ ok, error, data }`。
///
/// 约束：不要把用户输入插入脚本文本；数据目录只从 `TAOVM_PROBE_DATA_DIR` 读取。
pub(crate) const SYSTEM_SCRIPT: &str = r#"$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'
$WarningPreference = 'SilentlyContinue'
$InformationPreference = 'SilentlyContinue'
try {
    $utf8 = New-Object System.Text.UTF8Encoding -ArgumentList $false
    [Console]::OutputEncoding = $utf8
    $OutputEncoding = $utf8
} catch { }
$result = [ordered]@{}
$result.ps = @{ ok = $true; data = [ordered]@{ version = $PSVersionTable.PSVersion.ToString(); edition = [string]$PSVersionTable.PSEdition } }
try {
    $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
    $cv = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue
    $ubr = $null
    if ($null -ne $cv.UBR) { $ubr = [uint32]$cv.UBR }
    $display = $null
    if ($cv.DisplayVersion) { $display = [string]$cv.DisplayVersion }
    $result.os = @{ ok = $true; data = [ordered]@{
        caption = [string]$os.Caption
        version = [string]$os.Version
        build = [string]$os.BuildNumber
        ubr = $ubr
        display_version = $display
        arch = [string]$os.OSArchitecture
    } }
} catch { $result.os = @{ ok = $false; error = $_.Exception.Message } }
try {
    $cpus = @(Get-CimInstance -ClassName Win32_Processor -ErrorAction Stop)
    $items = @()
    foreach ($cpu in $cpus) {
        $clock = $null
        if ($null -ne $cpu.MaxClockSpeed) { $clock = [uint32]$cpu.MaxClockSpeed }
        $arch = $null
        if ($null -ne $cpu.Architecture) { $arch = [uint32]$cpu.Architecture }
        $virt = $null
        if ($null -ne $cpu.VirtualizationFirmwareEnabled) { $virt = [bool]$cpu.VirtualizationFirmwareEnabled }
        $items += [ordered]@{
            name = ([string]$cpu.Name).Trim()
            manufacturer = ([string]$cpu.Manufacturer).Trim()
            cores = [uint32]$cpu.NumberOfCores
            logical = [uint32]$cpu.NumberOfLogicalProcessors
            max_clock_mhz = $clock
            arch = $arch
            virtualization_firmware_enabled = $virt
        }
    }
    $result.cpu = @{ ok = $true; data = @($items) }
} catch { $result.cpu = @{ ok = $false; error = $_.Exception.Message } }
try {
    $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
    $result.memory = @{ ok = $true; data = [ordered]@{
        total_kb = [uint64]$os.TotalVisibleMemorySize
        free_kb = [uint64]$os.FreePhysicalMemory
        commit_limit_kb = [uint64]$os.TotalVirtualMemorySize
        commit_free_kb = [uint64]$os.FreeVirtualMemory
    } }
} catch { $result.memory = @{ ok = $false; error = $_.Exception.Message } }
try {
    $dir = [string]$env:TAOVM_PROBE_DATA_DIR
    if ([string]::IsNullOrWhiteSpace($dir)) { throw '未提供数据目录' }
    $root = [System.IO.Path]::GetPathRoot($dir)
    if ([string]::IsNullOrWhiteSpace($root) -or $root.StartsWith('\\')) { throw '数据目录不在本地盘符上' }
    $device = $root.TrimEnd('\')
    $filter = "DeviceID='" + $device.Replace("'", "''") + "'"
    $disk = Get-CimInstance -ClassName Win32_LogicalDisk -Filter $filter -ErrorAction Stop
    $result.disk = @{ ok = $true; data = [ordered]@{
        device_id = [string]$disk.DeviceID
        size_bytes = [uint64]$disk.Size
        free_bytes = [uint64]$disk.FreeSpace
        file_system = [string]$disk.FileSystem
        drive_type = [uint32]$disk.DriveType
    } }
} catch { $result.disk = @{ ok = $false; error = $_.Exception.Message } }
try {
    $cs = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
    $hv = $null
    if ($null -ne $cs.HypervisorPresent) { $hv = [bool]$cs.HypervisorPresent }
    $result.computer = @{ ok = $true; data = [ordered]@{ hypervisor_present = $hv } }
} catch { $result.computer = @{ ok = $false; error = $_.Exception.Message } }
try {
    $feature = Get-CimInstance -ClassName Win32_OptionalFeature -Filter "Name='HypervisorPlatform'" -ErrorAction Stop
    $result.feature = @{ ok = $true; data = [ordered]@{ name = [string]$feature.Name; install_state = [uint32]$feature.InstallState } }
} catch { $result.feature = @{ ok = $false; error = $_.Exception.Message } }
$whpx = [ordered]@{ call_ok = $false; hresult = $null; api_hypervisor_present = $null; error = $null; dll_present = $false; dll_version = $null }
try {
    $dll = Join-Path $env:SystemRoot 'System32\WinHvPlatform.dll'
    $whpx.dll_present = Test-Path -LiteralPath $dll
    if ($whpx.dll_present) { $whpx.dll_version = [string](Get-Item -LiteralPath $dll).VersionInfo.FileVersion }
    if ($whpx.dll_present) {
        $code = @'
using System;
using System.Runtime.InteropServices;
public static class TaoVmWhpxProbe {
    [DllImport("WinHvPlatform.dll", ExactSpelling = true)]
    private static extern int WHvGetCapability(uint capabilityCode, out int capabilityBuffer, uint capabilityBufferSizeInBytes, out uint writtenSizeInBytes);
    public static int HypervisorPresent(out int present) {
        uint written = 0;
        return WHvGetCapability(0, out present, 4, out written);
    }
}
'@
        Add-Type -TypeDefinition $code -Language CSharp -ErrorAction Stop
        $present = 0
        $hr = [TaoVmWhpxProbe]::HypervisorPresent([ref]$present)
        $whpx.call_ok = $true
        $whpx.hresult = [int64]$hr
        if ($hr -ge 0) { $whpx.api_hypervisor_present = [bool]$present }
    }
} catch { $whpx.error = $_.Exception.Message }
$result.whpx = @{ ok = $true; data = $whpx }
try {
    $gpus = @(Get-CimInstance -ClassName Win32_VideoController -ErrorAction Stop)
    $items = @()
    foreach ($gpu in $gpus) {
        $date = $null
        if ($gpu.DriverDate) { try { $date = ([datetime]$gpu.DriverDate).ToString('yyyy-MM-dd') } catch { $date = $null } }
        $err = $null
        if ($null -ne $gpu.ConfigManagerErrorCode) { $err = [uint32]$gpu.ConfigManagerErrorCode }
        $items += [ordered]@{
            name = ([string]$gpu.Name).Trim()
            compatibility = ([string]$gpu.AdapterCompatibility).Trim()
            driver_version = [string]$gpu.DriverVersion
            driver_date = $date
            status = [string]$gpu.Status
            config_manager_error = $err
            pnp_id = [string]$gpu.PNPDeviceID
        }
    }
    $result.gpus = @{ ok = $true; data = @($items) }
} catch { $result.gpus = @{ ok = $false; error = $_.Exception.Message } }
$vulkan = [ordered]@{ loader_present = $false; loader_version = $null; icd_manifests = @() }
try {
    $vl = Join-Path $env:SystemRoot 'System32\vulkan-1.dll'
    $vulkan.loader_present = Test-Path -LiteralPath $vl
    if ($vulkan.loader_present) { $vulkan.loader_version = [string](Get-Item -LiteralPath $vl).VersionInfo.FileVersion }
    $key = 'HKLM:\SOFTWARE\Khronos\Vulkan\Drivers'
    if (Test-Path -LiteralPath $key) {
        $props = Get-ItemProperty -LiteralPath $key -ErrorAction Stop
        $icds = @()
        foreach ($p in $props.PSObject.Properties) {
            if ($p.Name -ne '(default)') {
                try { if (([int]$p.Value) -eq 0) { $icds += [string]$p.Name } } catch { }
            }
        }
        $vulkan.icd_manifests = @($icds)
    }
} catch { $vulkan.error = $_.Exception.Message }
$result.vulkan_loader = @{ ok = $true; data = $vulkan }
try {
    $sys = $env:SystemRoot
    $np = [ordered]@{
        wpcap_present = Test-Path -LiteralPath "$sys\System32\Npcap\wpcap.dll"
        packet_present = Test-Path -LiteralPath "$sys\System32\Npcap\Packet.dll"
        driver_present = Test-Path -LiteralPath "$sys\System32\drivers\npcap.sys"
        winpcap_dll_present = Test-Path -LiteralPath "$sys\System32\wpcap.dll"
        service_present = $false
        service_status = $null
        driver_version = $null
        library_version = $null
    }
    $svc = Get-Service -Name npcap -ErrorAction SilentlyContinue
    if ($null -ne $svc) {
        $np.service_present = $true
        $np.service_status = [string]$svc.Status
    }
    if ($np.driver_present) { $np.driver_version = [string](Get-Item -LiteralPath "$sys\System32\drivers\npcap.sys").VersionInfo.FileVersion }
    if ($np.wpcap_present) { $np.library_version = [string](Get-Item -LiteralPath "$sys\System32\Npcap\wpcap.dll").VersionInfo.FileVersion }
    $result.npcap = @{ ok = $true; data = $np }
} catch { $result.npcap = @{ ok = $false; error = $_.Exception.Message } }
try {
    $raw = @(Get-NetAdapter -Physical -ErrorAction Stop)
    $items = @()
    foreach ($nic in $raw) {
        $items += [ordered]@{
            name = [string]$nic.Name
            description = [string]$nic.InterfaceDescription
            status = [string]$nic.Status
            media = [string]$nic.PhysicalMediaType
            link_speed = [string]$nic.LinkSpeed
            virtual_adapter = [bool]$nic.Virtual
            driver_version = [string]$nic.DriverVersion
            driver_provider = [string]$nic.DriverProvider
        }
    }
    $result.nics = @{ ok = $true; source = 'Get-NetAdapter'; data = @($items) }
} catch {
    try {
        $raw = @(Get-CimInstance -ClassName Win32_NetworkAdapter -Filter "PhysicalAdapter=True" -ErrorAction Stop)
        $items = @()
        foreach ($nic in $raw) {
            $status = 'unknown'
            $code = [int]$nic.NetConnectionStatus
            if ($code -eq 2) { $status = 'Up' } elseif ($code -eq 0) { $status = 'Disconnected' } elseif ($code -eq 7) { $status = 'MediaDisconnected' }
            $items += [ordered]@{
                name = [string]$nic.NetConnectionID
                description = [string]$nic.Name
                status = $status
                media = $null
                link_speed = $null
                virtual_adapter = $false
                driver_version = $null
                driver_provider = $null
            }
        }
        $result.nics = @{ ok = $true; source = 'Win32_NetworkAdapter'; data = @($items) }
    } catch { $result.nics = @{ ok = $false; error = $_.Exception.Message } }
}
$result | ConvertTo-Json -Depth 8 -Compress
"#;

/// 平台固件 / Secure Boot / TPM 独立只读脚本。
///
/// 为什么不并回 SYSTEM_SCRIPT：Windows CreateProcess 的命令行上限是 32767 个
/// UTF-16 字符，`-EncodedCommand` 使用 UTF-16LE+Base64 后会放大约 2.67 倍；
/// 并入后会超过上限导致整个系统事实脚本无法启动。独立进程还让这一分区故障
/// 只降级为 Unknown，不影响 CPU/内存/数据盘等既有事实。
pub(crate) const SECURITY_SCRIPT: &str = r#"$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'
$WarningPreference = 'SilentlyContinue'
$InformationPreference = 'SilentlyContinue'
try {
    $utf8 = New-Object System.Text.UTF8Encoding -ArgumentList $false
    [Console]::OutputEncoding = $utf8
    $OutputEncoding = $utf8
} catch { }
$security = [ordered]@{
    firmware = 'unknown'
    firmware_error = $null
    secure_boot = $null
    secure_boot_error = $null
    tpm = $null
    tpm_error = $null
}
try {
    $code = @'
using System;
using System.Runtime.InteropServices;
public static class TaoVmFirmwareProbe {
    [DllImport("kernel32.dll", ExactSpelling = true)]
    private static extern bool GetFirmwareType(out uint firmwareType);
    public static uint FirmwareType() {
        uint value = 0;
        if (!GetFirmwareType(out value)) { return 0; }
        return value;
    }
}
'@
    Add-Type -TypeDefinition $code -Language CSharp -ErrorAction Stop
    $firmwareType = [TaoVmFirmwareProbe]::FirmwareType()
    if ($firmwareType -eq 1) { $security.firmware = 'bios' }
    elseif ($firmwareType -eq 2) { $security.firmware = 'uefi' }
} catch { $security.firmware_error = $_.Exception.Message }
try {
    if ($security.firmware -eq 'uefi') {
        $secureBoot = $null
        try {
            $secureBoot = [bool](Confirm-SecureBootUEFI -ErrorAction Stop)
        } catch {
            $state = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State' -ErrorAction Stop
            if ($null -ne $state.UEFISecureBootEnabled) {
                $secureBoot = ([uint32]$state.UEFISecureBootEnabled -ne 0)
            } else { throw }
        }
        $security.secure_boot = $secureBoot
    } elseif ($security.firmware -eq 'bios') {
        $security.secure_boot_error = '宿主为 BIOS/Legacy 固件，Secure Boot 不可用'
    } else {
        $security.secure_boot_error = '无法确认宿主固件类型'
    }
} catch { $security.secure_boot_error = $_.Exception.Message }
try {
    $tpm = Get-CimInstance -Namespace 'root\CIMV2\Security\MicrosoftTpm' -ClassName Win32_Tpm -ErrorAction Stop
    if ($null -eq $tpm) {
        $security.tpm = [ordered]@{ present = $false; enabled = $null; activated = $null; spec_version = $null }
    } else {
        $enabled = $null
        if ($null -ne $tpm.IsEnabled_InitialValue) { $enabled = [bool]$tpm.IsEnabled_InitialValue }
        $activated = $null
        if ($null -ne $tpm.IsActivated_InitialValue) { $activated = [bool]$tpm.IsActivated_InitialValue }
        $security.tpm = [ordered]@{
            present = $true
            enabled = $enabled
            activated = $activated
            spec_version = [string]$tpm.SpecVersion
        }
    }
} catch { $security.tpm_error = $_.Exception.Message }
[ordered]@{ ok = $true; data = $security } | ConvertTo-Json -Depth 8 -Compress
"#;

/// Vulkan 枚举脚本。放在独立进程里，驱动异常或卡住只影响这一个分区。
pub(crate) const VULKAN_SCRIPT: &str = r#"$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
try {
    $utf8 = New-Object System.Text.UTF8Encoding -ArgumentList $false
    [Console]::OutputEncoding = $utf8
    $OutputEncoding = $utf8
} catch { }
$out = [ordered]@{ ok = $false; error = $null; create_result = $null; enumerate_result = $null; devices = @() }
try {
    $loader = Join-Path $env:SystemRoot 'System32\vulkan-1.dll'
    if (-not (Test-Path -LiteralPath $loader)) { throw '未找到 vulkan-1.dll' }
    $code = @'
using System;
using System.Runtime.InteropServices;
public static class TaoVmVulkanProbe
{
    [StructLayout(LayoutKind.Sequential)]
    private struct VkApplicationInfo
    {
        public int sType;
        public IntPtr pNext;
        public IntPtr pApplicationName;
        public uint applicationVersion;
        public IntPtr pEngineName;
        public uint engineVersion;
        public uint apiVersion;
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct VkInstanceCreateInfo
    {
        public int sType;
        public IntPtr pNext;
        public uint flags;
        public IntPtr pApplicationInfo;
        public uint enabledLayerCount;
        public IntPtr ppEnabledLayerNames;
        public uint enabledExtensionCount;
        public IntPtr ppEnabledExtensionNames;
    }
    [DllImport("vulkan-1.dll", ExactSpelling = true)]
    private static extern int vkCreateInstance(ref VkInstanceCreateInfo createInfo, IntPtr allocator, out IntPtr instance);
    [DllImport("vulkan-1.dll", ExactSpelling = true)]
    private static extern void vkDestroyInstance(IntPtr instance, IntPtr allocator);
    [DllImport("vulkan-1.dll", ExactSpelling = true)]
    private static extern int vkEnumeratePhysicalDevices(IntPtr instance, ref uint count, IntPtr[] devices);
    [DllImport("vulkan-1.dll", ExactSpelling = true)]
    private static extern void vkGetPhysicalDeviceProperties(IntPtr device, IntPtr properties);
    private static string Version(uint v)
    {
        return ((v >> 22) & 0x3FF) + "." + ((v >> 12) & 0x3FF) + "." + (v & 0xFFF);
    }
    private static string Kind(uint t)
    {
        switch (t)
        {
            case 1: return "integrated_gpu";
            case 2: return "discrete_gpu";
            case 3: return "virtual_gpu";
            case 4: return "cpu";
            default: return "other";
        }
    }
    public static string Enumerate()
    {
        var app = new VkApplicationInfo();
        app.sType = 0;
        app.apiVersion = (1u << 22);
        var ci = new VkInstanceCreateInfo();
        ci.sType = 1;
        IntPtr appPtr = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(VkApplicationInfo)));
        IntPtr instance = IntPtr.Zero;
        try
        {
            Marshal.StructureToPtr(app, appPtr, false);
            ci.pApplicationInfo = appPtr;
            int hr = vkCreateInstance(ref ci, IntPtr.Zero, out instance);
            if (hr != 0) { return "{\"create_result\":" + hr + ",\"devices\":[]}"; }
            uint count = 0;
            int er = vkEnumeratePhysicalDevices(instance, ref count, null);
            if (er != 0) { return "{\"create_result\":0,\"enumerate_result\":" + er + ",\"devices\":[]}"; }
            var handles = new IntPtr[count];
            if (count > 0)
            {
                er = vkEnumeratePhysicalDevices(instance, ref count, handles);
                if (er != 0) { return "{\"create_result\":0,\"enumerate_result\":" + er + ",\"devices\":[]}"; }
            }
            var sb = new System.Text.StringBuilder();
            sb.Append("{\"create_result\":0,\"enumerate_result\":0,\"devices\":[");
            for (int i = 0; i < count; i++)
            {
                IntPtr props = Marshal.AllocHGlobal(2048);
                try
                {
                    for (int z = 0; z < 2048; z++) { Marshal.WriteByte(props, z, 0); }
                    vkGetPhysicalDeviceProperties(handles[i], props);
                    uint api = (uint)Marshal.ReadInt32(props, 0);
                    uint drv = (uint)Marshal.ReadInt32(props, 4);
                    uint vendor = (uint)Marshal.ReadInt32(props, 8);
                    uint device = (uint)Marshal.ReadInt32(props, 12);
                    uint type = (uint)Marshal.ReadInt32(props, 16);
                    string name = Marshal.PtrToStringAnsi(IntPtr.Add(props, 20));
                    if (name == null) { name = ""; }
                    int nul = name.IndexOf('\0');
                    if (nul >= 0) { name = name.Substring(0, nul); }
                    if (i > 0) { sb.Append(','); }
                    sb.Append("{\"name\":\"");
                    sb.Append(name.Replace("\\", "\\\\").Replace("\"", "\\\""));
                    sb.Append("\",\"api_version\":\"" + Version(api) + "\"");
                    sb.Append(",\"driver_version\":\"" + Version(drv) + "\"");
                    sb.Append(",\"driver_version_raw\":" + drv);
                    sb.Append(",\"vendor_id\":" + vendor);
                    sb.Append(",\"device_id\":" + device);
                    sb.Append(",\"device_type\":\"" + Kind(type) + "\"}");
                }
                finally { Marshal.FreeHGlobal(props); }
            }
            sb.Append("]}");
            return sb.ToString();
        }
        finally
        {
            if (instance != IntPtr.Zero) { vkDestroyInstance(instance, IntPtr.Zero); }
            Marshal.FreeHGlobal(appPtr);
        }
    }
}
'@
    Add-Type -TypeDefinition $code -Language CSharp -ErrorAction Stop
    $raw = [TaoVmVulkanProbe]::Enumerate()
    $parsed = $raw | ConvertFrom-Json
    $out.ok = $true
    $out.create_result = [int]$parsed.create_result
    $out.enumerate_result = [int]$parsed.enumerate_result
    $out.devices = @($parsed.devices)
} catch { $out.error = $_.Exception.Message }
$out | ConvertTo-Json -Depth 6 -Compress
"#;

/// 一个分区的原始结果。`ok=false` 表示脚本内部 try/catch 捕获了异常。
#[derive(Debug, Deserialize)]
pub(crate) struct RawSection<T> {
    #[serde(default)]
    pub ok: bool,
    pub error: Option<String>,
    pub data: Option<T>,
}

impl<T> Default for RawSection<T> {
    /// 让顶层结构在字段缺失时也能反序列化，缺口统一由映射层标记为未知。
    fn default() -> Self {
        Self {
            ok: false,
            error: None,
            data: None,
        }
    }
}

/// 系统脚本的完整原始结构。
#[derive(Debug, Default, Deserialize)]
pub(crate) struct RawSystemFacts {
    #[serde(default)]
    pub ps: RawSection<RawPs>,
    #[serde(default)]
    pub os: RawSection<RawOs>,
    #[serde(default)]
    pub cpu: RawSection<Vec<RawCpu>>,
    #[serde(default)]
    pub memory: RawSection<RawMemory>,
    #[serde(default)]
    pub disk: RawSection<RawDisk>,
    #[serde(default)]
    pub computer: RawSection<RawComputer>,
    #[serde(default)]
    pub feature: RawSection<RawFeature>,
    #[serde(default)]
    pub whpx: RawSection<RawWhpxData>,
    #[serde(default)]
    pub gpus: RawSection<Vec<RawGpu>>,
    #[serde(default)]
    pub vulkan_loader: RawSection<RawVulkanLoader>,
    #[serde(default)]
    pub npcap: RawSection<RawNpcap>,
    #[serde(default)]
    pub nics: RawSection<Vec<RawNic>>,
    /// Platform firmware/Secure Boot/TPM facts. Older fixtures omit this
    /// section and decode as an explicit Unknown result.
    #[serde(default)]
    pub security: RawSection<RawSecurity>,
}

#[derive(Debug, Default, Deserialize)]
pub(crate) struct RawSecurity {
    #[serde(default)]
    pub firmware: Option<String>,
    #[serde(default)]
    pub firmware_error: Option<String>,
    #[serde(default)]
    pub secure_boot: Option<bool>,
    #[serde(default)]
    pub secure_boot_error: Option<String>,
    #[serde(default)]
    pub tpm: Option<RawTpm>,
    #[serde(default)]
    pub tpm_error: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct RawTpm {
    #[serde(default)]
    pub present: Option<bool>,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub activated: Option<bool>,
    #[serde(default)]
    pub spec_version: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct RawPs {
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub edition: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct RawOs {
    #[serde(default)]
    pub caption: Option<String>,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub build: Option<String>,
    #[serde(default)]
    pub ubr: Option<u32>,
    #[serde(default)]
    pub display_version: Option<String>,
    #[serde(default)]
    pub arch: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct RawCpu {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub manufacturer: Option<String>,
    #[serde(default)]
    pub cores: Option<u32>,
    #[serde(default)]
    pub logical: Option<u32>,
    #[serde(default)]
    pub max_clock_mhz: Option<u32>,
    #[serde(default)]
    pub arch: Option<u32>,
    #[serde(default)]
    pub virtualization_firmware_enabled: Option<bool>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct RawMemory {
    #[serde(default)]
    pub total_kb: Option<u64>,
    #[serde(default)]
    pub free_kb: Option<u64>,
    /// `Win32_OperatingSystem.TotalVirtualMemorySize` in KiB. It is the commit
    /// limit, not another name for physical memory.
    #[serde(default)]
    pub commit_limit_kb: Option<u64>,
    /// `Win32_OperatingSystem.FreeVirtualMemory` in KiB.
    #[serde(default)]
    pub commit_free_kb: Option<u64>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct RawDisk {
    #[serde(default)]
    pub device_id: Option<String>,
    #[serde(default)]
    pub size_bytes: Option<u64>,
    #[serde(default)]
    pub free_bytes: Option<u64>,
    #[serde(default)]
    pub file_system: Option<String>,
    #[serde(default)]
    pub drive_type: Option<u32>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct RawComputer {
    #[serde(default)]
    pub hypervisor_present: Option<bool>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct RawFeature {
    #[serde(default)]
    pub install_state: Option<u32>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct RawWhpxData {
    #[serde(default)]
    pub call_ok: bool,
    #[serde(default)]
    pub hresult: Option<i64>,
    #[serde(default)]
    pub api_hypervisor_present: Option<bool>,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub dll_present: bool,
    #[serde(default)]
    pub dll_version: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct RawGpu {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub compatibility: Option<String>,
    #[serde(default)]
    pub driver_version: Option<String>,
    #[serde(default)]
    pub driver_date: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub config_manager_error: Option<u32>,
    #[serde(default)]
    pub pnp_id: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct RawVulkanLoader {
    #[serde(default)]
    pub loader_present: bool,
    #[serde(default)]
    pub loader_version: Option<String>,
    #[serde(default)]
    pub icd_manifests: Option<Vec<String>>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct RawNpcap {
    #[serde(default)]
    pub wpcap_present: bool,
    #[serde(default)]
    pub packet_present: bool,
    #[serde(default)]
    pub driver_present: bool,
    #[serde(default)]
    pub winpcap_dll_present: bool,
    #[serde(default)]
    pub service_present: bool,
    #[serde(default)]
    pub service_status: Option<String>,
    #[serde(default)]
    pub driver_version: Option<String>,
    #[serde(default)]
    pub library_version: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct RawNic {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub media: Option<String>,
    #[serde(default)]
    pub link_speed: Option<String>,
    #[serde(default)]
    pub virtual_adapter: bool,
    #[serde(default)]
    pub driver_version: Option<String>,
    #[serde(default)]
    pub driver_provider: Option<String>,
}

/// Vulkan 脚本的原始结构。
#[derive(Debug, Deserialize)]
pub(crate) struct RawVulkanSection {
    #[serde(default)]
    pub ok: bool,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub create_result: Option<i32>,
    #[serde(default)]
    pub enumerate_result: Option<i32>,
    #[serde(default, deserialize_with = "optional_vec")]
    pub devices: Option<Vec<RawVulkanDevice>>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct RawVulkanDevice {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub api_version: Option<String>,
    #[serde(default)]
    pub driver_version: Option<String>,
    #[serde(default)]
    pub driver_version_raw: Option<u32>,
    #[serde(default)]
    pub vendor_id: Option<u32>,
    #[serde(default)]
    pub device_id: Option<u32>,
    #[serde(default)]
    pub device_type: Option<String>,
}

/// 除 Vulkan 外的系统事实映射结果。
pub(crate) struct SystemSnapshot {
    pub host: Outcome<HostFacts>,
    pub cpu: Outcome<CpuFacts>,
    pub memory: Outcome<MemoryFacts>,
    pub disk: Outcome<DiskFacts>,
    pub whpx: Outcome<WhpxFacts>,
    pub platform_security: Outcome<PlatformSecurityFacts>,
    pub graphics: GraphicsFacts,
    pub network: NetworkFacts,
}

/// 把脚本 stdout 解析成顶层结构；兼容 PowerShell 偶尔在 JSON 前后写提示文本。
pub(crate) fn parse_system(text: &str) -> Result<RawSystemFacts, String> {
    let json = extract_json(text);
    serde_json::from_str(json).map_err(|error| {
        format!(
            "系统事实 JSON 解析失败: {error}; 输出片段: {}",
            snippet(text, 240)
        )
    })
}

/// 解析独立平台安全脚本输出；输出形状是一个 `RawSection`，与系统事实脚本的
/// 顶层容器分开，因此安全脚本失败不会影响其他分区。
pub(crate) fn parse_security(text: &str) -> Result<RawSection<RawSecurity>, String> {
    let json = extract_json(text);
    serde_json::from_str(json).map_err(|error| {
        format!(
            "平台安全 JSON 解析失败: {error}; 输出片段: {}",
            snippet(text, 200)
        )
    })
}

/// 解析 Vulkan 脚本输出。
pub(crate) fn parse_vulkan(text: &str) -> Result<RawVulkanSection, String> {
    let json = extract_json(text);
    serde_json::from_str(json).map_err(|error| {
        format!(
            "Vulkan JSON 解析失败: {error}; 输出片段: {}",
            snippet(text, 200)
        )
    })
}

/// 把原始系统事实映射为报告分区。`powershell_host` 由调用方记录实际可执行文件。
pub(crate) fn map_system(
    raw: &RawSystemFacts,
    powershell: Option<(&str, PowerShellHost)>,
    source: DiskSource,
) -> SystemSnapshot {
    let cpu = map_cpu(&raw.cpu);
    let virtualization = cpu
        .value()
        .and_then(|facts| facts.virtualization_firmware_enabled);
    SystemSnapshot {
        host: map_host(raw, powershell),
        cpu,
        memory: map_memory(&raw.memory),
        disk: map_disk(&raw.disk, source),
        whpx: map_whpx(raw, virtualization),
        platform_security: map_security(&raw.security),
        graphics: map_graphics(raw),
        network: map_network(raw),
    }
}

/// 所有分区都未知时的降级结果，用于 PowerShell 整体不可用或 JSON 完全不合法。
pub(crate) fn unmeasured_snapshot(reason: &str) -> SystemSnapshot {
    SystemSnapshot {
        host: Outcome::unknown(reason),
        cpu: Outcome::unknown(reason),
        memory: Outcome::unknown(reason),
        disk: Outcome::unknown(reason),
        whpx: Outcome::unknown(reason),
        platform_security: Outcome::unknown(reason),
        graphics: GraphicsFacts {
            adapters: Outcome::unknown(reason),
            vulkan_loader: Outcome::unknown(reason),
            vulkan: Outcome::unknown(reason),
        },
        network: NetworkFacts {
            adapters: Outcome::unknown(reason),
            npcap: Outcome::unknown(reason),
            bridge: Outcome::unknown(reason),
            nat: nat_facts(),
        },
    }
}

/// 把 Vulkan 枚举结果映射成三态。loader 缺失由调用方提前覆盖为不可用。
pub(crate) fn map_vulkan(raw: Result<RawVulkanSection, String>) -> Outcome<VulkanFacts> {
    let section = match raw {
        Ok(section) => section,
        Err(reason) => return Outcome::unknown(reason),
    };
    if !section.ok {
        return Outcome::unknown(
            section
                .error
                .as_deref()
                .map(|error| format!("Vulkan 枚举失败: {}", snippet(error, 240)))
                .unwrap_or_else(|| "Vulkan 枚举失败且未返回原因".to_owned()),
        );
    }
    let Some(create_result) = section.create_result else {
        return Outcome::unknown("Vulkan 脚本未返回 vkCreateInstance 结果");
    };
    if create_result != 0 {
        return Outcome::unavailable(format!("vkCreateInstance 返回 {create_result}"));
    }
    let enumerate_result = section.enumerate_result.unwrap_or(0);
    if enumerate_result != 0 {
        return if enumerate_result < 0 {
            Outcome::unavailable(format!(
                "vkEnumeratePhysicalDevices 返回 {enumerate_result}"
            ))
        } else {
            Outcome::unknown(format!(
                "vkEnumeratePhysicalDevices 返回非零成功码 {enumerate_result}"
            ))
        };
    }
    let devices: Vec<VulkanDevice> = section
        .devices
        .unwrap_or_default()
        .into_iter()
        .map(|device| VulkanDevice {
            name: device
                .name
                .filter(|name| !name.trim().is_empty())
                .unwrap_or_else(|| "(未报告)".to_owned()),
            device_type: device.device_type.unwrap_or_else(|| "other".to_owned()),
            vendor_id: device.vendor_id,
            device_id: device.device_id,
            api_version: device.api_version,
            driver_version: device.driver_version,
            driver_version_raw: device.driver_version_raw,
        })
        .collect();
    if devices.is_empty() {
        return Outcome::unavailable("Vulkan loader 可用，但未枚举到物理设备");
    }
    Outcome::available(VulkanFacts {
        create_result,
        enumerate_result,
        devices,
    })
}

/// 主机事实：OS 必需，PowerShell 版本与来源可选，缺失不影响 OS 分区。
fn map_host(
    raw: &RawSystemFacts,
    powershell: Option<(&str, PowerShellHost)>,
) -> Outcome<HostFacts> {
    let os = match section_value(&raw.os, "操作系统") {
        Ok(os) => os,
        Err(reason) => return Outcome::unknown(reason),
    };
    let has_identity = [
        os.caption.as_deref(),
        os.version.as_deref(),
        os.build.as_deref(),
    ]
    .into_iter()
    .flatten()
    .any(|value| !value.trim().is_empty());
    if !has_identity {
        return Outcome::unknown("操作系统标识为空，无法确认宿主版本");
    }
    let ps = raw.ps.data.as_ref().filter(|_| raw.ps.ok);
    let (powershell_host, powershell_source) = match powershell {
        Some((host, kind)) => (Some(host.to_owned()), Some(kind)),
        None => (None, None),
    };
    Outcome::available(HostFacts {
        os_caption: os.caption.clone().unwrap_or_default(),
        os_version: os.version.clone().unwrap_or_default(),
        os_build: os
            .build
            .as_deref()
            .and_then(|build| build.trim().parse::<u32>().ok()),
        os_update_build_revision: os.ubr,
        os_display_version: os.display_version.clone(),
        os_arch: os.arch.clone().unwrap_or_default(),
        process_arch: std::env::consts::ARCH.to_owned(),
        powershell_host,
        powershell_source,
        powershell_version: ps.and_then(|ps| ps.version.clone()),
        powershell_edition: ps.and_then(|ps| ps.edition.clone()),
    })
}

/// 处理器拓扑：多路求和，名称/厂商去重，任一包核心数缺失则整体记为未知。
fn map_cpu(section: &RawSection<Vec<RawCpu>>) -> Outcome<CpuFacts> {
    let items = match section_value(section, "处理器") {
        Ok(items) => items,
        Err(reason) => return Outcome::unknown(reason),
    };
    if items.is_empty() {
        return Outcome::unknown("PowerShell 返回了空的处理器列表");
    }
    let cores = items.iter().try_fold(0_u32, |total, item| {
        item.cores.map(|value| total.saturating_add(value))
    });
    let logical = items.iter().try_fold(0_u32, |total, item| {
        item.logical.map(|value| total.saturating_add(value))
    });
    let (Some(physical_cores), Some(logical_threads)) = (cores, logical) else {
        return Outcome::unknown("处理器拓扑数据不完整（核心数或逻辑线程数缺失）");
    };
    if physical_cores == 0 || logical_threads == 0 {
        return Outcome::unknown("处理器核心数或逻辑线程数为 0，数据不可信");
    }

    let mut names: Vec<&str> = Vec::new();
    let mut vendors: Vec<&str> = Vec::new();
    let mut architectures: Vec<String> = Vec::new();
    let mut any_false = false;
    let mut any_true = false;
    for item in items {
        if let Some(name) = item.name.as_deref() {
            let name = name.trim();
            if !name.is_empty() && !names.contains(&name) {
                names.push(name);
            }
        }
        if let Some(vendor) = item.manufacturer.as_deref() {
            let vendor = vendor.trim();
            if !vendor.is_empty() && !vendors.contains(&vendor) {
                vendors.push(vendor);
            }
        }
        if let Some(code) = item.arch {
            let label = architecture_label(code);
            if !architectures.contains(&label) {
                architectures.push(label);
            }
        }
        match item.virtualization_firmware_enabled {
            Some(true) => any_true = true,
            Some(false) => any_false = true,
            None => {}
        }
    }

    let virtualization_firmware_enabled = if any_false {
        Some(false)
    } else if any_true {
        Some(true)
    } else {
        None
    };
    Outcome::available(CpuFacts {
        name: if names.is_empty() {
            "(未报告)".to_owned()
        } else {
            names.join(" / ")
        },
        vendor: if vendors.is_empty() {
            "(未报告)".to_owned()
        } else {
            vendors.join(" / ")
        },
        sockets: u32::try_from(items.len()).unwrap_or(u32::MAX),
        physical_cores,
        logical_threads,
        max_clock_mhz: items.iter().filter_map(|item| item.max_clock_mhz).max(),
        architecture: if architectures.is_empty() {
            None
        } else {
            Some(architectures.join(" / "))
        },
        virtualization_firmware_enabled,
    })
}

/// 内存按 KiB 换算成字节；总量为零或缺失时不下“内存不足”的结论。
fn map_memory(section: &RawSection<RawMemory>) -> Outcome<MemoryFacts> {
    let memory = match section_value(section, "内存") {
        Ok(memory) => memory,
        Err(reason) => return Outcome::unknown(reason),
    };
    let (Some(total_kb), Some(free_kb)) = (memory.total_kb, memory.free_kb) else {
        return Outcome::unknown("内存总量或空闲量未报告");
    };
    if total_kb == 0 {
        return Outcome::unknown("内存总量为 0，数据不可信");
    }
    Outcome::available(MemoryFacts {
        total_bytes: total_kb.saturating_mul(1024),
        free_physical_bytes: free_kb.saturating_mul(1024),
        // Both commit values are optional: an older fixture or a partially
        // failed query must not be turned into a fabricated zero.
        commit_limit_bytes: memory
            .commit_limit_kb
            .map(|value| value.saturating_mul(1024)),
        available_commit_bytes: memory
            .commit_free_kb
            .map(|value| value.saturating_mul(1024)),
    })
}

/// 数据盘容量：网络盘/光驱直接标记不可用，缺失容量则标记未知。
fn map_disk(section: &RawSection<RawDisk>, source: DiskSource) -> Outcome<DiskFacts> {
    let disk = match section_value(section, "数据盘") {
        Ok(disk) => disk,
        Err(reason) => return Outcome::unknown(reason),
    };
    match disk.drive_type {
        Some(4) => {
            return Outcome::unavailable("数据目录位于网络驱动器，无法作为本地数据盘使用");
        }
        Some(5) => return Outcome::unavailable("数据目录位于光驱"),
        _ => {}
    }
    let (Some(size_bytes), Some(free_bytes)) = (disk.size_bytes, disk.free_bytes) else {
        return Outcome::unknown("数据盘容量或剩余空间未报告");
    };
    if size_bytes == 0 {
        return Outcome::unknown("数据盘总容量为 0，数据不可信");
    }
    Outcome::available(DiskFacts {
        root: disk.device_id.clone().unwrap_or_default(),
        total_bytes: size_bytes,
        free_bytes,
        file_system: disk.file_system.clone(),
        source,
    })
}

/// WHPX 三态：以实际 API 调用为主证据，静态功能状态只作辅助并保留冲突说明。
fn map_whpx(raw: &RawSystemFacts, virtualization: Option<bool>) -> Outcome<WhpxFacts> {
    let section = &raw.whpx;
    let data = match section.data.as_ref() {
        Some(data) if section.ok => data,
        _ => return Outcome::unknown(section_reason(section, "WHPX")),
    };
    let hypervisor_present = raw
        .computer
        .data
        .as_ref()
        .filter(|_| raw.computer.ok)
        .and_then(|computer| computer.hypervisor_present);
    let optional_feature = raw
        .feature
        .data
        .as_ref()
        .filter(|_| raw.feature.ok)
        .map(|feature| feature_state(feature.install_state));
    let hresult_code = data.hresult.map(|value| value as u32);
    let api_hresult = hresult_code.map(|code| format!("0x{code:08X}"));

    let note = whpx_note(data, hypervisor_present, optional_feature);
    let mut facts = WhpxFacts {
        hypervisor_present,
        optional_feature,
        api_call_succeeded: data.call_ok,
        api_hresult,
        api_hypervisor_present: data.api_hypervisor_present,
        api_dll_present: data.dll_present,
        api_dll_version: data.dll_version.clone(),
        virtualization_firmware_enabled: virtualization,
        note,
    };

    if data.call_ok {
        return match data.hresult {
            Some(result) if result >= 0 => match data.api_hypervisor_present {
                Some(true) => {
                    // API 成功说明 WHPX 能力查询可用；静态元数据若相反，保留冲突说明。
                    if matches!(optional_feature, Some(FeatureState::Disabled)) {
                        facts.note = Some(
                            "静态元数据显示 HypervisorPlatform 为 Disabled，但 WHvGetCapability 实际返回成功；以 API 结果为准，保留差异供排查。"
                                .to_owned(),
                        );
                    }
                    Outcome::available(facts)
                }
                Some(false) => Outcome::unavailable(
                    "WHPX API 可调用，但返回 hypervisor 未运行；Windows Hypervisor Platform 当前不可用",
                ),
                None => Outcome::unknown("WHPX API 调用成功，但未返回 hypervisor 状态"),
            },
            Some(result) => {
                let code = result as u32;
                if code == 0x8007_0005 {
                    Outcome::unknown(
                        "WHPX API 返回拒绝访问 (0x80070005)；非管理员无法确认实际可用性",
                    )
                } else if matches!(code, 0x8007_0032 | 0x8000_4002 | 0x8007_0490) {
                    Outcome::unavailable(format!(
                        "WHPX API 返回 0x{code:08X}；Windows Hypervisor Platform 未启用或不受支持"
                    ))
                } else {
                    Outcome::unknown(format!("WHPX API 返回 0x{code:08X}，无法归类"))
                }
            }
            None => Outcome::unknown("WHPX API 调用成功但未返回 HRESULT"),
        };
    }

    if !data.dll_present {
        return Outcome::unavailable(
            "未找到 WinHvPlatform.dll；Windows Hypervisor Platform 未启用或未安装",
        );
    }
    let detail = data
        .error
        .as_deref()
        .map(|error| snippet(error, 240))
        .unwrap_or_else(|| "未返回错误文本".to_owned());
    Outcome::unknown(format!("WHPX 只读能力查询失败: {detail}"))
}

/// 生成 WHPX 证据冲突说明，不覆盖三态结论。
fn whpx_note(
    data: &RawWhpxData,
    hypervisor_present: Option<bool>,
    feature: Option<FeatureState>,
) -> Option<String> {
    if !data.call_ok {
        return data
            .error
            .as_deref()
            .map(|error| snippet(error, 240))
            .filter(|error| !error.is_empty());
    }
    if data.api_hypervisor_present == Some(true) && hypervisor_present == Some(false) {
        return Some(
            "CIM 报告 HypervisorPresent=false，但 WHPX API 返回 hypervisor 存在；两方证据不一致。"
                .to_owned(),
        );
    }
    if data.api_hypervisor_present == Some(true) && matches!(feature, Some(FeatureState::Absent)) {
        return Some(
            "Win32_OptionalFeature 未报告 HypervisorPlatform，但 WHPX API 实际返回成功；以 API 结果为准。"
                .to_owned(),
        );
    }
    None
}

/// 平台固件 / Secure Boot / TPM 事实映射。每一项独立三态：未报告的旧夹具
/// 或查询失败保持 Unknown，BIOS 主机的 Secure Boot 记为 Unavailable 而不是
/// “已禁用”；TPM 只要缺 enabled/activated 任一为真就不算 ready。
pub(crate) fn map_security(section: &RawSection<RawSecurity>) -> Outcome<PlatformSecurityFacts> {
    let data = match section_value(section, "平台安全") {
        Ok(data) => data,
        Err(reason) => return Outcome::unknown(reason),
    };
    let firmware_mode = match data.firmware.as_deref().map(str::trim) {
        Some(value) if value.eq_ignore_ascii_case("uefi") => FirmwareMode::Uefi,
        Some(value) if value.eq_ignore_ascii_case("bios") => FirmwareMode::Bios,
        _ => FirmwareMode::Unknown,
    };
    let mut notes = Vec::new();
    if let Some(error) = data
        .firmware_error
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        notes.push(format!("固件类型查询失败：{}", snippet(error, 160)));
    }
    let secure_boot = match data.secure_boot {
        Some(value) => Outcome::available(value),
        None if firmware_mode == FirmwareMode::Bios => {
            Outcome::unavailable("宿主为 BIOS/Legacy 固件，Secure Boot 不可用")
        }
        None => {
            let reason = data
                .secure_boot_error
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(|value| format!("Secure Boot 状态未知：{}", snippet(value, 160)))
                .unwrap_or_else(|| "Secure Boot 状态未报告".to_owned());
            notes.push(reason.clone());
            Outcome::unknown(reason)
        }
    };
    let tpm = match &data.tpm {
        Some(raw) => {
            let present = raw.present.unwrap_or(false);
            let spec_version = raw
                .spec_version
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(str::to_owned);
            let is_2_0 = spec_version.as_deref().is_some_and(|version| {
                version
                    .split([',', ';', ' '])
                    .any(|part| part.trim() == "2.0")
            });
            let ready = present && raw.enabled == Some(true) && raw.activated == Some(true);
            Outcome::available(TpmFacts {
                present,
                enabled: raw.enabled,
                activated: raw.activated,
                spec_version,
                ready,
                is_2_0,
            })
        }
        None => match data
            .tpm_error
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
        {
            Some(error) => {
                let reason = format!("TPM 查询失败：{}", snippet(error, 160));
                notes.push(reason.clone());
                Outcome::unknown(reason)
            }
            None => Outcome::unavailable("未报告 TPM 信息"),
        },
    };
    Outcome::available(PlatformSecurityFacts {
        firmware_mode,
        secure_boot,
        tpm,
        note: if notes.is_empty() {
            None
        } else {
            Some(notes.join("；"))
        },
    })
}

/// 图形事实：GPU 列表、Vulkan loader、Vulkan 枚举各自独立降级。
fn map_graphics(raw: &RawSystemFacts) -> GraphicsFacts {
    let adapters = match section_value(&raw.gpus, "显示适配器") {
        Ok(items) => Outcome::available(items.iter().map(map_gpu).collect()),
        Err(reason) => Outcome::unknown(reason),
    };
    let vulkan_loader = match section_value(&raw.vulkan_loader, "Vulkan loader") {
        Ok(loader) if loader.loader_present => Outcome::available(VulkanLoader {
            present: true,
            version: loader.loader_version.clone(),
            registered_icd_manifests: loader.icd_manifests.clone().unwrap_or_default(),
        }),
        Ok(_) => Outcome::unavailable("未找到 vulkan-1.dll"),
        Err(reason) => Outcome::unknown(reason),
    };
    GraphicsFacts {
        adapters,
        vulkan_loader,
        vulkan: Outcome::unknown("Vulkan 枚举尚未运行"),
    }
}

/// 单个 GPU 映射。厂商标识结合 PNP ID 与兼容性文本，未知时保留系统原文。
fn map_gpu(raw: &RawGpu) -> GpuAdapter {
    let name = raw
        .name
        .as_deref()
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .unwrap_or("(未报告)")
        .to_owned();
    let compatibility = raw.compatibility.as_deref().unwrap_or("").trim();
    let pnp = raw.pnp_id.as_deref().unwrap_or("").trim();
    GpuAdapter {
        name: name.clone(),
        vendor: gpu_vendor(compatibility, pnp),
        kind: gpu_kind(&name, compatibility, pnp),
        driver_version: raw.driver_version.clone().filter(|value| !value.is_empty()),
        driver_date: raw.driver_date.clone().filter(|value| !value.is_empty()),
        status: raw.status.clone().filter(|value| !value.is_empty()),
        config_manager_error: raw.config_manager_error,
    }
}

/// 厂商稳定标签。未知时保留系统报告的兼容性文本，便于人工核对。
fn gpu_vendor(compatibility: &str, pnp: &str) -> String {
    let lower = compatibility.to_ascii_lowercase();
    let pnp_upper = pnp.to_ascii_uppercase();
    if pnp_upper.contains("VEN_10DE") || lower.contains("nvidia") {
        "NVIDIA".to_owned()
    } else if pnp_upper.contains("VEN_1002")
        || lower.contains("amd")
        || lower.contains("advanced micro devices")
    {
        "AMD".to_owned()
    } else if pnp_upper.contains("VEN_8086") || lower.contains("intel") {
        "Intel".to_owned()
    } else if compatibility.is_empty() {
        "(未报告)".to_owned()
    } else {
        compatibility.to_owned()
    }
}

/// 区分物理、虚拟/远程和软件渲染适配器；只有物理 GPU 是 vGPU 讨论对象。
fn gpu_kind(name: &str, compatibility: &str, pnp: &str) -> GpuKind {
    let lower_name = name.to_ascii_lowercase();
    let lower_compat = compatibility.to_ascii_lowercase();
    let pnp_upper = pnp.to_ascii_uppercase();
    if lower_name.contains("microsoft basic") || lower_compat.contains("microsoft") {
        return GpuKind::Software;
    }
    if pnp_upper.starts_with("PCI\\") {
        return GpuKind::Physical;
    }
    if pnp_upper.starts_with("ROOT\\") || pnp_upper.starts_with("SWD\\") {
        return GpuKind::Virtual;
    }
    GpuKind::Unknown
}

/// 网络事实：网卡与 Npcap 分别测量，桥接结论由两者共同决定。
fn map_network(raw: &RawSystemFacts) -> NetworkFacts {
    let adapters = match section_value(&raw.nics, "网卡") {
        Ok(items) => Outcome::available(items.iter().map(map_nic).collect()),
        Err(reason) => Outcome::unknown(reason),
    };
    let npcap = match section_value(&raw.npcap, "Npcap") {
        Ok(npcap) => Outcome::available(NpcapFacts {
            installed: npcap.driver_present && npcap.wpcap_present,
            driver_present: npcap.driver_present,
            library_present: npcap.wpcap_present,
            packet_dll_present: npcap.packet_present,
            service_present: npcap.service_present,
            service_status: npcap.service_status.clone(),
            driver_version: npcap.driver_version.clone(),
            library_version: npcap.library_version.clone(),
            winpcap_compat_present: npcap.winpcap_dll_present,
        }),
        Err(reason) => Outcome::unknown(reason),
    };
    let bridge = map_bridge(&adapters, &npcap);
    NetworkFacts {
        adapters,
        npcap,
        bridge,
        nat: nat_facts(),
    }
}

/// 单个物理网卡映射。只保留桥接选择需要的字段，不读取地址与凭据。
fn map_nic(raw: &RawNic) -> NicFacts {
    NicFacts {
        name: raw
            .name
            .as_deref()
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .unwrap_or("(未报告)")
            .to_owned(),
        description: raw.description.clone().unwrap_or_default(),
        status: raw.status.clone().unwrap_or_default(),
        media: raw.media.clone().filter(|value| !value.is_empty()),
        link_speed: raw.link_speed.clone().filter(|value| !value.is_empty()),
        virtual_adapter: raw.virtual_adapter,
        driver_version: raw.driver_version.clone().filter(|value| !value.is_empty()),
        driver_provider: raw
            .driver_provider
            .clone()
            .filter(|value| !value.is_empty()),
    }
}

/// 桥接前置条件：至少一块 Up 物理网卡且 Npcap 已安装。
fn map_bridge(
    adapters: &Outcome<Vec<NicFacts>>,
    npcap: &Outcome<NpcapFacts>,
) -> Outcome<BridgeFacts> {
    let (nics, npcap) = match (adapters, npcap) {
        (Outcome::Available { value: nics }, Outcome::Available { value: npcap }) => (nics, npcap),
        (Outcome::Unknown { reason }, _) => {
            return Outcome::unknown(format!("网卡信息未知: {reason}"));
        }
        (_, Outcome::Unknown { reason }) => {
            return Outcome::unknown(format!("Npcap 状态未知: {reason}"));
        }
        (Outcome::Unavailable { reason }, _) | (_, Outcome::Unavailable { reason }) => {
            return Outcome::unknown(reason.clone());
        }
    };
    let candidates: Vec<String> = nics
        .iter()
        .filter(|nic| !nic.virtual_adapter && nic.status.eq_ignore_ascii_case("up"))
        .map(|nic| nic.name.clone())
        .collect();
    if candidates.is_empty() {
        return Outcome::unavailable("没有处于 Up 状态的物理网卡");
    }
    if !npcap.installed {
        return Outcome::unavailable("未检测到 Npcap；桥接需要 Npcap 驱动与抓包库");
    }
    Outcome::available(BridgeFacts {
        candidate_adapters: candidates,
        npcap_version: npcap
            .library_version
            .clone()
            .or_else(|| npcap.driver_version.clone()),
    })
}

/// NAT 的固定依赖声明。不把“设计上不需要网卡”写成“NAT 已验证可用”。
fn nat_facts() -> NatFacts {
    NatFacts {
        requires_host_adapter: false,
        requires_npcap: false,
    }
}

/// 从分区结果中取数据；失败时返回带标签的原因。
fn section_value<'a, T>(section: &'a RawSection<T>, label: &str) -> Result<&'a T, String> {
    if !section.ok {
        return Err(section_reason(section, label));
    }
    section
        .data
        .as_ref()
        .ok_or_else(|| format!("{label}未返回数据"))
}

/// 分区失败原因：优先使用脚本异常文本，截断到可展示长度。
fn section_reason<T>(section: &RawSection<T>, label: &str) -> String {
    match section
        .error
        .as_deref()
        .map(str::trim)
        .filter(|error| !error.is_empty())
    {
        Some(error) => format!("{label}查询失败: {}", snippet(error, 240)),
        None => format!("{label}查询失败且未返回原因"),
    }
}

/// 可选数组反序列化：PowerShell 对单元素数组可能输出对象而不是数组。
fn optional_vec<'de, D, T>(deserializer: D) -> Result<Option<Vec<T>>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    let value = Option::<OneOrMany<T>>::deserialize(deserializer)?;
    Ok(value.map(|value| match value {
        OneOrMany::One(one) => vec![one],
        OneOrMany::Many(many) => many,
    }))
}

/// 单对象或数组的兼容包装。数组优先，避免空数组被当成“全默认的单对象”。
#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum OneOrMany<T> {
    Many(Vec<T>),
    One(T),
}

/// 取 JSON 对象区间，兼容 BOM、提示文本或空输出。
fn extract_json(text: &str) -> &str {
    match (text.find('{'), text.rfind('}')) {
        (Some(start), Some(end)) if start <= end => text.get(start..=end).unwrap_or(text),
        _ => text,
    }
}

/// 按字符截断，避免多字节中文被切在中间。
fn snippet(text: &str, max_chars: usize) -> String {
    let mut output: String = text.chars().take(max_chars).collect();
    if text.chars().count() > max_chars {
        output.push('…');
    }
    output
}

/// WMI 架构代码转可读标签；未知码保留原值，避免猜测。
fn architecture_label(code: u32) -> String {
    match code {
        0 => "x86".to_owned(),
        1 => "mips".to_owned(),
        2 => "alpha".to_owned(),
        5 => "arm".to_owned(),
        6 => "ia64".to_owned(),
        9 => "x86_64".to_owned(),
        12 => "arm64".to_owned(),
        other => format!("unknown({other})"),
    }
}

/// `Win32_OptionalFeature.InstallState`：1 启用、2 禁用、3 不存在，其余未知。
fn feature_state(install_state: Option<u32>) -> FeatureState {
    match install_state {
        Some(1) => FeatureState::Enabled,
        Some(2) => FeatureState::Disabled,
        Some(3) => FeatureState::Absent,
        _ => FeatureState::Unknown,
    }
}

#[cfg(test)]
mod tests {
    use super::{
        SECURITY_SCRIPT, SYSTEM_SCRIPT, VULKAN_SCRIPT, map_security, map_system, parse_security,
        parse_system, parse_vulkan,
    };
    use crate::{DiskSource, Outcome, PowerShellHost};

    /// 脚本必须保持固定内容：不包含用户路径占位符或 shell 插值入口。
    #[test]
    fn scripts_are_fixed_constants() {
        assert!(SYSTEM_SCRIPT.contains("TAOVM_PROBE_DATA_DIR"));
        assert!(!SYSTEM_SCRIPT.contains("${"));
        assert!(!SYSTEM_SCRIPT.contains("Invoke-Expression"));
        assert!(SECURITY_SCRIPT.contains("TaoVmFirmwareProbe"));
        assert!(SECURITY_SCRIPT.contains("Confirm-SecureBootUEFI"));
        assert!(SECURITY_SCRIPT.contains("Win32_Tpm"));
        assert!(!SECURITY_SCRIPT.contains("${"));
        assert!(!SECURITY_SCRIPT.contains("Invoke-Expression"));
        assert!(VULKAN_SCRIPT.contains("vkEnumeratePhysicalDevices"));
        assert!(!VULKAN_SCRIPT.contains("Invoke-Expression"));
    }

    /// 真实 PowerShell 输出应能解析；此夹具由本机原型脚本产生并做脱敏。
    #[test]
    fn parses_host_fixture() {
        let text = include_str!("../tests/fixtures/system.json");
        let raw = parse_system(text).expect("夹具应可解析");
        assert!(raw.os.ok);
        assert!(raw.cpu.ok);
        assert_eq!(
            raw.cpu
                .data
                .as_ref()
                .expect("cpu")
                .first()
                .expect("one")
                .cores,
            Some(16)
        );
        assert!(raw.whpx.data.as_ref().expect("whpx").call_ok);
    }

    /// Vulkan 空设备列表必须解析成空数组，而不是反序列化失败。
    #[test]
    fn parses_empty_vulkan_devices() {
        let text = r#"{"ok":true,"create_result":0,"enumerate_result":0,"devices":[]}"#;
        let raw = parse_vulkan(text).expect("空设备应可解析");
        assert_eq!(raw.devices.expect("devices").len(), 0);
    }

    /// 单设备被序列化成对象而非数组时也要能读取，避免 PowerShell 版本差异。
    #[test]
    fn accepts_single_vulkan_device_object() {
        let text = r#"{"ok":true,"create_result":0,"enumerate_result":0,"devices":{"name":"GPU","device_type":"discrete_gpu"}}"#;
        let raw = parse_vulkan(text).expect("单设备对象应可解析");
        assert_eq!(raw.devices.expect("devices").len(), 1);
    }

    /// 真实夹具应映射出 CPU 拓扑、WHPX 可用、GPU/网卡分类与桥接前置条件。
    #[test]
    fn maps_host_fixture() {
        let text = include_str!("../tests/fixtures/system.json");
        let raw = parse_system(text).expect("夹具应可解析");
        let snapshot = map_system(
            &raw,
            Some(("pwsh.exe", PowerShellHost::Pwsh7Store)),
            DiskSource::Explicit,
        );
        let host = snapshot.host.value().expect("host");
        assert_eq!(host.powershell_source, Some(PowerShellHost::Pwsh7Store));
        assert_eq!(host.powershell_host.as_deref(), Some("pwsh.exe"));
        let cpu = snapshot.cpu.value().expect("cpu");
        assert_eq!(cpu.physical_cores, 16);
        assert_eq!(cpu.logical_threads, 32);
        assert_eq!(cpu.vendor, "AuthenticAMD");
        assert_eq!(
            snapshot.memory.value().expect("memory").total_bytes,
            66_215_788 * 1024
        );
        assert_eq!(snapshot.disk.value().expect("disk").root, "C:");
        let whpx = snapshot.whpx.value().expect("whpx");
        assert!(whpx.api_call_succeeded);
        assert_eq!(whpx.api_hypervisor_present, Some(true));
        assert_eq!(whpx.optional_feature, Some(crate::FeatureState::Disabled));
        assert!(
            whpx.note
                .as_deref()
                .is_some_and(|note| note.contains("Disabled"))
        );
        // 旧夹具与拆分后的 SYSTEM_SCRIPT 都没有 security 分区：平台安全只能是
        // Unknown，且不得影响 CPU/内存/数据盘等其他分区。
        assert!(matches!(
            snapshot.platform_security,
            Outcome::Unknown { .. }
        ));

        let gpus = snapshot.graphics.adapters.value().expect("gpus");
        assert_eq!(gpus.len(), 3);
        assert_eq!(gpus[0].kind, crate::GpuKind::Virtual);
        assert_eq!(gpus[1].vendor, "NVIDIA");
        assert_eq!(gpus[2].vendor, "AMD");
        assert_eq!(
            snapshot
                .graphics
                .vulkan_loader
                .value()
                .expect("loader")
                .version
                .as_deref(),
            Some("1.4.341.0")
        );

        let nics = snapshot.network.adapters.value().expect("nics");
        assert_eq!(nics.len(), 3);
        assert!(snapshot.network.npcap.value().expect("npcap").installed);
        assert!(matches!(snapshot.network.bridge, Outcome::Available { .. }));
        assert_eq!(
            snapshot
                .network
                .bridge
                .value()
                .expect("bridge")
                .candidate_adapters,
            vec!["以太网".to_owned()]
        );
    }

    /// WHPX API 明确返回 hypervisor 未运行时应判为不可用，而不是未知。
    #[test]
    fn whpx_present_false_is_unavailable() {
        let text = r#"{"whpx":{"ok":true,"data":{"call_ok":true,"hresult":0,"api_hypervisor_present":false,"dll_present":true}}}"#;
        let raw = parse_system(text).expect("JSON");
        let snapshot = map_system(
            &raw,
            Some(("pwsh.exe", PowerShellHost::Pwsh7Store)),
            DiskSource::Explicit,
        );
        assert!(matches!(snapshot.whpx, Outcome::Unavailable { .. }));
    }

    /// 非管理员下 API 拒绝访问只能是未知，不能写成不可用。
    #[test]
    fn whpx_access_denied_is_unknown() {
        let text = r#"{"whpx":{"ok":true,"data":{"call_ok":true,"hresult":-2147024891,"api_hypervisor_present":null,"dll_present":true}}}"#;
        let raw = parse_system(text).expect("JSON");
        let snapshot = map_system(
            &raw,
            Some(("pwsh.exe", PowerShellHost::Pwsh7Store)),
            DiskSource::Explicit,
        );
        assert!(matches!(snapshot.whpx, Outcome::Unknown { .. }));
    }

    /// Security facts map firmware mode, Secure Boot and TPM independently;
    /// a BIOS host reports Secure Boot as Unavailable, not disabled, and a TPM
    /// only becomes ready/2.0 from measured fields.
    #[test]
    fn maps_platform_security_facts_without_upgrading_unknown() {
        let text = r#"{"ok":true,"data":{"firmware":"uefi","secure_boot":true,"tpm":{"present":true,"enabled":true,"activated":true,"spec_version":"2.0, 1.2"}}}"#;
        let raw = parse_security(text).expect("security JSON");
        let mapped = map_security(&raw);
        let security = mapped.value().expect("security");
        assert_eq!(security.firmware_mode, crate::FirmwareMode::Uefi);
        assert_eq!(security.secure_boot, Outcome::available(true));
        let tpm = security.tpm.value().expect("tpm");
        assert!(tpm.present && tpm.ready && tpm.is_2_0);
        assert_eq!(tpm.version_label(), "2.0, 1.2");

        let bios = parse_security(
            r#"{"ok":true,"data":{"firmware":"bios","secure_boot":null,"secure_boot_error":"非 UEFI"}}"#,
        )
        .expect("BIOS JSON");
        let mapped = map_security(&bios);
        let security = mapped.value().expect("security");
        assert_eq!(security.firmware_mode, crate::FirmwareMode::Bios);
        assert!(matches!(security.secure_boot, Outcome::Unavailable { .. }));
        assert!(matches!(security.tpm, Outcome::Unavailable { .. }));

        let legacy = parse_system(r#"{"os":{"ok":true,"data":{"caption":"Windows 11"}}}"#)
            .expect("legacy JSON");
        let snapshot = map_system(
            &legacy,
            Some(("pwsh.exe", PowerShellHost::Pwsh7Store)),
            DiskSource::Explicit,
        );
        assert!(matches!(
            snapshot.platform_security,
            Outcome::Unknown { .. }
        ));
    }

    /// 兼容 BOM 与前后提示文本。
    #[test]
    fn extracts_json_from_noise() {
        let text = "\u{feff}提示\r\n{\"ok\":true,\"devices\":[]}\r\n";
        let raw = parse_vulkan(text).expect("应能截取 JSON");
        assert!(raw.ok);
    }
}
