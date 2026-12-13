<!-- @author kongweiguang -->

# taovm-host

TaoVM 的 Windows 宿主只读探测适配器。它把 `taovm-application::host` 的报告契约落成一次真实测量，供设置·运行环境、诊断与后续 CLI/MCP 共用；它不判断“能不能启动虚拟机”，只报告事实、证据与建议。

## 定位

```text
taovm-ui（设置/诊断）
    │  只调用 WorkbenchBackend::probe_host_environment
    ▼
taovm-application::host            报告契约、三态结论、取消令牌
    ▲
    │  实现
taovm-host::HostProbe              固定 PowerShell 脚本 + 只读文件哈希
    ▼
Windows 只读接口（CIM/注册表/DLL 版本/WinHvPlatform/Vulkan）
```

- 报告契约与 `CancelToken` 属于 `taovm-application`，视图不链接本 crate，因此无法在渲染回调里直接起进程。
- 管理器负责把数据根与显式路径转成 `ProbeOptions`，并在 GPUI 后台执行器上调用 `probe_with_cancel`。
- 本 crate 只依赖 `serde`、`serde_json`、`sha2` 和 `taovm-application`。

## 覆盖范围

| 分区 | 实测内容 | 证据来源 |
|---|---|---|
| host | Windows 版本、构建号、UBR、显示版本、OS/进程架构、PowerShell 版本 | CIM、注册表、`$PSVersionTable` |
| cpu | 型号、厂商、物理核、逻辑线程、最大频率、固件虚拟化开关 | `Win32_Processor` |
| memory | 物理内存总量、当前空闲物理内存 | `Win32_OperatingSystem` |
| data_disk | 指定目录所在本地盘的容量、剩余空间、文件系统 | `Win32_LogicalDisk` |
| whpx | `WHvGetCapability(HypervisorPresent)` 实际返回、HRESULT、DLL 版本、可选功能状态与冲突说明 | 系统 DLL 只读 API + `Win32_OptionalFeature` |
| graphics | 物理/虚拟/软件显示适配器与驱动版本、状态 | `Win32_VideoController` |
| vulkan | loader 版本、注册 ICD、实际枚举到的物理设备与属性 | `vulkan-1.dll` 的 `vkCreateInstance` / `vkEnumeratePhysicalDevices` |
| network | 物理网卡状态/介质/速率、Npcap 驱动/服务/库版本、桥接前置条件 | `Get-NetAdapter`、CIM、文件版本 |
| runtime | 显式运行时目录的 `manifest.json` 元数据、逐文件 SHA-256、关键文件角色 | 只读文件哈希 |
| firmware | 显式固件的大小、SHA-256、PE/固件卷头、与运行时角色对照、已知样本识别 | 只读文件哈希 |
| advisories | Ryzen/WHPX、内存/磁盘阈值、GPU/Vulkan、网卡/Npcap、运行时/固件建议 | 上述实测 + P02 检查清单阈值 |

## 明确不做什么

- 不启动、安装或恢复任何虚拟机；不创建 WHPX 分区。
- 不执行运行时、引擎、QEMU 或固件中的任何二进制。
- 不请求管理员权限、不安装驱动、不修改系统设置或用户数据。
- 不建立 NAT/桥接连通性；只报告前置条件。
- Vulkan 只创建实例并枚举物理设备，不创建逻辑设备、不渲染。
- 不证明 macOS ARM 可启动、vGPU/Metal2Vulkan 可用或 AMD 固件兼容。
- 不扫描旧 Reims-Go 数据目录；未显式传入的运行时/固件一律不读取。

## 三态语义

`Outcome<T>` 只有三种：

- `available`：带实测值。
- `unavailable`：已经确认不可用，必须带原因。
- `unknown`：本次无法确认，必须带原因。

调用方必须显示原因，不能把 `unknown` 当成 `unavailable`，也不能用 OS 类型或“驱动文件存在”冒充能力。WHPX 的 API 调用成功只说明能力查询成功，不代表虚拟机可启动。

## 使用

产品内由设置·运行环境触发。命令行复跑（stdout 只输出 JSON）：

```powershell
cargo run -p taovm-host --example probe -- --data-dir <绝对临时目录>

cargo run -p taovm-host --example probe -- `
  --data-dir <绝对临时目录> `
  --runtime <绝对运行时目录> `
  --firmware <绝对 efi> --firmware <绝对 efi> `
  --compact --timeout-seconds 60
```

显式传入的数据目录、运行时目录与固件文件必须是绝对路径；相对路径会在适配器层被拒绝，不会按当前工作目录解析。固件一次最多 16 个。参数错误退出码 2，探测失败（取消/总超时/参数无效）退出码 3。

库入口：

```rust
use taovm_host::{CancelToken, HostProbe, ProbeOptions};

let options = ProbeOptions::new()
    .with_data_dir("D:\\TaoVM")
    .with_runtime_dir("D:\\TaoVM\\runtimes\\stambha-hosted\\preview.3")
    .with_firmware("D:\\firmware\\stambha-amd-wire3.efi");
let report = HostProbe::new(options).probe_with_cancel(&CancelToken::new())?;
```

`probe_with_cancel` 是阻塞调用；调用方应放在后台线程/执行器，并在页面关闭或取消按钮时触发令牌。

## 安全与隐私

- 只运行库内固定脚本；`-EncodedCommand`（UTF-16LE + Base64）传输，数据目录通过环境变量作为纯数据传入，不做字符串插值，不运行 `Invoke-Expression`。
- PowerShell 主机按受信任顺序选择：标准 MSI 安装（`ProgramFiles\PowerShell\7\pwsh.exe`）→ 官方 Microsoft Store 包（发布者 `8wekyb3d8bbwe`，安装目录必须在 `ProgramFiles\WindowsApps` 下）→ 系统自带 Windows PowerShell 5.1。Store 探测用 5.1 执行一次固定的 `Get-AppxPackage` 只读查询，再由 Rust 校验发布者、根目录与 `pwsh.exe`；不使用 PATH、当前目录或应用执行别名。
- 报告记录 `powershell_source`；回退到 5.1 时在说明与设置页明确标注，不把它当作普通 7.x 结果。
- 子进程设置 `CREATE_NO_WINDOW`；轮询超时/取消后终止；stdout/stderr 各保留 1 MiB 上限。
- 清单条目拒绝 `..`、绝对路径、盘符和 UNC；对已存在文件再做 canonicalize 包含性检查；清单上限 16 MiB，问题明细上限 20 条。
- 哈希按 64 KiB 分块，每块前检查取消与总截止时间；取消会终止整个探测。
- 报告不主动采集主机名、用户名、MAC、IP、网关、DNS、凭据或卷序列号。
- 只保留显式传入运行时/固件的末级名称与哈希；数据盘只回显盘符与来源（显式/当前目录）。

## 已知限制

- 非 Windows 不是本阶段验收范围；Windows 专属分区会降级为 `unknown`，未做跨平台编译验收。
- 优先受信任位置的 PowerShell 7（MSI/官方商店）；只有两者都缺失时才回退系统 5.1，并在报告与设置页标注。Store 包查询依赖系统自带 5.1；自定义 MSI 安装位置不会被自动猜测。
- 首次 `Add-Type` 编译 C# 需数秒；940 个文件的哈希在本机约 14 秒（Defender/磁盘影响）。
- `manifest.json` 是运行时完整性的信任根；报告记录其 SHA-256，但不验证清单签名。
- 运行时关键文件按 Stambha 路径（`bin/stambha-engine.exe`、QEMU、三份固件）核对；其他运行时布局会判为缺少关键文件。
- Vulkan 的 `driverVersion` 是厂商编码；报告同时保留原始 u32，GPU 驱动包版本以 `Win32_VideoController` 为准。
- 检查清单阈值（内存 12 GiB、磁盘 86/112 GiB）来自 P02 文档，不是本库的测量结论。

## 验证

```powershell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test -p taovm-host
cargo run -p taovm-host --example probe -- --data-dir <绝对临时目录> --compact
```

测试包含本机真实探测、PowerShell 受信任主机选择（MSI/Store/5.1）、取消/超时、相对路径与固件数量拒绝、运行时清单篡改/缺失/路径逃逸、固件格式与端到端资产关联；`tests/fixtures/system.json` 是脱敏夹具，不含主机名、IP 或 MAC。
