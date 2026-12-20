<!-- @author kongweiguang -->

[English](README.md)

<div align="center">
<img src="assets/brand/taovm-icon-256.png" width="72" height="72" alt="TaoVM" />
<h1>TaoVM</h1>
<p><strong>本地优先的原生虚拟机工作台 · Rust + GPUI · 统一后端与受控本地 CLI / MCP</strong></p>
</div>

<p align="center">
  <a href="https://github.com/kongweiguang/TaoVM/releases/latest"><img src="https://img.shields.io/github/v/release/kongweiguang/TaoVM?label=Release" alt="Release" /></a>
  <a href="https://github.com/kongweiguang/TaoVM/actions"><img src="https://img.shields.io/github/actions/workflow/status/kongweiguang/TaoVM/ci.yml?label=CI" alt="CI" /></a>
  <a href="https://github.com/kongweiguang/TaoVM/blob/HEAD/LICENSE"><img src="https://img.shields.io/badge/License-Apache--2.0-blue.svg" alt="License (Apache-2.0)" /></a>
  <a href="https://github.com/kongweiguang/TaoVM"><img src="https://img.shields.io/badge/Platform-Windows%20x64-0078D4.svg" alt="Platform (Windows x64)" /></a>
  <a href="https://github.com/kongweiguang/TaoVM/blob/HEAD/Cargo.toml"><img src="https://img.shields.io/badge/Rust-1.95-orange.svg" alt="Rust (1.95)" /></a>
</p>

<p align="center">
  <a href="#download">下载</a> ·
  <a href="#quick-start">快速开始</a> ·
  <a href="#capabilities">能力与平台矩阵</a> ·
  <a href="#cli-mcp">CLI 与 MCP</a> ·
  <a href="#architecture">架构</a> ·
  <a href="#build-test">构建与测试</a> ·
  <a href="README.md">English</a>
</p>

TaoVM 是**本地优先的原生虚拟机工作台**，使用 Rust 与 GPUI 构建。桌面、CLI 和 MCP 适配器共用同一个应用后端；虚拟机与用户状态留在本机。产品不要求 TaoVM 账号，也不依赖云端控制服务。

- **仓库：**<https://github.com/kongweiguang/TaoVM>
- **当前版本：** **v0.1.0** — 2026-12-20
- **已验证宿主基线：**Windows 11 x64、Ryzen 9 7950X、RTX 5080、WHPX
- **工作台验收基线：**提交 `9f1bd91`；**3,404 项自动化测试通过**

## 工作台截图

Windows 11 x64 上原生 GPUI 工作台的浅色与深色主题。

<table>
  <tr>
    <td align="center"><img src="assets/screenshots/workbench-light.png" alt="TaoVM 工作台浅色主题界面" /></td>
    <td align="center"><img src="assets/screenshots/workbench-dark.png" alt="TaoVM 工作台深色主题界面" /></td>
  </tr>
  <tr>
    <td align="center">浅色主题</td>
    <td align="center">深色主题</td>
  </tr>
</table>

<a id="download"></a>
## 下载与安装

从 [GitHub 最新 Release](https://github.com/kongweiguang/TaoVM/releases/latest) 下载 Windows x64 离线包。**v0.1.0** 的发布资产为：

- `TaoVM-0.1.0-windows-x64.zip` — 宿主桌面、CLI、MCP 二进制与安装脚本。
- `TaoVM-0.1.0-windows-x64.zip.sha256` — ZIP 归档的 SHA-256 旁挂摘要。
- `SHA256SUMS.txt` — 发布目录校验和清单。

> **未签名发布包警告：**当前 Windows 包为**未签名（`unsigned`）**。SHA-256 校验只有在期望摘要本身来自可信来源时，才能发现内容被意外或恶意修改；它**不能验证发布者身份**。本文不声称具备 Authenticode 或发布者身份验证。PowerShell 安装和回退必须显式指定 `-AllowUnsigned`；xtask 校验器使用 `--allow-unsigned`。

在包含上述三份下载资产的目录中以 PowerShell 执行以下命令。命令会在解包前同时核对两份校验和来源，再运行包内校验器和用户级安装器。请使用空的工作目录解包。

```powershell
$zip = 'TaoVM-0.1.0-windows-x64.zip'
$sidecar = 'TaoVM-0.1.0-windows-x64.zip.sha256'
$zipFull = (Resolve-Path $zip).Path
$expected = ((Get-Content $sidecar -Raw).Trim() -split '\s+')[0]
$actual = (Get-FileHash -Algorithm SHA256 $zipFull).Hash
$sumLine = Get-Content 'SHA256SUMS.txt' |
    Where-Object { $_.Trim().EndsWith($zip) } |
    Select-Object -First 1
if (-not $sumLine) { throw 'SHA256SUMS.txt has no entry for the ZIP.' }
$sumExpected = ($sumLine.Trim() -split '\s+')[0]
if ($expected -ne $actual -or $sumExpected -ne $actual) {
    throw 'SHA-256 mismatch; do not install this package.'
}

$releaseDir = (Get-Location).Path
$packageDir = Join-Path $releaseDir 'package'
Expand-Archive -Path $zipFull -DestinationPath $packageDir -Force
Push-Location $packageDir
powershell -NoProfile -ExecutionPolicy Bypass -File .\tools\verify-package.ps1 -Package $zipFull -AllowUnsigned
powershell -NoProfile -ExecutionPolicy Bypass -File .\tools\install-user.ps1 -AllowUnsigned
Pop-Location
```

在源码检出目录中，且下载的 ZIP 位于当前目录时，等价的归档校验命令为：

```powershell
cargo xtask windows-package verify .\TaoVM-0.1.0-windows-x64.zip --allow-unsigned
```

安装器默认使用 `%LOCALAPPDATA%\Programs\TaoVM`，不需要管理员权限，也不会安装操作系统镜像、运行时或固件。安装后入口为 `TaoVM.cmd`、`TaoVM-cli.cmd` 和 `TaoVM-mcp.cmd`。

请仅执行自己需要的操作，并从包含解压后 `package` 目录的目录运行：

```powershell
# 回退到上一个已安装构建（必须存在可回退构建）。
Push-Location '.\package'
powershell -NoProfile -ExecutionPolicy Bypass -File .\tools\rollback-user.ps1 -AllowUnsigned
Pop-Location
```

```powershell
# 卸载程序文件，保留用户数据根。
Push-Location '.\package'
powershell -NoProfile -ExecutionPolicy Bypass -File .\tools\uninstall-user.ps1
Pop-Location
```

卸载会保留 `%LOCALAPPDATA%\TaoVM`，没有“同时删除用户数据”选项。包布局、校验细节与恢复行为见 [Windows 打包指南](packaging/windows/README.md)。

<a id="quick-start"></a>
## 快速开始与键盘快捷键

通过 `TaoVM.cmd` 启动已安装工作台，或启动构建出的 `taovm-desktop` 二进制。默认数据根为 **`%LOCALAPPDATA%\TaoVM`**。实验时请显式指定隔离目录；`--check` 和 `--help` 为无窗口模式，不会创建数据目录。

```powershell
# 已安装启动器（默认安装根）。
& "$env:LOCALAPPDATA\Programs\TaoVM\TaoVM.cmd"

# 源码检出目录。
cargo run -p taovm-desktop
cargo run -p taovm-desktop -- --data-dir <directory>
cargo run -p taovm-desktop -- --check
cargo run -p taovm-desktop -- --help

# 构建出的二进制在仓库根目录提供相同的无窗口检查。
.\target\debug\taovm-desktop.exe --check
.\target\debug\taovm-desktop.exe --help
```

| 按键 | 操作 |
|---|---|
| `Ctrl+N` | 新建虚拟机。 |
| `F2` | 重命名所选虚拟机。 |
| `Ctrl+B` | 收起或展开侧栏。 |
| `Ctrl+F` | 聚焦虚拟机搜索。 |
| `Alt+↑` / `Alt+↓` | 侧栏列表获得焦点时，上移或下移所选列表项。 |
| `Ctrl+Shift+L` | 循环外观：跟随系统 → 浅色 → 深色 → 跟随系统。 |
| `F1` | 打开“关于”和快捷键参考。 |
| `Esc` | 根据上下文关闭当前弹层或清除搜索。 |

<a id="capabilities"></a>
## 能力与平台矩阵

状态标签有意区分：**Verified on Windows 11 x64（已在 Windows 11 x64 实机验证）**只描述上述真实硬件验收基线，不代表所有宿主 / 来宾组合均已验证；**Planned / Not Yet Verified（计划中 / 尚未实机验证）**不构成可用性承诺。

| 能力 | 状态 | 证据与边界 |
|---|---|---|
| 原生 Rust + GPUI 工作台 | **Verified on Windows 11 x64**（已实机验证） | 提交 `9f1bd91`：Apple HIG 风格中性灰与钴蓝浅 / 深双色主题、Windows 安全标题栏、4 个页签（`Overview / Config / Interop / Snapshots`）、配置 4 组、设置 6 分类、新建向导、控制台与代理窗。验收运行中 **3,404 项自动化测试通过**。 |
| macOS ARM64 来宾端到端闭环 | **Verified on Windows 11 x64**（已实机验证） | 真实 macOS **27.2.1 (26B131)** ARM64 来宾：IPSW 开发恢复安装进入桌面并收敛为 `Ready`，长时内存保持稳定。通过 NAT 回环在无 SSH 的情况下引导安装 macOS ARM64 Tools，协议 3.3 配对成功，并实际执行 MCP `vm_*` / `screen_capture` / `input_*` / `guest_exec` / `file_*` 控制及按需 SSH 安全边界验证。这是 Windows 宿主结果，不是 Apple Silicon 宿主结果。 |
| Ubuntu 24.04.5 Server x64 | **Verified on Windows 11 x64**（已实机验证） | 真实离线安装（无 SSH），随后完成 Linux Tools 只读介质配对与执行闭环。 |
| 停机一致性数据操作 | **Verified on Windows 11 x64**（已实机验证） | 已在验证流程中实际执行停机一致性快照、克隆、就地恢复，以及便携导出 / 导入。 |
| Windows 用户级离线生命周期 | **Verified on Windows 11 x64**（已实机验证） | 已验证离线并排安装、回退和保留用户数据的卸载。发布包仍如上文所述为未签名包。 |
| macOS 宿主原生 GUI | **Planned / Not Yet Verified**（计划中 / 尚未实机验证） | 不作真实硬件可用性承诺。 |
| Linux 宿主原生 GUI | **Planned / Not Yet Verified**（计划中 / 尚未实机验证） | 不作真实硬件可用性承诺。 |
| Apple Silicon 宿主 | **Planned / Not Yet Verified**（计划中 / 尚未实机验证） | 已验证的 macOS ARM64 来宾运行于 Windows x64 宿主，不能据此推定 Apple Silicon 宿主已验证。 |
| 真实 Windows 11 ISO 安装 | **Planned / Not Yet Verified**（计划中 / 尚未实机验证） | 配置或预检支持不等于已经完成安装。 |
| Swift `ScreenCaptureKit` 单应用助手与真实 TCC 授权 | **Planned / Not Yet Verified**（计划中 / 尚未实机验证） | 不声称已完成真实硬件采集或 TCC 授权。 |

TaoVM **不分发**任何操作系统镜像（IPSW/ISO）、运行时包（QEMU/Stambha）或固件。用户需自行提供具有相应许可的镜像和可信运行时组件；不要求 TaoVM 账号，也不依赖云端控制服务。

<a id="cli-mcp"></a>
## 本地 CLI 与 MCP 控制

`taovm-cli` 与 `taovm-mcp --stdio` 都是同一受限本地控制通道和统一后端的客户端；它们不会打开第二个数据库，也不会绕过应用用例。**AI 控制每次启动默认关闭。**请在**设置 → AI 与 MCP**（或 `taovm-cli host` 控制台）中启用，再为每个客户端批准一次性配对码。授权可按客户端撤销，用户优先接管会暂停受控写操作。通道不提供任意宿主命令或任意宿主文件访问。

以下最小示例使用源码构建。桌面与 CLI/MCP 必须使用同一个数据根：桌面参数为 `--data-dir`，CLI/MCP 参数为 `--data-root`（默认均为 `%LOCALAPPDATA%\TaoVM`）。同一数据根同时只能由一个管理器持有。

```powershell
# 终端 A：打开工作台，然后在“设置 → AI 与 MCP”中启用 AI 控制。
cargo run -p taovm-desktop

# 终端 B：配对当前 CLI 身份，并在终端 A 中批准一次性配对码。
cargo run -p taovm-cli -- pair
cargo run -p taovm-cli -- status
cargo run -p taovm-cli -- vm list

# 终端 C：以不同客户端名称启动 MCP stdio 服务。
cargo run -p taovm-mcp -- --stdio --client-label my-client

# 终端 B：配对该 MCP 身份，然后在工作台中批准。
cargo run -p taovm-cli -- pair --kind mcp --client-label my-client
```

如果 `taovm-mcp` 已在 `PATH` 中，等价的最小客户端配置为：

```json
{
  "mcpServers": {
    "taovm": {
      "command": "taovm-mcp",
      "args": ["--stdio", "--client-label", "my-client"]
    }
  }
}
```

每个 MCP 客户端应使用不同的 `--client-label`，以便独立配对和撤销。需要单独用户确认的高风险操作不会通过控制通道绕过工作台。操作目录、配对流程、脱敏规则与错误语义见[本地 CLI 与 MCP 控制接口](.updeng/docs/integrations/本地%20CLI%20与%20MCP%20控制接口.md)。

<a id="architecture"></a>
## 架构与构建

```text
GPUI 桌面 / UI crates
          │
          ▼
taovm-manager ──► taovm-application ──► taovm-domain
          │                 │
          │                 └──► infrastructure 和宿主 / 来宾适配器
          ▼
受限本地控制通道 ◄── taovm-cli / taovm-mcp
```

- 管理器是装配根，并负责同一数据根只允许一个管理器实例。
- 桌面、CLI 和 MCP 共用应用用例与领域规则。
- UI 代码不直接执行文件、进程、网络、数据库或适配器 I/O；GPUI 的使用与依赖只保留在指定的 UI crates，架构门禁检查依赖方向。
- 基础设施适配器负责 SQLite、文件、进程、网络、运行时与来宾通道。权威状态是本地 `state.db`；其他文件只是投影或运行数据，不是第二个权威来源。

在仓库根目录构建三个宿主入口并运行质量门禁：

<a id="build-test"></a>
### 质量门禁

```powershell
cargo build -p taovm-desktop -p taovm-cli -p taovm-mcp
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo xtask architecture
cargo xtask ci
cargo xtask windows-package build
```

`cargo xtask windows-package build` 使用本机缓存依赖制作 Windows x64 离线宿主包；它不打包操作系统镜像、QEMU/Stambha 运行时或固件。`Cargo.lock` 随仓库提交。贡献者还须遵守[架构与评审规则](CONTRIBUTING.md)。

<a id="security"></a>
## 安全与数据边界

- **唯一权威：**`<data-root>\state.db` 是唯一权威状态数据库。`machine.json`、UI 状态、锁和其他投影不得被当作独立权威。
- **本地控制须经同意：**CLI/MCP 控制默认关闭，采用逐客户端一次性配对与撤销，并服从用户优先接管；不提供任意宿主命令。TaoVM 不代填或保存用户的系统密码。
- **下载与秘密：**下载仅允许 HTTPS。不要提交凭据、私钥、含敏感信息的日志、镜像、磁盘、运行时包、固件或个人绝对路径。秘密应留在操作系统安全存储或用户数据目录，而不是仓库中。
- **高风险动作：**永久删除、磁盘覆盖、破坏性恢复和新增宿主共享必须经用户明确确认，并重新核对权威记录。失败或结果不确定时必须如实保留该状态，不能包装成成功。
- **发布包完整性：**当前 Windows 包未签名。必须同时校验 `SHA256SUMS.txt` 与 `.zip.sha256` 旁挂摘要，并显式接受 `-AllowUnsigned` / `--allow-unsigned`；校验和不能证明发布者身份。详见 [SECURITY.md](SECURITY.md)。

## 文档索引

各阶段详细文档保留各自的验证范围；以上矩阵是 v0.1.0 的发布摘要。

- **产品与设计：** [DESIGN.md](DESIGN.md)、[领域模型与持久化](.updeng/docs/business/领域模型与持久化.md)、[原生工作台说明](.updeng/docs/business/原生工作台.md)、[快照与停机一致性](.updeng/docs/business/快照与停机一致性.md)。
- **控制与来宾接入：** [本地 CLI 与 MCP 控制接口](.updeng/docs/integrations/本地%20CLI%20与%20MCP%20控制接口.md)、[本地控制与配对](.updeng/docs/business/本地控制与配对.md)、[macOS Tools 介质](.updeng/docs/integrations/macos-tools-media.md)、[Linux Tools 只读介质](.updeng/docs/integrations/Linux%20Tools只读介质接入.md)、[Ubuntu 安装](.updeng/docs/business/Ubuntu安装与试用.md)。
- **打包：** [Windows 宿主包](packaging/windows/README.md)、[Windows 来宾 Tools](packaging/windows-tools/README.md)、[Linux Tools 介质](packaging/linux/README.md)、[macOS Tools 包](packaging/macos/README.md)、[Windows 离线分发说明](.updeng/docs/integrations/Windows离线分发包.md)。
- **社区：** [简体中文 README](README.zh-CN.md)、[CHANGELOG.md](CHANGELOG.md)、[SECURITY.md](SECURITY.md)、[CONTRIBUTING.md](CONTRIBUTING.md)。
- **许可：** [LICENSE](LICENSE)、[NOTICE](NOTICE)、[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。

## 许可

TaoVM 使用 **Apache-2.0** 许可。许可、署名和第三方声明分别见 [LICENSE](LICENSE)、[NOTICE](NOTICE) 与 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。
