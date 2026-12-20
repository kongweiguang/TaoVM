<!-- @author kongweiguang -->

<div align="center">
<img src="assets/brand/taovm-icon-256.png" width="72" height="72" alt="TaoVM" />
<h1>TaoVM</h1>
<p><strong>Local-first native VM workbench · Rust + GPUI · unified backend with controlled local CLI / MCP</strong></p>
</div>

<p align="center">
  <a href="https://github.com/kongweiguang/TaoVM/releases/latest"><img src="https://img.shields.io/github/v/release/kongweiguang/TaoVM?label=Release" alt="Release" /></a>
  <a href="https://github.com/kongweiguang/TaoVM/actions"><img src="https://img.shields.io/github/actions/workflow/status/kongweiguang/TaoVM/ci.yml?label=CI" alt="CI" /></a>
  <a href="https://github.com/kongweiguang/TaoVM/blob/HEAD/LICENSE"><img src="https://img.shields.io/badge/License-Apache--2.0-blue.svg" alt="License (Apache-2.0)" /></a>
  <a href="https://github.com/kongweiguang/TaoVM"><img src="https://img.shields.io/badge/Platform-Windows%20x64-0078D4.svg" alt="Platform (Windows x64)" /></a>
  <a href="https://github.com/kongweiguang/TaoVM/blob/HEAD/Cargo.toml"><img src="https://img.shields.io/badge/Rust-1.95-orange.svg" alt="Rust (1.95)" /></a>
</p>

<p align="center">
  <a href="#download">Download</a> ·
  <a href="#quick-start">Quick Start</a> ·
  <a href="#capabilities">Capabilities</a> ·
  <a href="#cli-mcp">CLI & MCP</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="#build-test">Build & Test</a> ·
  <a href="README.zh-CN.md">简体中文</a>
</p>

TaoVM is a **local-first native virtual-machine workbench** built with Rust and GPUI. The desktop, CLI, and MCP adapter use the same application backend; virtual machines and user state remain on the local machine. The project does not require a TaoVM account and does not depend on a cloud control service.

- **Repository:** <https://github.com/kongweiguang/TaoVM>
- **Current release:** **v0.1.0** — 2026-12-20
- **Verified host baseline:** Windows 11 x64, Ryzen 9 7950X, RTX 5080, WHPX
- **Workbench acceptance baseline:** commit `9f1bd91`; **3,404 automated tests passed**

## Workbench screenshots

Light and dark themes of the native GPUI workbench on Windows 11 x64.

<table>
  <tr>
    <td align="center"><img src="assets/screenshots/workbench-light.png" alt="TaoVM workbench in light theme" /></td>
    <td align="center"><img src="assets/screenshots/workbench-dark.png" alt="TaoVM workbench in dark theme" /></td>
  </tr>
  <tr>
    <td align="center">Light theme</td>
    <td align="center">Dark theme</td>
  </tr>
</table>

<a id="download"></a>
## Download & Install

Download the Windows x64 offline package from the [latest GitHub release](https://github.com/kongweiguang/TaoVM/releases/latest). The **v0.1.0** release assets are:

- `TaoVM-0.1.0-windows-x64.zip` — host desktop, CLI, MCP binaries, and installation scripts.
- `TaoVM-0.1.0-windows-x64.zip.sha256` — SHA-256 sidecar for the ZIP archive.
- `SHA256SUMS.txt` — release-directory checksum list.

> **Unsigned release warning:** the current Windows package is **unsigned** (`unsigned`). SHA-256 verification detects accidental or malicious changes only when the expected checksum itself comes from a trusted source; it **does not verify publisher identity**. No Authenticode or publisher-authentication claim is made. PowerShell installation and rollback require explicit `-AllowUnsigned`; the xtask verifier uses `--allow-unsigned`.

Run the following in PowerShell from a directory containing the three downloaded assets. The commands compare both checksum sources before extraction, then run the package's own verifier and user-level installer. Use an empty working directory for extraction.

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

From a source checkout, with the downloaded ZIP in the current directory, the equivalent archive verifier is:

```powershell
cargo xtask windows-package verify .\TaoVM-0.1.0-windows-x64.zip --allow-unsigned
```

The installer defaults to `%LOCALAPPDATA%\Programs\TaoVM` and does not require administrator rights. It does not install an OS image, runtime, or firmware. After installation, the launchers are `TaoVM.cmd`, `TaoVM-cli.cmd`, and `TaoVM-mcp.cmd`.

Run only the operation you intend, from the directory containing the extracted `package` folder:

```powershell
# Roll back to the previous installed build, if one exists.
Push-Location '.\package'
powershell -NoProfile -ExecutionPolicy Bypass -File .\tools\rollback-user.ps1 -AllowUnsigned
Pop-Location
```

```powershell
# Remove program files while preserving the user data root.
Push-Location '.\package'
powershell -NoProfile -ExecutionPolicy Bypass -File .\tools\uninstall-user.ps1
Pop-Location
```

Uninstall preserves `%LOCALAPPDATA%\TaoVM`; it has no delete-user-data option. See the [Windows packaging guide](packaging/windows/README.md) for package layout, verification details, and recovery behavior.

<a id="quick-start"></a>
## Quick Start & Keyboard Shortcuts

Start the installed workbench with `TaoVM.cmd`, or start the binary named `taovm-desktop` from a build. The default data root is **`%LOCALAPPDATA%\TaoVM`**. Use an explicit isolated directory for experiments; `--check` and `--help` are headless and do not create the data directory.

```powershell
# Installed launcher (default installation root).
& "$env:LOCALAPPDATA\Programs\TaoVM\TaoVM.cmd"

# Source checkout.
cargo run -p taovm-desktop
cargo run -p taovm-desktop -- --data-dir <directory>
cargo run -p taovm-desktop -- --check
cargo run -p taovm-desktop -- --help

# The built binary provides the same headless checks from the repository root.
.\target\debug\taovm-desktop.exe --check
.\target\debug\taovm-desktop.exe --help
```

| Key | Action |
|---|---|
| `Ctrl+N` | Create a new virtual machine. |
| `F2` | Rename the selected virtual machine. |
| `Ctrl+B` | Collapse or expand the sidebar. |
| `Ctrl+F` | Focus virtual-machine search. |
| `Alt+↑` / `Alt+↓` | Move the selected list item up or down when the sidebar list has focus. |
| `Ctrl+Shift+L` | Cycle appearance: system → light → dark → system. |
| `F1` | Open About and the keyboard-shortcut reference. |
| `Esc` | Close the current overlay or clear search, according to context. |

<a id="capabilities"></a>
## Capabilities & Platform Matrix

The status labels are deliberate. **Verified on Windows 11 x64** describes the real-hardware acceptance baseline above; it does not imply that every host/guest combination is verified. **Planned / Not Yet Verified** is not an availability claim.

| Capability | Status | Evidence and boundary |
|---|---|---|
| Native Rust + GPUI workbench | **Verified on Windows 11 x64** | Commit `9f1bd91`: Apple HIG-inspired neutral gray with cobalt-blue light/dark themes, Windows secure title bar, four tabs (`Overview / Config / Interop / Snapshots`), four configuration groups, six settings categories, creation wizard, console and proxy windows. The acceptance run passed 3,404 automated tests. |
| macOS ARM64 guest end-to-end flow | **Verified on Windows 11 x64** | Real macOS **27.2.1 (26B131)** ARM64 guest: IPSW development restore installation reached the desktop and converged to `Ready`; long-running memory remained stable. NAT loopback bootstrapped macOS ARM64 Tools without SSH, protocol 3.3 pairing succeeded, and real MCP `vm_*` / `screen_capture` / `input_*` / `guest_exec` / `file_*` control plus the on-demand SSH security boundary were exercised. This is a Windows-host result, not an Apple Silicon host result. |
| Ubuntu 24.04.5 Server x64 | **Verified on Windows 11 x64** | Real offline installation without SSH, followed by Linux Tools read-only-media pairing and execution closed loop. |
| Shutdown-consistency data operations | **Verified on Windows 11 x64** | Shutdown-consistency snapshots, clone, in-place restore, and portable export/import were exercised in the verified flows. |
| Windows user-level offline lifecycle | **Verified on Windows 11 x64** | Offline side-by-side installation, rollback, and uninstall with user data preserved. The package remains unsigned as described above. |
| Native macOS host GUI | **Planned / Not Yet Verified** | No real-hardware acceptance claim. |
| Native Linux host GUI | **Planned / Not Yet Verified** | No real-hardware acceptance claim. |
| Apple Silicon host | **Planned / Not Yet Verified** | The verified macOS ARM64 guest ran on the Windows x64 host; this does not verify an Apple Silicon host. |
| Real Windows 11 ISO installation | **Planned / Not Yet Verified** | Do not treat configuration or preflight support as a completed installation. |
| Swift `ScreenCaptureKit` single-app assistant and real TCC authorization | **Planned / Not Yet Verified** | No real-hardware capture or TCC authorization claim. |

TaoVM **does not distribute** operating-system images (IPSW/ISO), runtime packages (QEMU/Stambha), or firmware. Users supply appropriately licensed images and trusted runtime components. No TaoVM account or cloud control service is required.

<a id="cli-mcp"></a>
## Local CLI & MCP Control

`taovm-cli` and `taovm-mcp --stdio` are clients of the same restricted local control channel and unified backend; they do not open a second database or bypass application use cases. **AI control is disabled by default on every launch.** Enable it in **Settings → AI & MCP** (or the `taovm-cli host` console), then approve a one-time pairing code for each client. Authorization can be revoked per client, and user-priority takeover pauses controlled writes. The channel does not provide arbitrary host commands or arbitrary host file access.

The following minimal example uses a source build. The desktop and CLI/MCP must use the same data root; the desktop flag is `--data-dir`, while CLI/MCP use `--data-root` (the default is `%LOCALAPPDATA%\TaoVM`). Only one manager may own a data root at a time.

```powershell
# Terminal A: open the workbench, then enable AI Control in Settings → AI & MCP.
cargo run -p taovm-desktop

# Terminal B: pair this CLI identity and approve its one-time code in Terminal A.
cargo run -p taovm-cli -- pair
cargo run -p taovm-cli -- status
cargo run -p taovm-cli -- vm list

# Terminal C: run an MCP stdio server with a distinct client label.
cargo run -p taovm-mcp -- --stdio --client-label my-client

# Terminal B: pair that MCP identity, then approve it in the workbench.
cargo run -p taovm-cli -- pair --kind mcp --client-label my-client
```

When `taovm-mcp` is on `PATH`, the equivalent minimal client configuration is:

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

Use a different `--client-label` for each MCP client so pairing and revocation remain independent. High-risk operations that require separate user confirmation are not exposed as a way to bypass the workbench. See the [local CLI and MCP interface](.updeng/docs/integrations/本地%20CLI%20与%20MCP%20控制接口.md) for the operation catalog, pairing flow, redaction rules, and error semantics.

<a id="architecture"></a>
## Architecture & Build

```text
GPUI desktop / UI crates
          │
          ▼
taovm-manager ──► taovm-application ──► taovm-domain
          │                 │
          │                 └──► infrastructure and host/guest adapters
          ▼
restricted local control channel ◄── taovm-cli / taovm-mcp
```

- The manager is the composition root and owns the single manager instance for a data root.
- Application use cases and domain rules are shared by the desktop, CLI, and MCP paths.
- UI code does not directly perform file, process, network, database, or adapter I/O. GPUI usage and dependencies stay within the designated UI crates, and the architecture gate checks dependency direction.
- Infrastructure adapters own SQLite, files, processes, networking, runtimes, and guest channels. The authoritative state is the local `state.db`; other files are projections or operational data, not a second authority.

Build the three host entry points and run the quality gates from the repository root:

<a id="build-test"></a>
### Quality Gates

```powershell
cargo build -p taovm-desktop -p taovm-cli -p taovm-mcp
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo xtask architecture
cargo xtask ci
cargo xtask windows-package build
```

`cargo xtask windows-package build` creates the Windows x64 offline host package from cached dependencies; it does not bundle an OS image, QEMU/Stambha runtime, or firmware. `Cargo.lock` is part of the repository. Contributors must also follow the [architecture and review rules](CONTRIBUTING.md).

<a id="security"></a>
## Security & Data Boundaries

- **One authority:** `<data-root>\state.db` is the unique authoritative state database. `machine.json`, UI state, locks, and other projections must not be treated as independent authorities.
- **Local control by consent:** CLI/MCP control is off by default, uses one-time per-client pairing and revocation, and yields to user-priority takeover. It does not expose arbitrary host commands. TaoVM does not auto-fill or save the user's system password.
- **Downloads and secrets:** downloads are HTTPS-only. Do not commit credentials, private keys, logs containing sensitive data, images, disks, runtime packages, firmware, or personal absolute paths. Secrets belong in the operating-system secure store or the user data directory, not in the repository.
- **High-risk actions:** permanent deletion, disk overwrite, destructive restore, and adding host shares require explicit user confirmation and fresh authority checks. Failed or uncertain operations must remain visible as failed or uncertain, not be reported as success.
- **Release integrity:** the current Windows package is unsigned. Verify both `SHA256SUMS.txt` and the `.zip.sha256` sidecar, and explicitly accept `-AllowUnsigned` / `--allow-unsigned`; checksums do not prove publisher identity. See [SECURITY.md](SECURITY.md).

## Documentation Index

Detailed stage documents retain their own verification scope; the matrix above is the v0.1.0 release summary.

- **Product and design:** [DESIGN.md](DESIGN.md), [domain model and persistence](.updeng/docs/business/领域模型与持久化.md), [native workbench notes](.updeng/docs/business/原生工作台.md), [shutdown-consistency snapshots](.updeng/docs/business/快照与停机一致性.md).
- **Control and guest integration:** [local CLI & MCP interface](.updeng/docs/integrations/本地%20CLI%20与%20MCP%20控制接口.md), [local control and pairing](.updeng/docs/business/本地控制与配对.md), [macOS Tools media](.updeng/docs/integrations/macos-tools-media.md), [Linux Tools read-only media](.updeng/docs/integrations/Linux%20Tools只读介质接入.md), [Ubuntu installation](.updeng/docs/business/Ubuntu安装与试用.md).
- **Packaging:** [Windows host package](packaging/windows/README.md), [Windows guest Tools](packaging/windows-tools/README.md), [Linux Tools media](packaging/linux/README.md), [macOS Tools package](packaging/macos/README.md), [Windows offline distribution notes](.updeng/docs/integrations/Windows离线分发包.md).
- **Community:** [Simplified Chinese README](README.zh-CN.md), [CHANGELOG.md](CHANGELOG.md), [SECURITY.md](SECURITY.md), [CONTRIBUTING.md](CONTRIBUTING.md).
- **Licensing:** [LICENSE](LICENSE), [NOTICE](NOTICE), [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

## License

TaoVM is licensed under **Apache-2.0**. See [LICENSE](LICENSE), [NOTICE](NOTICE), and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for the license, attribution, and third-party notices.
