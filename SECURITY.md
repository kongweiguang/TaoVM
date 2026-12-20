<!-- @author kongweiguang -->

# Security Policy

TaoVM is a local-first virtual-machine workbench. This policy describes the security boundaries of the **v0.1.0 (2026-12-20)** Windows x64 release and the limits of its current verification evidence.

> **Unsigned package:** the current Windows release is **unsigned** (`unsigned`). SHA-256 checks provide integrity evidence only; they do not authenticate the publisher. Do not describe the package as signed or publisher-verified.

## Security boundaries

- **Local control is opt-in.** `taovm-cli` and `taovm-mcp --stdio` use a restricted local channel to the same manager backend as the desktop. AI control is disabled by default on every launch; enabling the channel does not pair a client by itself.
- **One-time pairing and independent revocation.** A local user approves a short-lived, one-time pairing code for each client. Clients can be revoked individually without revoking other clients. Pairing codes and identity secrets must not be posted in issues, chat, or logs.
- **The user takes priority.** User-priority takeover pauses controlled writes and cancels or blocks affected in-flight operations according to the control policy. Read-only status remains available where the interface permits it. The channel is intended for trusted local clients, not as a sandbox against malware already running as the same operating-system user.
- **No arbitrary host execution.** The control surface does not provide arbitrary host commands, arbitrary host file paths, or a way to bypass application use cases. Guest command and file operations are limited to their explicitly authorized guest roots and negotiated capabilities.
- **No system-password collection.** TaoVM does not auto-fill or save the user's system password. Credentials and pairing secrets belong in the operating-system secure store or the user data directory, never in source control or ordinary configuration files.
- **HTTPS-only downloads.** Download paths accept HTTPS only and reject credential-bearing or unsafe redirect targets. A successful download does not replace package checksum and signature-policy checks.
- **One authoritative state store.** `<data-root>\state.db` is the unique authoritative state database. `machine.json`, UI state, locks, and other files are projections or operational data, not independent authorities. High-risk actions re-check the authoritative record before acting.
- **Explicit confirmation for high-risk actions.** Permanent deletion, disk overwrite, destructive restore, and adding host shares require separate user confirmation. Failed, cancelled, or uncertain outcomes must remain distinguishable from success.

## Release-package integrity verification

The v0.1.0 Windows x64 release assets are:

- `TaoVM-0.1.0-windows-x64.zip`
- `TaoVM-0.1.0-windows-x64.zip.sha256`
- `SHA256SUMS.txt`

Download them from the [GitHub release](https://github.com/kongweiguang/TaoVM/releases/latest), then run the following from the directory containing all three files. This checks the ZIP against both the sidecar and the release checksum list **before extraction**:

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
    throw 'SHA-256 mismatch; do not extract or install this package.'
}
```

Continue in the same PowerShell session after the checksum block. The following extracts into `.\package`, then runs the package's own verifier (manifest, required file set, payload hashes, and archive sidecar) and the user-level installer. Because the package is unsigned, both commands explicitly acknowledge that policy choice:

```powershell
$packageDir = Join-Path (Get-Location).Path 'package'
Expand-Archive -Path $zipFull -DestinationPath $packageDir -Force
Push-Location $packageDir
powershell -NoProfile -ExecutionPolicy Bypass -File .\tools\verify-package.ps1 -Package $zipFull -AllowUnsigned
powershell -NoProfile -ExecutionPolicy Bypass -File .\tools\install-user.ps1 -AllowUnsigned
Pop-Location
```

Run rollback later from the release directory, only when a previous installed build exists:

```powershell
Push-Location '.\package'
powershell -NoProfile -ExecutionPolicy Bypass -File .\tools\rollback-user.ps1 -AllowUnsigned
Pop-Location
```

From a source checkout, the equivalent xtask verification uses `--allow-unsigned`:

```powershell
cargo xtask windows-package verify .\TaoVM-0.1.0-windows-x64.zip --allow-unsigned
```

`-AllowUnsigned` and `--allow-unsigned` are explicit acknowledgements, not security upgrades. A person who can replace both the package and its expected checksums can defeat checksum-only verification; only an appropriately trusted signature can provide publisher authentication. The uninstall command, `uninstall-user.ps1`, removes program files while preserving the user data root.

See the [Windows packaging guide](packaging/windows/README.md) and the [README download procedure](README.md#download) for the complete extraction and installation sequence.

## Data and repository hygiene

- Do not commit OS images (IPSW/ISO), virtual disks, firmware, QEMU/Stambha runtime packages, user state, logs, credentials, private keys, or machine-specific absolute paths.
- Keep `Cargo.lock`, source, documentation, and non-secret brand assets in the repository. Keep virtual machines and runtime data in the user data directory.
- Redact paths, account names, pairing codes, tokens, screenshots containing sensitive content, and raw logs before sharing diagnostic information.
- TaoVM does not distribute operating-system images, runtime packages, or firmware; users are responsible for appropriately licensed images and trusted runtime components. No TaoVM account or cloud control service is required.

## Current verification limits

The following are **not yet verified on real hardware** and must not be represented as available capabilities:

- Native macOS and Linux host GUIs.
- Apple Silicon hosts. The verified macOS 27.2.1 (26B131) ARM64 guest flow ran on a Windows 11 x64 host, not on an Apple Silicon host.
- Real Windows 11 ISO installation.
- The Swift `ScreenCaptureKit` single-application assistant and real TCC authorization.

The Windows release package also remains unsigned as described above. These limits apply even though the Windows x64 workbench, the specified macOS ARM64 and Ubuntu guest flows, shutdown-consistency data operations, and the Windows user-level offline lifecycle have acceptance evidence.

## Reporting a vulnerability

Please report suspected vulnerabilities privately through [GitHub Security Advisories](https://github.com/kongweiguang/TaoVM/security/advisories/new). Include the TaoVM version, host and guest platforms, reproduction steps, expected versus actual behavior, and potential impact. Attach only redacted diagnostic information.

**Do not open a public issue containing credentials, pairing codes, private keys, access tokens, personal absolute paths, or sensitive logs.** If a report requires such material, wait for a maintainer to provide a private handling channel and share only the minimum necessary information. Public issues are appropriate for non-sensitive bug reports and documentation corrections.

## License

TaoVM is licensed under **Apache-2.0**. See [LICENSE](LICENSE), [NOTICE](NOTICE), and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
