<!-- @author kongweiguang -->

# Changelog

All notable changes to TaoVM are documented in this file. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project follows semantic versioning.

## [Unreleased]

### Added

- Added English and Simplified Chinese project homepages and community security/contribution guides.

### Changed

- Clarified verification boundaries and polished the bilingual README presentation.

## [0.1.0] - 2026-12-20

### Added

- Added the native Rust + GPUI workbench at acceptance baseline `9f1bd91`: Apple HIG-inspired neutral gray with cobalt-blue light/dark themes, a Windows secure title bar, four tabs (`Overview / Config / Interop / Snapshots`), four configuration groups, six settings categories, a creation wizard, and console/proxy windows. The Windows 11 x64 acceptance run passed **3,404 automated tests** on Ryzen 9 7950X / RTX 5080 / WHPX.
- Verified a real macOS **27.2.1 (26B131) ARM64** guest on the Windows x64 host: IPSW development restore installation reached the desktop and converged to `Ready`, long-running memory remained stable, NAT loopback bootstrapped macOS ARM64 Tools without SSH, protocol 3.3 pairing succeeded, and real MCP `vm_*` / `screen_capture` / `input_*` / `guest_exec` / `file_*` control plus the on-demand SSH security boundary were exercised.
- Verified real Ubuntu **24.04.5 Server x64** offline installation without SSH and the Linux Tools read-only-media pairing/execution closed loop.
- Added verified shutdown-consistency snapshots, clone, in-place restore, and portable export/import flows.
- Added the controlled local `taovm-cli` and `taovm-mcp --stdio` clients over the shared backend, with default-off AI control, one-time per-client pairing, per-client revocation, and user-priority takeover.
- Added deterministic Windows x64 offline host packaging and verified user-level side-by-side installation, rollback, and uninstall with user data preserved. Release assets are `TaoVM-0.1.0-windows-x64.zip`, `TaoVM-0.1.0-windows-x64.zip.sha256`, and `SHA256SUMS.txt`.

### Changed

- Unified desktop, CLI, and MCP operations through the same application use cases and local-first data layout; `state.db` remains the unique authoritative state database.
- Made download, packaging, and installation boundaries explicit: HTTPS-only downloads, no bundled OS images/runtimes/firmware, and no TaoVM account or cloud control service requirement.

### Fixed

- Made package verification fail closed on checksum, manifest, file-set, and sidecar mismatches; installation and rollback require explicit unsigned-package acceptance.
- Kept failed, cancelled, and uncertain operations distinguishable from successful completion, and preserved user data during uninstall and recovery paths.

### Security

- The v0.1.0 Windows release package is **unsigned** (`unsigned`). Verify `SHA256SUMS.txt` and `TaoVM-0.1.0-windows-x64.zip.sha256` before extraction, and explicitly pass `-AllowUnsigned` to PowerShell installation/rollback or `--allow-unsigned` to the xtask verifier. Checksums do not prove publisher identity.
- Local CLI/MCP control is disabled by default and requires user-approved, one-time pairing for each client. Clients can be revoked independently, user takeover takes priority, and arbitrary host commands are not exposed. TaoVM does not auto-fill or save the user's system password.
- Downloads are HTTPS-only. Credentials, private keys, sensitive logs, images, disks, runtime packages, firmware, and personal absolute paths must not be committed. Permanent deletion, disk overwrite, destructive restore, and new host shares require explicit confirmation.

### Known Limitations

- The Windows release package is currently **unsigned**; integrity verification is not publisher authentication. See [SECURITY.md](SECURITY.md) and the [download instructions](README.md#download).
- **Non-Windows host GUIs** (native **macOS and Linux host GUIs**), **Apple Silicon hosts**, real **Windows 11 ISO installation**, and the Swift **`ScreenCaptureKit` single-app assistant with real TCC authorization** have not been verified on real hardware. The verified macOS ARM64 guest result was obtained on a Windows x64 host and must not be read as Apple Silicon host support.
- TaoVM does **not distribute** operating-system images (IPSW/ISO), runtime packages (QEMU/Stambha), or firmware. It requires no TaoVM account and does not depend on a cloud control service.

## License

TaoVM is licensed under **Apache-2.0**. See [LICENSE](LICENSE), [NOTICE](NOTICE), and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

[Unreleased]: https://github.com/kongweiguang/TaoVM/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/kongweiguang/TaoVM/releases/tag/v0.1.0
