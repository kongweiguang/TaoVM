<!-- @author kongweiguang -->

# Contributing to TaoVM

Thank you for helping improve TaoVM. This repository contains the product code, resources, and documentation for a local-first native VM workbench built with Rust and GPUI. Please keep changes focused, preserve existing user data and safety boundaries, and describe only capabilities that have actually been verified.

## Development environment

The current development and acceptance baseline is:

- **Windows 11 x64** with PowerShell 7 (`pwsh`) preferred.
- **Rust 1.95.0** (the workspace declares `rust-version = "1.95"`) and Rust edition 2024.
- The `rustfmt` and `clippy` components.
- A checked-out workspace with its committed `Cargo.lock`; use `--locked` for reproducible checks and `--offline` when dependencies are already cached.

Install the standard components and build the three host entry points from the repository root:

```powershell
rustup component add rustfmt clippy
cargo build -p taovm-desktop -p taovm-cli -p taovm-mcp
```

The Windows package build has additional host and cached-dependency requirements. It does not bundle an OS image, QEMU/Stambha runtime, or firmware.

## Architecture constraints

Treat the architecture gate as a design constraint, not a post-build formality:

- UI code must not directly depend on file I/O, process execution, networking, SQLite, or host/guest adapter crates. Route behavior through the application ports and the manager's unified backend.
- Keep GPUI usage and dependencies limited to the designated UI crates; no other crate may add a GPUI dependency. Do not introduce a second business path in a view, CLI command, or MCP adapter.
- `taovm-manager` is the composition root; application use cases and domain rules remain below the UI and are shared by desktop, CLI, and MCP clients.
- `unsafe` is allowed only in the existing architecture-whitelisted single files: `crates/taovm-install/src/listener_windows.rs`, `crates/taovm-desktop/src/shell_link.rs`, and `crates/taovm-platform-clipboard/src/session.rs`. Do not add another exception without an explicit architecture review and a corresponding gate update.
- Preserve the authoritative role of `<data-root>\state.db`. Projections and UI state must not become a second source of truth.

New or modified functions should include a function-level comment explaining the design reason, constraints, and trade-offs where the surrounding project conventions call for one. Retain the repository's `@author kongweiguang` markers in manually maintained files.

## Required quality gates

Run all of the following from the repository root before submitting a change. Do not weaken tests, remove assertions, or change expected results to hide a defect.

```powershell
cargo xtask ci
cargo xtask architecture
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
```

For a user-visible change, also exercise the real entry point affected by the change. Unit tests and synthetic adapters do not replace real GUI, guest, packaging, or hardware acceptance. If a real environment is unavailable, state that limitation explicitly rather than marking the capability as verified.

## Honesty and data hygiene

- Do not write an unverified capability as “available,” “supported,” or “tested on real hardware.” Distinguish implementation, automated testing, and real-hardware acceptance.
- Do not commit OS images (IPSW/ISO), virtual disks, firmware, runtime packages, user state, logs, credentials, private keys, or personal absolute paths. Use isolated temporary data roots for tests and never touch a real user's virtual machines.
- Use repository-relative documentation links and verify them after renaming files. Do not add links to a local outer workspace or machine-specific locations.
- Keep secrets out of commands, screenshots, test fixtures, issue reports, and commit messages. Redact diagnostic output before sharing it.
- Keep commit messages clear and scoped, for example `fix(control): revoke pairing before dispatch` or `docs: clarify unsigned Windows package`.

## Pull request process

1. Discuss substantial behavior or architecture changes before implementation. Small documentation and defect fixes can start with a focused change.
2. Create a focused branch and keep each pull request limited to one logical change. Do not include unrelated generated files or reforms.
3. Run the required gates and the relevant real-world path where available. In the pull request, list the commands actually run, their results, and any unverified platforms or scenarios.
4. Update affected documentation in the same change. Keep the English and Simplified Chinese README files consistent, and add a Keep a Changelog entry for user-visible changes.
5. Request maintainer review. Maintainers may request regression tests, architecture changes, or additional real-hardware evidence before merge.

## License

TaoVM is licensed under **Apache-2.0**. By contributing, you agree that your contribution is provided under the same license. See [LICENSE](LICENSE), [NOTICE](NOTICE), and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for the license and attribution requirements.
