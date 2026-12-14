// @author kongweiguang

//! Test-only CLI entry for the external control test.
//!
//! Why an example in this package: `cargo test` builds examples of the package
//! under test, so this binary is produced in the same invocation from the current
//! sources. The external test spawns it for `host`, `pair` and `vm` commands; it
//! calls the real `taovm_cli` entry point, so no CLI logic is duplicated and a
//! stale `target/debug/taovm-cli.exe` left by an earlier `cargo build` can never
//! be used. The example is not part of the shipped MCP or CLI product.

fn main() -> std::process::ExitCode {
    taovm_cli::main_entry()
}
