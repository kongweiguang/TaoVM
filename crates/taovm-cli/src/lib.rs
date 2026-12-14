// @author kongweiguang

//! TaoVM local CLI.
//!
//! The crate is an adapter: it parses arguments, formats results and talks to the
//! manager over the local control plane in `taovm_control`. It never opens the
//! state database, never starts a second manager and never writes machine files
//! itself, so CLI/desktop/MCP behaviour cannot drift apart. The binary target and
//! the test-only example both call `main_entry`, so there is one CLI implementation.

#![forbid(unsafe_code)]

// The command-line entry is compiled from `main.rs` for both the product binary
// and the test-only example in `taovm-mcp`. `cargo test` builds examples of the
// package under test, so the external control test gets a fresh CLI built from
// these exact sources instead of a stale `target/debug/taovm-cli.exe` left by an
// earlier `cargo build`. The alias lets the module keep its `taovm_cli::output`
// path when it is compiled inside this library.
extern crate self as taovm_cli;

pub mod output;

#[path = "main.rs"]
mod cli_main;

/// Process entry point shared by the product binary and the test-only example.
pub use cli_main::main_entry;
