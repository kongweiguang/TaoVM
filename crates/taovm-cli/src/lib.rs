// @author kongweiguang

//! TaoVM local CLI.
//!
//! The binary is a thin adapter: it parses arguments, formats results and talks
//! to the manager over the local control plane in `taovm_control`. It never opens
//! the state database, never starts a second manager and never writes machine
//! files itself, so CLI/desktop/MCP behaviour cannot drift apart.

#![forbid(unsafe_code)]

pub mod output;
