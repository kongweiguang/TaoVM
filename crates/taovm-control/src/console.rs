// @author kongweiguang

//! The user channel of the manager host.
//!
//! Pairing, revocation and takeover are decided here, on the manager's own
//! console, and nowhere else. That is the whole reason a client cannot authorize
//! itself: it can display a code, but only the person looking at the manager
//! window can type it in.
//!
//! The parser is separate from the actions so the CLI input loop and automated
//! verification drive the same commands and assert on the same text.

use crate::{
    secret::normalize_code,
    server::{HostConsole, console_help},
};

/// A command the local user typed in the manager window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConsoleCommand {
    Enable,
    Disable,
    Status,
    Clients,
    Approve(String),
    Deny,
    Revoke(String),
    Takeover,
    Resume,
    Quit,
    Help,
}

/// Parse one console line.
///
/// A bare code (the value the client displays) is treated as an approval attempt
/// and nothing else: there is no command that accepts a code from a client other
/// than the pending pairing. Unknown words are rejected with usage instead of
/// being ignored, because a typo must not look like a completed action.
pub fn parse(line: &str) -> Result<Option<ConsoleCommand>, String> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let mut parts = trimmed.split_whitespace();
    let head = parts.next().unwrap_or_default();
    let rest: Vec<&str> = parts.collect();
    let command = match head.to_ascii_lowercase().as_str() {
        "enable" => ConsoleCommand::Enable,
        "disable" => ConsoleCommand::Disable,
        "status" => ConsoleCommand::Status,
        "clients" | "list" => ConsoleCommand::Clients,
        "deny" | "reject" => ConsoleCommand::Deny,
        "takeover" | "stop" => ConsoleCommand::Takeover,
        "resume" | "resume-control" => ConsoleCommand::Resume,
        "quit" | "exit" => ConsoleCommand::Quit,
        "help" | "?" => ConsoleCommand::Help,
        "revoke" => {
            let target = rest.join(" ");
            if target.is_empty() {
                return Err("用法：revoke <客户端标识|all>".to_owned());
            }
            ConsoleCommand::Revoke(target)
        }
        other => {
            let normalized = normalize_code(other);
            let looks_like_code = normalized.len() == 8
                && normalized.bytes().all(|byte| byte.is_ascii_alphanumeric());
            if looks_like_code && rest.is_empty() {
                ConsoleCommand::Approve(trimmed.to_owned())
            } else {
                return Err(format!(
                    "未知命令 `{other}`；输入 help 查看可用命令，或输入客户端显示的配对码"
                ));
            }
        }
    };
    Ok(Some(command))
}

/// Run one parsed command and return the text the user should see.
///
/// Kept free of async/IO so tests can drive approval, revocation and takeover
/// without a terminal while exercising the exact production code path.
pub fn execute(console: &HostConsole, command: ConsoleCommand) -> String {
    match command {
        ConsoleCommand::Help => console_help(),
        other => console.execute(other),
    }
}
