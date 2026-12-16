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
    /// These commands are accepted only by the manager's local user channel;
    /// no pairing code or host file path is exposed through the client protocol.
    MacosToolsPrepare(String),
    MacosToolsRelease(String),
    MacosToolsPair(String),
    MacosToolsStart {
        machine: String,
        archive_sha256: String,
        installer_sha256: String,
        directory: String,
    },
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
        "mac-tools" => parse_macos_tools(&trimmed[head.len()..])?,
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

/// 只解析固定的前置字段；目录作为余下的原始文本保留，避免合并路径中的空格。
fn parse_macos_tools(input: &str) -> Result<ConsoleCommand, String> {
    let usage = || {
        "用法：mac-tools prepare|release|pair <机器UUID>；或 mac-tools start <机器UUID> <归档SHA256> <脚本SHA256> <包目录>".to_owned()
    };
    let take = |text: &str| -> Option<(String, String)> {
        let text = text.trim_start();
        if text.is_empty() {
            return None;
        }
        let end = text.find(char::is_whitespace).unwrap_or(text.len());
        Some((text[..end].to_owned(), text[end..].trim_start().to_owned()))
    };
    let (action, rest) = take(input).ok_or_else(usage)?;
    let (machine, rest) = take(&rest).ok_or_else(usage)?;
    match action.as_str() {
        "prepare" if rest.is_empty() => Ok(ConsoleCommand::MacosToolsPrepare(machine)),
        "release" if rest.is_empty() => Ok(ConsoleCommand::MacosToolsRelease(machine)),
        "pair" if rest.is_empty() => Ok(ConsoleCommand::MacosToolsPair(machine)),
        "start" => {
            let (archive_sha256, rest) = take(&rest).ok_or_else(usage)?;
            let (installer_sha256, rest) = take(&rest).ok_or_else(usage)?;
            let path = rest.trim();
            if path.is_empty() {
                return Err(usage());
            }
            let path = if path.starts_with('"') {
                path.strip_prefix('"')
                    .and_then(|value| value.strip_suffix('"'))
                    .ok_or_else(usage)?
            } else {
                path
            };
            if path.is_empty() || path.contains('"') {
                return Err(usage());
            }
            Ok(ConsoleCommand::MacosToolsStart {
                machine,
                archive_sha256,
                installer_sha256,
                directory: path.to_owned(),
            })
        }
        _ => Err(usage()),
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    /// The package directory is the final argument so ordinary Windows paths
    /// with repeated spaces stay intact; malformed quoting fails before any action.
    #[test]
    fn mac_tools_commands_are_explicit_and_keep_paths_with_spaces() {
        assert_eq!(
            parse("mac-tools prepare abc").unwrap(),
            Some(ConsoleCommand::MacosToolsPrepare("abc".to_owned()))
        );
        assert!(parse("mac-tools start abc a b").is_err());
        assert!(parse("mac-tools start abc a b \"C:\\unclosed").is_err());
        let command = parse("mac-tools start abc a b \"C:\\trusted  packages\\tools\"")
            .unwrap()
            .unwrap();
        match command {
            ConsoleCommand::MacosToolsStart { directory, .. } => {
                assert_eq!(directory, "C:\\trusted  packages\\tools")
            }
            _ => panic!("wrong command"),
        }
    }
}
