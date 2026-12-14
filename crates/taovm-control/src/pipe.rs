// @author kongweiguang

//! Naming and transport of the local control channel.
//!
//! The channel is a Windows named pipe whose name is derived from the data root
//! **and a DPAPI-protected per-user token**:
//!
//! * two data roots never share a channel, so an isolated verification root
//!   cannot reach the user's everyday manager (and vice versa);
//! * the token lives in `<data root>\control\channel.token` and is protected by
//!   DPAPI for the current Windows user. Another account cannot decrypt it, so it
//!   cannot derive the pipe name, and a client running under another account is
//!   refused before it can even try the default pipe;
//! * `\\.\pipe\…` is local-only — this process never opens a TCP listener, so no
//!   network client can reach the manager. Names outside this product's local
//!   namespace are refused explicitly.
//!
//! The server claims the name with `first_pipe_instance`, which makes the very
//! first instance exclusive: another program cannot pre-create the pipe and
//! impersonate the manager for that data root.
//!
//! # Access boundary (what is, and is not, proven here)
//!
//! * `PIPE_REJECT_REMOTE_CLIENTS` is requested explicitly on every instance, so a
//!   remote SMB client cannot attach even if the name were reachable over the
//!   network.
//! * The pipe name mixes a DPAPI user-scoped token, so another Windows account
//!   cannot derive it. The DACL remains the one Windows assigns to a pipe created
//!   by the current user (owner, `SYSTEM` and administrators): this module still
//!   does not build a custom security descriptor, because doing that needs unsafe
//!   Win32 ACL calls and this workspace forbids unsafe code. The token is the
//!   enforceable user-identity constraint; it is not a claim that a custom DACL
//!   was installed. A same-user process is inside the channel's trust domain — it
//!   still cannot act without a secret the user approved.
//! * Authorization is the real gate: every connection must prove possession of a
//!   paired secret, and DPAPI binds that secret to this Windows user on this
//!   machine. A self-reported label or kind grants nothing.
//!
//! A second-Windows-account negative test is not part of this stage's automated
//! verification (the harness runs under one account); the token's user binding is
//! tested through "wrong/foreign token is refused" instead, and the second-account
//! case stays listed as unverified in the integration document.

use crate::{codes, secret, wire::ControlError};
use std::path::{Path, PathBuf};
use taovm_manager::paths::default_data_root;
use zeroize::Zeroizing;

/// Subdirectory of the data root that holds authorization state.
pub const CONTROL_DIR: &str = "control";

/// Prefix of the pipe name. The hash suffix is what distinguishes data roots.
const PIPE_PREFIX: &str = r"\\.\pipe\taovm-control-";

/// File under `<data root>\control` that carries the user-scoped channel token.
///
/// The token is random 256-bit data protected by DPAPI for the current Windows
/// user. It has two uses: it is mixed into the pipe name so another account
/// cannot derive it, and the client proves possession of it in `hello` so reaching
/// the pipe is not enough. It is not a request credential (that is the paired
/// secret). Deleting it rotates the name and the proof; the manager creates a new
/// one on its next start.
pub const CHANNEL_TOKEN_FILE: &str = "channel.token";

/// Exact token length; anything else is refused instead of silently re-derived.
pub const CHANNEL_TOKEN_BYTES: usize = 32;

/// DPAPI entropy; a blob written for another purpose cannot be read as a token.
const CHANNEL_TOKEN_ENTROPY: &[u8] = b"taovm.control.channel.v1";

/// Path of the user-scoped channel token for one control directory.
pub fn channel_token_path(control_dir: &Path) -> PathBuf {
    control_dir.join(CHANNEL_TOKEN_FILE)
}

/// Canonicalize the data root once, so the token path and the pipe name cannot
/// be derived from two different spellings of the same directory.
pub fn canonical_root(data_root: &Path) -> Result<PathBuf, ControlError> {
    std::fs::canonicalize(data_root).map_err(|error| {
        ControlError::new(
            codes::MANAGER_UNAVAILABLE,
            format!("无法解析数据目录 `{}`：{error}", data_root.display()),
        )
        .with_hint(
            "先在该数据目录启动管理器（桌面工作台或 taovm-cli host），或检查 --data-root 是否正确",
        )
    })
}

/// Format a data root as one command-line argument for user-facing hints.
///
/// The string is display-only; nothing here parses or executes it. A path with
/// spaces or non-ASCII characters is wrapped in double quotes so it survives a
/// copy into cmd, PowerShell or a client configuration; a plain path stays
/// unquoted, which also avoids the Windows `"C:\"` trailing-backslash edge case.
/// Windows file names cannot contain `"`, but the quote is escaped defensively for
/// other hosts.
pub fn quoted_data_root(data_root: &Path) -> String {
    let text = data_root.display().to_string();
    let needs_quotes = text
        .chars()
        .any(|character| character.is_whitespace() || !character.is_ascii() || character == '"');
    if needs_quotes {
        format!("\"{}\"", text.replace('"', "\\\""))
    } else {
        text
    }
}

/// The `taovm-cli pair` invocation for one data root.
///
/// Pairing hints must name the manager's actual root: a client started elsewhere
/// or with a relative root would otherwise connect to the default pipe and report
/// `MANAGER_UNAVAILABLE` for a manager that is running.
pub fn cli_pair_hint(data_root: &Path) -> String {
    format!("taovm-cli pair --data-root {}", quoted_data_root(data_root))
}

/// Create the token on first use and return it; never silently rotate it.
///
/// The manager calls this while opening the pipe. A file written by another
/// Windows user cannot be decrypted here, which is the point: the host refuses to
/// start under a second account instead of claiming the same identity.
pub fn ensure_channel_token(control_dir: &Path) -> Result<Zeroizing<Vec<u8>>, ControlError> {
    secret::ensure_real_dir(control_dir)?;
    let path = channel_token_path(control_dir);
    match secret::read_protected(&path, CHANNEL_TOKEN_ENTROPY) {
        Ok(Some(token)) => {
            if token.len() != CHANNEL_TOKEN_BYTES {
                return Err(ControlError::new(
                    codes::INVALID_REQUEST,
                    "控制通道令牌长度不正确；拒绝启动，避免静默轮换通道名",
                )
                .with_hint(
                    "确认构建版本一致；需要重生成时删除 control/channel.token 后重启管理器",
                ));
            }
            Ok(token)
        }
        Ok(None) => {
            let token = secret::random_bytes::<CHANNEL_TOKEN_BYTES>()?;
            secret::write_protected(&path, &token, CHANNEL_TOKEN_ENTROPY)?;
            Ok(Zeroizing::new(token.to_vec()))
        }
        Err(error) => Err(ControlError::new(
            error.code(),
            format!("无法使用控制通道令牌：{}", error.message()),
        )
        .with_hint(
            "令牌由当前 Windows 用户的 DPAPI 保护；换用创建该数据根的账户，\
             或删除 control/channel.token 后由管理器重新生成（旧管道名立即失效）",
        )),
    }
}

/// Read the token as a client. Missing means "start the manager first"; a token
/// protected by another user is a refusal, not an empty default.
pub fn read_channel_token(control_dir: &Path) -> Result<Zeroizing<Vec<u8>>, ControlError> {
    let path = channel_token_path(control_dir);
    match secret::read_protected(&path, CHANNEL_TOKEN_ENTROPY).map_err(|error| {
        ControlError::new(
            error.code(),
            format!("控制通道令牌不可用：{}", error.message()),
        )
        .with_hint("该令牌由另一个 Windows 用户保护；其他账户不能连接这个数据根的控制通道")
    })? {
        Some(token) if token.len() == CHANNEL_TOKEN_BYTES => Ok(token),
        Some(_) => Err(ControlError::new(
            codes::INVALID_REQUEST,
            "控制通道令牌长度不正确；不能连接该管理器",
        )
        .with_hint("客户端与管理器需使用同一构建；由管理器重新生成通道令牌")),
        None => Err(ControlError::new(
            codes::MANAGER_UNAVAILABLE,
            "尚未找到该数据根的控制通道令牌",
        )
        .with_hint(
            "先启动管理器（桌面工作台或 taovm-cli host）；客户端与服务端必须使用同一数据根",
        )),
    }
}

/// Deterministic pipe name for one data root and one user-scoped token.
///
/// The path is canonicalized first: `TaoVM`, `taovm` and a short 8.3 spelling can
/// name the same directory, and a client must not fail to find the manager because
/// it was started with a different spelling. The token is mixed in so the name is
/// only derivable by a process that can decrypt the user's DPAPI blob. Only the
/// digest is exposed, so a pipe name does not reveal the user's directory layout
/// or the token.
pub fn pipe_name(data_root: &Path, token: &[u8]) -> Result<String, ControlError> {
    if token.len() != CHANNEL_TOKEN_BYTES {
        return Err(ControlError::new(
            codes::INVALID_REQUEST,
            "控制通道令牌长度不正确",
        ));
    }
    let canonical = canonical_root(data_root)?;
    let normalized = normalize_path(&canonical);
    let mut hasher = sha2::Sha256::new();
    use sha2::Digest as _;
    // v2 mixes in the per-user token; v1 names are not reused.
    hasher.update(b"taovm.control.pipe.v2\0");
    hasher.update(normalized.as_bytes());
    hasher.update(b"\0");
    hasher.update(token);
    let digest = crate::secret::to_hex(&hasher.finalize());
    Ok(format!("{PIPE_PREFIX}{}", &digest[..24]))
}

/// Domain separation for the user-channel proof. It is distinct from the pairing
/// auth proof so one cannot be replayed as the other.
const CHANNEL_PROOF_DOMAIN: &[u8] = b"taovm.control.channel.v1";

/// Pseudo client id used only by the second-launch hand-off proof.
///
/// A hand-off deliberately has no client identity: it is not a paired client, it
/// gets no registry record and it can never send a [`crate::ControlOp`]. The proof
/// is still computed through the same channel-token HMAC so the manager learns
/// exactly one fact — the caller can decrypt this Windows user's token for this
/// data root. The constant is not a UUID, so it can never collide with a real
/// client id (`canonical_client_id` would reject it).
pub const HANDOFF_PROOF_ID: &str = "taovm.launch.handoff";

/// Proof that the caller can decrypt this Windows user's channel token.
///
/// The token itself never crosses the pipe: both sides MAC the client id and the
/// client's fresh nonce with it. The manager checks the result before it sends a
/// challenge, so another Windows account (which cannot decrypt the DPAPI blob)
/// is refused even if it reaches the pipe or guesses the name. This is a user
/// identity gate, not request authorization — the paired secret remains the
/// permission gate.
pub fn channel_proof(
    token: &[u8],
    client_id: &str,
    client_nonce: &str,
) -> Result<String, ControlError> {
    use hmac::{Hmac, Mac};
    let mut mac = Hmac::<sha2::Sha256>::new_from_slice(token)
        .map_err(|_| ControlError::new(codes::INTERNAL, "无法初始化通道身份校验"))?;
    mac.update(CHANNEL_PROOF_DOMAIN);
    for part in [client_id, client_nonce] {
        mac.update(b"\0");
        mac.update(part.as_bytes());
    }
    Ok(crate::secret::to_hex(&mac.finalize().into_bytes()))
}

/// Refuse a name outside this product's local pipe namespace.
///
/// The token already keeps other accounts from deriving the name; this guard is
/// the explicit "local only" rule for a caller that supplies a name (tests, future
/// adapters) and cannot fall back to a remote `\\host\pipe\...` path.
fn require_local_channel(name: &str) -> Result<(), ControlError> {
    if name.starts_with(PIPE_PREFIX) {
        Ok(())
    } else {
        Err(ControlError::new(
            codes::INVALID_REQUEST,
            r"控制通道名称必须是本机 \\.\pipe\taovm-control- 名称",
        )
        .with_hint("拒绝远程管道或其他命名空间；控制通道只在本机提供"))
    }
}

/// Resolve the control directory for a data root. Never creates it; the manager
/// host does that only after the instance lock is held.
pub fn control_dir(data_root: &Path) -> PathBuf {
    data_root.join(CONTROL_DIR)
}

/// Case- and separator-insensitive form of an absolute Windows path, with the
/// extended-length prefix removed so both spellings hash identically.
fn normalize_path(path: &Path) -> String {
    let text = path.to_string_lossy().replace('/', "\\");
    let text = text.strip_prefix(r"\\?\").unwrap_or(&text).to_owned();
    text.to_lowercase()
}

/// Default data root, reported as an error instead of guessing the working
/// directory. Same rule as the desktop entry point.
pub fn default_root() -> Result<PathBuf, ControlError> {
    default_data_root().map_err(|message| {
        ControlError::new(codes::INVALID_REQUEST, message)
            .with_hint("用 --data-root 指定一个明确的数据目录")
    })
}

#[cfg(windows)]
pub use windows_channel::{
    PipeClient, PipeServer, bind_next_server_pipe, bind_server_pipe, connect_client_pipe,
};

#[cfg(windows)]
mod windows_channel {
    use super::*;
    use tokio::net::windows::named_pipe::{
        ClientOptions, NamedPipeClient, NamedPipeServer, ServerOptions,
    };

    pub type PipeServer = NamedPipeServer;
    pub type PipeClient = NamedPipeClient;

    /// Windows `ERROR_PIPE_BUSY`: every instance is connected and the next one is
    /// not created yet. Retrying a few times closes that hand-off window; a real
    /// "no manager" error is still reported immediately.
    const ERROR_PIPE_BUSY: i32 = 231;

    /// Create the first (exclusive) instance of the manager's pipe.
    ///
    /// **Runtime requirement**: Tokio named pipes register with the current
    /// runtime's reactor, so this must be called inside a Tokio context. The
    /// desktop's `ControlService` calls it on the host thread while that thread's
    /// runtime is entered; calling it on the GPUI main thread panicked with
    /// "there is no reactor running".
    ///
    /// Exclusivity is the point: without `first_pipe_instance` any process of the
    /// same user could create the pipe first and receive every CLI/MCP request.
    /// `reject_remote_clients` is requested explicitly instead of relying on the
    /// SDK default, so the remote-instance refusal is visible in this code.
    pub fn bind_server_pipe(name: &str) -> Result<NamedPipeServer, ControlError> {
        require_local_channel(name)?;
        ServerOptions::new()
            .first_pipe_instance(true)
            .reject_remote_clients(true)
            .create(name)
            .map_err(|error| {
                let mut failure = ControlError::new(
                    codes::MANAGER_UNAVAILABLE,
                    format!("无法创建本地控制通道：{error}"),
                );
                if error.kind() == std::io::ErrorKind::PermissionDenied {
                    failure =
                        failure.with_hint("该数据目录已有管理器在运行，或另一个程序占用了同名通道");
                }
                failure
            })
    }

    /// Create the next instance after a connection was accepted. Called in a loop
    /// so a new client never waits for a running request to finish. Every instance
    /// keeps the remote-client refusal; it is a per-instance pipe flag.
    pub fn bind_next_server_pipe(name: &str) -> Result<NamedPipeServer, ControlError> {
        require_local_channel(name)?;
        ServerOptions::new()
            .reject_remote_clients(true)
            .create(name)
            .map_err(|error| {
                ControlError::new(
                    codes::MANAGER_UNAVAILABLE,
                    format!("无法创建本地控制通道：{error}"),
                )
            })
    }

    /// Connect as a client, retrying only while the pipe is busy.
    pub async fn connect_client_pipe(name: &str) -> Result<NamedPipeClient, ControlError> {
        require_local_channel(name)?;
        let mut attempts = 0u32;
        loop {
            match ClientOptions::new().open(name) {
                Ok(client) => return Ok(client),
                Err(error) if error.raw_os_error() == Some(ERROR_PIPE_BUSY) && attempts < 20 => {
                    attempts += 1;
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                }
                Err(error) => {
                    return Err(ControlError::new(
                        codes::MANAGER_UNAVAILABLE,
                        format!("未找到该数据目录的 TaoVM 管理器：{error}"),
                    )
                    .with_hint("先运行 taovm-cli host --data-root <目录>；控制通道只在本机可用"));
                }
            }
        }
    }
}

#[cfg(not(windows))]
pub use other_channel::{bind_next_server_pipe, bind_server_pipe, connect_client_pipe};
#[cfg(not(windows))]
mod other_channel {
    use super::*;

    /// This stage implements the Windows named-pipe channel only. A Unix domain
    /// socket + Keychain implementation is a separate, reviewed change; falling
    /// back to a world-readable file would be worse than refusing.
    pub fn bind_server_pipe(_name: &str) -> Result<(), ControlError> {
        Err(unsupported())
    }

    /// See [`bind_server_pipe`].
    pub fn bind_next_server_pipe(_name: &str) -> Result<(), ControlError> {
        Err(unsupported())
    }

    /// See [`bind_server_pipe`].
    pub async fn connect_client_pipe(_name: &str) -> Result<(), ControlError> {
        Err(unsupported())
    }

    /// Error for platforms without the local channel. Refusing is safer than a
    /// weaker fallback that would expose the same secrets.
    fn unsupported() -> ControlError {
        ControlError::new(
            codes::MANAGER_UNAVAILABLE,
            "当前版本只在 Windows 上提供本地控制通道",
        )
        .with_hint("Unix 域套接字与 Keychain 属于后续跨平台阶段；不会退回无保护的本机文件")
    }
}
