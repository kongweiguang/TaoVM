// @author kongweiguang

//! Second-launch hand-off of a host shortcut to the running workbench.
//!
//! Why this module exists: a user double-clicks a `.lnk` a second time while the
//! workbench is already open for the same data root. Two things must not happen —
//! a second manager (it would interleave use cases and own a competing SQLite
//! connection) and an automatic app launch (the shortcut is a request, not a
//! confirmation). The only allowed outcome is: the already-running workbench shows
//! the request and waits for the user.
//!
//! The transport is the *existing* local control channel, deliberately without a
//! new pipe, new DACL, new token or new client identity:
//!
//! * the pipe name is derived from the canonical data root plus the per-user
//!   DPAPI channel token, so another Windows account cannot even derive the name;
//! * the frame is [`ClientFrame::Handoff`], which is not part of
//!   [`crate::ControlOp::ALL`], carries no client id, is never paired and can only
//!   enqueue a request that the UI must confirm;
//! * the descriptor path is the only payload, and the manager re-validates the
//!   document with the same strict parser a cold start uses.
//!
//! Synchronous on purpose: the desktop entry has no Tokio reactor on its main
//! thread, and asking the view to carry an async channel for a one-shot startup
//! message would add a second way to reach the manager. The function builds a
//! short-lived current-thread runtime, sends one bounded frame and drops it.

use crate::{
    codes,
    pipe::{self, HANDOFF_PROOF_ID},
    wire::{
        ClientFrame, ControlError, HANDSHAKE_TIMEOUT, MAX_HANDOFF_PATH_CHARS, PROTOCOL_VERSION,
        ServerFrame, fresh_nonce, is_nonce, read_frame, write_frame,
    },
};
use std::path::Path;

/// What the running workbench did with the request.
///
/// `queued` only means "the request is now waiting for the user's confirmation".
/// It never means an application was opened: activation happens later, from the
/// workbench, with [`taovm_application::ShortcutDispatch::Confirmed`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandoffOutcome {
    /// Whether the request was accepted into the pending queue.
    pub queued: bool,
    /// One line for the caller to print. Never contains the descriptor path.
    pub message: String,
}

/// Deliver one shortcut descriptor to the manager already serving `data_root`.
///
/// Fails instead of inventing a fallback: if no manager is listening (the user
/// closed the workbench between the two launches) the caller must start normally,
/// and if the descriptor is unusable the manager's own refusal is returned
/// unchanged so the second launch reports the same reason a cold start would.
pub fn deliver_shortcut_handoff(
    data_root: &Path,
    descriptor: &Path,
) -> Result<HandoffOutcome, ControlError> {
    // Shape checks belong on this side too: a relative path would be resolved
    // against the manager's working directory, which the user never chose.
    let path = descriptor.display().to_string();
    let valid = !path.is_empty()
        && path.chars().count() <= MAX_HANDOFF_PATH_CHARS
        && !path.chars().any(|character| character.is_control())
        && descriptor.is_absolute();
    if !valid {
        return Err(ControlError::new(
            codes::INVALID_REQUEST,
            "快捷方式请求只接受一个绝对文件路径",
        )
        .with_hint("重新从“管理应用”导出快捷方式后再试"));
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| {
            ControlError::new(
                codes::INTERNAL,
                format!("无法为快捷方式交接建立本地运行时：{error}"),
            )
        })?;
    runtime.block_on(deliver(runtime.handle(), data_root, path))
}

/// The async half: derive the channel name, prove the user, send one frame.
///
/// The channel token is read from the data root, so a second launch pointed at a
/// different root cannot reach this manager and a second Windows user gets the
/// token-decryption refusal instead of a lucky guess at the pipe name.
async fn deliver(
    handle: &tokio::runtime::Handle,
    data_root: &Path,
    path: String,
) -> Result<HandoffOutcome, ControlError> {
    let token = pipe::read_channel_token(&pipe::control_dir(&pipe::canonical_root(data_root)?))?;
    let name = pipe::pipe_name(data_root, &token)?;
    let nonce = fresh_nonce()?;
    if !is_nonce(&nonce) {
        return Err(ControlError::new(
            codes::INTERNAL,
            "无法生成交接请求的随机数",
        ));
    }
    let channel_proof = pipe::channel_proof(&token, HANDOFF_PROOF_ID, &nonce)?;

    // The connect call registers with the current runtime's reactor; the caller
    // owns that runtime and only hands the handle over for this await.
    let _guard = handle.enter();
    let stream = pipe::connect_client_pipe(&name).await?;
    let (read_half, mut write_half) = tokio::io::split(stream);
    let mut reader = tokio::io::BufReader::new(read_half);
    write_frame(
        &mut write_half,
        &ClientFrame::Handoff {
            v: PROTOCOL_VERSION,
            client_nonce: nonce,
            channel_proof,
            path,
        },
    )
    .await?;

    let answer = tokio::time::timeout(HANDSHAKE_TIMEOUT, read_frame::<ServerFrame, _>(&mut reader))
        .await
        .map_err(|_| {
            ControlError::new(codes::TIMEOUT, "交接请求在时限内没有收到工作台答复")
                .with_hint("确认工作台仍在运行；本次请求没有被排队")
        })??;
    match answer {
        Some(ServerFrame::HandoffAccepted { queued, message }) => {
            Ok(HandoffOutcome { queued, message })
        }
        Some(ServerFrame::Bye { error }) => Err(error),
        // Any other frame means the peer is not the reviewed build or a future
        // server answered out of order; report it instead of guessing "queued".
        Some(_) => Err(
            ControlError::new(codes::BAD_FRAME, "工作台对交接请求返回了意外消息")
                .with_hint("确认桌面程序与当前构建一致后重试"),
        ),
        None => Err(ControlError::new(
            codes::MANAGER_UNAVAILABLE,
            "工作台在答复交接请求前关闭了连接",
        )
        .with_hint("重新打开工作台后再次双击快捷方式；本次请求没有被排队")),
    }
}
