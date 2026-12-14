// @author kongweiguang

//! Client side of the local control channel.
//!
//! One connection per request keeps the model small and honest: the CLI and the
//! MCP server never hold a long-lived privileged handle, every call re-proves the
//! identity, and a revocation applies to the next call without any push channel.
//! The cost is one local handshake (a few pipe round trips) per operation.
//!
//! Cancellation is cooperative. A caller token or the request deadline sends a
//! `cancel` frame and then waits a short, bounded grace period for the manager's
//! answer, so the client reports what actually happened instead of guessing.

use crate::{
    codes,
    identity::{self, ClientIdentity},
    pipe,
    wire::{
        CANCEL_GRACE, ClientFrame, ControlError, ControlOp, DEFAULT_REQUEST_TIMEOUT,
        HANDSHAKE_TIMEOUT, MAX_REQUEST_TIMEOUT, PAIRING_POLL, PAIRING_TTL, PROTOCOL_VERSION,
        PairState, ServerFrame, auth_proof, fresh_nonce, write_frame,
    },
};
use serde_json::Value;
use std::{path::Path, time::Duration};
use taovm_application::CancelToken;
use tokio::{
    io::{AsyncBufRead, AsyncWrite, BufReader},
    time::{Instant, sleep, timeout},
};
use zeroize::Zeroizing;

/// What the initial exchange established.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HandshakeOutcome {
    /// The manager accepted the proof; requests may follow.
    Ready { client_id: String },
    /// The manager does not know this identity (or its grant was revoked).
    /// Pairing is the only next step and it needs the local user.
    Unpaired { server_nonce: String, revoked: bool },
}

/// Result of an explicit pairing attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairOutcome {
    /// The identity was already authorized; nothing changed.
    AlreadyPaired,
    /// The user approved this attempt; the grant is now stored.
    Paired,
}

/// A client bound to one data root and one identity.
pub struct ControlClient {
    pipe: String,
    /// Canonical absolute root this client targets. Used in user hints so a copied
    /// `--data-root` never depends on the caller's working directory.
    data_root: std::path::PathBuf,
    identity: ClientIdentity,
    /// DPAPI-protected per-user channel token. It never crosses the pipe; each
    /// connection proves possession so another Windows account cannot use the
    /// channel even if it guesses the name.
    channel_token: Zeroizing<Vec<u8>>,
    timeout: Duration,
}

impl ControlClient {
    /// Bind to a data root. The pipe name is derived from the canonical data root
    /// and the DPAPI-protected channel token, so a client can only find a manager
    /// whose token this Windows user can read. A missing token means "start the
    /// manager first"; a token protected by another account is refused instead of
    /// falling back to a default pipe name. Deadlines are clamped to the
    /// documented server maximum.
    pub fn new(
        data_root: &Path,
        identity: ClientIdentity,
        timeout: Duration,
    ) -> Result<Self, ControlError> {
        let timeout = if timeout.is_zero() {
            DEFAULT_REQUEST_TIMEOUT
        } else {
            timeout.min(MAX_REQUEST_TIMEOUT)
        };
        let canonical = pipe::canonical_root(data_root)?;
        let token = pipe::read_channel_token(&pipe::control_dir(&canonical))?;
        Ok(Self {
            pipe: pipe::pipe_name(&canonical, &token)?,
            data_root: canonical,
            identity,
            channel_token: token,
            timeout,
        })
    }

    /// Identity used for this client (label/kind are display values).
    pub fn identity(&self) -> &ClientIdentity {
        &self.identity
    }

    /// Canonical data root this client targets.
    pub fn data_root(&self) -> &std::path::Path {
        &self.data_root
    }

    /// `taovm-cli pair` hint for this client's identity.
    ///
    /// Why it names the identity: with one identity per client, a hint that only
    /// carried `--data-root` would pair whichever identity the CLI default points
    /// at, and the running client would stay unpaired. A derived identity is named
    /// by `--client-label`; an explicit directory is named by `--client-home`.
    pub fn pair_hint(&self) -> String {
        format!(
            "taovm-cli pair --kind {} {} --data-root {}",
            self.identity.kind(),
            self.identity_selector(),
            pipe::quoted_data_root(&self.data_root)
        )
    }

    /// `--client-label` or `--client-home` selecting exactly this identity.
    ///
    /// A label is used only when this home is the one the same label derives, so
    /// the pairing CLI resolves to the same directory instead of a sibling.
    fn identity_selector(&self) -> String {
        let derived = identity::default_client_home(self.identity.kind())
            .ok()
            .map(|base| identity::client_home_for_label(&base, self.identity.label()));
        if derived.as_deref() == Some(self.identity.home()) {
            format!("--client-label \"{}\"", self.identity.label())
        } else {
            format!("--client-home \"{}\"", self.identity.home().display())
        }
    }

    /// Effective per-request deadline after clamping.
    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    /// Add this client's canonical root to a "manager not reachable" error.
    ///
    /// `connect_client_pipe` is generic (it has no root); the client does. Rewriting
    /// only that category keeps other failures untouched while making a copied
    /// `host --data-root ...` command target the same manager.
    fn with_manager_hint(&self, error: ControlError) -> ControlError {
        if error.code() != codes::MANAGER_UNAVAILABLE {
            return error;
        }
        error.with_hint(format!(
            "先运行 taovm-cli host --data-root {}（或打开同一数据根的工作台）；控制通道只为本机同一数据目录服务",
            pipe::quoted_data_root(&self.data_root)
        ))
    }

    /// Send one operation and return its `data` payload.
    ///
    /// Errors are returned as data, never as silently retried calls: a mutating
    /// operation must not be repeated by transport code, because a replay could
    /// start two machines or create two records.
    pub async fn call(
        &self,
        op: ControlOp,
        args: Value,
        cancel: CancelToken,
    ) -> Result<Value, ControlError> {
        let stream = pipe::connect_client_pipe(&self.pipe)
            .await
            .map_err(|error| self.with_manager_hint(error))?;
        let (read_half, write_half) = tokio::io::split(stream);
        let mut reader = BufReader::new(read_half);
        let mut writer = write_half;

        match self.handshake(&mut reader, &mut writer).await? {
            HandshakeOutcome::Ready { .. } => {}
            HandshakeOutcome::Unpaired { revoked, .. } => {
                let error = if revoked {
                    ControlError::new(codes::AUTHORIZATION_REVOKED, "该客户端的授权已被用户撤销")
                        .with_hint(format!(
                            "需要用户重新批准：运行 {}，由用户在 TaoVM 设置 → AI 与 MCP（或 host 窗口）输入配对码",
                            self.pair_hint()
                        ))
                } else {
                    ControlError::new(codes::PAIRING_REQUIRED, "该客户端尚未与管理器配对")
                        .with_hint(format!(
                            "由用户确认一次：先运行 {}，再把客户端显示的配对码输入 TaoVM 设置 → AI 与 MCP（或 host 窗口）",
                            self.pair_hint()
                        ))
                };
                return Err(error);
            }
        }

        write_frame(
            &mut writer,
            &ClientFrame::Request {
                n: 1,
                op: op.wire().to_owned(),
                args,
            },
        )
        .await?;

        self.await_response(&mut reader, &mut writer, cancel).await
    }

    /// Request pairing and wait for the local user's decision.
    ///
    /// `on_code` receives the one-time code exactly once, after the manager
    /// accepted the request. The callback is how the CLI prints it; the MCP server
    /// never pairs on its own, so an AI client cannot approve itself.
    pub async fn pair(&self, mut on_code: impl FnMut(&str)) -> Result<PairOutcome, ControlError> {
        let stream = pipe::connect_client_pipe(&self.pipe)
            .await
            .map_err(|error| self.with_manager_hint(error))?;
        let (read_half, write_half) = tokio::io::split(stream);
        let mut reader = BufReader::new(read_half);
        let mut writer = write_half;

        let server_nonce = match self.handshake(&mut reader, &mut writer).await? {
            HandshakeOutcome::Ready { .. } => return Ok(PairOutcome::AlreadyPaired),
            HandshakeOutcome::Unpaired { server_nonce, .. } => server_nonce,
        };

        write_frame(
            &mut writer,
            &ClientFrame::Pair {
                server_nonce,
                client_id: self.identity.client_id().to_owned(),
                secret: self.identity.secret_hex().to_owned(),
                label: self.identity.label().to_owned(),
                kind: self.identity.kind().to_owned(),
            },
        )
        .await?;

        let frame = read_bounded(&mut reader, HANDSHAKE_TIMEOUT).await?;
        let Some(ServerFrame::PairPending { code, .. }) = frame else {
            return Err(match frame {
                Some(ServerFrame::Bye { error }) => error,
                Some(_) => protocol_error("管理器没有返回配对码"),
                None => unavailable("管理器在配对开始前关闭了连接", &self.data_root),
            });
        };
        on_code(&code);

        let deadline = Instant::now() + PAIRING_TTL + Duration::from_secs(30);
        loop {
            if Instant::now() >= deadline {
                return Err(
                    ControlError::new(codes::PAIRING_EXPIRED, "等待用户批准超时")
                        .with_hint(format!("重新运行 {}；配对窗口为两分钟", self.pair_hint())),
                );
            }
            write_frame(&mut writer, &ClientFrame::PairPoll).await?;
            match read_bounded(&mut reader, PAIRING_POLL * 4).await? {
                Some(ServerFrame::PairState {
                    state: PairState::Approved,
                }) => return Ok(PairOutcome::Paired),
                Some(ServerFrame::PairState {
                    state: PairState::Denied,
                }) => {
                    // The manager follows the verdict with a `bye` carrying the
                    // precise reason (declined vs. wrong code too many times).
                    // Reading it keeps the two cases distinguishable for the user.
                    return match read_bounded(&mut reader, HANDSHAKE_TIMEOUT).await? {
                        Some(ServerFrame::Bye { error }) => Err(error),
                        _ => Err(ControlError::new(
                            codes::PAIRING_DENIED,
                            "用户拒绝了配对请求",
                        )),
                    };
                }
                Some(ServerFrame::PairState {
                    state: PairState::Expired,
                }) => {
                    return Err(ControlError::new(codes::PAIRING_EXPIRED, "配对窗口已结束"));
                }
                Some(ServerFrame::PairState {
                    state: PairState::Pending,
                }) => {}
                Some(ServerFrame::Bye { error }) => return Err(error),
                Some(_) => return Err(protocol_error("配对期间收到意外消息")),
                None => return Err(unavailable("管理器在配对期间关闭了连接", &self.data_root)),
            }
            sleep(PAIRING_POLL).await;
        }
    }

    /// Perform hello → challenge → auth (or learn that pairing is required).
    async fn handshake<R, W>(
        &self,
        reader: &mut R,
        writer: &mut W,
    ) -> Result<HandshakeOutcome, ControlError>
    where
        R: AsyncBufRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        let client_nonce = fresh_nonce()?;
        let channel_proof = pipe::channel_proof(
            &self.channel_token,
            self.identity.client_id(),
            &client_nonce,
        )?;
        write_frame(
            writer,
            &ClientFrame::Hello {
                v: PROTOCOL_VERSION,
                client_id: self.identity.client_id().to_owned(),
                client_nonce: client_nonce.clone(),
                label: self.identity.label().to_owned(),
                kind: self.identity.kind().to_owned(),
                channel_proof,
            },
        )
        .await?;

        match read_bounded(reader, HANDSHAKE_TIMEOUT).await? {
            Some(ServerFrame::Challenge {
                server_nonce,
                protocol,
            }) => {
                if protocol != PROTOCOL_VERSION {
                    return Err(ControlError::new(
                        codes::PROTOCOL_MISMATCH,
                        format!("管理器协议版本 {protocol} 与客户端 {PROTOCOL_VERSION} 不一致"),
                    )
                    .with_hint("升级 CLI 与管理器到同一版本"));
                }
                let secret = self.identity.secret_bytes()?;
                let proof = auth_proof(
                    &secret,
                    self.identity.client_id(),
                    &client_nonce,
                    &server_nonce,
                )?;
                write_frame(writer, &ClientFrame::Auth { proof }).await?;
                match read_bounded(reader, HANDSHAKE_TIMEOUT).await? {
                    Some(ServerFrame::Ready { client_id }) => {
                        Ok(HandshakeOutcome::Ready { client_id })
                    }
                    Some(ServerFrame::Bye { error }) => Err(error),
                    Some(_) => Err(protocol_error("认证后收到意外消息")),
                    None => Err(unavailable("管理器在认证阶段关闭了连接", &self.data_root)),
                }
            }
            Some(ServerFrame::Unpaired {
                server_nonce,
                reason: _,
                revoked,
            }) => Ok(HandshakeOutcome::Unpaired {
                server_nonce,
                revoked,
            }),
            Some(ServerFrame::Bye { error }) => Err(error),
            Some(_) => Err(protocol_error("握手阶段收到意外消息")),
            None => Err(unavailable("管理器在握手阶段关闭了连接", &self.data_root)),
        }
    }

    /// Wait for the answer to request 1, sending one cancel when the caller's
    /// token fires or the deadline elapses.
    ///
    /// A successful answer that arrives after a cancel is still returned: the use
    /// case committed, and reporting "cancelled" would be false. Only "no answer
    /// within the grace period" is reported as cancelled/timeout, with a hint that
    /// the operation may have completed.
    async fn await_response<R, W>(
        &self,
        reader: &mut R,
        writer: &mut W,
        cancel: CancelToken,
    ) -> Result<Value, ControlError>
    where
        R: AsyncBufRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        let mut deadline = Instant::now() + self.timeout;
        let mut cancel_sent_by: Option<&'static str> = None;
        // The answer read is raced with the deadline and the caller's token. Keep
        // partial bytes outside the future so a lost race cannot swallow half a
        // frame and turn the real answer into a protocol error.
        let mut buffer = Vec::new();
        loop {
            tokio::select! {
                frame = read_bounded_into(reader, MAX_REQUEST_TIMEOUT, &mut buffer) => {
                    match frame? {
                        Some(ServerFrame::Response { ok: true, data, .. }) => return Ok(data),
                        Some(ServerFrame::Response { ok: false, error, .. }) => {
                            return Err(error.unwrap_or_else(|| {
                                ControlError::new(codes::INTERNAL, "管理器未返回错误详情")
                            }));
                        }
                        Some(ServerFrame::Bye { error }) => return Err(error),
                        Some(_) => return Err(protocol_error("请求期间收到意外消息")),
                        None => return Err(unavailable("管理器在应答前关闭了连接", &self.data_root)),
                    }
                }
                _ = tokio::time::sleep_until(deadline) => {
                    if let Some(reason) = cancel_sent_by {
                        return Err(no_answer(reason));
                    }
                    cancel_sent_by = Some("deadline");
                    write_frame(writer, &ClientFrame::Cancel { n: 1 }).await?;
                    deadline = Instant::now() + CANCEL_GRACE;
                }
                _ = wait_for_cancel(&cancel) => {
                    if cancel_sent_by.is_none() {
                        cancel_sent_by = Some("caller");
                        write_frame(writer, &ClientFrame::Cancel { n: 1 }).await?;
                        deadline = Instant::now() + CANCEL_GRACE;
                    }
                }
            }
        }
    }
}

/// Wait until the shared token is set, polling at a small interval.
///
/// `CancelToken` is a flag rather than a notification channel (it is shared with
/// synchronous use cases), so polling is how an async caller observes it. 25ms is
/// far below any user-visible latency and cheap for a bounded request.
async fn wait_for_cancel(cancel: &CancelToken) {
    loop {
        if cancel.is_cancelled() {
            return;
        }
        sleep(Duration::from_millis(25)).await;
    }
}

/// Read one server frame with a deadline.
async fn read_bounded<R>(
    reader: &mut R,
    limit: Duration,
) -> Result<Option<ServerFrame>, ControlError>
where
    R: AsyncBufRead + Unpin,
{
    let mut buffer = Vec::new();
    read_bounded_into(reader, limit, &mut buffer).await
}

/// Read one server frame with a deadline, keeping partial bytes in `buffer`.
///
/// Same reason as the server's buffered read: this future is raced in
/// `await_response`, and a dropped `read_until` would lose the bytes it already
/// copied into a local buffer.
async fn read_bounded_into<R>(
    reader: &mut R,
    limit: Duration,
    buffer: &mut Vec<u8>,
) -> Result<Option<ServerFrame>, ControlError>
where
    R: AsyncBufRead + Unpin,
{
    match timeout(limit, crate::wire::read_frame_into(reader, buffer)).await {
        Ok(result) => result,
        Err(_) => Err(
            ControlError::new(codes::MANAGER_UNAVAILABLE, "等待管理器应答超时")
                .with_hint("确认管理器仍在运行；连接空闲过久会被关闭")
                .retryable(true),
        ),
    }
}

/// Error for "we cancelled but got no answer in the grace period".
fn no_answer(reason: &'static str) -> ControlError {
    let (code, message) = if reason == "deadline" {
        (codes::TIMEOUT, "请求超过调用方时限")
    } else {
        (codes::CANCELLED, "请求已取消")
    };
    ControlError::new(code, message)
        .with_hint("管理器已收到取消请求；操作可能仍在收尾，请用读取类操作复核状态")
        .retryable(false)
}

/// Build a protocol-shape error for an unexpected or out-of-order frame.
fn protocol_error(message: &str) -> ControlError {
    ControlError::new(codes::BAD_FRAME, message)
        .with_hint("客户端与管理器版本可能不一致；升级到同一版本后重试")
}

/// Build "manager missing or closed the channel" with the standard next step.
///
/// The hint names this client's canonical root, quoted, so a copied
/// `taovm-cli host --data-root ...` command targets the same manager even when the
/// caller started from another working directory or a relative path.
fn unavailable(message: &str, data_root: &std::path::Path) -> ControlError {
    ControlError::new(codes::MANAGER_UNAVAILABLE, message).with_hint(format!(
        "先运行 taovm-cli host --data-root {}（或打开同一数据根的工作台）；控制通道只为本机同一数据目录服务",
        pipe::quoted_data_root(data_root)
    ))
}
