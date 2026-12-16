// @author kongweiguang

//! Client side of the local control channel.
//!
//! One connection per request keeps the model small and honest: the CLI and the
//! MCP server never hold a long-lived privileged handle, every call re-proves the
//! identity, and a revocation applies to the next call without any push channel.
//! The cost is one local handshake (a few pipe round trips) per operation.
//!
//! 唯一的例外是一次已取得的键鼠写入权：[`ControlClient::claim_and_hold`] 返回的
//! [`LeaseHold`] 会保留那条连接。管理器把连接当作租约的存活信号，所以 MCP 进程
//! 被杀时租约与按住的键会立即释放，而不是等空闲超时。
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

/// 已取得的键鼠写入权所依赖的连接。
///
/// 为什么要保留整条连接而不只是租约令牌：管理器用“连接还在”作为租约的存活信号，
/// 所以进程崩溃、管道断开或客户端放弃都会立即释放按键，而不是等空闲超时。
/// 丢弃这个值就是释放；`Drop` 关闭管道后服务端会走同一条释放路径。
///
/// 它故意不提供请求 API：这条连接只用来维持租约，拿它发其它请求会跳过一个
/// 请求一个连接且序号连续的协议约束。
pub struct LeaseHold {
    /// 保留读半部只为了不让连接被关闭；不再从中读取任何帧。
    _reader: BufReader<tokio::io::ReadHalf<pipe::PipeClient>>,
    /// 保留写半部同理：释放靠 `Drop` 关连接，不靠发请求。
    _writer: tokio::io::WriteHalf<pipe::PipeClient>,
}

impl std::fmt::Debug for LeaseHold {
    /// 只说明“持有中”，不打印管道细节：令牌与管道名都不应该进日志。
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("LeaseHold")
    }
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

        self.await_response(&mut reader, &mut writer, cancel, op.response_limit())
            .await
    }

    /// 取得唯一键鼠写入权，并把这次连接当作租约的存活信号。
    ///
    /// 返回的 [`LeaseHold`] 必须活到用完写入权为止：丢掉它（或进程被杀）就关闭
    /// 连接，管理器立即释放租约与按住的键。这就是“客户端持有连接”的具现——没有
    /// 长连接就没有“进程死了键还在上面”的窗口。
    ///
    /// 本连接不用于其他请求：协议是“一连接一个请求 + 持有”，复用它发其它操作会
    /// 让租约的存活信号与实际控制面状态脱节。
    pub async fn claim_and_hold(
        &self,
        args: Value,
        cancel: CancelToken,
    ) -> Result<(Value, LeaseHold), ControlError> {
        // 强制 `hold`：持有连接与租约存活信号必须一致。如果调用方传了
        // `hold=false` 却保留了连接，租约就会靠空闲超时才回收，白白多出一个
        // “进程已经不在但按键还在”的窗口。
        let mut args = args;
        if let Some(object) = args.as_object_mut() {
            object.insert("hold".to_owned(), Value::Bool(true));
        }
        let stream = pipe::connect_client_pipe(&self.pipe)
            .await
            .map_err(|error| self.with_manager_hint(error))?;
        let (read_half, write_half) = tokio::io::split(stream);
        let mut reader = BufReader::new(read_half);
        let mut writer = write_half;
        self.ensure_ready(&mut reader, &mut writer).await?;
        write_frame(
            &mut writer,
            &ClientFrame::Request {
                n: 1,
                op: ControlOp::InputClaim.wire().to_owned(),
                args,
            },
        )
        .await?;
        let data = self
            .await_response(
                &mut reader,
                &mut writer,
                cancel,
                ControlOp::InputClaim.response_limit(),
            )
            .await?;
        Ok((
            data,
            LeaseHold {
                _reader: reader,
                _writer: writer,
            },
        ))
    }

    /// 完成握手，或者用结构化错误说明为什么还不能调用。
    async fn ensure_ready<R, W>(&self, reader: &mut R, writer: &mut W) -> Result<(), ControlError>
    where
        R: AsyncBufRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        match self.handshake(reader, writer).await? {
            HandshakeOutcome::Ready { .. } => Ok(()),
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
                Err(error)
            }
        }
    }

    /// Request pairing and wait for the local user's decision.
    ///
    /// `on_code` receives the one-time code exactly once, after the manager
    /// accepted the request. The callback is how the CLI prints it. Between polls
    /// the client keeps reading so a terminal reply cannot be lost to pipe closure.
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
        let mut poll = tokio::time::interval(PAIRING_POLL);
        poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut buffer = Vec::new();
        loop {
            if Instant::now() >= deadline {
                return Err(
                    ControlError::new(codes::PAIRING_EXPIRED, "等待用户批准超时")
                        .with_hint(format!("重新运行 {}；配对窗口为两分钟", self.pair_hint())),
                );
            }
            // A terminal frame can arrive between polls. Prefer a queued reply,
            // including when the pipe closed before the next poll was written.
            let reply = tokio::select! {
                biased;
                response = crate::wire::read_frame_into(&mut reader, &mut buffer) => response?,
                _ = poll.tick() => {
                    let sent = write_frame(&mut writer, &ClientFrame::PairPoll).await;
                    match read_bounded_into(
                        &mut reader,
                        PAIRING_POLL * 4,
                        &mut buffer,
                        crate::wire::MAX_FRAME_BYTES,
                    ).await {
                        Ok(Some(frame)) => Some(frame),
                        absent => {
                            sent?;
                            absent?
                        }
                    }
                }
            };
            match reply {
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
        frame_limit: usize,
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
                frame = read_bounded_into(reader, MAX_REQUEST_TIMEOUT, &mut buffer, frame_limit) => {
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
    read_bounded_into(reader, limit, &mut buffer, crate::wire::MAX_FRAME_BYTES).await
}

/// Read one server frame with a deadline, keeping partial bytes in `buffer`.
///
/// Same reason as the server's buffered read: this future is raced in
/// `await_response`, and a dropped `read_until` would lose the bytes it already
/// copied into a local buffer. `frame_limit` comes from the operation catalogue
/// (never from the payload), so only screenshot operations (`screen_capture` /
/// `screen_region`) may exceed the protocol frame bound.
async fn read_bounded_into<R>(
    reader: &mut R,
    limit: Duration,
    buffer: &mut Vec<u8>,
    frame_limit: usize,
) -> Result<Option<ServerFrame>, ControlError>
where
    R: AsyncBufRead + Unpin,
{
    match timeout(
        limit,
        crate::wire::read_frame_into_with_limit(reader, buffer, frame_limit),
    )
    .await
    {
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
