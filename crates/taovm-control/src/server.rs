// @author kongweiguang

//! The headless manager host: one owner per data root, one authenticated channel.
//!
//! Shape of a connection:
//!
//! 1. `hello` (client id + nonce + display label) → `challenge` (fresh server
//!    nonce) → `auth` (HMAC proof) → `ready`, or `unpaired` + a one-time pairing
//!    that only the local user can approve in [`crate::console`].
//! 2. Requests are sequential and numbered. A running request can be cancelled by
//!    a `cancel` frame, a client disconnect, the request deadline, a manager
//!    takeover or a revocation; each of those sets the use case's cancellation
//!    token instead of killing the process.
//!
//! Deliberate limits: bounded frames, bounded connection count, bounded pairing
//! attempts, one pending pairing at a time and one host probe at a time. All of
//! them are constants in [`crate::wire`] so the documented interface and the
//! implementation cannot drift.

use crate::{
    ConsoleCommand,
    admission::ControlPolicy,
    codes,
    dispatch::{Caller, DispatchContext, dispatch},
    pipe::{self, PipeServer},
    registry::{ClientRecord, ClientRegistry, now_ms},
    screen::{ConsolePort, ReleaseOutcome, ScreenCoordinator},
    secret,
    wire::{
        ClientFrame, ControlError, ControlOp, HANDSHAKE_TIMEOUT, IDLE_TIMEOUT, MAX_CONNECTIONS,
        MAX_REQUEST_TIMEOUT, PAIRING_MAX_ATTEMPTS, PAIRING_POLL, PAIRING_TTL, PROTOCOL_VERSION,
        PairState, ServerFrame, auth_proof, fresh_nonce, is_nonce, normalize_label,
        parse_client_kind, proof_matches, read_frame_into, write_frame, write_frame_with_limit,
    },
};
use serde_json::json;
use std::{
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};
use taovm_application::{
    CancelToken, ControlChannelState, ControlClientConfig, ControlFeedback, ControlHostSnapshot,
    PairedClientInfo, PendingPairingInfo, WorkbenchBackend,
};
use taovm_domain::{ClientHolder, ClientKind, MachineId};
use tokio::{
    io::{AsyncBufRead, AsyncWrite, BufReader},
    sync::{Semaphore, watch},
    time::timeout,
};
use zeroize::Zeroizing;

/// Text sink for user-facing host output. The CLI prints to stdout; automated
/// verification collects the same lines so it can assert on notices without a TTY.
pub type Output = Arc<dyn Fn(&str) + Send + Sync>;

/// Startup inputs for one host.
#[derive(Clone)]
pub struct HostOptions {
    pub data_root: PathBuf,
    /// Startup findings from the manager (recovery repairs, busy sessions). Shown
    /// once and kept in `status`, never sent to clients verbatim.
    pub notices: Vec<String>,
    pub output: Output,
}

impl HostOptions {
    /// Build options with a stdout sink. Used by `taovm-cli host`.
    pub fn to_stdout(data_root: PathBuf, notices: Vec<String>) -> Self {
        Self {
            data_root,
            notices,
            output: Arc::new(|line: &str| println!("{line}")),
        }
    }

    /// Build options with a caller-provided sink. The desktop collects the same
    /// lines into its diagnostics log instead of a terminal; a control action that
    /// failed still has to leave a trace the user can read.
    pub fn with_output(
        data_root: PathBuf,
        notices: Vec<String>,
        output: impl Fn(&str) + Send + Sync + 'static,
    ) -> Self {
        Self {
            data_root,
            notices,
            output: Arc::new(output),
        }
    }
}

/// Snapshot of what the manager knows, for `status` output and tests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostReportSummary {
    pub pipe: String,
    pub data_root: PathBuf,
    pub paired_clients: usize,
    /// False on every host start until the user enables AI control.
    pub enabled: bool,
    pub paused: bool,
    pub connections: usize,
    pub pending_pairing: Option<String>,
    pub started_at_ms: i64,
}

/// One long-term grant ready to be shown to the user.
#[derive(Debug)]
struct PendingPairing {
    client_id: String,
    label: String,
    kind: String,
    secret: Zeroizing<String>,
    code: Zeroizing<String>,
    expires_at: Instant,
    attempts: u32,
}

/// What a waiting connection learns about its pending pairing.
#[derive(Debug)]
enum PairingVerdict {
    Pending,
    Approved,
    Denied { code: &'static str, message: String },
    Expired,
}

#[derive(Debug)]
enum PairingState {
    Idle,
    Pending(PendingPairing),
    /// Decision recorded for the connection that owns `client_id`; cleared when
    /// that connection observes it. `code` distinguishes "the user declined" from
    /// "the code was wrong too many times", which are different problems for the
    /// person standing at the manager window.
    Decided {
        client_id: String,
        decision: PairState,
        code: &'static str,
        message: String,
    },
}

/// One in-flight request, tracked so revocation/takeover can cancel it.
struct InFlight {
    client_id: String,
    sequence: u64,
    cancel: CancelToken,
}

/// Authenticated caller of one connection.
#[derive(Debug, Clone)]
struct Session {
    client_id: String,
    label: String,
    kind: ClientKind,
    paired_at_ms: i64,
}

/// State shared by the accept loop, connections and the console.
struct Shared {
    backend: Arc<dyn WorkbenchBackend>,
    registry: Arc<Mutex<ClientRegistry>>,
    pairing: Mutex<PairingState>,
    /// 入口开关、接管标志与执行面写入共用的 FIFO 策略闸门。
    ///
    /// 关闭入口默认值、控制台变更与执行面提交都在同一把闸门下有序化，避免
    /// 撤销/禁用/接管扫描结束后又被并发请求投递新命令。
    policy: Arc<ControlPolicy>,
    inflight: Mutex<Vec<InFlight>>,
    probe_gate: Arc<Semaphore>,
    /// 控制台观察与唯一键鼠写入权。与桌面窗口共用 P10 的唯一 QMP 会话。
    screen: Arc<ScreenCoordinator>,
    /// 连接编号分配器。持有型写入权绑定它，连接结束时按编号释放。
    next_connection: AtomicU64,
    shutdown: watch::Sender<bool>,
    connections: AtomicUsize,
    data_root: PathBuf,
    pipe: String,
    /// Per-user DPAPI channel token. Used to verify the client's channel proof;
    /// it is never written to a response or log.
    channel_token: Zeroizing<Vec<u8>>,
    started_at_ms: i64,
    notices: Vec<String>,
    output: Output,
    /// First fatal error (accept loop) so `run` can return it after shutdown.
    fatal: Mutex<Option<ControlError>>,
}

impl Shared {
    /// Emit one user-facing line. Output failures are impossible by type, so this
    /// is not fallible.
    fn say(&self, line: impl AsRef<str>) {
        (self.output)(line.as_ref());
    }

    /// Whether the user has taken over control.
    fn is_paused(&self) -> bool {
        self.policy.is_paused()
    }

    /// Whether the control entry is open. A poisoned lock counts as closed: the
    /// safe answer is always "refuse", never "allow".
    fn is_enabled(&self) -> bool {
        self.policy.is_enabled()
    }

    /// Open or close the control entry and return the previous value.
    fn set_enabled(&self, enabled: bool) -> bool {
        self.policy.set_enabled(enabled)
    }

    /// 切换用户接管标志并返回此前值；调用方必须持有策略闸门。
    fn set_paused(&self, paused: bool) -> bool {
        self.policy.set_paused(paused)
    }

    /// Registry lookup used for per-request authorization checks.
    fn authorization(&self, client_id: &str) -> ClientAuthorization {
        match self.registry.lock() {
            Ok(registry) => match registry.get(client_id) {
                Some(record) => ClientAuthorization::Paired {
                    label: record.label.clone(),
                    kind: record.kind.clone(),
                    paired_at_ms: record.paired_at_ms,
                },
                None if registry.is_revoked(client_id) => ClientAuthorization::Revoked,
                None => ClientAuthorization::Unknown,
            },
            // A poisoned registry means a panic happened while holding it; the
            // safe answer is "no authorization", never "allow".
            Err(_) => ClientAuthorization::Unknown,
        }
    }

    /// 释放一条租约并在用户通道上留一行可读的结果。
    ///
    /// 为什么必须写出来：用户点“接管”或“撤销”时，需要确认 AI 的按键确实被
    /// 放开了；只改内存标志而不提示，等于让用户盲信一个看不到的状态。
    fn report_release(&self, reason: &str, outcome: &ReleaseOutcome) {
        if let Some(lease) = &outcome.released {
            let mut line = format!(
                "{reason}：已撤销 {}（{}）在会话 {} 的键鼠写入权（租约 {}）",
                lease.label, lease.kind, lease.session, lease.lease_id
            );
            if outcome.release_acknowledged {
                line.push_str("，已释放按住的键");
            } else if let Some(error) = &outcome.release_error {
                line.push_str(&format!("，释放未确认：{error}"));
            }
            self.say(line);
        }
    }

    /// 跟踪一个正在运行的请求的取消令牌。
    fn register_inflight(&self, client_id: &str, sequence: u64, cancel: &CancelToken) {
        if let Ok(mut guard) = self.inflight.lock() {
            guard.push(InFlight {
                client_id: client_id.to_owned(),
                sequence,
                cancel: cancel.clone(),
            });
        }
    }

    /// Remove a finished request. Matching on client + sequence avoids removing a
    /// newer request from the same client.
    fn unregister_inflight(&self, client_id: &str, sequence: u64) {
        if let Ok(mut guard) = self.inflight.lock() {
            guard.retain(|entry| !(entry.client_id == client_id && entry.sequence == sequence));
        }
    }

    /// 策略级停止：取消在途请求**并**停止控制入口受理的后台快照与未执行的窗口请求。
    ///
    /// 为什么后台快照不靠请求令牌停下：受理即完成了一次请求，之后连接上的令牌
    /// 已经不再代表那个任务；要停它只能由管理器的登记表来停。反过来，**连接断开**
    /// 不应该收回任务（长任务靠 `snapshot_list` 查询），所以这里只在策略事件里调用。
    ///
    /// P19e/P19f：全局停止还要停掉尚未执行的宿主窗口请求（用户接管/关闭入口/全部撤销/
    /// 关闭宿主）。单个客户端撤销只停它自己创建、且没有其他客户端在等的请求；
    /// 共享同一条请求的其他客户端仍应看到窗口。
    ///
    /// 返回（被置位的请求数，被置位的后台工作数）。
    ///
    /// 约束：调用方必须已持有 [`ControlPolicy::lock_gate`] 的凭证，且状态变更
    /// （入口关闭/撤销/接管）在同一临界区内先于本函数完成。这样扫描与执行面
    /// 提交/写入互斥有序：没有请求能在扫描结束后才触达后端，扫描也不会漏掉
    /// 先前已进入后端的提交。
    fn stop_control_work(&self, client: Option<&str>) -> (usize, usize) {
        let cancelled = match client {
            Some(id) => self.cancel_client_inflight(id),
            None => self.cancel_all_inflight(),
        };
        let mut stopped = self.backend.snapshot_stop_control_runs(client);
        match client {
            Some(id) => stopped += self.backend.apps_stop_host_windows_for(id),
            None => stopped += self.backend.apps_stop_host_windows(),
        }
        // P16：停止在跑的来宾命令终端。`None`（关闭入口/全部撤销/关停）停全部，
        // 单个客户端撤销只停它自己创建的终端，不误伤其他客户端正在观察的终端。
        // 这里只取消终端、不置“用户接管”：disable→enable 或 revoke all→重新配对后，
        // AI 必须能继续提交命令；真正的用户接管走 `guest_exec_takeover`。
        stopped += self.backend.guest_exec_stop_client(client);
        // 文件操作同样按调用方归属停止在途请求，并由来宾队列清理未提交上传。
        stopped += self.backend.guest_file_stop_client(client);
        (cancelled, stopped)
    }

    /// Cancel every running request; returns how many were signalled.
    fn cancel_all_inflight(&self) -> usize {
        match self.inflight.lock() {
            Ok(guard) => {
                for entry in guard.iter() {
                    entry.cancel.cancel();
                }
                guard.len()
            }
            Err(_) => 0,
        }
    }

    /// Cancel the running requests of one client (revocation).
    fn cancel_client_inflight(&self, client_id: &str) -> usize {
        match self.inflight.lock() {
            Ok(guard) => {
                let mut count = 0;
                for entry in guard.iter().filter(|entry| entry.client_id == client_id) {
                    entry.cancel.cancel();
                    count += 1;
                }
                count
            }
            Err(_) => 0,
        }
    }

    /// Number of requests still tracked, including ones that outlived their
    /// connection while the use case finishes.
    fn inflight_count(&self) -> usize {
        self.inflight.lock().map(|guard| guard.len()).unwrap_or(0)
    }

    /// Current pairing state for `client_id`.
    ///
    /// Expiry is evaluated here so a client that keeps polling learns the verdict
    /// without the console having to run: the deadline belongs to the protocol,
    /// not to whether a user is looking at the window.
    fn pairing_verdict(&self, client_id: &str) -> PairingVerdict {
        let mut guard = match self.pairing.lock() {
            Ok(guard) => guard,
            Err(_) => return PairingVerdict::Expired,
        };
        match &mut *guard {
            PairingState::Idle => PairingVerdict::Expired,
            PairingState::Decided {
                client_id: owner,
                decision,
                code,
                message,
            } => {
                if owner != client_id {
                    return PairingVerdict::Denied {
                        code: codes::PAIRING_DENIED,
                        message: "配对请求已被新的请求取代".to_owned(),
                    };
                }
                let decision = *decision;
                let code = *code;
                let message = message.clone();
                *guard = PairingState::Idle;
                match decision {
                    PairState::Approved => PairingVerdict::Approved,
                    PairState::Denied => PairingVerdict::Denied { code, message },
                    PairState::Expired | PairState::Pending => PairingVerdict::Expired,
                }
            }
            PairingState::Pending(pending) => {
                if pending.client_id != client_id {
                    return PairingVerdict::Denied {
                        code: codes::PAIRING_DENIED,
                        message: "配对请求已被新的请求取代".to_owned(),
                    };
                }
                if Instant::now() >= pending.expires_at {
                    *guard = PairingState::Decided {
                        client_id: client_id.to_owned(),
                        decision: PairState::Expired,
                        code: codes::PAIRING_EXPIRED,
                        message: "配对窗口已结束".to_owned(),
                    };
                    return PairingVerdict::Expired;
                }
                PairingVerdict::Pending
            }
        }
    }

    /// Drop a pending pairing owned by a disconnected client so it cannot be
    /// approved after the requester is gone (which would leave a grant nobody
    /// holds and make the approval ambiguous).
    fn abandon_pairing(&self, client_id: &str) {
        if let Ok(mut guard) = self.pairing.lock()
            && let PairingState::Pending(pending) = &*guard
            && pending.client_id == client_id
        {
            *guard = PairingState::Idle;
        }
    }
}

/// Result of the per-request authorization check.
enum ClientAuthorization {
    Paired {
        label: String,
        kind: String,
        paired_at_ms: i64,
    },
    Revoked,
    Unknown,
}

/// The running host handle. Owning it owns the pipe name and the console API.
pub struct ManagerHost {
    shared: Arc<Shared>,
    pipe: String,
    listener: Option<PipeServer>,
}

impl ManagerHost {
    /// Open the control directory, load approvals, claim the pipe name.
    ///
    /// **Runtime requirement**: the pipe listener is a Tokio resource, so this
    /// must run with a Tokio runtime in scope. The desktop's `ControlService`
    /// enters its host runtime for this call (the GPUI main thread has no reactor);
    /// the CLI calls it from its runtime; the control tests use `#[tokio::test]`.
    /// Claiming the pipe here (not in `run`) means a second host for the same data
    /// root fails immediately, before it prints a success line. The caller must
    /// already hold the manager's data-root instance lock: that lock is what makes
    /// token creation single-writer in the product. The backend is the manager's
    /// own `WorkbenchBackend`, so every request reaches the real use cases rather
    /// than a second implementation.
    pub fn open(
        options: HostOptions,
        backend: Arc<dyn WorkbenchBackend>,
    ) -> Result<Self, ControlError> {
        // 生产路径：屏幕端口就是应用层已有的 P10 控制台端口，不另开 QMP。
        let screen = Arc::new(ScreenCoordinator::new(Arc::new(ConsolePort::new(
            backend.clone(),
        ))));
        Self::open_with_screen(options, backend, screen)
    }

    /// 同 [`Self::open`]，但允许注入另一个观察端口。
    ///
    /// 用途只有一个：隔离验证用合成控制台跑完整的管道、配对、写入权与释放链路，
    /// 而不需要任何虚拟机、QEMU、真实来宾或桌面。生产入口永远用 [`Self::open`]，
    /// 因此不会出现“某个构建忘了接真实控制台”的默认值。
    pub fn open_with_screen(
        options: HostOptions,
        backend: Arc<dyn WorkbenchBackend>,
        screen: Arc<ScreenCoordinator>,
    ) -> Result<Self, ControlError> {
        // The token is created (or read) before the pipe is claimed: it is part of
        // the name, and a token owned by another Windows user must stop startup
        // instead of producing a name that account might share.
        let canonical = pipe::canonical_root(&options.data_root)?;
        let control_dir = pipe::control_dir(&canonical);
        let registry = ClientRegistry::open(&control_dir)?;
        let token = pipe::ensure_channel_token(&control_dir)?;
        let pipe = pipe::pipe_name(&canonical, &token)?;
        let listener = pipe::bind_server_pipe(&pipe)?;
        let shared = Arc::new(Shared {
            backend,
            registry: Arc::new(Mutex::new(registry)),
            pairing: Mutex::new(PairingState::Idle),
            policy: Arc::new(ControlPolicy::new()),
            inflight: Mutex::new(Vec::new()),
            probe_gate: Arc::new(Semaphore::new(1)),
            screen,
            next_connection: AtomicU64::new(0),
            shutdown: watch::channel(false).0,
            connections: AtomicUsize::new(0),
            data_root: canonical.clone(),
            pipe: pipe.clone(),
            channel_token: token,
            started_at_ms: now_ms(),
            notices: options.notices,
            output: options.output,
            fatal: Mutex::new(None),
        });
        Ok(Self {
            shared,
            pipe,
            listener: Some(listener),
        })
    }

    /// Console API used by the CLI input loop and by automated verification.
    pub fn console(&self) -> HostConsole {
        HostConsole {
            shared: self.shared.clone(),
        }
    }

    /// Pipe name the host claimed (diagnostics only).
    pub fn pipe_name(&self) -> &str {
        &self.pipe
    }

    /// Snapshot for `status`.
    pub fn summary(&self) -> HostReportSummary {
        let pending = self
            .shared
            .pairing
            .lock()
            .ok()
            .and_then(|guard| match &*guard {
                PairingState::Pending(pending) => Some(pending.label.clone()),
                _ => None,
            });
        HostReportSummary {
            pipe: self.pipe.clone(),
            data_root: self.shared.data_root.clone(),
            paired_clients: self
                .shared
                .registry
                .lock()
                .map(|registry| registry.len())
                .unwrap_or(0),
            paused: self.shared.is_paused(),
            enabled: self.shared.is_enabled(),
            connections: self.shared.connections.load(Ordering::SeqCst),
            pending_pairing: pending,
            started_at_ms: self.shared.started_at_ms,
        }
    }

    /// Startup banner: what is served, where, and how to approve a client.
    pub fn announce(&self) {
        let shared = &self.shared;
        shared.say("TaoVM 本地控制通道已就绪（无界面管理器）");
        shared.say(format!("  数据目录：{}", shared.data_root.display()));
        shared.say(format!("  通道：{}", self.pipe));
        shared.say("  AI 控制入口：默认关闭；确认要允许 AI 操作后在本窗口执行 enable");
        shared.say(format!(
            "  授权：{} 个已配对客户端；范围为全部现有和新建虚拟机",
            self.summary().paired_clients
        ));
        for notice in &shared.notices {
            shared.say(format!("  启动检查：{notice}"));
        }
        shared.say(
            "  命令：enable · disable · status · clients · revoke <客户端标识|all> · takeover · resume · quit",
        );
        shared.say(format!(
            "  配对：先 enable，再让客户端运行 {}，把对方显示的配对码输入本窗口（{} 秒内有效）",
            pipe::cli_pair_hint(&shared.data_root),
            PAIRING_TTL.as_secs()
        ));
    }

    /// Serve until the user quits (console command, Ctrl+C) or a fatal pipe error.
    ///
    /// Shutdown order matters: stop accepting, cancel in-flight work, give
    /// connections a bounded grace period, then return. Dropping the `Manager`
    /// happens in the caller after this returns, so the instance lock is released
    /// last.
    pub async fn run(self) -> Result<(), ControlError> {
        let shared = self.shared.clone();
        // The watcher only sets the shared flag; the teardown order stays in one
        // place (`run_until_shutdown`) so the desktop and the CLI cannot diverge.
        let watcher = tokio::spawn(async move {
            if tokio::signal::ctrl_c().await.is_ok() {
                shared.say("收到中断信号，正在关闭控制通道…");
                let _ = shared.shutdown.send_replace(true);
            }
        });
        let result = self.run_until_shutdown().await;
        watcher.abort();
        result
    }

    /// Serve until shutdown is requested through the console/handle.
    ///
    /// The desktop embeds this host in its own thread, where Ctrl+C is not a
    /// shutdown command (the window is the UI). Splitting the loop keeps the CLI
    /// behaviour above unchanged while giving the desktop a signal-free entry.
    pub async fn run_until_shutdown(mut self) -> Result<(), ControlError> {
        let listener = self
            .listener
            .take()
            .ok_or_else(|| ControlError::new(codes::INTERNAL, "控制通道已经启动"))?;
        let shared = self.shared.clone();
        let accept = tokio::spawn(accept_loop(shared.clone(), listener, self.pipe.clone()));
        // 租约收割器：非持有型写入权（CLI 一次性操作）空闲超时后必须被主动释放，
        // 而不是等下一次屏幕请求回来才结算。持有型租约不受这个任务影响。
        let reaper = tokio::spawn({
            let shared = shared.clone();
            async move {
                let mut tick = tokio::time::interval(Duration::from_secs(1));
                tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                loop {
                    tick.tick().await;
                    if !shared.is_enabled() {
                        continue;
                    }
                    if let Some(outcome) = shared.screen.reap_expired() {
                        shared.report_release("写入权空闲超时", &outcome);
                    }
                }
            }
        });
        let mut shutdown = shared.shutdown.subscribe();
        loop {
            if *shutdown.borrow() {
                break;
            }
            if shutdown.changed().await.is_err() {
                break;
            }
        }
        // Stop accepting immediately, but do not wait for a blocked `connect()` or
        // for connection I/O to finish: shutdown must not depend on an unfinished
        // pipe operation. Aborting the accept task and letting the runtime close
        // the instances is the documented order.
        accept.abort();
        let _ = accept.await;
        reaper.abort();
        let _ = reaper.await;
        // Cancel in-flight requests AND accepted background snapshots so a write
        // stops before it commits. Their tasks may still be finishing; they are
        // not awaited here. 关闭通道也走策略闸门并先关入口：与执行面提交/写入
        // 线性化，防止关闭扫描后仍有已通过检查的请求投递新命令。
        let (cancelled, stopped, released) = {
            let gate = shared.policy.lock_gate();
            shared.set_enabled(false);
            let (cancelled, stopped) = shared.stop_control_work(None);
            // 通道关闭后不可能再有人带着合法令牌输入，所以把键鼠写入权交回给用户。
            shared.screen.begin_stop();
            let released = shared.screen.release_every();
            drop(gate);
            (cancelled, stopped, released)
        };
        if cancelled > 0 || stopped > 0 {
            shared.say(format!(
                "已请求取消 {cancelled} 个在途请求与 {stopped} 个后台快照（写入在提交前停止）"
            ));
        }
        shared.report_release("关闭控制通道", &released);
        if shared.connections.load(Ordering::SeqCst) > 0 {
            shared.say("仍有连接未结束：立即关闭通道，客户端会看到通道已关闭");
        }
        if let Some(fatal) = shared.fatal.lock().ok().and_then(|guard| guard.clone()) {
            return Err(fatal);
        }
        shared.say("本地控制通道已关闭；数据库和授权记录已保存在数据目录中");
        Ok(())
    }
}

/// Console commands available to the local user. This is the "user channel" that
/// pairs, revokes and takes over; clients (including MCP) can never invoke it.
#[derive(Clone)]
pub struct HostConsole {
    shared: Arc<Shared>,
}

impl HostConsole {
    /// Multi-line status text.
    pub fn status_text(&self) -> String {
        let summary = HostReportSummary {
            pipe: self.shared.pipe.clone(),
            data_root: self.shared.data_root.clone(),
            paired_clients: self
                .shared
                .registry
                .lock()
                .map(|registry| registry.len())
                .unwrap_or(0),
            paused: self.shared.is_paused(),
            enabled: self.shared.is_enabled(),
            connections: self.shared.connections.load(Ordering::SeqCst),
            pending_pairing: self
                .shared
                .pairing
                .lock()
                .ok()
                .and_then(|guard| match &*guard {
                    PairingState::Pending(pending) => Some(pending.label.clone()),
                    _ => None,
                }),
            started_at_ms: self.shared.started_at_ms,
        };
        let mut text = String::new();
        text.push_str(&format!("数据目录：{}\n", summary.data_root.display()));
        text.push_str(&format!("通道：{}\n", summary.pipe));
        text.push_str(&format!(
            "AI 控制入口：{}\n",
            if summary.enabled {
                "已启用"
            } else {
                "已关闭（执行 enable 后客户端才能配对或调用）"
            }
        ));
        text.push_str(&format!("已配对客户端：{}\n", summary.paired_clients));
        text.push_str(&format!(
            "AI 控制：{}\n",
            if summary.paused {
                "已由用户接管（写入动作暂停）"
            } else {
                "正常"
            }
        ));
        text.push_str(&format!("当前连接：{}\n", summary.connections));
        text.push_str(&format!("在途请求：{}\n", self.inflight_count()));
        // 本地用户必须能一眼看出“现在是 AI 在按键”，否则接管就是盲操作。
        // 这里只写用户批准过的名称与空闲时间，不写令牌、坐标或画面内容。
        match self.shared.screen.holder_line() {
            Some(line) => text.push_str(&format!("键鼠写入权：{line}\n")),
            None => text.push_str("键鼠写入权：无人持有（只有用户可以写入）\n"),
        }
        match summary.pending_pairing {
            Some(label) => text.push_str(&format!("等待批准的配对：{label}\n")),
            None => text.push_str("等待批准的配对：无\n"),
        }
        text.push_str(&format!("启动时间（Unix 毫秒）：{}", summary.started_at_ms));
        text
    }

    /// Number of requests still tracked. Exposed for `status` and tests: a
    /// request that outlived its connection stays here until its use case
    /// finishes, which is what makes revoke/takeover able to stop it.
    pub fn inflight_count(&self) -> usize {
        self.shared.inflight_count()
    }

    /// Paired clients, one per line, ids and labels only.
    pub fn clients_text(&self) -> String {
        let clients = self
            .shared
            .registry
            .lock()
            .map(|registry| registry.public_list())
            .unwrap_or_default();
        if clients.is_empty() {
            return "尚无已配对客户端".to_owned();
        }
        let mut text = format!("已配对客户端（{}）：", clients.len());
        for client in clients {
            text.push_str(&format!(
                "\n  {}  {}（{}）  配对于 {}",
                client.client_id, client.label, client.kind, client.paired_at_ms
            ));
        }
        text
    }

    /// Approve a pending pairing by the code shown on the client. Wrong codes are
    /// counted; after [`PAIRING_MAX_ATTEMPTS`] the request is discarded so the code
    /// space cannot be brute-forced within the window.
    pub fn approve(&self, entered: &str) -> String {
        self.approve_outcome(entered)
            .unwrap_or_else(|message| message)
    }

    /// Approval with a machine-readable outcome, so the settings page can style a
    /// refusal instead of parsing the message it just rendered.
    pub fn approve_feedback(&self, entered: &str) -> ControlFeedback {
        match self.approve_outcome(entered) {
            Ok(message) => ControlFeedback::ok(message),
            Err(message) => ControlFeedback::refused(message),
        }
    }

    /// Shared approval implementation. `Err` carries the exact user text, never a
    /// secret; the success path is the same text the CLI prints.
    fn approve_outcome(&self, entered: &str) -> Result<String, String> {
        let mut guard = match self.shared.pairing.lock() {
            Ok(guard) => guard,
            Err(_) => return Err("授权状态不可用，请重启管理器".to_owned()),
        };
        let PairingState::Pending(pending) = &mut *guard else {
            return Err("当前没有等待批准的配对请求".to_owned());
        };
        if Instant::now() >= pending.expires_at {
            let client_id = pending.client_id.clone();
            *guard = PairingState::Decided {
                client_id,
                decision: PairState::Expired,
                code: codes::PAIRING_EXPIRED,
                message: "配对窗口已结束".to_owned(),
            };
            return Err("配对窗口已结束，请让客户端重新发起配对".to_owned());
        }
        if !secret::codes_match(&pending.code, entered) {
            pending.attempts += 1;
            if pending.attempts >= PAIRING_MAX_ATTEMPTS {
                let message = "配对码连续错误，请求已作废".to_owned();
                let client_id = pending.client_id.clone();
                *guard = PairingState::Decided {
                    client_id,
                    decision: PairState::Denied,
                    code: codes::PAIRING_FAILED,
                    message: message.clone(),
                };
                return Err(format!("{message}；请让客户端重新发起配对"));
            }
            let remaining = PAIRING_MAX_ATTEMPTS - pending.attempts;
            return Err(format!("配对码不正确（还可尝试 {remaining} 次）"));
        }

        // Copy what is needed and publish the approval only after the registry
        // write succeeded. Ordering matters: the waiting connection reloads its
        // record as soon as it observes `Approved`, so publishing first would
        // let it see "approved but not stored".
        let client_id = pending.client_id.clone();
        let label = pending.label.clone();
        let kind = pending.kind.clone();
        let secret = pending.secret.clone();
        let record = match ClientRecord::new(&client_id, &label, &kind, &secret, now_ms()) {
            Ok(record) => record,
            Err(error) => {
                let message = error.message().to_owned();
                *guard = PairingState::Decided {
                    client_id,
                    decision: PairState::Denied,
                    code: codes::PAIRING_FAILED,
                    message,
                };
                return Err(format!("无法保存授权：{}", error.render()));
            }
        };
        let inserted = match self.shared.registry.lock() {
            Ok(mut registry) => registry.insert(record),
            Err(_) => Err(ControlError::new(codes::INTERNAL, "授权状态不可用")),
        };
        match inserted {
            Ok(()) => {
                *guard = PairingState::Decided {
                    client_id: client_id.clone(),
                    decision: PairState::Approved,
                    code: codes::PAIRING_DENIED,
                    message: String::new(),
                };
                drop(guard);
                self.shared.say(format!(
                    "已批准客户端 {label}（{kind}）长期操作全部虚拟机；撤销使用 revoke {client_id}"
                ));
                Ok(format!("已批准 {label}（{client_id}）"))
            }
            Err(error) => {
                *guard = PairingState::Decided {
                    client_id,
                    decision: PairState::Denied,
                    code: codes::PAIRING_FAILED,
                    message: error.message().to_owned(),
                };
                Err(format!("无法批准配对：{}", error.render()))
            }
        }
    }

    /// Decline the pending pairing.
    pub fn deny(&self) -> String {
        self.deny_outcome().unwrap_or_else(|message| message)
    }

    /// Denial with a structured outcome for the settings page.
    pub fn deny_feedback(&self) -> ControlFeedback {
        match self.deny_outcome() {
            Ok(message) => ControlFeedback::ok(message),
            Err(message) => ControlFeedback::refused(message),
        }
    }

    /// Shared decline implementation.
    fn deny_outcome(&self) -> Result<String, String> {
        let mut guard = match self.shared.pairing.lock() {
            Ok(guard) => guard,
            Err(_) => return Err("授权状态不可用，请重启管理器".to_owned()),
        };
        let PairingState::Pending(pending) = &*guard else {
            return Err("当前没有等待批准的配对请求".to_owned());
        };
        let client_id = pending.client_id.clone();
        let label = pending.label.clone();
        *guard = PairingState::Decided {
            client_id,
            decision: PairState::Denied,
            code: codes::PAIRING_DENIED,
            message: "用户拒绝了配对请求".to_owned(),
        };
        Ok(format!("已拒绝 {label} 的配对请求"))
    }

    /// Open the control entry. Pairing and calls are refused until this runs.
    ///
    /// Nothing is persisted: a later host start is closed again, so a forgotten
    /// `enable` cannot leave the AI entry open across sessions.
    pub fn enable(&self) -> String {
        let gate = self.shared.policy.lock_gate();
        let was_enabled = self.shared.set_enabled(true);
        drop(gate);
        let text = if was_enabled {
            "AI 控制入口已经启用（无需重复操作）".to_owned()
        } else {
            "已启用 AI 控制入口；仍需逐个客户端由用户输入配对码授权".to_owned()
        };
        self.shared.say(&text);
        text
    }

    /// Close the control entry, cancelling in-flight work. Existing grants stay
    /// on disk but cannot be used until the user enables the entry again.
    pub fn disable(&self) -> String {
        // 关闭入口与停止扫描在策略闸门内完成；与执行面提交/写入线性化，
        // 防止禁用扫描结束后仍有早先通过检查的请求把命令投递进后端。
        let gate = self.shared.policy.lock_gate();
        let was_enabled = self.shared.set_enabled(false);
        // 入口关闭等同于用户收回 AI 控制：先作废进行中的取权轮次，再交回键鼠，
        // 不能只关入口而把按住的键留在来宾里。
        self.shared.screen.begin_stop();
        let released = self.shared.screen.release_every();
        let (cancelled, stopped) = self.shared.stop_control_work(None);
        drop(gate);
        let text = if was_enabled {
            format!(
                "AI 控制入口已关闭；已请求取消 {cancelled} 个在途请求与 {stopped} 个后台快照（写入在提交前停止）"
            )
        } else {
            "AI 控制入口本就关闭".to_owned()
        };
        self.shared.say(&text);
        self.shared.report_release("关闭 AI 控制入口", &released);
        text
    }

    /// Revoke one client or every client.
    ///
    /// Revocation removes the secret and cancels in-flight work immediately; the
    /// connection is closed by its own loop because the next authorization check
    /// fails. A later reconnect can still request pairing, and a new approval
    /// clears the revocation marker.
    ///
    /// A failed write is reported as a failure: the registry keeps the previous
    /// state in memory and on disk, so the console must not claim "revoked".
    pub fn revoke(&self, target: &str) -> String {
        self.revoke_outcome(target).1
    }

    /// Revocation with a structured outcome for the settings page.
    pub fn revoke_feedback(&self, target: &str) -> ControlFeedback {
        let (ok, message) = self.revoke_outcome(target);
        if ok {
            ControlFeedback::ok(message)
        } else {
            ControlFeedback::refused(message)
        }
    }

    /// Shared revocation implementation. The second value is the exact user
    /// text; the flag says whether the grant file was actually replaced.
    fn revoke_outcome(&self, target: &str) -> (bool, String) {
        // 撤销登记与停止扫描必须在同一策略闸门内完成；否则已经通过请求级
        // 授权的并发提交可能在扫描结束后才落到后端，留下撤销后的新执行/终端。
        let gate = self.shared.policy.lock_gate();
        enum Removal {
            All(usize),
            Single(String),
        }
        let removal = match self.shared.registry.lock() {
            Ok(mut registry) => {
                if target == "all" {
                    match registry.revoke_all() {
                        Ok(0) => return (false, "当前没有已配对客户端".to_owned()),
                        Ok(count) => Removal::All(count),
                        Err(error) => {
                            return (
                                false,
                                format!(
                                    "撤销失败，授权未被修改（内存与磁盘保持一致）：{}",
                                    error.render()
                                ),
                            );
                        }
                    }
                } else {
                    match registry.revoke(target) {
                        Ok(true) => Removal::Single(target.to_owned()),
                        Ok(false) => return (false, format!("没有找到客户端 {target}")),
                        Err(error) => {
                            return (
                                false,
                                format!(
                                    "撤销失败，授权未被修改（内存与磁盘保持一致）：{}",
                                    error.render()
                                ),
                            );
                        }
                    }
                }
            }
            Err(_) => return (false, "授权状态不可用，请重启管理器".to_owned()),
        };
        let message = match removal {
            Removal::All(count) => self.after_revoke(None, count),
            Removal::Single(id) => self.after_revoke(Some(&[id]), 1),
        };
        drop(gate);
        (true, message)
    }

    /// Shared post-revoke step: cancel the affected requests, hand back the
    /// keyboard/mouse writer lease, stop accepted background snapshots and report it.
    fn after_revoke(&self, removed_ids: Option<&[String]>, removed: usize) -> String {
        // 逐个客户端撤销时只停**它自己**的请求、键鼠写入权与后台快照；`all` 才全停。
        let (cancelled, stopped) = match removed_ids {
            Some(ids) => {
                let mut cancelled = 0;
                let mut stopped = 0;
                for id in ids {
                    // 撤销是长期授权的撤销：先让该客户端的进行中取权失效，再交回
                    // 它持有的键鼠，不误伤其他客户端。
                    self.shared.screen.begin_stop_client(id);
                    let released = self.shared.screen.release_client(id);
                    self.shared.report_release("撤销授权", &released);
                    let (requests, runs) = self.shared.stop_control_work(Some(id));
                    cancelled += requests;
                    stopped += runs;
                }
                (cancelled, stopped)
            }
            None => {
                self.shared.screen.begin_stop();
                let released = self.shared.screen.release_every();
                self.shared.report_release("撤销全部授权", &released);
                self.shared.stop_control_work(None)
            }
        };
        let text = format!(
            "已撤销 {removed} 个客户端的授权；已请求取消 {cancelled} 个在途请求与 {stopped} 个后台快照。重新配对需要用户再次确认"
        );
        self.shared.say(&text);
        text
    }

    /// Pause AI writes, hand back the keyboard/mouse writer lease, stop accepted
    /// background snapshots and cancel in-flight requests (the user takes over).
    pub fn takeover(&self) -> String {
        // 接管标志、执行面接管与停止扫描同处策略闸门内：提交/写入要么先完成
        // 并被接管扫描收走，要么在闸门外看到暂停/接管状态而被拒。
        let gate = self.shared.policy.lock_gate();
        self.shared.set_paused(true);
        // 接管必须立即交回键鼠：用户接下来要自己操作，来宾里残留的按下状态会
        // 直接干扰他。所以先作废进行中的取权轮次，再做释放。
        self.shared.screen.begin_stop();
        let released = self.shared.screen.release_every();
        // P16：先把执行面置为“已接管”并把在跑终端置 `taken_over`，再统一取消在途
        // 请求/后台快照。必须在 `stop_control_work` 之前：后者只取消不置位，
        // 若反过来先取消，终端会停在 `cancelled` 而不是 `taken_over`。
        let _held = self.shared.backend.guest_exec_takeover();
        let (cancelled, stopped) = self.shared.stop_control_work(None);
        drop(gate);
        let text = format!(
            "已接管控制：AI 写入动作暂停，已请求取消 {cancelled} 个在途请求与 {stopped} 个后台快照（写入在提交前停止）；读取、截图与停止自己受理的任务仍可用"
        );
        self.shared.say(&text);
        self.shared.report_release("用户接管", &released);
        text
    }

    /// Resume AI writes after a takeover.
    pub fn resume_control(&self) -> String {
        // 恢复控制与解除执行面接管态同处策略闸门，避免恢复瞬间的提交看到
        // “已恢复但执行面仍 taken_over”或相反的半状态。
        let gate = self.shared.policy.lock_gate();
        self.shared.set_paused(false);
        // 同步解除执行面的接管阻断：否则用户恢复控制后 AI 仍然不能提交命令，
        // 两层“已接管”状态就会不一致。
        let resumed = self.shared.backend.guest_exec_resume_all();
        drop(gate);
        let text = if resumed > 0 {
            format!(
                "已恢复 AI 控制（授权范围保持不变；已解除 {resumed} 台虚拟机的来宾命令接管阻断）"
            )
        } else {
            "已恢复 AI 控制（授权范围保持不变）".to_owned()
        };
        self.shared.say(&text);
        text
    }

    /// Ask the host loop to stop.
    pub fn request_shutdown(&self) -> String {
        self.shared.say("收到关闭请求，正在关闭控制通道…");
        let _ = self.shared.shutdown.send_replace(true);
        "正在关闭控制通道".to_owned()
    }

    /// Run the terminal user channel until `quit` or end of input.
    ///
    /// End of input means the user channel is gone: the grant database stays on
    /// disk, but nobody can approve a pairing, revoke a grant or take over through
    /// this host any more. Keeping the entry enabled would leave already-paired
    /// clients able to call with no local place to stop them, so EOF requests
    /// shutdown and the host stops accepting. This also covers `host` started
    /// without a console (stdin already closed): no user channel, no host.
    ///
    /// Returns `true` when the user typed `quit`; both paths end the run loop.
    pub async fn serve_user_channel<R, F>(&self, input: R, mut output: F) -> bool
    where
        R: tokio::io::AsyncBufRead + Unpin,
        F: FnMut(&str),
    {
        use tokio::io::AsyncBufReadExt as _;
        let mut lines = input.lines();
        loop {
            match lines.next_line().await {
                Ok(Some(line)) => match crate::console::parse(&line) {
                    Ok(None) => {}
                    Ok(Some(command)) => {
                        let quit = command == ConsoleCommand::Quit;
                        // Starting a VM and reading trusted inputs can block;
                        // keep the async manager and its existing clients live.
                        let console = self.clone();
                        let result =
                            tokio::task::spawn_blocking(move || console.execute(command)).await;
                        output(
                            &result.unwrap_or_else(|_| "操作线程失败；状态需重新核对".to_owned()),
                        );
                        if quit {
                            return true;
                        }
                    }
                    Err(message) => output(&message),
                },
                Ok(None) => {
                    output("输入已结束：用户通道消失，正在关闭控制通道（授权记录仍保留在磁盘上）");
                    let _ = self.request_shutdown();
                    return false;
                }
                Err(error) => {
                    output(&format!("读取用户输入失败：{error}；正在关闭控制通道"));
                    let _ = self.request_shutdown();
                    return false;
                }
            }
        }
    }

    /// Human text for a pending pairing (used after the notice).
    pub fn pending_notice(&self) -> Option<String> {
        self.shared
            .pairing
            .lock()
            .ok()
            .and_then(|guard| match &*guard {
                PairingState::Pending(pending) => Some(format!(
                    "配对请求：{}（自报类型 {}）已连接到管理器；请核对客户端显示的配对码后输入",
                    pending.label, pending.kind
                )),
                _ => None,
            })
    }

    /// Structured state for the native settings page and the status bar.
    ///
    /// The channel is "running" here by construction: this console only exists
    /// while the host thread owns the pipe. The service wrapper overrides the
    /// state when the thread died, so a dead host cannot look alive.
    pub fn snapshot(&self) -> ControlHostSnapshot {
        let now = Instant::now();
        let (pending_pairing, clients) =
            match (self.shared.pairing.lock(), self.shared.registry.lock()) {
                (Ok(pairing), Ok(registry)) => {
                    let pending = match &*pairing {
                        PairingState::Pending(pending) if pending.expires_at > now => {
                            Some(PendingPairingInfo {
                                label: pending.label.clone(),
                                kind: pending.kind.clone(),
                                // Round up so a visible "1 秒" never means "already
                                // expired" to the person reading it.
                                expires_in_seconds: (pending.expires_at - now).as_secs().max(1),
                            })
                        }
                        _ => None,
                    };
                    let clients = registry
                        .public_list()
                        .into_iter()
                        .map(|client| PairedClientInfo {
                            client_id: client.client_id,
                            label: client.label,
                            kind: client.kind,
                            paired_at_ms: client.paired_at_ms,
                        })
                        .collect::<Vec<_>>();
                    (pending, clients)
                }
                // A poisoned lock means a panic while holding it. The page must show
                // "nothing known" rather than an invented client list.
                _ => (None, Vec::new()),
            };
        ControlHostSnapshot {
            channel: ControlChannelState::Running,
            enabled: self.shared.is_enabled(),
            paused: self.shared.is_paused(),
            connections: self.shared.connections.load(Ordering::SeqCst),
            inflight: self.shared.inflight_count(),
            paired_clients: clients.len(),
            pending_pairing,
            clients,
        }
    }

    /// Enable with a structured outcome.
    pub fn enable_feedback(&self) -> ControlFeedback {
        ControlFeedback::ok(self.enable())
    }

    /// Disable with a structured outcome.
    pub fn disable_feedback(&self) -> ControlFeedback {
        ControlFeedback::ok(self.disable())
    }

    /// One-click stop with a structured outcome.
    pub fn takeover_feedback(&self) -> ControlFeedback {
        ControlFeedback::ok(self.takeover())
    }

    /// Resume with a structured outcome.
    pub fn resume_feedback(&self) -> ControlFeedback {
        ControlFeedback::ok(self.resume_control())
    }

    /// Client snippet for one named local MCP client.
    ///
    /// The snippet always carries the data root the host actually serves. The pipe
    /// name is derived from that root and the user-scoped token, so a snippet
    /// without it would silently target the default root and every tool call would
    /// fail with `MANAGER_UNAVAILABLE` for an isolated or portable data directory.
    /// The label is what gives that client its own identity on the MCP side.
    pub fn client_config(&self, client_label: Option<&str>) -> ControlClientConfig {
        client_config_for_executable(
            std::env::current_exe().ok(),
            &self.shared.data_root,
            client_label,
        )
    }

    /// `taovm-cli pair` invocation for this manager's canonical root.
    ///
    /// Shared by the startup banner and the pairing-expiry/retry hints so a user
    /// copying a hint always gets the same data root the manager serves. The path is
    /// quoted, which keeps spaces and Chinese characters intact.
    pub fn pair_hint(&self) -> String {
        crate::pipe::cli_pair_hint(&self.shared.data_root)
    }

    /// Run a parsed console command. Shared by the CLI loop and tests so the
    /// text users see is the text tests assert on.
    pub fn execute(&self, command: ConsoleCommand) -> String {
        match command {
            ConsoleCommand::Status => self.status_text(),
            ConsoleCommand::Clients => self.clients_text(),
            ConsoleCommand::Approve(code) => self.approve(&code),
            ConsoleCommand::Deny => self.deny(),
            ConsoleCommand::Enable => self.enable(),
            ConsoleCommand::Disable => self.disable(),
            ConsoleCommand::Revoke(target) => self.revoke(&target),
            ConsoleCommand::MacosToolsPrepare(machine) => self.macos_tools_prepare(&machine),
            ConsoleCommand::MacosToolsRelease(machine) => self.macos_tools_release(&machine),
            ConsoleCommand::MacosToolsPair(machine) => self.macos_tools_pair(&machine),
            ConsoleCommand::MacosToolsStart {
                machine,
                archive_sha256,
                installer_sha256,
                directory,
            } => self.macos_tools_start(&machine, &archive_sha256, &installer_sha256, &directory),
            ConsoleCommand::Takeover => self.takeover(),
            ConsoleCommand::Resume => self.resume_control(),
            ConsoleCommand::Quit => self.request_shutdown(),
            ConsoleCommand::Help => console_help(),
        }
    }

    /// Explicit local preparation exposes only public bootstrap facts; the
    /// existing adapter owns the endpoint and does not open a pairing window.
    fn macos_tools_prepare(&self, machine: &str) -> String {
        let id = match MachineId::parse(machine) {
            Ok(id) => id,
            Err(_) => return "机器 UUID 无效".to_owned(),
        };
        match self.shared.backend.prepare_macos_tools(id) {
            Ok(info) => format!(
                "机器 UUID：{}\n宿主指纹：{}\nTools 固定端口：{}\n请用这些值为该机器制包；不代表来宾网络已验证。",
                info.machine_id, info.host_fingerprint, info.tools_port
            ),
            Err(error) => format!("准备失败：{error}"),
        }
    }

    /// Only an unused reservation is released; active guest connections and
    /// unrelated virtual machines are never stopped by this command.
    fn macos_tools_release(&self, machine: &str) -> String {
        let id = match MachineId::parse(machine) {
            Ok(id) => id,
            Err(_) => return "机器 UUID 无效".to_owned(),
        };
        match self.shared.backend.release_macos_tools(id) {
            Ok(()) => "已释放未接管的 Tools 端口预留".to_owned(),
            Err(error) => format!("释放失败：{error}"),
        }
    }

    /// The pairing code is displayed only on this locally owned user channel;
    /// opening the window still requires the existing confirmed-run checks.
    fn macos_tools_pair(&self, machine: &str) -> String {
        let id = match MachineId::parse(machine) {
            Ok(id) => id,
            Err(_) => return "机器 UUID 无效".to_owned(),
        };
        match self.shared.backend.guest_begin_pairing(id) {
            Ok(started) => format!(
                "请在该来宾的 Tools 终端手动输入一次性配对码：\n{}\n有效期 {} 秒；不会自动授权。",
                started.code.grouped,
                started.code.expires_in_ms / 1000
            ),
            Err(error) => format!("配对窗口未开启：{error}"),
        }
    }

    /// The host takes only the fixed two files from the selected directory;
    /// the manager re-reads the prepared identity and normal machine revision.
    fn macos_tools_start(
        &self,
        machine: &str,
        archive_sha256: &str,
        installer_sha256: &str,
        directory: &str,
    ) -> String {
        let id = match MachineId::parse(machine) {
            Ok(id) => id,
            Err(_) => return "机器 UUID 无效".to_owned(),
        };
        let root = PathBuf::from(directory);
        if !root.is_absolute() {
            return "包目录必须是绝对路径".to_owned();
        }
        let revision = match self.shared.backend.list_machines() {
            Ok(list) => match list.machines.into_iter().find(|machine| machine.id() == id) {
                Some(machine) => machine.revision(),
                None => return "找不到这台机器".to_owned(),
            },
            Err(error) => return format!("读取机器失败：{error}"),
        };
        let holder = match ClientHolder::new(ClientKind::Cli, "taovm-cli host") {
            Ok(holder) => holder,
            Err(error) => return format!("无法建立本地请求：{error}"),
        };
        let input = taovm_application::MacosToolsInput {
            archive: root.join("taovm-tools-macos-arm64.tar.gz"),
            archive_sha256: archive_sha256.to_owned(),
            installer: root.join("Install.command"),
            installer_sha256: installer_sha256.to_owned(),
            host_fingerprint: String::new(),
            tools_port: 0,
        };
        match self
            .shared
            .backend
            .start_machine_with_macos_tools_cancellable(
                id,
                revision,
                holder,
                &CancelToken::new(),
                input,
            ) {
            Ok(result) => format!(
                "启动已确认（代次 {}）；来宾是否识别介质仍须验证。",
                result.generation
            ),
            Err(error) => format!("介质启动未确认：{error}"),
        }
    }
}

/// Console help text. Kept next to the parser so a new command cannot be added
/// without documenting it.
pub fn console_help() -> String {
    [
        "控制通道命令：",
        "  enable              打开 AI 控制入口（每次启动默认关闭）",
        "  disable             关闭入口并请求取消在途请求（授权保留）",
        "  status              显示数据目录、入口、连接、授权与接管状态",
        "  clients             列出已配对客户端",
        "  revoke <id|all>     撤销一个或全部客户端授权（立即生效）",
        "  takeover            用户接管：暂停 AI 写入并请求取消在途请求",
        "  resume              恢复 AI 写入（入口仍需处于 enable）",
        "  <配对码>            批准等待中的配对请求（配对码显示在客户端窗口）",
        "  deny                拒绝等待中的配对请求",
        "  mac-tools prepare <机器UUID>  准备该机的宿主指纹和固定端口（不配对）",
        "  mac-tools start <机器UUID> <归档SHA256> <脚本SHA256> <包目录>  单次只读介质启动",
        "  mac-tools pair <机器UUID>     显示该机的一次性来宾配对码",
        "  mac-tools release <机器UUID>  释放未接管的端口预留",
        "  quit                关闭管理器",
    ]
    .join("\n")
}

/// Executable name of the local MCP server next to the desktop/CLI binary.
const MCP_EXECUTABLE: &str = if cfg!(windows) {
    "taovm-mcp.exe"
} else {
    "taovm-mcp"
};

/// Build the MCP client snippet for the directory of the running binary.
///
/// Why derive it at runtime instead of storing an install path: the desktop, CLI
/// and MCP server are built as siblings, and a path recorded at build time would
/// be wrong for a portable/relocated build. A missing sibling is reported as an
/// explicit placeholder rather than a plausible-looking path that cannot launch.
///
/// Why always pass `--data-root`: the control pipe name is derived from the data
/// root, so a snippet without it only works for the platform default. For an
/// isolated `--data-dir`/`--data-root` run the copied configuration would connect
/// to nothing.
///
/// Why `--client-label` is part of the snippet: one shared MCP identity would let
/// a single approval authorize every MCP host and one revocation disable them all.
/// The label is the identity selector — the MCP derives a stable per-client home
/// from it — and the server key repeats it so two clients in one configuration
/// file cannot overwrite each other. Without a name the snippet keeps a visible
/// placeholder; `taovm-mcp` refuses to run with it, so an unedited template fails
/// loudly instead of silently sharing a grant.
pub fn client_config_for_executable(
    current: Option<PathBuf>,
    data_root: &Path,
    client_label: Option<&str>,
) -> ControlClientConfig {
    let candidate = current
        .as_ref()
        .and_then(|path| path.parent())
        .map(|dir| dir.join(MCP_EXECUTABLE));
    let command = candidate.filter(|path| path.is_file());
    let command_text = command
        .as_ref()
        .map(|path| path.display().to_string())
        .unwrap_or_else(|| format!("<TaoVM 安装目录>\\{MCP_EXECUTABLE}"));
    let root = crate::pipe::canonical_root(data_root).unwrap_or_else(|_| {
        // The directory may be gone (a stale startup failure). Still avoid handing
        // another process a relative path: resolve it against this process's cwd,
        // which is the only working directory known here.
        if data_root.is_absolute() {
            data_root.to_path_buf()
        } else {
            std::env::current_dir()
                .map(|cwd| cwd.join(data_root))
                .unwrap_or_else(|_| data_root.to_path_buf())
        }
    });
    let root_text = root.display().to_string();
    let label = client_label
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or("<客户端名称>");
    // The key is display-only; JSON keys may contain Chinese, so the name is used
    // as typed and two differently named clients stay separate entries. The map is
    // built explicitly because `json!` treats an unquoted key as a literal name,
    // not as the value of a variable.
    let server_key = format!("taovm-{label}");
    let mut servers = serde_json::Map::new();
    servers.insert(
        server_key,
        json!({
            "command": command_text,
            "args": ["--stdio", "--data-root", root_text, "--client-label", label],
        }),
    );
    let document = json!({ "mcpServers": servers });
    ControlClientConfig {
        command: command.as_ref().map(|path| path.display().to_string()),
        data_root: root_text,
        json: serde_json::to_string_pretty(&document).unwrap_or_else(|_| "{}".to_owned()),
    }
}

/// Accept loop. Owns the listening instance and creates the next one after each
/// accepted connection so a new client never waits for a running request.
async fn accept_loop(
    shared: Arc<Shared>,
    mut listener: PipeServer,
    pipe_name: String,
) -> Result<(), ControlError> {
    let mut shutdown = shared.shutdown.subscribe();
    loop {
        if *shutdown.borrow() {
            return Ok(());
        }
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    return Ok(());
                }
            }
            connected = listener.connect() => {
                if let Err(error) = connected {
                    let failure = ControlError::new(
                        codes::MANAGER_UNAVAILABLE,
                        format!("控制通道接受连接失败：{error}"),
                    );
                    record_fatal(&shared, &failure);
                    return Err(failure);
                }
                // Create the next instance before handing this one to a task, so
                // a second client does not have to wait for a running request.
                let next = match pipe::bind_next_server_pipe(&pipe_name) {
                    Ok(next) => next,
                    Err(error) => {
                        record_fatal(&shared, &error);
                        return Err(error);
                    }
                };
                let previous = std::mem::replace(&mut listener, next);
                let current = shared.connections.fetch_add(1, Ordering::SeqCst);
                if current >= MAX_CONNECTIONS {
                    shared.connections.fetch_sub(1, Ordering::SeqCst);
                    shared.say(format!(
                        "拒绝新连接：同时连接数已达 {MAX_CONNECTIONS} 上限"
                    ));
                    // Dropping the connected instance closes it without frames,
                    // which the client reports as "manager closed the channel".
                    continue;
                }
                let task = shared.clone();
                tokio::spawn(async move {
                    handle_connection(previous, task).await;
                });
            }
        }
    }
}

/// Record the first fatal accept error so `run` can return it after shutdown.
fn record_fatal(shared: &Shared, error: &ControlError) {
    shared.say(format!("控制通道停止接受连接：{}", error.render()));
    if let Ok(mut guard) = shared.fatal.lock()
        && guard.is_none()
    {
        *guard = Some(error.clone());
    }
    let _ = shared.shutdown.send_replace(true);
}

/// One connection: handshake, optional pairing, then sequential requests.
///
/// The connection counter is incremented by the accept loop (before the task is
/// spawned) and decremented here, so the limit reflects accepted connections
/// rather than only the ones that have finished their handshake.
async fn handle_connection(stream: PipeServer, shared: Arc<Shared>) {
    let (read_half, write_half) = tokio::io::split(stream);
    let mut reader = BufReader::new(read_half);
    let mut writer = write_half;
    // 连接编号是写入权的存活信号：持有型租约绑定它，本连接结束时按编号释放。
    // 编号从 1 开始单调递增，不复用，因此旧连接的“释放”不会误伤新连接。
    let connection = shared.next_connection.fetch_add(1, Ordering::SeqCst) + 1;
    let result = session(&mut reader, &mut writer, shared.clone(), connection).await;
    match result {
        Ok(()) => {}
        Err(error) => {
            // Client-facing failures are expected (unauthorized, malformed, closed
            // by peer). Only surface them when they carry information the user
            // needs; a clean EOF is not noise.
            if error.code() != codes::BAD_FRAME {
                shared.say(format!("连接结束：{}", error.render()));
            }
        }
    }
    // 纯客户端断开（EOF/管道错误/进程被杀）也走这里：立刻交回键鼠写入权，
    // 不等空闲超时。这是“连接断开不续期”的落地点。
    let released = shared.screen.release_connection(connection);
    shared.report_release("客户端连接结束", &released);
    shared.connections.fetch_sub(1, Ordering::SeqCst);
}

/// Read one frame with a deadline. `Ok(None)` is a clean disconnect.
///
/// The local buffer is only safe where this future is never raced; callers that
/// read while another future may finish use [`read_timed_into`].
async fn read_timed<T, R>(reader: &mut R, limit: Duration) -> Result<Option<T>, ControlError>
where
    T: serde::de::DeserializeOwned,
    R: AsyncBufRead + Unpin,
{
    let mut buffer = Vec::new();
    read_timed_into(reader, limit, &mut buffer).await
}

/// Read one frame with a deadline, keeping partial bytes in `buffer`.
///
/// Why the buffer is owned by the connection loop: the request loop reads the
/// next frame concurrently with the running request, and `tokio::select!` drops
/// the losing future. `read_until` leaves already-read bytes in the buffer it was
/// given, so a local buffer would lose them when the request finishes; a
/// persistent buffer lets the next read continue the same frame instead of
/// parsing a truncated line.
async fn read_timed_into<T, R>(
    reader: &mut R,
    limit: Duration,
    buffer: &mut Vec<u8>,
) -> Result<Option<T>, ControlError>
where
    T: serde::de::DeserializeOwned,
    R: AsyncBufRead + Unpin,
{
    match timeout(limit, read_frame_into(reader, buffer)).await {
        Ok(result) => result,
        Err(_) => Err(ControlError::new(codes::TIMEOUT, "等待对端消息超时")
            .with_hint("重新发起请求；管理器会关闭长时间空闲的连接")),
    }
}

/// Send a `bye` frame and return the error. Clients show the structured error
/// instead of a bare "connection closed".
async fn fail<W>(writer: &mut W, error: ControlError) -> ControlError
where
    W: AsyncWrite + Unpin,
{
    let _ = write_frame(
        writer,
        &ServerFrame::Bye {
            error: error.clone(),
        },
    )
    .await;
    error
}

/// Run the handshake. Returns an authenticated session; the pairing branch stays
/// on the same connection until the user decides.
async fn session<R, W>(
    reader: &mut R,
    writer: &mut W,
    shared: Arc<Shared>,
    connection: u64,
) -> Result<(), ControlError>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let first = read_timed(reader, HANDSHAKE_TIMEOUT).await?;
    let (v, client_id, client_nonce, label, kind, channel_proof) = match first {
        Some(ClientFrame::Hello {
            v,
            client_id,
            client_nonce,
            label,
            kind,
            channel_proof,
        }) => (v, client_id, client_nonce, label, kind, channel_proof),
        // A second launch of the same data root hands over one shortcut instead of
        // starting a second manager. It is answered by its own branch and never
        // reaches the client/pairing path.
        Some(ClientFrame::Handoff {
            v,
            client_nonce,
            channel_proof,
            path,
        }) => {
            return handoff_phase(writer, &shared, v, &client_nonce, &channel_proof, &path).await;
        }
        _ => {
            return Err(fail(
                writer,
                ControlError::new(codes::BAD_FRAME, "连接必须先发送 hello"),
            )
            .await);
        }
    };
    if v != PROTOCOL_VERSION {
        return Err(fail(
            writer,
            ControlError::new(
                codes::PROTOCOL_MISMATCH,
                format!("协议版本 {v} 与服务端 {PROTOCOL_VERSION} 不一致"),
            ),
        )
        .await);
    }
    let Some(client_id) = crate::wire::canonical_client_id(&client_id) else {
        return Err(fail(
            writer,
            ControlError::new(codes::BAD_FRAME, "客户端标识必须是规范 UUID"),
        )
        .await);
    };
    if !is_nonce(&client_nonce) {
        return Err(fail(
            writer,
            ControlError::new(codes::BAD_FRAME, "客户端随机数格式不正确"),
        )
        .await);
    }
    if parse_client_kind(&kind).is_none() {
        return Err(fail(
            writer,
            ControlError::new(codes::BAD_FRAME, "客户端类型必须是 cli 或 mcp"),
        )
        .await);
    }
    // User identity gate before anything else: the client must prove it can
    // decrypt this Windows user's DPAPI channel token. Another account cannot
    // produce this proof even if it reaches the pipe, and it must not learn
    // whether the entry is enabled from the failure.
    let expected_channel =
        crate::pipe::channel_proof(&shared.channel_token, &client_id, &client_nonce)?;
    if !proof_matches(&expected_channel, &channel_proof) {
        return Err(fail(
            writer,
            ControlError::new(
                codes::CHANNEL_USER_MISMATCH,
                "客户端无法证明与本管理器属于同一 Windows 用户",
            )
            .with_hint(
                "通道令牌由创建数据根的用户通过 DPAPI 保护；请用同一 Windows 账户启动客户端，\
                 或检查是否连接了另一个用户的数据根",
            ),
        )
        .await);
    }
    let label = normalize_label(&label);
    let server_nonce = fresh_nonce()?;

    // Default closed: running the manager does not open the AI entry. Checking
    // here (after our hello, before any challenge) gives the client a precise
    // error it can show the user instead of a dropped pipe.
    if !shared.is_enabled() {
        return Err(fail(
            writer,
            ControlError::new(codes::AI_CONTROL_STOPPED, "AI 控制入口未启用")
                .with_hint(
                    "请本机用户在 TaoVM 设置 → AI 与 MCP 中启用控制通道（或 taovm-cli host 窗口执行 enable）；启用后仍需逐个客户端配对",
                ),
        )
        .await);
    }

    match shared.authorization(&client_id) {
        ClientAuthorization::Paired {
            label,
            kind,
            paired_at_ms,
        } => {
            write_frame(
                writer,
                &ServerFrame::Challenge {
                    server_nonce: server_nonce.clone(),
                    protocol: PROTOCOL_VERSION,
                },
            )
            .await?;
            let Some(ClientFrame::Auth { proof }) = read_timed(reader, HANDSHAKE_TIMEOUT).await?
            else {
                return Err(
                    fail(writer, ControlError::new(codes::BAD_FRAME, "期望认证消息")).await,
                );
            };
            let secret = {
                let registry = shared
                    .registry
                    .lock()
                    .map_err(|_| ControlError::new(codes::INTERNAL, "授权状态不可用"))?;
                let record = registry
                    .get(&client_id)
                    .ok_or_else(|| ControlError::new(codes::PAIRING_REQUIRED, "客户端未配对"))?;
                record.secret_bytes()?
            };
            let expected = auth_proof(&secret, &client_id, &client_nonce, &server_nonce)?;
            if !proof_matches(&expected, &proof) {
                return Err(fail(
                    writer,
                    ControlError::new(codes::PAIRING_REQUIRED, "配对凭据校验失败")
                        .with_hint("客户端身份文件与管理器记录不一致；撤销后重新配对"),
                )
                .await);
            }
            write_frame(
                writer,
                &ServerFrame::Ready {
                    client_id: client_id.clone(),
                },
            )
            .await?;
            let session = Session {
                client_id,
                label,
                kind: parse_client_kind(&kind)
                    .ok_or_else(|| ControlError::new(codes::INTERNAL, "客户端类型无效"))?,
                paired_at_ms,
            };
            request_loop(reader, writer, &shared, session, connection).await
        }
        // A revoked client is not dead-ended: it can ask for pairing again, and a
        // new user approval clears the marker. The `revoked` flag lets a plain
        // call report the precise reason instead of "never paired".
        ClientAuthorization::Revoked => {
            write_frame(
                writer,
                &ServerFrame::Unpaired {
                    reason: "授权已被用户撤销；重新批准后可继续".to_owned(),
                    server_nonce: server_nonce.clone(),
                    revoked: true,
                },
            )
            .await?;
            pairing_phase(
                reader,
                writer,
                &shared,
                connection,
                &client_id,
                &label,
                &kind,
                &server_nonce,
            )
            .await
        }
        ClientAuthorization::Unknown => {
            write_frame(
                writer,
                &ServerFrame::Unpaired {
                    reason: "本客户端尚未配对".to_owned(),
                    server_nonce: server_nonce.clone(),
                    revoked: false,
                },
            )
            .await?;
            pairing_phase(
                reader,
                writer,
                &shared,
                connection,
                &client_id,
                &label,
                &kind,
                &server_nonce,
            )
            .await
        }
    }
}

/// Answer a second-launch hand-off.
///
/// This path is deliberately narrow, and the narrowness is the authorization
/// argument:
///
/// * the only identity claim is the channel-token proof (same Windows user, same
///   data root). No paired secret, no client id, no registry record, no
///   [`codes::AI_CONTROL_STOPPED`] gate: a host shortcut belongs to the user, not to
///   AI control, so it must reach the workbench even while that entry is closed;
/// * the payload is one absolute path, bounded to [`MAX_HANDOFF_PATH_CHARS`], and
///   the manager re-reads it through the same strict `taovm.host-shortcut` parser a
///   cold start uses (size limit, no links, `deny_unknown_fields`);
/// * the outcome is only "queued for the user's confirmation". Nothing is opened,
///   no machine is touched and no authorization is granted, so a same-user process
///   cannot use this frame to act on its own;
/// * one frame per connection: the answer closes the channel instead of leaving a
///   session that could be reused for a second request.
async fn handoff_phase<W>(
    writer: &mut W,
    shared: &Arc<Shared>,
    version: u32,
    client_nonce: &str,
    channel_proof: &str,
    path: &str,
) -> Result<(), ControlError>
where
    W: AsyncWrite + Unpin,
{
    if version != PROTOCOL_VERSION {
        return Err(fail(
            writer,
            ControlError::new(
                codes::PROTOCOL_MISMATCH,
                format!("协议版本 {version} 与服务端 {PROTOCOL_VERSION} 不一致"),
            ),
        )
        .await);
    }
    if !crate::wire::is_nonce(client_nonce) {
        return Err(fail(
            writer,
            ControlError::new(codes::BAD_FRAME, "客户端随机数格式不正确"),
        )
        .await);
    }
    let expected = crate::pipe::channel_proof(
        &shared.channel_token,
        crate::pipe::HANDOFF_PROOF_ID,
        client_nonce,
    )?;
    if !proof_matches(&expected, channel_proof) {
        return Err(fail(
            writer,
            ControlError::new(
                codes::CHANNEL_USER_MISMATCH,
                "交接请求无法证明与本管理器属于同一 Windows 用户",
            )
            .with_hint("用创建该数据根的 Windows 账户启动；快捷方式交接不接受其他用户或其他数据根"),
        )
        .await);
    }
    let invalid_path = path.is_empty()
        || path.chars().count() > crate::wire::MAX_HANDOFF_PATH_CHARS
        || path.chars().any(|character| character.is_control())
        || !std::path::Path::new(path).is_absolute();
    if invalid_path {
        return Err(fail(
            writer,
            ControlError::new(codes::BAD_FRAME, "快捷方式交接只接受一个绝对文件路径")
                .with_hint("重新从“管理应用”导出快捷方式；手工改写的路径不会被接受"),
        )
        .await);
    }
    // The manager reads and validates the document. It is bounded to 16 KiB but it
    // is still file I/O, so it runs off the host runtime like every other
    // operation; a stuck network path cannot stall the accept loop.
    let backend = shared.backend.clone();
    let requested = path.to_owned();
    let queued =
        tokio::task::spawn_blocking(move || backend.apps_queue_shortcut_handoff(requested))
            .await
            .map_err(|_| ControlError::new(codes::INTERNAL, "快捷方式交接任务异常终止"))?;
    let (queued_ok, message) = match queued {
        Ok(shortcut) => (
            true,
            format!(
                "已交给正在运行的管理器：{}（等待用户确认，未打开）",
                shortcut.label()
            ),
        ),
        Err(error) => (false, error.message().to_owned()),
    };
    // The user-facing line stays in the host log so a support bundle shows whether
    // a hand-off arrived. It carries the label or the refusal reason, never the
    // descriptor path.
    shared.say(if queued_ok {
        "已接收第二次启动的快捷方式请求（等待用户确认）".to_owned()
    } else {
        format!("拒绝了第二次启动的快捷方式请求：{message}")
    });
    write_frame(
        writer,
        &ServerFrame::HandoffAccepted {
            queued: queued_ok,
            message,
        },
    )
    .await
}

/// One-time pairing on the same connection.
///
/// The pending request is tied to this connection: if it disconnects, the entry
/// is dropped and the code cannot be approved later. Approval writes the registry
/// (one grant for all current and future machines) and the connection continues as
/// an authenticated session without reconnecting.
#[allow(clippy::too_many_arguments)]
async fn pairing_phase<R, W>(
    reader: &mut R,
    writer: &mut W,
    shared: &Arc<Shared>,
    connection: u64,
    client_id: &str,
    label: &str,
    kind: &str,
    server_nonce: &str,
) -> Result<(), ControlError>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let Some(ClientFrame::Pair {
        server_nonce: echoed,
        client_id: pair_id,
        secret,
        // The hello frame's label is used (normalized once); the pairing message
        // repeats it only so a human can compare both sides when debugging.
        label: _repeated_label,
        kind: pair_kind,
    }) = read_timed(reader, PAIRING_TTL).await?
    else {
        return Err(fail(
            writer,
            ControlError::new(codes::PAIRING_REQUIRED, "等待配对请求失败").with_hint(format!(
                "客户端运行 {} 重新发起配对",
                pipe::cli_pair_hint(&shared.data_root)
            )),
        )
        .await);
    };
    if echoed != server_nonce || pair_id != client_id {
        return Err(fail(
            writer,
            ControlError::new(codes::BAD_FRAME, "配对消息与本连接不一致")
                .with_hint("重新发起配对；过期的配对消息不会被接受"),
        )
        .await);
    }
    if pair_kind != kind {
        return Err(fail(
            writer,
            ControlError::new(codes::BAD_FRAME, "配对消息中的客户端类型不一致"),
        )
        .await);
    }
    let Some(secret_bytes) = secret::from_hex(&secret) else {
        return Err(fail(
            writer,
            ControlError::new(codes::BAD_FRAME, "配对密钥格式不正确"),
        )
        .await);
    };
    if secret_bytes.len() != secret::SECRET_BYTES {
        return Err(fail(
            writer,
            ControlError::new(codes::BAD_FRAME, "配对密钥长度不正确"),
        )
        .await);
    }

    let code = secret::new_pairing_code()?;
    // Decide under the lock, but never await while holding it: a mutex guard is
    // not `Send`, and holding it across the acknowledgement would also stall the
    // console while a pipe write is blocked.
    let busy = {
        let mut guard = shared
            .pairing
            .lock()
            .map_err(|_| ControlError::new(codes::INTERNAL, "授权状态不可用"))?;
        if matches!(*guard, PairingState::Pending(_)) {
            true
        } else {
            *guard = PairingState::Pending(PendingPairing {
                client_id: client_id.to_owned(),
                label: normalize_label(label),
                kind: kind.to_owned(),
                secret: Zeroizing::new(secret),
                code: code.clone(),
                expires_at: Instant::now() + PAIRING_TTL,
                attempts: 0,
            });
            false
        }
    };
    if busy {
        return Err(fail(
            writer,
            ControlError::new(codes::PAIRING_BUSY, "已有另一个配对请求等待用户批准")
                .with_hint("等用户在管理器中处理当前请求后再配对"),
        )
        .await);
    }
    write_frame(
        writer,
        &ServerFrame::PairPending {
            code: code.to_string(),
            expires_in_ms: PAIRING_TTL.as_millis() as u64,
        },
    )
    .await?;
    shared.say(format!(
        "配对请求：{label}（自报类型 {kind}）请求长期操作全部虚拟机；请在客户端查看配对码后输入本窗口"
    ));

    let deadline = Instant::now() + PAIRING_TTL;
    loop {
        // The user may disable the entry while a pairing request is waiting.
        if !shared.is_enabled() {
            shared.abandon_pairing(client_id);
            return Err(fail(
                writer,
                ControlError::new(codes::AI_CONTROL_STOPPED, "AI 控制入口已由用户关闭")
                    .with_hint("重新 enable 后再发起配对"),
            )
            .await);
        }
        match shared.pairing_verdict(client_id) {
            PairingVerdict::Pending => {}
            PairingVerdict::Approved => {
                write_frame(
                    writer,
                    &ServerFrame::PairState {
                        state: PairState::Approved,
                    },
                )
                .await?;
                // Reload the approved record so the session uses the name the
                // user actually saw, not the per-request claim.
                let session = match shared.authorization(client_id) {
                    ClientAuthorization::Paired {
                        label,
                        kind,
                        paired_at_ms,
                    } => Session {
                        client_id: client_id.to_owned(),
                        label,
                        kind: parse_client_kind(&kind)
                            .ok_or_else(|| ControlError::new(codes::INTERNAL, "客户端类型无效"))?,
                        paired_at_ms,
                    },
                    _ => {
                        return Err(fail(
                            writer,
                            ControlError::new(codes::AUTHORIZATION_REVOKED, "配对在批准后立即失效"),
                        )
                        .await);
                    }
                };
                return request_loop(reader, writer, shared, session, connection).await;
            }
            PairingVerdict::Denied { code, message } => {
                let _ = write_frame(
                    writer,
                    &ServerFrame::PairState {
                        state: PairState::Denied,
                    },
                )
                .await;
                shared.say(format!("配对未通过：{message}"));
                return Err(fail(writer, ControlError::new(code, message)).await);
            }
            PairingVerdict::Expired => {
                let _ = write_frame(
                    writer,
                    &ServerFrame::PairState {
                        state: PairState::Expired,
                    },
                )
                .await;
                shared.say("配对请求超时，已作废");
                return Err(fail(
                    writer,
                    ControlError::new(codes::PAIRING_EXPIRED, "配对窗口已结束").with_hint(format!(
                        "重新运行 {}，并在两分钟内由用户在管理器窗口输入配对码",
                        pipe::cli_pair_hint(&shared.data_root)
                    )),
                )
                .await);
            }
        }
        if Instant::now() >= deadline {
            let _ = write_frame(
                writer,
                &ServerFrame::PairState {
                    state: PairState::Expired,
                },
            )
            .await;
            shared.abandon_pairing(client_id);
            return Err(fail(
                writer,
                ControlError::new(codes::PAIRING_EXPIRED, "配对窗口已结束"),
            )
            .await);
        }
        // Read the client's poll (or notice a disconnect), then loop. The polling
        // interval bounds how quickly the user's decision reaches the client.
        match read_timed(reader, PAIRING_POLL).await {
            Ok(Some(ClientFrame::PairPoll)) => {}
            Ok(Some(_)) => {
                shared.abandon_pairing(client_id);
                return Err(fail(
                    writer,
                    ControlError::new(codes::BAD_FRAME, "配对期间只接受 pair_poll"),
                )
                .await);
            }
            Ok(None) => {
                shared.abandon_pairing(client_id);
                return Err(ControlError::new(codes::BAD_FRAME, "客户端在配对期间断开"));
            }
            Err(error) if error.code() == codes::TIMEOUT => {}
            Err(error) => {
                shared.abandon_pairing(client_id);
                return Err(error);
            }
        }
    }
}

/// Sequential request loop. Only one request runs at a time; the reader is used
/// concurrently to observe `cancel` for that request.
async fn request_loop<R, W>(
    reader: &mut R,
    writer: &mut W,
    shared: &Arc<Shared>,
    session: Session,
    connection: u64,
) -> Result<(), ControlError>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut next_sequence: u64 = 1;
    // One buffer for the whole connection. A request read can be cancelled by the
    // `select!` inside `run_request`; keeping partial bytes here lets the next
    // read finish the same frame instead of parsing a truncated line.
    let mut read_buffer = Vec::new();
    loop {
        let frame = match read_timed_into(reader, IDLE_TIMEOUT, &mut read_buffer).await {
            Ok(Some(frame)) => frame,
            Ok(None) => return Ok(()),
            Err(error) if error.code() == codes::TIMEOUT => {
                return Err(fail(writer, error).await);
            }
            Err(error) => return Err(fail(writer, error).await),
        };
        let (n, op, args) = match frame {
            ClientFrame::Request { n, op, args } => (n, op, args),
            // A stray cancel with no running request is harmless; acknowledging
            // nothing keeps the client's state machine simple.
            ClientFrame::Cancel { .. } => continue,
            _ => {
                return Err(fail(
                    writer,
                    ControlError::new(codes::BAD_FRAME, "认证后只接受 request 或 cancel"),
                )
                .await);
            }
        };
        if n != next_sequence {
            return Err(fail(
                writer,
                ControlError::new(
                    codes::BAD_FRAME,
                    format!("请求序号不连续：期望 {next_sequence}，收到 {n}"),
                )
                .with_hint("同一连接上的请求序号必须从 1 开始逐次递增，防止重放"),
            )
            .await);
        }
        next_sequence += 1;

        // The user may close the entry while a connection is open. Closing the
        // connection (instead of silently serving reads) keeps "entry closed"
        // unambiguous for the client.
        if !shared.is_enabled() {
            return Err(fail(
                writer,
                ControlError::new(codes::AI_CONTROL_STOPPED, "AI 控制入口已由用户关闭")
                    .with_hint("请用户在 TaoVM 设置 → AI 与 MCP 中重新启用，然后重新连接"),
            )
            .await);
        }

        // Revocation may have happened while this connection was idle.
        let authorization = shared.authorization(&session.client_id);
        let (label, kind, paired_at_ms) = match authorization {
            ClientAuthorization::Paired {
                label,
                kind,
                paired_at_ms,
            } => (label, kind, paired_at_ms),
            ClientAuthorization::Revoked | ClientAuthorization::Unknown => {
                shared.abandon_pairing(&session.client_id);
                return Err(fail(
                    writer,
                    ControlError::new(codes::AUTHORIZATION_REVOKED, "该客户端的授权已被用户撤销"),
                )
                .await);
            }
        };
        let session = Session {
            client_id: session.client_id.clone(),
            label,
            kind: parse_client_kind(&kind)
                .ok_or_else(|| ControlError::new(codes::INTERNAL, "客户端类型无效"))?,
            paired_at_ms,
        };

        let Some(operation) = ControlOp::parse(&op) else {
            write_frame(
                writer,
                &response_frame(
                    n,
                    None,
                    Err(ControlError::new(
                        codes::UNKNOWN_OPERATION,
                        format!("不支持的操作 `{op}`"),
                    )
                    .with_hint(
                        "用 control_status 查看可用操作；破坏性、共享目录与任意命令不在控制接口范围内",
                    )),
                ),
            )
            .await?;
            continue;
        };

        let reply = run_request(
            reader,
            &mut read_buffer,
            shared,
            &session,
            connection,
            n,
            operation,
            args,
        )
        .await;
        match reply {
            RequestReply::Done(outcome) => {
                // 帧上限来自操作目录，不来自负载：截图类操作（`screen_capture` /
                // `screen_region`）是唯一允许超过协议帧上限的应答（一张静止画面或
                // 它的一块区域），其余应答仍受 128 KiB 约束。
                // 响应先经统一脱敏层，再按该操作的上限写帧；截图类应答若最终 JSON
                // 帧仍超限，由写入助手换成结构化错误而不是关闭连接。
                let limit = operation.response_limit();
                let frame = response_frame(n, Some(operation), outcome);
                write_response_with_limit(writer, operation, n, frame, limit).await?;
            }
            RequestReply::InDoubt(error) => {
                // The use case is still finishing after we stopped waiting. Report
                // the timeout/cancel, then close the connection: allowing another
                // write here would permit two commits in unknown order, and the
                // request stays tracked so revoke/takeover can still stop it.
                let _ = write_frame(
                    writer,
                    &response_frame(n, Some(operation), Err(error.clone())),
                )
                .await;
                return Err(error);
            }
        }
    }
}

/// How a request ended relative to this connection.
enum RequestReply {
    /// The use case returned; the connection may serve the next request.
    Done(Result<serde_json::Value, ControlError>),
    /// We stopped waiting (deadline, disconnect, protocol violation). The use case
    /// may still be running, so the connection must close and the in-flight entry
    /// stays registered until the task actually finishes.
    InDoubt(ControlError),
}

/// 远程登录写请求超时或断开时可能已派发，不能返回暗示未提交的普通取消。
fn in_doubt_error(operation: ControlOp, error: ControlError) -> ControlError {
    if matches!(
        operation,
        ControlOp::RemoteLoginEnable | ControlOp::RemoteLoginDisable
    ) {
        ControlError::new(
            codes::REMOTE_LOGIN_OUTCOME_UNKNOWN,
            format!("{}：远程登录请求可能已生效，最终结果未知", error.code()),
        )
        .with_hint("恢复控制后先查询远程登录状态，再决定是否重试")
    } else {
        error
    }
}

/// 统一外发出口：成功数据与错误文本都过一遍脱敏层。
///
/// 为什么放在这里而不是逐个操作：`dispatch` 里每个字段都可能承载来自磁盘的文本
/// （不可信的进度/清单/安装记录），只要有一个漏掉，宿主目录就会跟着 AI 对话离开
/// 这台机器。出口只有一个，规则也就只有一条。
pub(crate) fn response_frame(
    n: u64,
    operation: Option<ControlOp>,
    outcome: Result<serde_json::Value, ControlError>,
) -> ServerFrame {
    match outcome {
        Ok(mut data) => {
            redact_response(operation, &mut data);
            ServerFrame::Response {
                n,
                ok: true,
                data,
                error: None,
            }
        }
        Err(error) => ServerFrame::Response {
            n,
            ok: false,
            data: serde_json::json!(null),
            error: Some(error.redacted()),
        },
    }
}

/// 按操作目录的最终 JSON 帧上限写出一个应答，并在截图超限时保持连接可用。
///
/// 为什么在序列化之后判断：`MAX_CAPTURE_FRAME_BYTES` 约束的是整条 `ServerFrame`
/// JSON（含 `t/n/ok/data` 外层、元数据与换行），不是单独的 base64 长度。截图
/// 编码阶段按像素流提前拦截超过预算的图，但 base64 落在预算内、加上 JSON 信封
/// 后越界的窄边界只能在最终序列化时准确判定。此时若把 `FRAME_TOO_LARGE` 原样
/// 抛给连接循环，客户端只会看到断线；这里释放大图载荷并写一个小的结构化
/// `SCREEN_CAPTURE_TOO_LARGE` 错误应答，调用方可在同一连接继续下一次请求。
/// 非截图操作与错误路径不变：
/// - 只有 `operation.is_screenshot()` 且 `FRAME_TOO_LARGE` 走回退；
/// - 回退前 `write_frame_with_limit` 尚未写出任何字节（先序列化检查再写入）；
/// - 回退应答本身同样受上限校验，不会再次越界或输出半帧。
pub(crate) async fn write_response_with_limit<W: AsyncWrite + Unpin>(
    writer: &mut W,
    operation: ControlOp,
    n: u64,
    frame: ServerFrame,
    limit: usize,
) -> Result<(), ControlError> {
    match write_frame_with_limit(writer, &frame, limit).await {
        Ok(()) => Ok(()),
        Err(error) if error.code() == codes::FRAME_TOO_LARGE && operation.is_screenshot() => {
            // 先释放超限帧里的图像载荷，再写小错误帧，避免下一次调用前仍占着大缓冲。
            drop(frame);
            let error = crate::screen::capture_too_large_error(
                operation == ControlOp::ScreenRegion,
                None,
                limit,
            );
            let fallback = response_frame(n, Some(operation), Err(error));
            write_frame_with_limit(writer, &fallback, limit).await
        }
        Err(error) => Err(error),
    }
}

/// 判断分块字段是否是合法且有界 base64；只有符合协议内容形状的字段才能跳过脱敏。
fn bounded_content_base64(value: &serde_json::Value) -> bool {
    use base64::Engine as _;
    let Some(text) = value.as_str() else {
        return false;
    };
    const MAX_ENCODED: usize = 21_848;
    if text.len() > MAX_ENCODED {
        return false;
    }
    base64::engine::general_purpose::STANDARD
        .decode(text)
        .is_ok_and(|bytes| bytes.len() <= 16 * 1024)
}

/// 对一份响应做统一脱敏，但按操作白名单跳过不透明二进制/文件内容载荷。
///
/// 为什么需要例外：`screen_capture`/`screen_region` 的 `image.base64` 是 PNG 字节，
/// `file_read`/`file_download` 的顶层 `data_base64` 是文件分块（例如 `0xFF`
/// 编码为 `/w==`、JPEG 分块以 `/9j/` 开头）。路径规则会把其中的 `/…` 当成
/// Unix 路径替换，静默破坏分块并使摘要不匹配。例外必须同时满足：
/// - 操作名精确匹配且字段位置精确（顶层 `data_base64` 或 `image.base64`）；
/// - 文件分块必须是合法且有界的 base64，不能借同名字段让任意文本绕过脱敏。
///
/// 其余字段与所有其它操作继续走统一脱敏。
pub(crate) fn redact_response(operation: Option<ControlOp>, data: &mut serde_json::Value) {
    let mut saved_file_chunk = None;
    if matches!(
        operation,
        Some(ControlOp::FileRead | ControlOp::FileDownload)
    ) && data.get("data_base64").is_some_and(bounded_content_base64)
    {
        saved_file_chunk = data
            .as_object_mut()
            .and_then(|object| object.remove("data_base64"));
    }
    let saved_image = if matches!(
        operation,
        Some(ControlOp::ScreenCapture | ControlOp::ScreenRegion)
    ) {
        data.get_mut("image")
            .and_then(serde_json::Value::as_object_mut)
            .and_then(|image| {
                image
                    .get_mut("base64")
                    .filter(|value| value.is_string())
                    .map(|value| std::mem::replace(value, serde_json::Value::Null))
            })
    } else {
        None
    };
    crate::redact::redact_value(data);
    if let Some(payload) = saved_image
        && let Some(image) = data
            .get_mut("image")
            .and_then(serde_json::Value::as_object_mut)
    {
        image.insert("base64".to_owned(), payload);
    }
    if let Some(payload) = saved_file_chunk
        && let Some(object) = data.as_object_mut()
    {
        object.insert("data_base64".to_owned(), payload);
    }
}

/// Execute one request on the blocking pool and watch for cancellation.
///
/// The manager API is synchronous by design (see `WorkbenchBackend`), so the call
/// runs on `spawn_blocking`. While it runs, the connection keeps reading: a
/// `cancel` frame, a disconnect or the deadline sets the shared token, which the
/// use case checks at its next safe point (the host probe checks between scripts
/// and hashing chunks).
///
/// 八个参数是连接上下文（reader/缓冲区/shared/session/连接号/序号/操作/参数）各一项，
/// 包成结构体只会把同一组值搬一次家。
#[allow(clippy::too_many_arguments)]
async fn run_request<R>(
    reader: &mut R,
    read_buffer: &mut Vec<u8>,
    shared: &Arc<Shared>,
    session: &Session,
    connection: u64,
    sequence: u64,
    operation: ControlOp,
    args: serde_json::Value,
) -> RequestReply
where
    R: AsyncBufRead + Unpin,
{
    let cancel = CancelToken::new();
    shared.register_inflight(&session.client_id, sequence, &cancel);
    let context = DispatchContext {
        backend: shared.backend.clone(),
        registry: shared.registry.clone(),
        screen: shared.screen.clone(),
        connection,
        caller: Caller {
            client_id: session.client_id.clone(),
            label: session.label.clone(),
            kind: session.kind,
            paired_at_ms: session.paired_at_ms,
        },
        cancel: cancel.clone(),
        enabled: shared.is_enabled(),
        paused: shared.is_paused(),
        probe_gate: shared.probe_gate.clone(),
        policy: shared.policy.clone(),
    };

    let work = tokio::task::spawn_blocking(move || dispatch(operation, args, &context));
    let deadline = tokio::time::Instant::now() + MAX_REQUEST_TIMEOUT;
    let mut work = work;
    // `Some(error)` means we stopped waiting while the use case may still run.
    let mut stopped_early: Option<ControlError> = None;
    let outcome: Result<serde_json::Value, ControlError> = loop {
        tokio::select! {
            joined = &mut work => {
                break match joined {
                    Ok(Ok(value)) => Ok(value),
                    Ok(Err(error)) => Err(error),
                    Err(error) => Err(ControlError::new(
                        codes::INTERNAL,
                        format!("请求执行任务异常终止：{error}"),
                    )),
                };
            }
            next = read_timed_into(reader, MAX_REQUEST_TIMEOUT, &mut *read_buffer) => {
                match next {
                    Ok(Some(ClientFrame::Cancel { n })) if n == sequence => {
                        cancel.cancel();
                        // Recorded for the user: "one-click stop AI control" needs
                        // evidence of what was stopped. The MCP SDK drops the
                        // response for a cancelled request, so this console line is
                        // the observable confirmation that the token was set while
                        // the use case was still running.
                        shared.say(format!(
                            "已收到取消请求：{}（序号 {sequence}）",
                            operation.wire()
                        ));
                        // Keep waiting for the use case to observe the token and
                        // return its own error, so the client sees the real state.
                    }
                    Ok(Some(ClientFrame::Cancel { n })) => {
                        cancel.cancel();
                        let error = ControlError::new(
                            codes::BAD_FRAME,
                            format!("取消消息引用了不存在的请求 {n}"),
                        );
                        stopped_early = Some(error.clone());
                        break Err(error);
                    }
                    Ok(Some(_)) => {
                        cancel.cancel();
                        let error = ControlError::new(
                            codes::BAD_FRAME,
                            "上一请求未完成时不能发送新请求",
                        );
                        stopped_early = Some(error.clone());
                        break Err(error);
                    }
                    Ok(None) => {
                        cancel.cancel();
                        let error = ControlError::new(
                            codes::CANCELLED,
                            "客户端在执行过程中断开，请求已取消",
                        );
                        shared.say(format!(
                            "客户端断开时 {} 仍在执行，已请求取消并保留跟踪",
                            operation.wire()
                        ));
                        stopped_early = Some(error.clone());
                        break Err(error);
                    }
                    Err(error) => {
                        cancel.cancel();
                        stopped_early = Some(error.clone());
                        break Err(error);
                    }
                }
            }
            _ = tokio::time::sleep_until(deadline) => {
                cancel.cancel();
                let error = ControlError::new(
                    codes::TIMEOUT,
                    format!(
                        "请求超过 {} 秒服务端上限，已请求取消",
                        MAX_REQUEST_TIMEOUT.as_secs()
                    ),
                )
                .with_hint("长任务应通过 task_cancel 管理；控制通道不等待无界操作");
                shared.say(format!(
                    "请求 {} 超过服务端时限，已请求取消并保留跟踪",
                    operation.wire()
                ));
                stopped_early = Some(error.clone());
                break Err(error);
            }
        }
    };

    match stopped_early {
        // The use case returned: the entry can leave the in-flight set now.
        None => {
            shared.unregister_inflight(&session.client_id, sequence);
            RequestReply::Done(outcome)
        }
        // The use case may still be running. Keep the in-flight entry (so revoke
        // and takeover can still cancel it) and unregister only after the blocking
        // task actually finishes. The caller closes the connection.
        Some(error) => {
            let reaper = shared.clone();
            let client_id = session.client_id.clone();
            tokio::spawn(async move {
                let _ = work.await;
                reaper.unregister_inflight(&client_id, sequence);
            });
            RequestReply::InDoubt(in_doubt_error(operation, error))
        }
    }
}

#[cfg(test)]
mod remote_login_tests {
    use super::*;

    /// 服务端停止等待写请求时必须提示结果未知；只读操作保留原错误。
    #[test]
    fn remote_login_timeout_is_not_reported_as_a_safe_cancel() {
        let original = ControlError::new(codes::TIMEOUT, "timeout");
        let result = in_doubt_error(ControlOp::RemoteLoginDisable, original.clone());
        assert_eq!(result.code(), codes::REMOTE_LOGIN_OUTCOME_UNKNOWN);
        assert!(!result.is_retryable());
        assert!(result.hint().unwrap_or_default().contains("查询"));
        assert_eq!(
            in_doubt_error(ControlOp::RemoteLoginStatus, original).code(),
            codes::TIMEOUT
        );
    }
}
