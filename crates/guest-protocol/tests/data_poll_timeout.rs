// @author kongweiguang
//! 真实 TLS 认证会话上的数据请求期限回归。
//!
//! 这里走完整的 `HostAuthority` + `GuestClient` 配对/会话/数据面路径，验证
//! 已认证连接上的响应延迟超过 IO 轮询切片但未达心跳总期限时仍能收到响应，
//! 以及无响应时按端到端期限失败且不自动重发、不阻断后续重连。

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::{SocketAddr, TcpListener};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use guest_protocol::application::{DataHandler, SessionDataContext};
use guest_protocol::crypto::RunSecret;
use guest_protocol::error::ProtocolResult;
use guest_protocol::guest::GuestClient;
use guest_protocol::host::{HostAuthority, ServeReport};
use guest_protocol::identity::{Identity, IdentityRole};
use guest_protocol::pairing::PairingToken;
use guest_protocol::secure_store::MemorySecureStore;
use guest_protocol::session::{ChannelPolicy, HeartbeatPolicy};
use serde_json::{Value, json};
use uuid::Uuid;

/// 构造轮询切片明显短于总心跳期限的测试策略。
///
/// 认证、握手与帧上限保持正常校验边界，只缩短等待以便在窄时限内区分
/// 500ms 内的 IO 轮询切片与协商的端到端心跳期限。
fn poll_timeout_policy(interval_ms: u64, timeout_ms: u64) -> ChannelPolicy {
    ChannelPolicy {
        heartbeat: HeartbeatPolicy::from_millis(interval_ms, timeout_ms).unwrap(),
        handshake_timeout: Duration::from_secs(2),
        frame_timeout: Duration::from_secs(2),
        pairing: guest_protocol::pairing::PairingPolicy {
            ttl: Duration::from_secs(10),
            max_attempts: 3,
        },
        max_concurrent_connections: 4,
    }
}

/// 延迟回显的数据处理器；记录调用次数以确认请求不会被重发。
struct DelayedEchoHandler {
    delay: Duration,
    calls: Arc<AtomicUsize>,
}

impl DataHandler for DelayedEchoHandler {
    /// 不改变数据面上下文；真实能力协商/会话绑定仍由 HostAuthority 完成。
    fn on_open(&mut self, _context: &SessionDataContext) -> ProtocolResult<()> {
        Ok(())
    }

    /// 先计数并睡眠超过轮询切片，再回显同一负载，模拟长耗时同步响应。
    fn on_data(&mut self, payload: &Value) -> ProtocolResult<Option<Value>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        thread::sleep(self.delay);
        Ok(Some(payload.clone()))
    }

    /// 会话关闭无需额外状态。
    fn on_close(&mut self) {}
}

/// 不返回任何数据的处理器；用于验证端到端期限与重连。
struct SilentHandler {
    calls: Arc<AtomicUsize>,
}

impl DataHandler for SilentHandler {
    /// 不改变数据面上下文。
    fn on_open(&mut self, _context: &SessionDataContext) -> ProtocolResult<()> {
        Ok(())
    }

    /// 计数但不返回响应，模拟宿主未完成的长任务；请求只到达一次。
    fn on_data(&mut self, _payload: &Value) -> ProtocolResult<Option<Value>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(None)
    }

    /// 会话关闭无需额外状态。
    fn on_close(&mut self) {}
}

/// 支持多连接的数据面测试宿主。
///
/// 第一条连接承载配对（`serve`），后续连接各自创建新的处理器并走
/// `serve_with_data`；保留并发 worker，使超时后重连仍可被接受并独立收尾。
struct DataHarness {
    addr: SocketAddr,
    authority: Arc<HostAuthority>,
    token: PairingToken,
    run_secret: RunSecret,
    stop: Arc<AtomicBool>,
    reports: Arc<Mutex<Vec<ProtocolResult<ServeReport>>>>,
    join: Option<JoinHandle<()>>,
    workers: Arc<Mutex<Vec<JoinHandle<()>>>>,
}

impl DataHarness {
    /// 启动监听并按连接序号分派配对会话或数据面会话。
    ///
    /// 处理器工厂每次创建独立处理器，避免跨会话共享可变状态；所有监听
    /// 只绑定回环随机端口，停止时置位并 join 线程。
    fn start<F>(policy: ChannelPolicy, factory: F) -> Self
    where
        F: Fn() -> Box<dyn DataHandler + Send> + Send + Sync + 'static,
    {
        let target = Uuid::new_v4();
        let secret = RunSecret::generate().unwrap();
        let authority = Arc::new(
            HostAuthority::open(
                Uuid::new_v4(),
                target,
                1,
                secret.clone(),
                Box::new(MemorySecureStore::new()),
                policy,
            )
            .unwrap(),
        );
        let token = PairingToken::generate().unwrap();
        authority.arm_pairing(token.clone()).unwrap();
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let reports = Arc::new(Mutex::new(Vec::new()));
        let workers = Arc::new(Mutex::new(Vec::new()));
        let factory = Arc::new(factory);
        let accept_stop = Arc::clone(&stop);
        let accept_authority = Arc::clone(&authority);
        let accept_reports = Arc::clone(&reports);
        let accept_workers = Arc::clone(&workers);
        let join = thread::spawn(move || {
            let mut first = true;
            while !accept_stop.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((tcp, _peer)) => {
                        let authority = Arc::clone(&accept_authority);
                        let stop = Arc::clone(&accept_stop);
                        let reports = Arc::clone(&accept_reports);
                        let factory = Arc::clone(&factory);
                        let is_pairing = std::mem::replace(&mut first, false);
                        let handle = thread::spawn(move || {
                            let result = if is_pairing {
                                authority.serve(tcp, stop)
                            } else {
                                let mut handler = factory();
                                authority.serve_with_data(tcp, stop, &mut *handler)
                            };
                            reports.lock().unwrap().push(result);
                        });
                        accept_workers.lock().unwrap().push(handle);
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            addr,
            authority,
            token,
            run_secret: secret,
            stop,
            reports,
            join: Some(join),
            workers,
        }
    }

    /// 等待宿主产生指定数量的会话报告，超时直接失败。
    fn wait_reports(&self, count: usize) -> Vec<ProtocolResult<ServeReport>> {
        let deadline = Instant::now() + Duration::from_secs(8);
        loop {
            {
                let reports = self.reports.lock().unwrap();
                if reports.len() >= count {
                    return reports.clone();
                }
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for {count} host reports"
            );
            thread::sleep(Duration::from_millis(10));
        }
    }
}

impl Drop for DataHarness {
    /// 停止监听并回收所有会话线程，避免测试结束后遗留回环线程。
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
        let workers = std::mem::take(&mut *self.workers.lock().unwrap());
        for worker in workers {
            let _ = worker.join();
        }
    }
}

/// 建立已配对的真实 TLS 来宾客户端，并返回客户端、目标机器与运行秘密。
fn paired_guest(harness: &DataHarness, policy: ChannelPolicy) -> (GuestClient, Uuid, RunSecret) {
    let target = harness.authority.target_machine_uuid();
    let secret = harness.run_secret.clone();
    let identity = Identity::generate(IdentityRole::Guest, target).unwrap();
    let mut client = GuestClient::new(
        identity,
        Box::new(MemorySecureStore::new()),
        harness.addr,
        policy,
    )
    .unwrap()
    .with_run_secret(secret.clone());
    client.pair(&harness.token).unwrap();
    (client, target, secret)
}

/// 回归：完整认证会话中响应延迟超过轮询切片但未达心跳总期限时必须成功，
/// 请求只到达宿主一次，且连接随后仍可完成心跳和正常关闭。
#[test]
fn authenticated_delayed_response_survives_poll_slice_without_resend() {
    let policy = poll_timeout_policy(50, 1200);
    let poll_slice = policy.heartbeat.poll_slice();
    let delay = Duration::from_millis(400);
    assert!(delay > poll_slice);
    let calls = Arc::new(AtomicUsize::new(0));
    let handler_calls = Arc::clone(&calls);
    let harness = DataHarness::start(policy, move || {
        Box::new(DelayedEchoHandler {
            delay,
            calls: Arc::clone(&handler_calls),
        })
    });
    let (mut client, _target, _secret) = paired_guest(&harness, policy);
    let mut session = client.open_session().unwrap();
    let payload = json!({"non_idempotent": true, "seq": 5});
    let started = Instant::now();
    let response = session.request_data(&payload).unwrap();
    let elapsed = started.elapsed();
    assert_eq!(response, payload);
    assert!(
        elapsed >= Duration::from_millis(350),
        "delayed response returned too early: {elapsed:?}"
    );
    assert!(elapsed < Duration::from_secs(3));
    assert_eq!(calls.load(Ordering::SeqCst), 1, "request must be sent once");
    session.ping(1).unwrap();
    session.wait_pong(1).unwrap();
    session.close().unwrap();
    harness.wait_reports(2);
}

/// 回归：完整认证会话中无响应时按端到端心跳期限失败，不重发请求；
/// 超时后同一客户端可重新建立会话并完成心跳。
#[test]
fn authenticated_missing_response_expires_and_allows_reconnect() {
    let policy = poll_timeout_policy(50, 700);
    let poll_slice = policy.heartbeat.poll_slice();
    let calls = Arc::new(AtomicUsize::new(0));
    let handler_calls = Arc::clone(&calls);
    let harness = DataHarness::start(policy, move || {
        Box::new(SilentHandler {
            calls: Arc::clone(&handler_calls),
        })
    });
    let (mut client, _target, _secret) = paired_guest(&harness, policy);
    let mut session = client.open_session().unwrap();
    let started = Instant::now();
    let error = session.request_data(&json!({"op": "silent"})).unwrap_err();
    let elapsed = started.elapsed();
    assert_eq!(error.code(), "heartbeat_timeout");
    assert_eq!(calls.load(Ordering::SeqCst), 1, "request must be sent once");
    assert!(
        elapsed >= Duration::from_millis(450),
        "idle timeout fired at poll slice {poll_slice:?}: {elapsed:?}"
    );
    assert!(elapsed < Duration::from_secs(3));
    drop(session);

    // 上一次会话失败后不自动重发请求，但客户端可以显式重建新会话。
    let mut reconnected = client.open_session().unwrap();
    reconnected.ping(1).unwrap();
    reconnected.wait_pong(1).unwrap();
    reconnected.close().unwrap();
    harness.wait_reports(3);
}
