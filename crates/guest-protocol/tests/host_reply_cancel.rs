// @author kongweiguang
//! 宿主活动会话回复发送阻塞期间，stop 与撤销必须在有界时间内生效。
//!
//! 使用真实回环 TCP + rustls 配对/活动会话：来宾持续发请求但不读取宿主的大
//! 回复，使宿主发送缓冲被占满；随后分别置位 stop 或撤销设备，验证宿主会话
//! 立刻按对应关闭原因结束，而不是停在阻塞写里等待心跳总期限。

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use guest_protocol::application::{DataHandler, SessionDataContext};
use guest_protocol::crypto::RunSecret;
use guest_protocol::error::ProtocolResult;
use guest_protocol::guest::GuestClient;
use guest_protocol::host::{HostAuthority, ServeOutcome, ServeReport};
use guest_protocol::identity::{Identity, IdentityRole};
use guest_protocol::pairing::PairingToken;
use guest_protocol::secure_store::MemorySecureStore;
use guest_protocol::session::{ChannelPolicy, HeartbeatPolicy};
use serde_json::{Value, json};
use uuid::Uuid;

const REQUEST_COUNT: usize = 600;

/// 心跳总期限设得足够长以暴露阻塞写问题，但测试只接受远小于它的取消延迟。
fn policy() -> ChannelPolicy {
    ChannelPolicy {
        heartbeat: HeartbeatPolicy::from_millis(50, 1_500).unwrap(),
        handshake_timeout: Duration::from_secs(3),
        frame_timeout: Duration::from_secs(3),
        pairing: guest_protocol::pairing::PairingPolicy {
            ttl: Duration::from_secs(3),
            max_attempts: 3,
        },
        max_concurrent_connections: 4,
    }
}

/// 数据处理器：每次请求都返回接近上限的大回复，快速填满不读回复的来宾方向。
struct LargeReplyHandler {
    replies: Arc<AtomicUsize>,
}

impl DataHandler for LargeReplyHandler {
    /// 活动会话打开不做额外限制，保持产品路径一致。
    fn on_open(&mut self, _context: &SessionDataContext) -> ProtocolResult<()> {
        Ok(())
    }

    /// 返回 45 KiB 级别负载，确保少量请求即可占满宿主发送缓冲。
    fn on_data(&mut self, _payload: &Value) -> ProtocolResult<Option<Value>> {
        let sequence = self.replies.fetch_add(1, Ordering::SeqCst) + 1;
        Ok(Some(json!({
            "op": "large_reply",
            "seq": sequence,
            "pad": "x".repeat(45_000),
        })))
    }

    /// 处理器没有额外资源需要清理。
    fn on_close(&mut self) {}
}

/// 等待宿主处理器响应计数稳定且低于已发送请求数，确认宿主确实阻塞在回复发送。
///
/// 来宾已经把所有小请求发到内核队列；若宿主没有阻塞发送，处理器会继续被调用。
/// 计数连续 150ms 不变且明显小于请求总数，说明后续请求仍积压、宿主停在写路径。
fn wait_until_reply_send_blocked(replies: &Arc<AtomicUsize>, requested: usize) -> usize {
    let deadline = Instant::now() + Duration::from_secs(6);
    let mut last = replies.load(Ordering::SeqCst);
    let mut stable_since = Instant::now();
    loop {
        let current = replies.load(Ordering::SeqCst);
        if current != last {
            last = current;
            stable_since = Instant::now();
        }
        if current > 0
            && current < requested
            && stable_since.elapsed() >= Duration::from_millis(150)
        {
            return current;
        }
        if current >= requested {
            panic!(
                "host consumed all {requested} requests without blocking reply send; fixture too small"
            );
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for host reply send to block; replies={current}"
        );
        thread::sleep(Duration::from_millis(10));
    }
}

#[derive(Clone, Copy)]
enum CancelAction {
    Stop,
    Revoke,
}

/// 运行一轮真实配对 + 活动会话阻塞发送 + stop/撤销取消，并断言取消延迟与关闭原因。
fn run_host_send_cancel_case(action: CancelAction, label: &str) {
    let host_uuid = Uuid::new_v4();
    let target = Uuid::new_v4();
    let run_secret = RunSecret::generate().unwrap();
    let channel_policy = policy();
    let authority = Arc::new(
        HostAuthority::open(
            host_uuid,
            target,
            1,
            run_secret,
            Box::new(MemorySecureStore::new()),
            channel_policy,
        )
        .unwrap(),
    );
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let addr = listener.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let replies = Arc::new(AtomicUsize::new(0));
    let handler_replies = Arc::clone(&replies);
    let server_authority = Arc::clone(&authority);
    let server_stop = Arc::clone(&stop);
    let (serve_tx, serve_rx) = mpsc::channel::<ProtocolResult<ServeReport>>();
    let server = thread::spawn(move || {
        // 第一条连接用于完成一次性配对；宿主服务在配对结束后返回。
        let (pair_tcp, _) = listener.accept().unwrap();
        if let Err(error) = server_authority.serve(pair_tcp, Arc::clone(&server_stop)) {
            serve_tx.send(Err(error)).unwrap();
            return;
        }
        // 第二条连接建立活动会话并挂载大回复处理器。
        let (active_tcp, _) = listener.accept().unwrap();
        let mut handler = LargeReplyHandler {
            replies: handler_replies,
        };
        let result = server_authority.serve_with_data(active_tcp, server_stop, &mut handler);
        let _ = serve_tx.send(result);
    });

    let guest_identity = Identity::generate(IdentityRole::Guest, target).unwrap();
    let fingerprint = guest_identity.fingerprint().clone();
    let mut client = GuestClient::new(
        guest_identity,
        Box::new(MemorySecureStore::new()),
        addr,
        channel_policy,
    )
    .unwrap();
    let token = PairingToken::generate().unwrap();
    authority.arm_pairing(token.clone()).unwrap();
    client.pair(&token).unwrap();
    let mut session = client.open_session().unwrap();

    // 来宾只发请求、不读取任何大回复，让宿主回复方向缓冲区被占满。
    for sequence in 0..REQUEST_COUNT {
        session
            .send_data(&json!({"op": "request", "seq": sequence}))
            .unwrap();
    }
    let blocked_replies = wait_until_reply_send_blocked(&replies, REQUEST_COUNT);

    let started = Instant::now();
    let expected_reason = match action {
        CancelAction::Stop => {
            stop.store(true, Ordering::SeqCst);
            guest_protocol::CloseReason::ServerShutdown
        }
        CancelAction::Revoke => {
            authority.revoke(&fingerprint).unwrap();
            guest_protocol::CloseReason::Revoked
        }
    };
    let result = serve_rx
        .recv_timeout(Duration::from_secs(3))
        .unwrap_or_else(|_| {
            panic!("{label}: host active session did not finish after cancellation")
        });
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_millis(900),
        "{label}: cancellation took {elapsed:?} while reply send was blocked (replies={blocked_replies})"
    );
    let report = result.unwrap_or_else(|error| {
        panic!("{label}: expected normal close report after cancellation, got {error:?}")
    });
    match report.outcome {
        ServeOutcome::SessionClosed { reason } => assert_eq!(
            reason, expected_reason,
            "{label}: unexpected close reason after blocked reply send"
        ),
        other => panic!("{label}: unexpected serve outcome after cancellation: {other:?}"),
    }

    drop(session);
    drop(client);
    let _ = server.join();
}

/// 回归：来宾不读宿主大回复导致宿主阻塞写时，stop 必须在短切片内生效。
#[test]
fn host_stop_is_bounded_while_reply_send_is_blocked() {
    run_host_send_cancel_case(CancelAction::Stop, "stop");
}

/// 回归：来宾不读宿主大回复导致宿主阻塞写时，撤销必须在短切片内生效。
#[test]
fn host_revoke_is_bounded_while_reply_send_is_blocked() {
    run_host_send_cancel_case(CancelAction::Revoke, "revoke");
}
