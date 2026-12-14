// @author kongweiguang
//! 进程内回环集成测试：真实 TCP + 真实 rustls 握手，不是纯模型测试。
//!
//! 覆盖：宿主目标机器约束、一次性凭证、本次运行绑定、新/旧实例、重连、
//! 跨机器、密钥轮换撤销、宿主代次回滚、会话取代、心跳、并发 busy、
//! 未知身份与协议/能力拒绝。
//!
//! 所有监听都绑定 `127.0.0.1:0`，结束后关闭监听并回收线程，不访问外网。

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::{SocketAddr, TcpListener};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use guest_protocol::capability::CapabilityOffer;
use guest_protocol::crypto::RunSecret;
use guest_protocol::error::{DenialReason, ProtocolError, ProtocolResult};
use guest_protocol::guest::{GUEST_PAIRING_SLOT, GuestClient, PairedHostRecord};
use guest_protocol::host::{HostAuthority, ServeOutcome, ServeReport};
use guest_protocol::identity::{Identity, IdentityRole, PeerIdentity, load_or_create_identity};
use guest_protocol::pairing::PairingToken;
use guest_protocol::secure_store::{MemorySecureStore, SecureStore, StoreError};
use guest_protocol::session::{ChannelPolicy, HeartbeatPolicy};
use guest_protocol::wire::unix_ms_now;
use guest_protocol::{CloseReason, Fingerprint};
use uuid::Uuid;
use zeroize::Zeroizing;

fn policy() -> ChannelPolicy {
    ChannelPolicy {
        heartbeat: HeartbeatPolicy::from_millis(100, 400).unwrap(),
        handshake_timeout: Duration::from_secs(3),
        frame_timeout: Duration::from_secs(3),
        pairing: guest_protocol::pairing::PairingPolicy {
            ttl: Duration::from_secs(3),
            max_attempts: 3,
        },
        max_concurrent_connections: 4,
    }
}

#[derive(Clone, Default)]
struct SharedStore {
    inner: Arc<Mutex<MemorySecureStore>>,
}

impl SharedStore {
    fn new() -> Self {
        Self::default()
    }

    /// 删除一个槽位；用于模拟“注册表丢失但宿主身份仍在”的真实故障。
    fn remove_slot(&self, slot: &str) {
        self.inner.lock().unwrap().remove(slot).unwrap();
    }

    /// 读取槽位原始字节；用于断言运行秘密没有被持久化到配对记录里。
    fn slot_bytes(&self, slot: &str) -> Option<Vec<u8>> {
        self.inner
            .lock()
            .unwrap()
            .get(slot)
            .unwrap()
            .map(|bytes| bytes.to_vec())
    }
}

impl SecureStore for SharedStore {
    fn get(&mut self, slot: &str) -> Result<Option<Zeroizing<Vec<u8>>>, StoreError> {
        self.inner.lock().unwrap().get(slot)
    }

    fn put(&mut self, slot: &str, value: &[u8]) -> Result<(), StoreError> {
        self.inner.lock().unwrap().put(slot, value)
    }

    fn remove(&mut self, slot: &str) -> Result<(), StoreError> {
        self.inner.lock().unwrap().remove(slot)
    }
}

/// 宿主测试装置。
struct Harness {
    addr: SocketAddr,
    authority: Arc<HostAuthority>,
    store: SharedStore,
    machine_uuid: Uuid,
    target_machine_uuid: Uuid,
    run_secret: RunSecret,
    stop: Arc<AtomicBool>,
    reports: Arc<Mutex<Vec<ProtocolResult<ServeReport>>>>,
    join: Option<JoinHandle<()>>,
}

impl Harness {
    fn new() -> Self {
        Self::with_secret(policy(), RunSecret::generate().unwrap())
    }

    fn with_secret(policy: ChannelPolicy, run_secret: RunSecret) -> Self {
        let host_uuid = Uuid::new_v4();
        let target = Uuid::new_v4();
        Self::with_store(SharedStore::new(), host_uuid, target, 1, run_secret, policy)
    }

    fn with_store(
        store: SharedStore,
        machine_uuid: Uuid,
        target_machine_uuid: Uuid,
        generation: u64,
        run_secret: RunSecret,
        policy: ChannelPolicy,
    ) -> Self {
        let authority = Arc::new(
            HostAuthority::open(
                machine_uuid,
                target_machine_uuid,
                generation,
                run_secret.clone(),
                Box::new(store.clone()),
                policy,
            )
            .unwrap(),
        );
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let reports = Arc::new(Mutex::new(Vec::new()));
        let thread_authority = Arc::clone(&authority);
        let thread_stop = Arc::clone(&stop);
        let thread_reports = Arc::clone(&reports);
        let join = thread::spawn(move || {
            while !thread_stop.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((tcp, _peer)) => {
                        let result = thread_authority.serve(tcp, Arc::clone(&thread_stop));
                        thread_reports.lock().unwrap().push(result);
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
            store,
            machine_uuid,
            target_machine_uuid,
            run_secret,
            stop,
            reports,
            join: Some(join),
        }
    }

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

    fn restart(self, generation: u64, run_secret: RunSecret, policy: ChannelPolicy) -> Self {
        let store = self.store.clone();
        let machine_uuid = self.machine_uuid;
        let target = self.target_machine_uuid;
        drop(self);
        Self::with_store(store, machine_uuid, target, generation, run_secret, policy)
    }
}

impl Drop for Harness {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

/// 并发宿主装置：每条连接单独线程，用于验证 busy 与会话取代。
struct ConcurrentHarness {
    addr: SocketAddr,
    authority: Arc<HostAuthority>,
    stop: Arc<AtomicBool>,
    reports: Arc<Mutex<Vec<ProtocolResult<ServeReport>>>>,
    accept_join: Option<JoinHandle<()>>,
    workers: Arc<Mutex<Vec<JoinHandle<()>>>>,
}

impl ConcurrentHarness {
    fn new(
        machine_uuid: Uuid,
        target: Uuid,
        generation: u64,
        run_secret: RunSecret,
        policy: ChannelPolicy,
    ) -> Self {
        let authority = Arc::new(
            HostAuthority::open(
                machine_uuid,
                target,
                generation,
                run_secret,
                Box::new(SharedStore::new()),
                policy,
            )
            .unwrap(),
        );
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let reports = Arc::new(Mutex::new(Vec::new()));
        let workers = Arc::new(Mutex::new(Vec::new()));
        let accept_authority = Arc::clone(&authority);
        let accept_stop = Arc::clone(&stop);
        let accept_reports = Arc::clone(&reports);
        let accept_workers = Arc::clone(&workers);
        let accept_join = thread::spawn(move || {
            while !accept_stop.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((tcp, _peer)) => {
                        let authority = Arc::clone(&accept_authority);
                        let stop = Arc::clone(&accept_stop);
                        let reports = Arc::clone(&accept_reports);
                        let handle = thread::spawn(move || {
                            let result = authority.serve(tcp, stop);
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
            stop,
            reports,
            accept_join: Some(accept_join),
            workers,
        }
    }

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

    fn wait_denied(&self, code: &str) -> bool {
        let deadline = Instant::now() + Duration::from_secs(8);
        loop {
            {
                let reports = self.reports.lock().unwrap();
                if reports
                    .iter()
                    .any(|report| matches!(report, Err(error) if error.code() == code))
                {
                    return true;
                }
            }
            if Instant::now() >= deadline {
                return false;
            }
            thread::sleep(Duration::from_millis(10));
        }
    }
}

impl Drop for ConcurrentHarness {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(join) = self.accept_join.take() {
            let _ = join.join();
        }
        let workers = std::mem::take(&mut *self.workers.lock().unwrap());
        for worker in workers {
            let _ = worker.join();
        }
    }
}

fn guest_from_store(
    store: &SharedStore,
    machine_uuid: Uuid,
    addr: SocketAddr,
    run_secret: RunSecret,
    policy: ChannelPolicy,
) -> GuestClient {
    let mut loader = store.clone();
    let identity = load_or_create_identity(&mut loader, IdentityRole::Guest, machine_uuid).unwrap();
    GuestClient::new(identity, Box::new(store.clone()), addr, policy)
        .unwrap()
        .with_run_secret(run_secret)
}

fn new_guest(
    target: Uuid,
    addr: SocketAddr,
    run_secret: RunSecret,
    policy: ChannelPolicy,
) -> (SharedStore, GuestClient) {
    let store = SharedStore::new();
    let client = guest_from_store(&store, target, addr, run_secret, policy);
    (store, client)
}

/// 首次配对前的来宾：没有任何运行秘密，也没有配对记录。
fn new_unpaired_guest(
    target: Uuid,
    addr: SocketAddr,
    policy: ChannelPolicy,
) -> (SharedStore, GuestClient) {
    let store = SharedStore::new();
    let client = guest_from_store_without_secret(&store, target, addr, policy);
    (store, client)
}

/// 用同一持久存储新建客户端，但不注入运行秘密（模拟进程重启/新的一次配对）。
fn guest_from_store_without_secret(
    store: &SharedStore,
    machine_uuid: Uuid,
    addr: SocketAddr,
    policy: ChannelPolicy,
) -> GuestClient {
    let mut loader = store.clone();
    let identity = load_or_create_identity(&mut loader, IdentityRole::Guest, machine_uuid).unwrap();
    GuestClient::new(identity, Box::new(store.clone()), addr, policy).unwrap()
}

fn record_for(host: PeerIdentity, host_generation: u64) -> PairedHostRecord {
    PairedHostRecord {
        host,
        pairing_id: Uuid::new_v4(),
        paired_at_unix_ms: unix_ms_now(),
        protocol: guest_protocol::version::ProtocolVersion::new(3, 0),
        capabilities: CapabilityOffer::implemented().advertised,
        host_generation_floor: host_generation,
    }
}

fn guest_with_record(
    target: Uuid,
    addr: SocketAddr,
    record: PairedHostRecord,
    run_secret: RunSecret,
    policy: ChannelPolicy,
) -> GuestClient {
    let mut store = SharedStore::new();
    store
        .put(GUEST_PAIRING_SLOT, &serde_json::to_vec(&record).unwrap())
        .unwrap();
    let identity = Identity::generate(IdentityRole::Guest, target).unwrap();
    GuestClient::new(identity, Box::new(store), addr, policy)
        .unwrap()
        .with_run_secret(run_secret)
}

fn expect_denied(result: &ProtocolResult<ServeReport>, code: &str) {
    match result {
        Err(error) => assert_eq!(error.code(), code, "unexpected error: {error}"),
        Ok(report) => panic!("expected denial, got {report:?}"),
    }
}

/// 配对后重连；旧运行秘密被拒，新运行秘密无需重新配对。
#[test]
fn pair_reconnect_and_run_binding() {
    let harness = Harness::new();
    let target = harness.target_machine_uuid;
    let secret = harness.run_secret.clone();
    let (store, mut client) = new_guest(target, harness.addr, secret.clone(), policy());
    let token = PairingToken::generate().unwrap();
    harness.authority.arm_pairing(token.clone()).unwrap();

    let paired = client.pair(&token).unwrap();
    assert_eq!(paired.host_generation, 1);
    assert!(!harness.authority.pairing_accepts_unknown_peer());
    assert_eq!(harness.authority.paired_guests().len(), 1);

    let mut session = client.open_session().unwrap();
    session.run_heartbeats(2).unwrap();
    drop(session);

    // 同一次运行内重连。
    let mut again = guest_from_store(&store, target, harness.addr, secret.clone(), policy());
    let mut session = again.open_session().unwrap();
    session.run_heartbeats(1).unwrap();
    drop(session);

    // 旧运行秘密（旧快照）不能获得当前通道。
    let mut old = guest_from_store(
        &store,
        target,
        harness.addr,
        RunSecret::generate().unwrap(),
        policy(),
    );
    assert_eq!(
        old.open_session().unwrap_err().code(),
        "run_binding_mismatch"
    );

    // 宿主重启：新运行秘密，已配对身份直接重连，不需要重新配对。
    let harness = harness.restart(1, RunSecret::generate().unwrap(), policy());
    let new_secret = harness.run_secret.clone();
    let mut old_secret = guest_from_store(&store, target, harness.addr, secret, policy());
    assert_eq!(
        old_secret.open_session().unwrap_err().code(),
        "run_binding_mismatch"
    );
    let mut current = guest_from_store(&store, target, harness.addr, new_secret, policy());
    let mut session = current.open_session().unwrap();
    session.run_heartbeats(1).unwrap();
}

/// 目标机器 UUID 由宿主决定；不同机器即使持有同一令牌也不能被登记。
#[test]
fn target_machine_is_authoritative() {
    let harness = Harness::new();
    let target = harness.target_machine_uuid;
    let secret = harness.run_secret.clone();
    let token = PairingToken::generate().unwrap();
    harness.authority.arm_pairing(token.clone()).unwrap();

    let (_store, mut wrong_machine) =
        new_guest(Uuid::new_v4(), harness.addr, secret.clone(), policy());
    let error = wrong_machine.pair(&token).unwrap_err();
    assert_eq!(error.code(), "machine_identity_mismatch");
    assert!(harness.authority.paired_guests().is_empty());

    let (_store2, mut correct) = new_guest(target, harness.addr, secret, policy());
    correct.pair(&token).unwrap();
    assert_eq!(harness.authority.paired_guests().len(), 1);
    assert_eq!(harness.authority.paired_guests()[0].machine_uuid, target);
}

/// 宿主代次回滚被来宾拒绝；来宾不上报代次，宿主也不会保存客户端代次。
#[test]
fn host_generation_rollback_is_rejected() {
    let harness = Harness::with_store(
        SharedStore::new(),
        Uuid::new_v4(),
        Uuid::new_v4(),
        3,
        RunSecret::generate().unwrap(),
        policy(),
    );
    let target = harness.target_machine_uuid;
    let secret = harness.run_secret.clone();
    let (store, mut client) = new_guest(target, harness.addr, secret, policy());
    let token = PairingToken::generate().unwrap();
    harness.authority.arm_pairing(token.clone()).unwrap();
    client.pair(&token).unwrap();
    assert_eq!(client.paired_host().unwrap().host_generation_floor, 3);

    let harness = harness.restart(2, RunSecret::generate().unwrap(), policy());
    let mut client = guest_from_store(
        &store,
        target,
        harness.addr,
        harness.run_secret.clone(),
        policy(),
    );
    assert_eq!(
        client.open_session().unwrap_err().code(),
        "stale_generation"
    );
}

/// 同一目标机器密钥轮换：旧指纹撤销，新指纹重新配对后可用。
#[test]
fn identity_rotation_revokes_old_key() {
    let harness = Harness::new();
    let target = harness.target_machine_uuid;
    let secret = harness.run_secret.clone();
    let store = SharedStore::new();
    let mut old = guest_from_store(&store, target, harness.addr, secret.clone(), policy());
    let token = PairingToken::generate().unwrap();
    harness.authority.arm_pairing(token.clone()).unwrap();
    old.pair(&token).unwrap();
    let old_fingerprint = old.identity().fingerprint().clone();

    let rotated_store = SharedStore::new();
    let mut rotated = guest_from_store(&rotated_store, target, harness.addr, secret, policy());
    let next = PairingToken::generate().unwrap();
    harness.authority.arm_pairing(next.clone()).unwrap();
    rotated.pair(&next).unwrap();

    assert!(harness.authority.is_revoked(&old_fingerprint));
    assert_eq!(harness.authority.paired_guests().len(), 1);
    assert_eq!(
        harness.authority.paired_guests()[0].fingerprint,
        *rotated.identity().fingerprint()
    );
    assert_eq!(old.open_session().unwrap_err().code(), "identity_revoked");
    let mut session = rotated.open_session().unwrap();
    session.run_heartbeats(1).unwrap();
}

#[test]
fn wrong_token_does_not_consume_window() {
    let harness = Harness::new();
    let target = harness.target_machine_uuid;
    let secret = harness.run_secret.clone();
    let (_store, mut client) = new_guest(target, harness.addr, secret, policy());
    let token = PairingToken::generate().unwrap();
    let wrong = PairingToken::generate().unwrap();
    harness.authority.arm_pairing(token.clone()).unwrap();

    let error = client.pair(&wrong).unwrap_err();
    assert_eq!(error.code(), "pairing_token_mismatch");
    assert!(matches!(
        error,
        ProtocolError::Denied(DenialReason::PairingTokenMismatch)
    ));
    client.pair(&token).unwrap();
    let reports = harness.wait_reports(2);
    expect_denied(&reports[0], "pairing_token_mismatch");
    assert!(matches!(
        reports[1].as_ref().unwrap().outcome,
        ServeOutcome::Paired { .. }
    ));
}

#[test]
fn replaying_consumed_token_is_rejected() {
    let harness = Harness::new();
    let target = harness.target_machine_uuid;
    let secret = harness.run_secret.clone();
    let (_store, mut first) = new_guest(target, harness.addr, secret.clone(), policy());
    let token = PairingToken::generate().unwrap();
    harness.authority.arm_pairing(token.clone()).unwrap();
    first.pair(&token).unwrap();
    assert!(!harness.authority.pairing_accepts_unknown_peer());

    let error = first.pair(&token).unwrap_err();
    assert_eq!(error.code(), "pairing_already_used");

    let (_store2, mut unknown) = new_guest(target, harness.addr, secret, policy());
    let error = unknown.pair(&token).unwrap_err();
    assert_eq!(error.code(), "peer_rejected_channel");
}

#[test]
fn expired_pairing_window_is_rejected() {
    let mut short = policy();
    short.pairing.ttl = Duration::from_millis(50);
    let harness = Harness::with_secret(short, RunSecret::generate().unwrap());
    let target = harness.target_machine_uuid;
    let secret = harness.run_secret.clone();
    let token = PairingToken::generate().unwrap();
    harness.authority.arm_pairing(token.clone()).unwrap();
    thread::sleep(Duration::from_millis(120));

    let (_store, mut client) = new_guest(target, harness.addr, secret, short);
    assert_eq!(client.pair(&token).unwrap_err().code(), "pairing_expired");
}

#[test]
fn version_mismatch_is_rejected() {
    let harness = Harness::new();
    let target = harness.target_machine_uuid;
    let secret = harness.run_secret.clone();
    let token = PairingToken::generate().unwrap();
    harness.authority.arm_pairing(token.clone()).unwrap();
    let (_store, mut client) = new_guest(target, harness.addr, secret, policy());
    client
        .set_protocol_range(guest_protocol::version::ProtocolRange {
            min: guest_protocol::version::ProtocolVersion::new(2, 0),
            max: guest_protocol::version::ProtocolVersion::new(2, 9),
        })
        .unwrap();
    assert_eq!(
        client.pair(&token).unwrap_err().code(),
        "version_unsupported"
    );
}

/// 回归：3.1 端在协商阶段被拒，不进入任何配对帧。
///
/// 3.1 的来宾不认识 `pairing_receipt` / `pairing_committed`：若允许协商，它会
/// 按旧时序在收到 grant 后自己保存记录，而 3.2 宿主等回执超时后不登记，形成
/// “单侧已配对”。最低版本必须让它在这里失败。
#[test]
fn previous_protocol_3_1_is_rejected_before_pairing() {
    let harness = Harness::new();
    let target = harness.target_machine_uuid;
    let (store, mut client) = new_unpaired_guest(target, harness.addr, policy());
    client
        .set_protocol_range(guest_protocol::version::ProtocolRange {
            min: guest_protocol::version::ProtocolVersion::new(3, 1),
            max: guest_protocol::version::ProtocolVersion::new(3, 1),
        })
        .unwrap();
    let token = PairingToken::generate().unwrap();
    harness.authority.arm_pairing(token.clone()).unwrap();

    assert_eq!(
        client.pair(&token).unwrap_err().code(),
        "version_unsupported"
    );
    // 未登记、未保存、未拿到凭据；窗口仍在（拒绝发生在配对帧之前）。
    assert!(harness.authority.paired_guests().is_empty());
    assert!(store.slot_bytes(GUEST_PAIRING_SLOT).is_none());
    assert!(!client.has_run_credential());
    assert!(harness.authority.pairing_open());
}

#[test]
fn unsupported_required_capability_is_rejected() {
    let harness = Harness::new();
    let target = harness.target_machine_uuid;
    let secret = harness.run_secret.clone();
    let token = PairingToken::generate().unwrap();
    harness.authority.arm_pairing(token.clone()).unwrap();
    let (_store, mut client) = new_guest(target, harness.addr, secret, policy());
    client
        .set_capabilities(CapabilityOffer::new(
            CapabilityOffer::implemented().advertised,
            vec!["clipboard_text".to_owned()],
        ))
        .unwrap();
    assert_eq!(
        client.pair(&token).unwrap_err().code(),
        "capability_required_unsupported"
    );
}

#[test]
fn revocation_closes_active_session_and_blocks_reconnect() {
    let harness = Harness::new();
    let target = harness.target_machine_uuid;
    let secret = harness.run_secret.clone();
    let (store, mut client) = new_guest(target, harness.addr, secret.clone(), policy());
    let token = PairingToken::generate().unwrap();
    harness.authority.arm_pairing(token.clone()).unwrap();
    client.pair(&token).unwrap();

    let mut session = client.open_session().unwrap();
    session.ping(1).unwrap();
    session.wait_pong(1).unwrap();
    let fingerprint = client.identity().fingerprint().clone();
    assert!(harness.authority.revoke(&fingerprint).unwrap().was_paired);
    assert_eq!(
        session
            .ping(2)
            .and_then(|()| session.wait_pong(2))
            .unwrap_err()
            .code(),
        "identity_revoked"
    );
    drop(session);
    harness.wait_reports(2);
    assert_eq!(
        client.open_session().unwrap_err().code(),
        "identity_revoked"
    );

    let harness = harness.restart(1, RunSecret::generate().unwrap(), policy());
    let mut client = guest_from_store(
        &store,
        target,
        harness.addr,
        harness.run_secret.clone(),
        policy(),
    );
    assert_eq!(
        client.open_session().unwrap_err().code(),
        "identity_revoked"
    );
}

#[test]
fn heartbeat_silence_is_detected_by_host() {
    let harness = Harness::new();
    let target = harness.target_machine_uuid;
    let secret = harness.run_secret.clone();
    let (_store, mut client) = new_guest(target, harness.addr, secret, policy());
    let token = PairingToken::generate().unwrap();
    harness.authority.arm_pairing(token.clone()).unwrap();
    client.pair(&token).unwrap();

    let mut session = client.open_session().unwrap();
    thread::sleep(Duration::from_millis(900));
    assert_eq!(
        session.wait_pong(1).unwrap_err().code(),
        "heartbeat_timeout"
    );
    let reports = harness.wait_reports(2);
    match reports[1].as_ref().unwrap().outcome {
        ServeOutcome::SessionClosed { reason } => {
            assert_eq!(reason, CloseReason::HeartbeatTimeout);
        }
        other => panic!("unexpected outcome: {other:?}"),
    }
}

#[test]
fn newer_session_supersedes_old_session() {
    let target = Uuid::new_v4();
    let secret = RunSecret::generate().unwrap();
    let harness = ConcurrentHarness::new(Uuid::new_v4(), target, 1, secret.clone(), policy());
    let (_store, mut client) = new_guest(target, harness.addr, secret, policy());
    let token = PairingToken::generate().unwrap();
    harness.authority.arm_pairing(token.clone()).unwrap();
    client.pair(&token).unwrap();

    let mut old_session = client.open_session().unwrap();
    old_session.ping(1).unwrap();
    old_session.wait_pong(1).unwrap();
    let mut new_session = client.open_session().unwrap();
    new_session.ping(1).unwrap();
    new_session.wait_pong(1).unwrap();
    assert_eq!(old_session.wait_pong(2).unwrap_err().code(), "superseded");
    new_session.close().unwrap();
    let reports = harness.wait_reports(3);
    assert!(reports.iter().any(|report| {
        matches!(
            report,
            Ok(ServeReport {
                outcome: ServeOutcome::SessionClosed {
                    reason: CloseReason::Superseded
                },
                ..
            })
        )
    }));
}

#[test]
fn concurrent_limit_returns_busy() {
    let mut limited = policy();
    limited.max_concurrent_connections = 1;
    let target = Uuid::new_v4();
    let secret = RunSecret::generate().unwrap();
    let harness = ConcurrentHarness::new(Uuid::new_v4(), target, 1, secret.clone(), limited);
    let (store, mut first) = new_guest(target, harness.addr, secret.clone(), limited);
    let token = PairingToken::generate().unwrap();
    harness.authority.arm_pairing(token.clone()).unwrap();
    first.pair(&token).unwrap();
    let mut session = first.open_session().unwrap();
    session.ping(1).unwrap();
    session.wait_pong(1).unwrap();

    let mut second = guest_from_store(&store, target, harness.addr, secret, limited);
    assert_eq!(second.open_session().unwrap_err().code(), "busy");
    assert!(harness.wait_denied("busy"));
    session.close().unwrap();
}

#[test]
fn unknown_identity_is_rejected_at_secure_channel() {
    let harness = Harness::new();
    let target = harness.target_machine_uuid;
    let secret = harness.run_secret.clone();
    let record = record_for(harness.authority.identity().peer_identity(), 1);
    let mut client = guest_with_record(target, harness.addr, record, secret, policy());
    let error = client.open_session().unwrap_err();
    assert_eq!(error.code(), "peer_rejected_channel");
    assert!(!error.retryable());
    let reports = harness.wait_reports(1);
    assert!(reports[0].is_err());
}

#[test]
fn host_identity_change_is_rejected() {
    let harness = Harness::new();
    let target = harness.target_machine_uuid;
    let secret = harness.run_secret.clone();
    let (_store, mut client) = new_guest(target, harness.addr, secret, policy());
    let token = PairingToken::generate().unwrap();
    harness.authority.arm_pairing(token.clone()).unwrap();
    client.pair(&token).unwrap();
    let record = client.paired_host().unwrap().clone();

    let other_secret = RunSecret::generate().unwrap();
    let other = Harness::with_store(
        SharedStore::new(),
        Uuid::new_v4(),
        target,
        1,
        other_secret.clone(),
        policy(),
    );
    let mut moved = guest_with_record(target, other.addr, record, other_secret, policy());
    assert_eq!(
        moved.open_session().unwrap_err().code(),
        "host_identity_mismatch"
    );
}

#[test]
fn unpaired_client_reports_not_paired() {
    let target = Uuid::new_v4();
    let (_store, mut client) = new_guest(
        target,
        "127.0.0.1:1".parse().unwrap(),
        RunSecret::generate().unwrap(),
        policy(),
    );
    assert_eq!(
        client.connect_with_retry().unwrap_err().code(),
        "not_paired"
    );
    assert!(client.paired_host().is_none());
}

#[test]
fn guest_slot_name_is_stable() {
    assert_eq!(GUEST_PAIRING_SLOT, "pairing.guest.v1");
}

#[test]
fn paired_record_round_trips() {
    let harness = Harness::new();
    let record = record_for(harness.authority.identity().peer_identity(), 2);
    let bytes = serde_json::to_vec(&record).unwrap();
    let decoded: PairedHostRecord = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(decoded, record);
    assert_eq!(
        decoded.host.fingerprint,
        Fingerprint::from_hex(decoded.host.fingerprint.as_str()).unwrap()
    );
}

/// 宿主身份未变但配对注册表丢失（复制数据根/回滚/手工删除）时：
/// 来宾得到的是“对端在建立会话前拒绝”，而不是“宿主身份已变化”。
#[test]
fn registry_loss_is_peer_rejection_not_host_identity_change() {
    let harness = Harness::with_store(
        SharedStore::new(),
        Uuid::new_v4(),
        Uuid::new_v4(),
        1,
        RunSecret::generate().unwrap(),
        policy(),
    );
    let target = harness.target_machine_uuid;
    let (guest_store, mut client) =
        new_guest(target, harness.addr, harness.run_secret.clone(), policy());
    let token = PairingToken::generate().unwrap();
    harness.authority.arm_pairing(token.clone()).unwrap();
    client.pair(&token).unwrap();

    // 只删除注册表：宿主证书/私钥仍在，来宾的固定指纹仍然有效。
    harness.store.remove_slot("pairing.host.v1");
    let harness = harness.restart(2, RunSecret::generate().unwrap(), policy());

    let mut guest = guest_from_store(
        &guest_store,
        target,
        harness.addr,
        harness.run_secret.clone(),
        policy(),
    );
    let error = guest.open_session().unwrap_err();
    assert_eq!(error.code(), "peer_rejected_channel");
    assert_eq!(
        error.user_action(),
        "确认宿主已保留本机配对记录；必要时重新配对"
    );
}

/// 注册表丢失但配对窗口开放时，未知身份必须拿到 `identity_unknown`，
/// 而不是被 TLS 折叠成含糊的连接错误。
#[test]
fn registry_loss_during_pairing_window_reports_identity_unknown() {
    let harness = Harness::with_store(
        SharedStore::new(),
        Uuid::new_v4(),
        Uuid::new_v4(),
        1,
        RunSecret::generate().unwrap(),
        policy(),
    );
    let target = harness.target_machine_uuid;
    let (guest_store, mut client) =
        new_guest(target, harness.addr, harness.run_secret.clone(), policy());
    let token = PairingToken::generate().unwrap();
    harness.authority.arm_pairing(token.clone()).unwrap();
    client.pair(&token).unwrap();

    harness.store.remove_slot("pairing.host.v1");
    let harness = harness.restart(2, RunSecret::generate().unwrap(), policy());
    // 窗口只让未知证书完成握手；应用层仍按注册表拒绝会话。
    harness
        .authority
        .arm_pairing(PairingToken::generate().unwrap())
        .unwrap();

    let mut guest = guest_from_store(
        &guest_store,
        target,
        harness.addr,
        harness.run_secret.clone(),
        policy(),
    );
    assert_eq!(guest.open_session().unwrap_err().code(), "identity_unknown");
}

/// 首次配对在没有任何运行秘密的来宾上完成：运行凭据由配对通道交付。
///
/// 这是 P12e 的核心路径：来宾此时还没有运行秘密（无 SSH、无共享剪贴板），
/// 凭据只能在主人为它验证过的那台宿主上、用一次性码换取；换到之后立即能
/// 建立会话，并能在同一次运行内重连。
#[test]
fn first_pairing_hands_off_the_run_credential() {
    let harness = Harness::new();
    let target = harness.target_machine_uuid;
    let (store, mut client) = new_unpaired_guest(target, harness.addr, policy());
    assert!(!client.has_run_credential());
    assert!(client.run_credential_generation().is_none());

    let token = PairingToken::generate().unwrap();
    harness.authority.arm_pairing(token.clone()).unwrap();
    let report = client.pair(&token).unwrap();
    assert_eq!(report.host_generation, 1);
    assert!(client.has_run_credential());
    assert_eq!(client.run_credential_generation(), Some(1));

    // 凭据只留在内存：配对记录里不能出现运行秘密或它的任何字节。
    let record = store.slot_bytes(GUEST_PAIRING_SLOT).unwrap();
    let secret_pattern = b"run_secret";
    assert!(
        !record
            .windows(secret_pattern.len())
            .any(|window| window == secret_pattern)
    );
    let secret_bytes = harness.run_secret.as_bytes();
    assert!(
        !record
            .windows(secret_bytes.len())
            .any(|window| window == secret_bytes),
        "the pairing record must never contain the run secret"
    );

    let mut session = client.open_session().unwrap();
    session.run_heartbeats(2).unwrap();
    drop(session);

    // 同一次运行内的重连使用同一份内存凭据。
    let mut again = client.open_session().unwrap();
    again.run_heartbeats(1).unwrap();
    drop(again);

    // 新进程没有凭据：必须在使用前明确告知需要重新配对，而不是先连再失败。
    let mut restarted = guest_from_store_without_secret(&store, target, harness.addr, policy());
    assert!(!restarted.has_run_credential());
    let error = restarted.open_session().unwrap_err();
    assert_eq!(error.code(), "run_credential_missing");
    assert!(error.user_action().contains("配对码"));
}

/// 过期与用户取消都不能换来运行凭据；本地也不能留下“已配对”的假状态。
#[test]
fn expired_or_cancelled_pairing_never_yields_a_credential() {
    let short_policy = ChannelPolicy {
        pairing: guest_protocol::pairing::PairingPolicy {
            ttl: Duration::from_millis(80),
            max_attempts: 3,
        },
        ..policy()
    };
    let harness = Harness::with_secret(short_policy, RunSecret::generate().unwrap());
    let target = harness.target_machine_uuid;
    let (store, mut client) = new_unpaired_guest(target, harness.addr, short_policy);
    let token = PairingToken::generate().unwrap();
    harness.authority.arm_pairing(token.clone()).unwrap();
    thread::sleep(Duration::from_millis(120));

    let error = client.pair(&token).unwrap_err();
    assert_eq!(error.code(), "pairing_expired");
    assert!(!client.has_run_credential());
    assert!(store.slot_bytes(GUEST_PAIRING_SLOT).is_none());
    assert!(harness.authority.paired_guests().is_empty());

    // 用户拒绝（宿主主动取消窗口）后，未知证书在 TLS 阶段就不再被接受。
    // 这比“握手后返回原因”更严格：没有窗口就没有连接面。
    let token = PairingToken::generate().unwrap();
    harness.authority.arm_pairing(token.clone()).unwrap();
    harness.authority.disarm_pairing();
    let error = client.pair(&token).unwrap_err();
    assert_eq!(error.code(), "peer_rejected_channel");
    assert!(!client.has_run_credential());
    assert!(harness.authority.paired_guests().is_empty());
}

/// 宿主换代（新运行秘密）后，旧凭据必须被丢弃，不能拿去反复试探。
#[test]
fn old_run_credential_is_dropped_after_host_restart() {
    let harness = Harness::new();
    let target = harness.target_machine_uuid;
    let (store, mut client) = new_unpaired_guest(target, harness.addr, policy());
    let token = PairingToken::generate().unwrap();
    harness.authority.arm_pairing(token.clone()).unwrap();
    client.pair(&token).unwrap();
    assert_eq!(client.run_credential_generation(), Some(1));

    // 新一次运行：同机、同身份，但代次与秘密都换了；监听端口也重新分配。
    let harness = harness.restart(2, RunSecret::generate().unwrap(), policy());
    client.set_peer_addr(harness.addr);
    let error = client.open_session().unwrap_err();
    assert_eq!(error.code(), "run_binding_mismatch");
    assert!(
        !client.has_run_credential(),
        "a rejected run credential must be dropped immediately"
    );

    // 第二次调用不会再打开套接字：本地就知道需要新的配对码。
    let error = client.open_session().unwrap_err();
    assert_eq!(error.code(), "run_credential_missing");

    // 用新的配对码重新配对后，凭据绑定到新代次。
    let token = PairingToken::generate().unwrap();
    harness.authority.arm_pairing(token.clone()).unwrap();
    let mut renewed = guest_from_store_without_secret(&store, target, harness.addr, policy());
    renewed.pair(&token).unwrap();
    assert_eq!(renewed.run_credential_generation(), Some(2));
    let mut session = renewed.open_session().unwrap();
    session.run_heartbeats(1).unwrap();
}

/// 来宾在配对前固定了宿主指纹时，指纹不符必须在提交凭证之前停止。
#[test]
fn pairing_stops_before_the_proof_when_the_pinned_fingerprint_differs() {
    let harness = Harness::new();
    let target = harness.target_machine_uuid;
    let (_store, mut client) = new_unpaired_guest(target, harness.addr, policy());
    client.expect_host_fingerprint(Fingerprint::from_hex(&"cd".repeat(32)).unwrap());

    let token = PairingToken::generate().unwrap();
    harness.authority.arm_pairing(token.clone()).unwrap();
    let error = client.pair(&token).unwrap_err();
    assert_eq!(error.code(), "host_identity_mismatch");
    assert!(!client.has_run_credential());
    assert!(harness.authority.paired_guests().is_empty());
    // 证明没有提交：窗口仍然可用，用户可以在核对指纹后用同一码重试。
    assert!(harness.authority.pairing_open());

    let mut correct = new_unpaired_guest(target, harness.addr, policy()).1;
    harness.authority.arm_pairing(token.clone()).unwrap();
    correct.pair(&token).unwrap();
    assert!(correct.has_run_credential());
}

/// 没有运行凭据的来宾即使已经配对，也不能靠 Connect 绕过凭据交换。
#[test]
fn connect_without_a_run_credential_never_reaches_the_host() {
    let harness = Harness::new();
    let target = harness.target_machine_uuid;
    let (store, mut client) = new_unpaired_guest(target, harness.addr, policy());
    let token = PairingToken::generate().unwrap();
    harness.authority.arm_pairing(token.clone()).unwrap();
    client.pair(&token).unwrap();

    // 新进程只有配对记录、没有凭据。
    let mut restarted = guest_from_store_without_secret(&store, target, harness.addr, policy());
    // 宿主侧没有收到新连接：凭据缺失是本地前置条件，不是认证结果。
    let reports_after_pairing = harness.reports.lock().unwrap().len();
    assert_eq!(reports_after_pairing, 1);
    assert_eq!(
        restarted.open_session().unwrap_err().code(),
        "run_credential_missing"
    );
    thread::sleep(Duration::from_millis(100));
    assert_eq!(
        harness.reports.lock().unwrap().len(),
        reports_after_pairing,
        "a missing local credential must not open a new connection"
    );
}

/// 宿主重启后，同一来宾进程仍可用新的配对码重新配对。
///
/// 配对 Hello 不提交运行证明，因此旧秘密不会在授权之前把新的配对码挡掉；
/// 授权来自新的一次性码，配对确认再把内存里的旧凭据替换成当前凭据。
#[test]
fn re_pairing_after_a_host_restart_uses_the_new_code() {
    let harness = Harness::new();
    let target = harness.target_machine_uuid;
    let (store, mut client) = new_unpaired_guest(target, harness.addr, policy());
    let token = PairingToken::generate().unwrap();
    harness.authority.arm_pairing(token.clone()).unwrap();
    client.pair(&token).unwrap();
    assert_eq!(client.run_credential_generation(), Some(1));

    let harness = harness.restart(2, RunSecret::generate().unwrap(), policy());
    client.set_peer_addr(harness.addr);
    let token = PairingToken::generate().unwrap();
    harness.authority.arm_pairing(token.clone()).unwrap();
    let report = client.pair(&token).unwrap();
    assert_eq!(report.host_generation, 2);
    assert_eq!(client.run_credential_generation(), Some(2));
    let mut session = client.open_session().unwrap();
    session.run_heartbeats(1).unwrap();

    // 同一份持久存储的新进程仍需要新码（凭据只在内存中）。
    let mut restarted = guest_from_store_without_secret(&store, target, harness.addr, policy());
    assert_eq!(
        restarted.open_session().unwrap_err().code(),
        "run_credential_missing"
    );
}
