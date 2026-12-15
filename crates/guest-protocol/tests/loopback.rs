// @author kongweiguang
//! 进程内回环集成测试：真实 TCP + 真实 rustls 握手，不是纯模型测试。
//!
//! 覆盖：宿主目标机器约束、一次性凭证、本次运行绑定、新/旧实例、重连、
//! 跨机器、密钥轮换撤销、宿主代次回滚、会话取代、心跳、并发 busy、
//! 未知身份与协议/能力拒绝。
//!
//! 所有监听都绑定 `127.0.0.1:0`，结束后关闭监听并回收线程，不访问外网。

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use guest_protocol::capability::CapabilityOffer;
use guest_protocol::crypto::RunSecret;
use guest_protocol::error::{DenialReason, ProtocolError, ProtocolResult};
use guest_protocol::guest::{
    GUEST_PAIRING_SLOT, GUEST_RUN_CREDENTIAL_SLOT_NAME, GuestClient, PairedHostRecord,
    StoredRunCredential, StoredRunCredentialState,
};
use guest_protocol::host::{HostAuthority, ServeOutcome, ServeReport};
use guest_protocol::identity::{Identity, IdentityRole, PeerIdentity, load_or_create_identity};
use guest_protocol::pairing::PairingToken;
use guest_protocol::secure_store::{MemorySecureStore, SecureStore, StoreError};
use guest_protocol::session::{ChannelPolicy, HeartbeatPolicy};
use guest_protocol::wire::unix_ms_now;
use guest_protocol::{CloseReason, Fingerprint};
use tempfile::TempDir;
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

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

/// 预握手恢复测试使用的短握手策略：仍走真实 TLS 握手与生产恢复代码，
/// 只缩短单次超时，让“首次超时 → 有界恢复”在窄时限内可验证。
fn recovery_policy() -> ChannelPolicy {
    ChannelPolicy {
        heartbeat: HeartbeatPolicy::from_millis(100, 400).unwrap(),
        handshake_timeout: Duration::from_millis(250),
        frame_timeout: Duration::from_secs(1),
        pairing: guest_protocol::pairing::PairingPolicy {
            ttl: Duration::from_secs(10),
            max_attempts: 3,
        },
        max_concurrent_connections: 2,
    }
}

/// 在非阻塞回环监听上等待一次连接，超时直接失败，避免恢复回归时测试永久挂起。
fn accept_with_timeout(listener: &TcpListener, timeout: Duration) -> TcpStream {
    let deadline = Instant::now() + timeout;
    loop {
        match listener.accept() {
            Ok((stream, _peer)) => return stream,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                assert!(
                    Instant::now() < deadline,
                    "timed out waiting for loopback connection"
                );
                thread::sleep(Duration::from_millis(5));
            }
            Err(error) => panic!("listener accept failed: {error}"),
        }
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
    /// 每条已接受连接的工作线程。
    ///
    /// 续接请求等待用户批准时会保持连接打开，顺序处理会让第二个实例的
    /// 冲突检查永远排不到，因此测试装置与产品适配器一样并发处理连接。
    workers: Arc<Mutex<Vec<JoinHandle<()>>>>,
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
        let workers = Arc::new(Mutex::new(Vec::new()));
        let accept_workers = Arc::clone(&workers);
        let join = thread::spawn(move || {
            while !thread_stop.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((tcp, _peer)) => {
                        let authority = Arc::clone(&thread_authority);
                        let stop = Arc::clone(&thread_stop);
                        let reports = Arc::clone(&thread_reports);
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
            store,
            machine_uuid,
            target_machine_uuid,
            run_secret,
            stop,
            reports,
            join: Some(join),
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
        let workers = std::mem::take(&mut *self.workers.lock().unwrap());
        for worker in workers {
            let _ = worker.join();
        }
    }
}

/// 等待宿主看到来宾在同一条活跃连接上的单次确认回执。
///
/// 确认帧由连接线程异步处理；测试必须等它落定后再批准，避免把调度竞态
/// 误当成授权失败。等待有 3 秒上界。
fn wait_refresh_confirmed(
    authority: &HostAuthority,
    request_id: Uuid,
) -> guest_protocol::host::RefreshRequestView {
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        if let Some(view) = authority.pending_refresh()
            && view.request_id == request_id
            && view.confirmed
        {
            return view;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for the guest confirmation on the active session"
        );
        thread::sleep(Duration::from_millis(10));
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

    // 未显式写入持久凭据时，同一份持久存储的新进程仍需要新码。
    let mut restarted = guest_from_store_without_secret(&store, target, harness.addr, policy());
    assert_eq!(
        restarted.open_session().unwrap_err().code(),
        "run_credential_missing"
    );
}

// ---------------------------------------------------------------------------
// P12h：后台入口的持久运行凭据与受保护存储替身
// ---------------------------------------------------------------------------

/// 密封文件头；与 `taovm-secure-store` 的格式无关，只用于测试替身自校验。
const SEALED_MAGIC: &[u8] = b"TAOVMTEST1";

/// XChaCha20-Poly1305 nonce 长度。
const SEALED_NONCE: usize = 24;

/// 受保护存储替身：目录里只有密文，主密钥只存在于本测试进程内存。
///
/// 为什么自建替身而不直接用 `ProtectedFileStore`：后者只在 crate 单元测试或
/// `test-store` feature 且显式环境门禁下可用，集成测试不应为跑用例打开门禁
/// 变量。这里复现同样的保护属性（密文落盘、密钥不落盘、槽位参与 AAD、换密钥
/// 解不开），并让“关闭后重新打开”等价于来宾进程重启——`--agent` 恢复连接
/// 正是靠这份持久状态，不能在纯内存里“验证”。
struct SealedStore {
    root: PathBuf,
    cipher: XChaCha20Poly1305,
}

impl SealedStore {
    /// 打开（必要时创建）目录；同一目录 + 同一密钥等价于同一台机器的同一用户。
    fn open(root: &Path, key: &Key) -> Self {
        fs::create_dir_all(root).unwrap();
        Self {
            root: root.to_path_buf(),
            cipher: XChaCha20Poly1305::new(key),
        }
    }

    /// 槽位 → 文件；测试里直接使用槽位名，便于断言“哪个文件对应哪个槽位”。
    fn path(&self, slot: &str) -> PathBuf {
        self.root.join(format!("{slot}.sealed"))
    }

    /// 附加认证数据绑定槽位名，防止互换两个密文文件。
    fn aad(slot: &str) -> Vec<u8> {
        let mut aad = SEALED_MAGIC.to_vec();
        aad.extend_from_slice(slot.as_bytes());
        aad
    }
}

impl SecureStore for SealedStore {
    /// 读取并认证解密；文件不存在返回 `None`，其余异常一律按解密失败处理。
    fn get(&mut self, slot: &str) -> Result<Option<Zeroizing<Vec<u8>>>, StoreError> {
        let sealed = match fs::read(self.path(slot)) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        if sealed.len() <= SEALED_MAGIC.len() + SEALED_NONCE || !sealed.starts_with(SEALED_MAGIC) {
            return Err(StoreError::Decrypt);
        }
        let nonce =
            XNonce::try_from(&sealed[SEALED_MAGIC.len()..SEALED_MAGIC.len() + SEALED_NONCE])
                .map_err(|_| StoreError::Decrypt)?;
        let plaintext = self
            .cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: &sealed[SEALED_MAGIC.len() + SEALED_NONCE..],
                    aad: &Self::aad(slot),
                },
            )
            .map_err(|_| StoreError::Decrypt)?;
        Ok(Some(Zeroizing::new(plaintext)))
    }

    /// 随机 nonce 加密后覆盖写入；测试里不追求原子替换，只保证只有密文落盘。
    fn put(&mut self, slot: &str, value: &[u8]) -> Result<(), StoreError> {
        let mut entropy =
            guest_protocol::crypto::random_nonce().map_err(|_| StoreError::Encoding)?;
        let mut nonce_bytes = [0u8; SEALED_NONCE];
        nonce_bytes.copy_from_slice(&entropy[..SEALED_NONCE]);
        entropy.zeroize();
        let nonce = XNonce::from(nonce_bytes);
        nonce_bytes.zeroize();
        let ciphertext = self
            .cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: value,
                    aad: &Self::aad(slot),
                },
            )
            .map_err(|_| StoreError::Encoding)?;
        let mut sealed = Vec::with_capacity(SEALED_MAGIC.len() + SEALED_NONCE + ciphertext.len());
        sealed.extend_from_slice(SEALED_MAGIC);
        sealed.extend_from_slice(nonce.as_slice());
        sealed.extend_from_slice(&ciphertext);
        fs::write(self.path(slot), sealed)?;
        Ok(())
    }

    /// 删除密文文件；不存在视为成功。
    fn remove(&mut self, slot: &str) -> Result<(), StoreError> {
        match fs::remove_file(self.path(slot)) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error.into()),
        }
    }
}

/// 测试主密钥；只留在进程内存，不写入任何文件或日志。
fn sealed_key() -> Key {
    Key::from(guest_protocol::crypto::random_nonce().unwrap())
}

/// 用持久存储替身构造来宾客户端，不注入任何运行秘密（模拟代理启动）。
fn sealed_client(
    root: &Path,
    key: &Key,
    machine_uuid: Uuid,
    addr: SocketAddr,
    policy: ChannelPolicy,
) -> GuestClient {
    let mut loader = SealedStore::open(root, key);
    let identity = load_or_create_identity(&mut loader, IdentityRole::Guest, machine_uuid).unwrap();
    GuestClient::new(
        identity,
        Box::new(SealedStore::open(root, key)),
        addr,
        policy,
    )
    .unwrap()
}

/// 直接读写槽位，用于构造“被篡改/被恢复”的持久记录。
fn sealed_handle(root: &Path, key: &Key) -> SealedStore {
    SealedStore::open(root, key)
}

/// 读出已持久化的运行凭据；没有就失败，避免测试在错误状态下继续。
fn read_credential(store: &mut SealedStore) -> StoredRunCredential {
    let bytes = store
        .get(GUEST_RUN_CREDENTIAL_SLOT_NAME)
        .unwrap()
        .expect("run credential must be persisted");
    serde_json::from_slice(&bytes).unwrap()
}

/// 写回（可能是伪造的）运行凭据。
fn write_credential(store: &mut SealedStore, credential: &StoredRunCredential) {
    store
        .put(
            GUEST_RUN_CREDENTIAL_SLOT_NAME,
            &serde_json::to_vec(credential).unwrap(),
        )
        .unwrap();
}

/// 交互式首次配对 + 持久化，返回凭据记录与来宾指纹。
fn pair_and_persist(
    harness: &Harness,
    root: &Path,
    key: &Key,
) -> (StoredRunCredential, Fingerprint) {
    let token = PairingToken::generate().unwrap();
    harness.authority.arm_pairing(token.clone()).unwrap();
    let mut client = sealed_client(
        root,
        key,
        harness.target_machine_uuid,
        harness.addr,
        policy(),
    );
    assert!(!client.has_run_credential());
    client.pair(&token).unwrap();
    client.persist_run_credential().unwrap();
    let fingerprint = client.identity().fingerprint().clone();
    let mut store = sealed_handle(root, key);
    let credential = read_credential(&mut store);
    drop(client);
    (credential, fingerprint)
}

/// 首次配对后，新进程（后台代理）用受保护存储里的凭据恢复会话。
///
/// 这是 P12h 的核心路径：终端里的手动配对把凭据写进平台安全存储，之后没有
/// 控制终端的 `--agent` 才能在同一宿主代次内重连；磁盘上不能出现秘密本体。
#[test]
fn persisted_credential_recovers_a_session_after_an_agent_restart() {
    let harness = Harness::new();
    let root = TempDir::new().unwrap();
    let key = sealed_key();
    let (credential, _fingerprint) = pair_and_persist(&harness, root.path(), &key);
    assert_eq!(credential.host_generation, 1);
    assert_eq!(credential.guest_machine_uuid, harness.target_machine_uuid);

    // “进程重启”：新客户端、新存储句柄，没有注入秘密。
    let mut agent = sealed_client(
        root.path(),
        &key,
        harness.target_machine_uuid,
        harness.addr,
        policy(),
    );
    assert!(!agent.has_run_credential());
    assert_eq!(
        agent.load_stored_run_credential().unwrap(),
        StoredRunCredentialState::Loaded { host_generation: 1 }
    );
    let mut session = agent.open_session().unwrap();
    session.run_heartbeats(2).unwrap();
    drop(session);

    // 磁盘上只有密文：秘密本体与它的十六进制表示都不能出现在任何文件里。
    let secret = harness.run_secret.as_bytes();
    let secret_hex = harness.run_secret.to_hex();
    for entry in fs::read_dir(root.path()).unwrap() {
        let path = entry.unwrap().path();
        let bytes = fs::read(&path).unwrap();
        assert!(
            !bytes.windows(secret.len()).any(|window| window == secret),
            "sealed store must not contain the run secret: {path:?}"
        );
        assert!(
            !bytes
                .windows(secret_hex.len())
                .any(|window| window == secret_hex.as_bytes()),
            "sealed store must not contain the run secret hex: {path:?}"
        );
    }

    // 同一份持久凭据还能再次恢复：恢复不依赖上一次进程里的内存状态。
    let mut again = sealed_client(
        root.path(),
        &key,
        harness.target_machine_uuid,
        harness.addr,
        policy(),
    );
    assert!(matches!(
        again.load_stored_run_credential().unwrap(),
        StoredRunCredentialState::Loaded { .. }
    ));
    let mut session = again.open_session().unwrap();
    session.run_heartbeats(1).unwrap();
}

/// 宿主换代后持久凭据立即失效：第一次被拒即清除，不再拿死凭据重试。
#[test]
fn persisted_credential_is_dropped_after_host_generation_change() {
    let harness = Harness::new();
    let root = TempDir::new().unwrap();
    let key = sealed_key();
    pair_and_persist(&harness, root.path(), &key);

    let harness = harness.restart(2, RunSecret::generate().unwrap(), policy());
    let mut agent = sealed_client(
        root.path(),
        &key,
        harness.target_machine_uuid,
        harness.addr,
        policy(),
    );
    // 本地只能看到“属于代次 1”；宿主拒绝必须由真实握手决定。
    assert_eq!(
        agent.load_stored_run_credential().unwrap(),
        StoredRunCredentialState::Loaded { host_generation: 1 }
    );
    assert_eq!(
        agent.open_session().unwrap_err().code(),
        "run_binding_mismatch"
    );
    // 拒绝后持久槽被清除：下一次代理启动直接要求重新配对，而不是再撞一次。
    assert_eq!(
        agent.load_stored_run_credential().unwrap(),
        StoredRunCredentialState::Missing
    );
    let mut store = sealed_handle(root.path(), &key);
    assert!(store.get(GUEST_RUN_CREDENTIAL_SLOT_NAME).unwrap().is_none());
}

/// 撤销后持久凭据同样不能拿到会话，并且被清除。
#[test]
fn persisted_credential_is_dropped_after_revocation() {
    let harness = Harness::new();
    let root = TempDir::new().unwrap();
    let key = sealed_key();
    let (_credential, fingerprint) = pair_and_persist(&harness, root.path(), &key);
    assert!(harness.authority.revoke(&fingerprint).unwrap().was_paired);

    let mut agent = sealed_client(
        root.path(),
        &key,
        harness.target_machine_uuid,
        harness.addr,
        policy(),
    );
    assert!(matches!(
        agent.load_stored_run_credential().unwrap(),
        StoredRunCredentialState::Loaded { .. }
    ));
    assert_eq!(agent.open_session().unwrap_err().code(), "identity_revoked");
    // 代理在 `PairingRequired` 分支显式丢弃凭据：撤销不可能通过重试恢复。
    agent.forget_run_credential().unwrap();
    assert_eq!(
        agent.load_stored_run_credential().unwrap(),
        StoredRunCredentialState::Missing
    );
    // 丢弃后连本地前置条件都不满足：不会再开套接字。
    assert_eq!(
        agent.open_session().unwrap_err().code(),
        "run_credential_missing"
    );
}

/// 记录与本机身份、宿主身份、配对标识、代次逐项绑定；任一项不符都本地拒绝。
#[test]
fn persisted_credential_binds_machine_host_pairing_and_generation() {
    let harness = Harness::with_store(
        SharedStore::new(),
        Uuid::new_v4(),
        Uuid::new_v4(),
        3,
        RunSecret::generate().unwrap(),
        policy(),
    );
    let root = TempDir::new().unwrap();
    let key = sealed_key();
    let (original, _fingerprint) = pair_and_persist(&harness, root.path(), &key);
    assert_eq!(original.host_generation, 3);

    // 1) 复制到另一台机器（来宾 UUID 不同）：本地就拒绝，不碰网络。
    let mut forged = original.clone();
    forged.guest_machine_uuid = Uuid::new_v4();
    let mut store = sealed_handle(root.path(), &key);
    write_credential(&mut store, &forged);
    let mut agent = sealed_client(
        root.path(),
        &key,
        harness.target_machine_uuid,
        harness.addr,
        policy(),
    );
    assert_eq!(
        agent.load_stored_run_credential().unwrap(),
        StoredRunCredentialState::Rejected {
            reason: "credential_identity_mismatch"
        }
    );

    // 2) 冒充另一台宿主：与已配对记录不符，不能借“格式正确”放行。
    let mut forged = original.clone();
    forged.host = PeerIdentity {
        machine_uuid: Uuid::new_v4(),
        fingerprint: Fingerprint::from_hex(&"cd".repeat(32)).unwrap(),
    };
    write_credential(&mut store, &forged);
    assert_eq!(
        agent.load_stored_run_credential().unwrap(),
        StoredRunCredentialState::Rejected {
            reason: "credential_pairing_mismatch"
        }
    );

    // 3) 另一种配对的记录（pairing_id 不同）：同样不属于当前授权。
    let mut forged = original.clone();
    forged.pairing_id = Uuid::new_v4();
    write_credential(&mut store, &forged);
    assert_eq!(
        agent.load_stored_run_credential().unwrap(),
        StoredRunCredentialState::Rejected {
            reason: "credential_pairing_mismatch"
        }
    );

    // 4) 低于已接受的代次下界（旧快照）：本地拒绝，不尝试连接。
    let mut forged = original.clone();
    forged.host_generation = 2;
    write_credential(&mut store, &forged);
    assert_eq!(
        agent.load_stored_run_credential().unwrap(),
        StoredRunCredentialState::Rejected {
            reason: "credential_stale_generation"
        }
    );

    // 5) 未知记录版本：按损坏拒绝，不猜测字段。
    let mut forged = original.clone();
    forged.version = 99;
    write_credential(&mut store, &forged);
    assert_eq!(
        agent.load_stored_run_credential().unwrap(),
        StoredRunCredentialState::Rejected {
            reason: "credential_version_unsupported"
        }
    );

    // 恢复原记录后仍可正常加载：前面几次拒绝没有破坏授权事实。
    write_credential(&mut store, &original);
    assert!(matches!(
        agent.load_stored_run_credential().unwrap(),
        StoredRunCredentialState::Loaded { .. }
    ));
}

/// 伪造的运行秘密格式合法但并非宿主签发：本地放行，宿主拒绝，随后本地清除。
#[test]
fn forged_run_secret_is_rejected_by_the_host_and_dropped_locally() {
    let harness = Harness::new();
    let root = TempDir::new().unwrap();
    let key = sealed_key();
    let (original, _fingerprint) = pair_and_persist(&harness, root.path(), &key);

    let mut forged = original.clone();
    let other = RunSecret::generate().unwrap();
    forged.run_secret_hex = other.to_hex();
    let mut store = sealed_handle(root.path(), &key);
    write_credential(&mut store, &forged);

    let mut agent = sealed_client(
        root.path(),
        &key,
        harness.target_machine_uuid,
        harness.addr,
        policy(),
    );
    assert!(matches!(
        agent.load_stored_run_credential().unwrap(),
        StoredRunCredentialState::Loaded { .. }
    ));
    assert_eq!(
        agent.open_session().unwrap_err().code(),
        "run_binding_mismatch"
    );
    assert_eq!(
        agent.load_stored_run_credential().unwrap(),
        StoredRunCredentialState::Missing
    );
}

/// 撤销前复制的数据目录（旧快照）不能把撤销“恢复”成可用授权。
#[test]
fn restored_snapshot_cannot_reuse_a_revoked_authorization() {
    let harness = Harness::new();
    let root = TempDir::new().unwrap();
    let snapshot = TempDir::new().unwrap();
    let key = sealed_key();
    let (_credential, fingerprint) = pair_and_persist(&harness, root.path(), &key);

    // 停机快照：只复制密封文件，不带走任何进程内状态。
    for entry in fs::read_dir(root.path()).unwrap() {
        let entry = entry.unwrap();
        fs::copy(entry.path(), snapshot.path().join(entry.file_name())).unwrap();
    }
    assert!(harness.authority.revoke(&fingerprint).unwrap().was_paired);

    // 快照里的凭据与配对记录在“本地”看起来都有效；宿主注册表才是权威事实。
    let mut agent = sealed_client(
        snapshot.path(),
        &key,
        harness.target_machine_uuid,
        harness.addr,
        policy(),
    );
    assert!(matches!(
        agent.load_stored_run_credential().unwrap(),
        StoredRunCredentialState::Loaded { .. }
    ));
    assert_eq!(agent.open_session().unwrap_err().code(), "identity_revoked");
    // 代理在 `PairingRequired` 分支丢弃凭据；快照目录随之失效。
    agent.forget_run_credential().unwrap();
    assert_eq!(
        agent.load_stored_run_credential().unwrap(),
        StoredRunCredentialState::Missing
    );
}

/// 没有配对记录时，一份“格式完整”的凭据记录不能单独构成授权。
#[test]
fn planted_credential_without_a_pairing_record_is_rejected() {
    let root = TempDir::new().unwrap();
    let key = sealed_key();
    let machine = Uuid::new_v4();
    let mut store = SealedStore::open(root.path(), &key);
    let identity = load_or_create_identity(&mut store, IdentityRole::Guest, machine).unwrap();
    let planted = StoredRunCredential {
        version: 1,
        guest_machine_uuid: machine,
        host: PeerIdentity {
            machine_uuid: Uuid::new_v4(),
            fingerprint: Fingerprint::from_hex(&"ab".repeat(32)).unwrap(),
        },
        pairing_id: Uuid::new_v4(),
        host_generation: 1,
        stored_at_unix_ms: unix_ms_now(),
        run_secret_hex: RunSecret::generate().unwrap().to_hex(),
    };
    write_credential(&mut store, &planted);

    let mut client = GuestClient::new(
        identity,
        Box::new(SealedStore::open(root.path(), &key)),
        "127.0.0.1:9".parse().unwrap(),
        policy(),
    )
    .unwrap();
    assert_eq!(
        client.load_stored_run_credential().unwrap(),
        StoredRunCredentialState::Rejected {
            reason: "credential_without_pairing"
        }
    );
    // 没有凭据就不碰网络：未配对状态不会先建 TCP 再失败。
    assert_eq!(client.open_session().unwrap_err().code(), "not_paired");
}

/// 回归：冷启动 120 秒预连接空闲关闭后，首次回环连接在 TLS 握手期被断开
/// 时尚未发送任何配对协议帧；来宾只在握手前有界重建一次传输，随后成功完成
/// 配对，配对码只由第二次真实连接提交并消费一次。
#[test]
fn pre_handshake_recovery_survives_loopback_disconnect() {
    let target = Uuid::new_v4();
    let secret = RunSecret::generate().unwrap();
    let authority = Arc::new(
        HostAuthority::open(
            Uuid::new_v4(),
            target,
            1,
            secret,
            Box::new(MemorySecureStore::new()),
            recovery_policy(),
        )
        .unwrap(),
    );
    let token = PairingToken::generate().unwrap();
    authority.arm_pairing(token.clone()).unwrap();
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let server_authority = Arc::clone(&authority);
    let server = thread::spawn(move || {
        // 模拟宿主旧预连接被关闭后、下一次 chardev 重连前的断线空窗。
        let first = accept_with_timeout(&listener, Duration::from_secs(2));
        drop(first);
        let second = accept_with_timeout(&listener, Duration::from_secs(4));
        server_authority.serve(second, Arc::new(AtomicBool::new(false)))
    });

    let (_store, mut client) = new_unpaired_guest(target, addr, recovery_policy());
    client.enable_ubuntu_guestfwd_pre_handshake_recovery();
    let started = Instant::now();
    let report = client.pair(&token).unwrap();
    assert_eq!(report.host_generation, 1);
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "pre-handshake recovery must stay bounded: {:?}",
        started.elapsed()
    );
    let served = server.join().unwrap().unwrap();
    assert!(matches!(served.outcome, ServeOutcome::Paired { .. }));
    assert_eq!(authority.paired_guests().len(), 1);
    assert!(!authority.pairing_accepts_unknown_peer());
}

/// 回归：首次 TLS 握手在重连空窗内超时（宿主尚未收到任何配对帧、没有失败
/// 记录）时，来宾在握手前做一次有界恢复，第二次连接成功且配对码只消费一次。
#[test]
fn pre_handshake_recovery_survives_timeout() {
    let target = Uuid::new_v4();
    let secret = RunSecret::generate().unwrap();
    let authority = Arc::new(
        HostAuthority::open(
            Uuid::new_v4(),
            target,
            1,
            secret,
            Box::new(MemorySecureStore::new()),
            recovery_policy(),
        )
        .unwrap(),
    );
    let token = PairingToken::generate().unwrap();
    authority.arm_pairing(token.clone()).unwrap();
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let server_authority = Arc::clone(&authority);
    let server = thread::spawn(move || {
        let first = accept_with_timeout(&listener, Duration::from_secs(2));
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let holder = thread::spawn(move || {
            // 保持第一条连接不回应 TLS，让客户端在 handshake_timeout 后失败并恢复。
            let _ = release_rx.recv_timeout(Duration::from_secs(5));
            drop(first);
        });
        let second = accept_with_timeout(&listener, Duration::from_secs(4));
        let result = server_authority.serve(second, Arc::new(AtomicBool::new(false)));
        let _ = release_tx.send(());
        let _ = holder.join();
        result
    });

    let (_store, mut client) = new_unpaired_guest(target, addr, recovery_policy());
    client.enable_ubuntu_guestfwd_pre_handshake_recovery();
    let started = Instant::now();
    let report = client.pair(&token).unwrap();
    let elapsed = started.elapsed();
    assert_eq!(report.host_generation, 1);
    assert!(
        elapsed >= recovery_policy().handshake_timeout,
        "recovery must wait for the first handshake to time out: {elapsed:?}"
    );
    assert!(
        elapsed < Duration::from_secs(5),
        "pre-handshake timeout recovery must stay bounded: {elapsed:?}"
    );
    let served = server.join().unwrap().unwrap();
    assert!(matches!(served.outcome, ServeOutcome::Paired { .. }));
    assert_eq!(authority.paired_guests().len(), 1);
    assert!(!authority.pairing_accepts_unknown_peer());
}

/// 回归：两种模式隔离——默认直连/回环客户端未显式选择 Ubuntu guestfwd 时
/// 首握手超时只尝试一次，返回原 `timeout`，不得自动建立第二条连接。
#[test]
fn pre_handshake_recovery_is_disabled_for_direct_pairing() {
    let target = Uuid::new_v4();
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let first = accept_with_timeout(&listener, Duration::from_secs(2));
        let deadline = Instant::now() + Duration::from_millis(1_500);
        loop {
            match listener.accept() {
                Ok((_second, _peer)) => {
                    drop(first);
                    return false;
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    if Instant::now() >= deadline {
                        drop(first);
                        return true;
                    }
                    thread::sleep(Duration::from_millis(10));
                }
                Err(error) => panic!("listener accept failed: {error}"),
            }
        }
    });
    let (_store, mut client) = new_unpaired_guest(target, addr, recovery_policy());
    let token = PairingToken::generate().unwrap();
    let error = client.pair(&token).unwrap_err();
    assert_eq!(
        error.code(),
        "timeout",
        "direct pairing must keep the original timeout classification"
    );
    assert!(
        server.join().unwrap(),
        "direct pairing must not attempt a second handshake"
    );
}

/// 宿主暂时不可达（连接被拒）必须保留为可重试的连接错误。
///
/// 回归：`map_first_response` 曾把 `ConnectionRefused` 折叠成
/// `peer_rejected_channel`；后台代理会据此误判为“宿主不认凭据”并要求重新配对，
/// 实际上通道只是暂时没在监听。
#[test]
fn connection_refused_stays_a_retryable_io_error() {
    let harness = Harness::new();
    let target = harness.target_machine_uuid;
    let root = TempDir::new().unwrap();
    let key = sealed_key();
    pair_and_persist(&harness, root.path(), &key);
    let addr = harness.addr;
    // 关闭监听线程后端口不再接受连接，模拟“宿主通道暂时不可用”。
    drop(harness);

    let mut agent = sealed_client(root.path(), &key, target, addr, policy());
    assert!(matches!(
        agent.load_stored_run_credential().unwrap(),
        StoredRunCredentialState::Loaded { .. }
    ));
    let error = agent.open_session().unwrap_err();
    assert_eq!(error.code(), "io_error");
    assert!(
        error.retryable(),
        "a temporarily closed port must stay retryable"
    );
    // 可重试错误不改变凭据：再次连接仍可用，不需要重新配对。
    assert!(matches!(
        agent.load_stored_run_credential().unwrap(),
        StoredRunCredentialState::Loaded { .. }
    ));
}

/// 写入失败时配对仍然成立，但不能留下"已持久化"的假状态。
///
/// 这是代理的失败降级路径：宿主已登记、内存凭据可用；若持久化失败，工具
/// 输出 `reconnect_credential_unavailable`，下一次代理启动会得到
/// `stored_credential_missing` 而不是拿着半个记录去试。
#[test]
fn persist_failure_keeps_the_pairing_but_no_stored_credential() {
    /// 只失败一次凭据槽位写入的存储包装；其余读写原样委派。
    struct FailingCredentialPut {
        inner: SealedStore,
    }

    impl SecureStore for FailingCredentialPut {
        fn get(&mut self, slot: &str) -> Result<Option<Zeroizing<Vec<u8>>>, StoreError> {
            self.inner.get(slot)
        }

        fn put(&mut self, slot: &str, value: &[u8]) -> Result<(), StoreError> {
            if slot == GUEST_RUN_CREDENTIAL_SLOT_NAME {
                return Err(StoreError::Io {
                    kind: std::io::ErrorKind::Other,
                });
            }
            self.inner.put(slot, value)
        }

        fn remove(&mut self, slot: &str) -> Result<(), StoreError> {
            self.inner.remove(slot)
        }
    }

    let harness = Harness::new();
    let root = TempDir::new().unwrap();
    let key = sealed_key();
    let mut loader = sealed_handle(root.path(), &key);
    let identity = load_or_create_identity(
        &mut loader,
        IdentityRole::Guest,
        harness.target_machine_uuid,
    )
    .unwrap();
    let mut client = GuestClient::new(
        identity,
        Box::new(FailingCredentialPut {
            inner: sealed_handle(root.path(), &key),
        }),
        harness.addr,
        policy(),
    )
    .unwrap();

    let token = PairingToken::generate().unwrap();
    harness.authority.arm_pairing(token.clone()).unwrap();
    client.pair(&token).unwrap();
    assert_eq!(
        client.persist_run_credential().unwrap_err().code(),
        "secure_store_failure"
    );
    // 内存凭据仍在：本次运行可以继续用；但重启后没有可用记录。
    assert!(client.has_run_credential());
    let mut session = client.open_session().unwrap();
    session.run_heartbeats(1).unwrap();
    drop(session);
    assert_eq!(
        client.load_stored_run_credential().unwrap(),
        StoredRunCredentialState::Missing
    );
    let mut store = sealed_handle(root.path(), &key);
    assert!(store.get(GUEST_RUN_CREDENTIAL_SLOT_NAME).unwrap().is_none());
    // 宿主侧已登记：这不是"配对失败"，而是本地恢复能力降级。
    assert_eq!(harness.authority.paired_guests().len(), 1);
}

/// 没有内存凭据时不能伪造一份持久记录。
#[test]
fn persist_without_a_run_credential_is_refused() {
    let harness = Harness::new();
    let root = TempDir::new().unwrap();
    let key = sealed_key();
    let mut client = sealed_client(
        root.path(),
        &key,
        harness.target_machine_uuid,
        harness.addr,
        policy(),
    );
    // 未配对本身就是稳定拒绝原因。
    assert_eq!(
        client.persist_run_credential().unwrap_err().code(),
        "not_paired"
    );

    // 已配对但内存凭据被丢弃：不能再凭空写出一份可用的持久记录。
    let token = PairingToken::generate().unwrap();
    harness.authority.arm_pairing(token.clone()).unwrap();
    client.pair(&token).unwrap();
    client.clear_run_credential();
    assert_eq!(
        client.persist_run_credential().unwrap_err().code(),
        "run_credential_missing"
    );
    let mut store = sealed_handle(root.path(), &key);
    assert!(store.get(GUEST_RUN_CREDENTIAL_SLOT_NAME).unwrap().is_none());
}

// ---------------------------------------------------------------------------
// P12j：续接需要本机用户一次性批准
// ---------------------------------------------------------------------------

/// 续接请求先进入“等待本机用户批准”，未批准绝不签发凭据；批准只消费一次。
#[test]
fn refresh_requires_local_user_approval_before_issuing_a_credential() {
    let harness = Harness::new();
    let root = TempDir::new().unwrap();
    let key = sealed_key();
    pair_and_persist(&harness, root.path(), &key);
    let harness = harness.restart(2, RunSecret::generate().unwrap(), policy());
    let mut agent = sealed_client(
        root.path(),
        &key,
        harness.target_machine_uuid,
        harness.addr,
        policy(),
    );
    assert_eq!(
        agent.load_stored_run_credential().unwrap(),
        StoredRunCredentialState::Loaded { host_generation: 1 }
    );
    assert_eq!(
        agent.open_session().unwrap_err().code(),
        "run_binding_mismatch"
    );
    let pending_error = agent.refresh_session().unwrap_err();
    // 确认码只通过专用读取口提供，错误文本/Debug 不得包含它。
    let debug = format!("{pending_error:?}");
    assert!(!debug.contains("confirmation"));
    let pending = match pending_error {
        ProtocolError::RefreshApprovalPending { request_id, .. } => request_id,
        other => panic!("expected approval pending, got {other:?}"),
    };
    let confirmation = agent
        .take_pending_confirmation()
        .expect("a pending request must carry a confirmation code");
    // 未批准：重试仍是同一请求，不发凭据。
    let error = agent.retry_refresh(pending).unwrap_err();
    assert_eq!(error.code(), "refresh_requires_approval");
    assert_eq!(agent.run_credential_generation(), None);

    // 宿主状态里能看到请求、设备身份与同一确认码，代次是当前受控代次。
    let view = harness
        .authority
        .pending_refresh()
        .expect("pending request");
    assert_eq!(view.request_id, pending);
    assert_eq!(view.guest.machine_uuid, harness.target_machine_uuid);
    assert_eq!(view.host_generation, 2);
    assert_eq!(view.confirmation_code, *confirmation);
    assert!(!view.approved);
    // 生产握手路径把本次协商的能力交集带入批准视图，界面据此披露命令能力。
    assert!(view.capabilities.iter().any(|name| name == "pairing"));
    assert!(view.capabilities.iter().any(|name| name == "heartbeat"));
    assert!(!view.capabilities.iter().any(|name| name == "guest_exec"));
    let viewed = wait_refresh_confirmed(&harness.authority, pending);
    assert_eq!(viewed.request_id, pending);
    assert!(viewed.confirmed);
    assert!(!viewed.approved);

    harness.authority.approve_refresh(pending).unwrap();
    let mut session = agent.retry_refresh(pending).unwrap();
    session.run_heartbeats(1).unwrap();
    drop(session);
    assert_eq!(agent.run_credential_generation(), Some(2));

    // 批准已被原子消费：没有残留请求，旧请求不能再次批准。
    assert!(harness.authority.pending_refresh().is_none());
    assert!(harness.authority.approve_refresh(pending).is_err());

    // 新凭据已持久化：新进程直接 Connect，不需要再次批准。
    let mut next = sealed_client(
        root.path(),
        &key,
        harness.target_machine_uuid,
        harness.addr,
        policy(),
    );
    assert_eq!(
        next.load_stored_run_credential().unwrap(),
        StoredRunCredentialState::Loaded { host_generation: 2 }
    );
    let mut session = next.open_session().unwrap();
    session.run_heartbeats(1).unwrap();
}

/// 同一密钥的第二个实例不能顶掉真机待批的请求，也不能复用已批准请求。
///
/// 回归点：单槽曾经对任何不匹配的尝试整体替换，克隆每次连接都会覆盖真机
/// 已获得的批准；现在批准绑定单次活跃会话，竞争者只得到 `refresh_conflict`，
/// 真机会话消费批准后后来者也必须重新经过用户批准（新请求/新确认码）。
#[test]
fn a_second_instance_cannot_replace_a_pending_or_approved_request() {
    let harness = Harness::new();
    let root = TempDir::new().unwrap();
    let key = sealed_key();
    pair_and_persist(&harness, root.path(), &key);
    let harness = harness.restart(2, RunSecret::generate().unwrap(), policy());

    let mut first = sealed_client(
        root.path(),
        &key,
        harness.target_machine_uuid,
        harness.addr,
        policy(),
    );
    let pending = match first.refresh_session().unwrap_err() {
        ProtocolError::RefreshApprovalPending { request_id, .. } => request_id,
        other => panic!("expected approval pending, got {other:?}"),
    };
    let confirmation = first
        .take_pending_confirmation()
        .expect("the genuine request must carry a confirmation code");
    wait_refresh_confirmed(&harness.authority, pending);
    // 第二个实例共享同一持久身份与存储，但有自己的尝试随机数。
    let mut second = sealed_client(
        root.path(),
        &key,
        harness.target_machine_uuid,
        harness.addr,
        policy(),
    );
    assert_eq!(
        second.refresh_session().unwrap_err().code(),
        "refresh_conflict"
    );
    let view = harness
        .authority
        .pending_refresh()
        .expect("the genuine request must remain");
    assert_eq!(view.request_id, pending);
    assert_eq!(view.confirmation_code, *confirmation);
    assert!(view.confirmed);
    assert!(!view.approved);

    // 批准真机请求后，真机在同一条连接上兑换成功并消费批准。
    harness.authority.approve_refresh(pending).unwrap();
    let mut session = first.retry_refresh(pending).unwrap();
    session.run_heartbeats(1).unwrap();
    assert_eq!(first.run_credential_generation(), Some(2));
    assert!(harness.authority.pending_refresh().is_none());
    assert!(harness.authority.approve_refresh(pending).is_err());

    // 批准已被消费：后来者即使持有同一密钥也只能发起自己的新请求，
    // 需要新的用户批准与新确认码，不能拿旧批准或旧确认码接入。
    let fresh = match second.refresh_session().unwrap_err() {
        ProtocolError::RefreshApprovalPending { request_id, .. } => request_id,
        other => panic!("expected a fresh pending request, got {other:?}"),
    };
    assert_ne!(fresh, pending);
    assert_eq!(second.run_credential_generation(), None);
    let fresh_view = wait_refresh_confirmed(&harness.authority, fresh);
    assert_ne!(fresh_view.confirmation_code, *confirmation);
    assert!(!fresh_view.approved);
    assert_eq!(
        second.retry_refresh(fresh).unwrap_err().code(),
        "refresh_requires_approval"
    );
    assert_eq!(second.run_credential_generation(), None);
}

/// 结束待批连接会丢弃未消费的批准；后来者只能拿到新请求与新确认码。
///
/// 回归点：旧设计把确认码写入同一来宾用户下的公开文件，克隆可以覆写它
/// 让用户误以为批准落在真机上；现在确认码只在发起连接的进程内存与交互
/// 渠道出现，批准绑定单次活跃会话，连接断开即释放。
#[test]
fn abandoning_the_active_session_discards_its_approval_and_code() {
    let harness = Harness::new();
    let root = TempDir::new().unwrap();
    let key = sealed_key();
    pair_and_persist(&harness, root.path(), &key);
    let harness = harness.restart(2, RunSecret::generate().unwrap(), policy());

    let mut first = sealed_client(
        root.path(),
        &key,
        harness.target_machine_uuid,
        harness.addr,
        policy(),
    );
    let pending = match first.refresh_session().unwrap_err() {
        ProtocolError::RefreshApprovalPending { request_id, .. } => request_id,
        other => panic!("expected approval pending, got {other:?}"),
    };
    let code = first
        .take_pending_confirmation()
        .expect("the active session must carry a one-time code");
    wait_refresh_confirmed(&harness.authority, pending);
    harness.authority.approve_refresh(pending).unwrap();
    assert!(
        harness
            .authority
            .pending_refresh()
            .is_some_and(|view| view.approved)
    );
    // 真机放弃这条会话（没有兑换就退出/断开）：批准随之作废。
    drop(first);
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        if harness.authority.pending_refresh().is_none() {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "closing the active session must release its pending approval"
        );
        thread::sleep(Duration::from_millis(10));
    }
    assert!(harness.authority.approve_refresh(pending).is_err());

    // 持有同一长期密钥的另一个进程只能发起自己的新请求，拿到新码且未批准。
    let mut second = sealed_client(
        root.path(),
        &key,
        harness.target_machine_uuid,
        harness.addr,
        policy(),
    );
    let fresh = match second.refresh_session().unwrap_err() {
        ProtocolError::RefreshApprovalPending { request_id, .. } => request_id,
        other => panic!("expected a fresh pending request, got {other:?}"),
    };
    assert_ne!(fresh, pending);
    let fresh_view = wait_refresh_confirmed(&harness.authority, fresh);
    assert_ne!(fresh_view.confirmation_code, *code);
    assert!(!fresh_view.approved);
    assert_eq!(
        second.retry_refresh(fresh).unwrap_err().code(),
        "refresh_requires_approval"
    );
    assert_eq!(second.run_credential_generation(), None);
}

/// 用户拒绝续接：该请求终局；配对记录保留，重新发起会得到新的请求。
#[test]
fn rejecting_the_continuation_keeps_the_pairing_and_issues_a_new_request() {
    let harness = Harness::new();
    let root = TempDir::new().unwrap();
    let key = sealed_key();
    pair_and_persist(&harness, root.path(), &key);
    let harness = harness.restart(2, RunSecret::generate().unwrap(), policy());
    let mut agent = sealed_client(
        root.path(),
        &key,
        harness.target_machine_uuid,
        harness.addr,
        policy(),
    );
    let pending = match agent.refresh_session().unwrap_err() {
        ProtocolError::RefreshApprovalPending { request_id, .. } => request_id,
        other => panic!("expected approval pending, got {other:?}"),
    };
    harness.authority.reject_refresh(pending).unwrap();
    assert_eq!(
        agent.retry_refresh(pending).unwrap_err().code(),
        "refresh_rejected"
    );
    // 拒绝不是撤销：配对记录仍在。
    let mut store = sealed_handle(root.path(), &key);
    assert!(store.get(GUEST_PAIRING_SLOT).unwrap().is_some());
    // 重新发起得到一条新请求（旧请求不能复用）。
    let next = match agent.refresh_session().unwrap_err() {
        ProtocolError::RefreshApprovalPending { request_id, .. } => request_id,
        other => panic!("expected a new pending request, got {other:?}"),
    };
    assert_ne!(next, pending);
}

/// 凭据槽丢失但配对记录仍在时，续接同样需要批准，批准后恢复。
#[test]
fn refresh_recovers_a_lost_credential_only_after_approval() {
    let harness = Harness::new();
    let root = TempDir::new().unwrap();
    let key = sealed_key();
    pair_and_persist(&harness, root.path(), &key);
    let mut store = sealed_handle(root.path(), &key);
    store.remove(GUEST_RUN_CREDENTIAL_SLOT_NAME).unwrap();

    let mut agent = sealed_client(
        root.path(),
        &key,
        harness.target_machine_uuid,
        harness.addr,
        policy(),
    );
    assert_eq!(
        agent.load_stored_run_credential().unwrap(),
        StoredRunCredentialState::Missing
    );
    let pending = match agent.refresh_session().unwrap_err() {
        ProtocolError::RefreshApprovalPending { request_id, .. } => request_id,
        other => panic!("expected approval pending, got {other:?}"),
    };
    assert_eq!(agent.run_credential_generation(), None);
    wait_refresh_confirmed(&harness.authority, pending);
    harness.authority.approve_refresh(pending).unwrap();
    let mut session = agent.retry_refresh(pending).unwrap();
    session.run_heartbeats(1).unwrap();
    assert_eq!(agent.run_credential_generation(), Some(1));
    assert!(matches!(
        agent.load_stored_run_credential().unwrap(),
        StoredRunCredentialState::Loaded { .. }
    ));
}

/// 撤销会立刻作废待批准的续接请求；之后重试得到 `identity_revoked`。
#[test]
fn revocation_invalidates_a_pending_continuation_request() {
    let harness = Harness::new();
    let root = TempDir::new().unwrap();
    let key = sealed_key();
    let (_credential, fingerprint) = pair_and_persist(&harness, root.path(), &key);
    let harness = harness.restart(2, RunSecret::generate().unwrap(), policy());
    let mut agent = sealed_client(
        root.path(),
        &key,
        harness.target_machine_uuid,
        harness.addr,
        policy(),
    );
    let pending = match agent.refresh_session().unwrap_err() {
        ProtocolError::RefreshApprovalPending { request_id, .. } => request_id,
        other => panic!("expected approval pending, got {other:?}"),
    };
    assert!(harness.authority.revoke(&fingerprint).unwrap().was_paired);
    assert!(harness.authority.pending_refresh().is_none());
    assert!(harness.authority.approve_refresh(pending).is_err());
    assert_eq!(
        agent.retry_refresh(pending).unwrap_err().code(),
        "identity_revoked"
    );
}
