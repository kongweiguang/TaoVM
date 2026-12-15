// @author kongweiguang
//! 有界帧编解码与 TLS 通道封装。
//!
//! 帧格式为 4 字节大端长度 + JSON 负载，长度上限 64 KiB。先读长度再分配，
//! 任何超限或零长度都直接断开，避免恶意对端用长度字段拖垮内存。
//! 读写在套接字上设置超时，确保心跳静默、半开连接和宿主退出都能收敛，
//! 而不是无限阻塞。

use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, ServerConfig, ServerConnection, StreamOwned};
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::crypto::EXPORTER_LABEL;
use crate::error::{CloseReason, ProtocolError, ProtocolResult};
use crate::identity::CertificateFacts;
use crate::wire::{ALPN_PROTOCOL, MAX_FRAME_BYTES};

/// 4 字节大端长度前缀。
const LENGTH_PREFIX: usize = 4;

/// 拒绝关闭前最多读空的入站字节数。
///
/// 来宾在读到首个响应之前最多只会先发两帧（Hello、SessionOpen），单帧上限
/// `MAX_FRAME_BYTES`；这里留出三帧的额度，把 TLS 记录头、认证标签和
/// close_notify 的开销也算进去。超过这个量就不再等待：正常来宾不可能在拒绝
/// 路径上堆出这么多数据，越界只能说明对端想用数据流拖住关闭。
const REJECTION_DRAIN_LIMIT: usize = 3 * (LENGTH_PREFIX + MAX_FRAME_BYTES);

/// 拒绝关闭时读空入站数据的总耗时上界（单调时间）。
///
/// 只有字节上限不够：慢速对端可以每送一个字节就让单次读超时重新计时，把收尾
/// 拖成任意长，期间一直占着连接槽位。正常来宾在读到首个响应之前就已经发出
/// Hello/SessionOpen，这些字节在回环/VSOCK 上早已排队，收尾只需毫秒级；固定
/// 上界把最坏情况收敛到 1 秒，到期就关闭（拒绝帧在进入收尾前已写出并刷新）。
const REJECTION_DRAIN_DEADLINE: Duration = Duration::from_secs(1);

/// 持久宿主流等待下一次握手时的空闲读切片。
///
/// QEMU guestfwd chardev 在虚拟机启动时就连接宿主，真正配对可能发生在冷启后的
/// 数十秒；因此不能在“尚无 TLS 首字节”时套用 `handshake_timeout` 并反复断开，
/// 否则 chardev 重连窗口会丢掉来宾的 ClientHello。这里用短切片轮询停止标志，
/// 既保留冷启等待能力，又保证 `stop` 不会无限阻塞。
const PERSISTENT_IDLE_POLL: Duration = Duration::from_millis(100);

/// 未认证预连接在尚无任何字节时允许占用单机预连接槽位的总上限。
///
/// 必须大于 `handshake_timeout` 以容忍真实冷启动（超过 10 秒）后才有 ClientHello，
/// 但不允许本机空闲连接无限占用准入槽位与 worker 线程；超时后关闭该连接，让
/// 真正等待的 QEMU chardev 或下一次连接可以重新进入。
const PERSISTENT_PRECONNECT_IDLE_TIMEOUT: Duration = Duration::from_secs(120);

/// 握手阶段对端关闭在 [`ProtocolError::Tls`] 里的固定说明。
///
/// 来宾配对前的有界握手恢复只能识别这一种传输断开；证书、ALPN、策略错误
/// 即使同样发生在 handshake 阶段也绝不能当作可重试而重复发起连接。
pub(crate) const HANDSHAKE_PEER_CLOSED_DETAIL: &str = "peer closed during handshake";

/// 两次 TLS 会话之间最多跳过的旧记录数。
///
/// 同一 guestfwd chardev 流里，上一会话遗留的 Close/close_notify 或拒绝前的
/// 在途记录都属于非 Handshake 外层类型；跳过它们才能定位下一次 ClientHello，
/// 但必须有上界，避免无意义字节流让连接永远停在重同步阶段。
const MAX_STALE_TLS_RECORDS: usize = 8;

/// 单条 TLS 记录允许的最大密文长度（TLS 1.3 上限约 16640，留出余量）。
const TLS_RECORD_MAX_PAYLOAD: usize = 16 * 1024 + 2048;

/// 恢复锁中毒后的内部状态；单连接 worker 持有互斥时 panic 不应让整个通道永久卡死。
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// 把超时向上取整到毫秒，避免微小调度抖动导致每块重复 setsockopt。
///
/// 套接字超时最终按毫秒粒度生效；若直接使用精确剩余纳秒，正常快路径每次
/// 都会因几十微秒的 elapsed 变化而重设超时，给每个分块增加系统调用。向上
/// 取整到毫秒既保证不早于剩余期限醒来，又让相同窗口命中缓存。
fn ceil_timeout_millis(timeout: Duration) -> Duration {
    let millis = timeout.as_nanos().div_ceil(1_000_000).max(1);
    Duration::from_millis(millis.min(u128::from(u64::MAX)) as u64)
}

/// 计算一次底层阻塞 IO 的可等待时间。
///
/// 有端到端 deadline 时取“到 deadline 的剩余时间”与默认 IO 超时的较小值：
/// 前者防止慢速连续字节或单个 TLS 记录分片拖过总期限，后者保证轮询切片仍
/// 能按时返回以检查停止/撤销。deadline 已过直接返回 TimedOut，不再进入内核。
fn bounded_io_wait(deadline: Option<Instant>, fallback: Duration) -> io::Result<Duration> {
    let wait = match deadline {
        Some(deadline) => {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "io deadline expired",
                ));
            }
            remaining.min(fallback)
        }
        None => fallback,
    };
    Ok(ceil_timeout_millis(wait))
}

/// 计算一次底层写操作的可等待时间。
///
/// 写方向与读方向不同：一次真实 socket 写超时后可能已有部分密文字节进入
/// 内核，TLS 发送缓冲状态不再确定，不能像读切片那样重试。因此显式写期限
/// 必须直接作为整帧总期限，不能被心跳轮询切片截短；无显式期限时才使用默认
/// 写超时。deadline 已过直接返回 TimedOut，不再进入内核。
fn bounded_write_wait(deadline: Option<Instant>, fallback: Duration) -> io::Result<Duration> {
    let wait = match deadline {
        Some(deadline) => {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "io deadline expired",
                ));
            }
            remaining
        }
        None => fallback,
    };
    Ok(ceil_timeout_millis(wait))
}

/// 持久宿主流的已读原始 TLS 记录缓冲。
///
/// 必须按 TLS 记录边界交付给 rustls：直接让 `StreamOwned` 从 TCP 读会一次
/// 预读到下一条记录，旧会话丢弃时就会吞掉下一次 ClientHello。`delivered`
/// 记录当前首条记录已交付的负载偏移，超时后保留半条记录以便同一会话继续。
#[derive(Default)]
struct PersistentReadState {
    pending: Vec<u8>,
    delivered: usize,
}

/// 解析 TLS 记录头并给出外层类型与负载长度。
///
/// 长度上限先于分配校验，异常字节只作为协议错误拒绝；头尚未收齐时返回
/// `None`，让空闲等待可以保留半条记录继续轮询而不是丢掉字节。
fn tls_record_header(pending: &[u8]) -> io::Result<Option<(u8, usize)>> {
    if pending.len() < 5 {
        return Ok(None);
    }
    let content_type = pending[0];
    if !(20..=23).contains(&content_type) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid tls record type",
        ));
    }
    let payload_len = u16::from_be_bytes([pending[3], pending[4]]) as usize;
    if payload_len > TLS_RECORD_MAX_PAYLOAD {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "tls record too large",
        ));
    }
    Ok(Some((content_type, payload_len)))
}

/// 一条可跨多次 TLS 会话复用的宿主侧 TCP 字节流。
///
/// QEMU 的 `guestfwd=...-chardev:` 把来宾 TCP 连接挂到同一条持久 chardev 上，
/// 该 chardev 在虚拟机启动时就提前连到宿主，而且来宾关闭自己的 TCP 不会向宿主
/// 转发 FIN。宿主必须把它当作可串行重开 TLS 会话的字节流，而不是“一次连接
/// 一次 TLS”：否则提前连接会在冷启期间被握手超时反复断开，配对后紧接着的新
/// 会话也会落进重连窗口。
///
/// 每条记录按边界读取并保留未消费的后续字节，避免旧 rustls 会话预读吞掉下一次
/// ClientHello；任何等待都不改变认证/白名单语义。
pub(crate) struct PersistentServerStream {
    tcp: Arc<TcpStream>,
    read: Mutex<PersistentReadState>,
    preconnect_idle_timeout: Duration,
    applied_read_timeout: Mutex<Option<Duration>>,
    applied_write_timeout: Mutex<Option<Duration>>,
}

impl PersistentServerStream {
    /// 包装已接受的 TCP；保持阻塞模式并启用小包低延迟。
    pub(crate) fn new(tcp: TcpStream) -> io::Result<Self> {
        Self::new_inner(tcp, PERSISTENT_PRECONNECT_IDLE_TIMEOUT)
    }

    /// 测试用：构造带指定空闲总上限的持久流，验证超时关闭而不必等待两分钟。
    #[cfg(test)]
    pub(crate) fn with_preconnect_idle_timeout(
        tcp: TcpStream,
        preconnect_idle_timeout: Duration,
    ) -> io::Result<Self> {
        Self::new_inner(tcp, preconnect_idle_timeout)
    }

    /// 统一构造持久流，避免生产默认值与测试覆盖参数各自维护一套状态。
    fn new_inner(tcp: TcpStream, preconnect_idle_timeout: Duration) -> io::Result<Self> {
        tcp.set_nonblocking(false)?;
        let _ = tcp.set_nodelay(true);
        Ok(Self {
            tcp: Arc::new(tcp),
            read: Mutex::new(PersistentReadState::default()),
            preconnect_idle_timeout,
            applied_read_timeout: Mutex::new(None),
            applied_write_timeout: Mutex::new(None),
        })
    }

    /// 仅在目标超时变化时设置底层读超时，避免正常分块路径重复系统调用。
    fn set_read_timeout_cached(&self, timeout: Duration) -> io::Result<()> {
        let timeout = ceil_timeout_millis(timeout);
        let mut applied = lock(&self.applied_read_timeout);
        if *applied == Some(timeout) {
            return Ok(());
        }
        self.tcp.set_read_timeout(Some(timeout))?;
        *applied = Some(timeout);
        Ok(())
    }

    /// 仅在目标超时变化时设置底层写超时，和读方向使用同一缓存口径。
    fn set_write_timeout_cached(&self, timeout: Duration) -> io::Result<()> {
        let timeout = ceil_timeout_millis(timeout);
        let mut applied = lock(&self.applied_write_timeout);
        if *applied == Some(timeout) {
            return Ok(());
        }
        self.tcp.set_write_timeout(Some(timeout))?;
        *applied = Some(timeout);
        Ok(())
    }

    /// 外部直接改过共享套接字超时后使缓存失效，下一次读写重新应用。
    fn invalidate_timeout_cache(&self) {
        *lock(&self.applied_read_timeout) = None;
        *lock(&self.applied_write_timeout) = None;
    }

    /// 判断缓冲开头是否已有一条完整 TLS 记录，返回其外层类型与总长度。
    fn completed_first_record(pending: &[u8]) -> io::Result<Option<(u8, usize)>> {
        match tls_record_header(pending)? {
            Some((content_type, payload_len)) => {
                let total = 5 + payload_len;
                if pending.len() >= total {
                    Ok(Some((content_type, total)))
                } else {
                    Ok(None)
                }
            }
            None => Ok(None),
        }
    }

    /// 从当前首条完整记录向调用方交付字节，保持记录边界且不回退已交付偏移。
    fn deliver_record(state: &mut PersistentReadState, total: usize, buffer: &mut [u8]) -> usize {
        let offset = state.delivered.min(total);
        let room = total - offset;
        let copied = room.min(buffer.len());
        buffer[..copied].copy_from_slice(&state.pending[offset..offset + copied]);
        state.delivered += copied;
        if state.delivered == total {
            state.pending.drain(..total);
            state.delivered = 0;
        }
        copied
    }

    /// 从记录缓冲交付一段原始 TLS 记录字节（含 5 字节头）。
    ///
    /// 每次调用最多完成一次底层 `read` 或跨到一条记录末尾：若一条大记录只读到
    /// 半条就返回 `WouldBlock` 并把原始字节留在 `pending`，让外层可在每个切片
    /// 检查停止标志与总 deadline，避免慢速持续滴水把 worker/stop 无限拖住。
    fn read_payload(&self, buffer: &mut [u8], timeout: Duration) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        let mut state = lock(&self.read);
        if let Some((_, total)) = Self::completed_first_record(&state.pending)? {
            return Ok(Self::deliver_record(&mut state, total, buffer));
        }
        self.set_read_timeout_cached(timeout)?;
        let mut chunk = [0u8; 4096];
        match (&*self.tcp).read(&mut chunk) {
            Ok(0) => {
                if state.pending.is_empty() {
                    return Ok(0);
                }
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated tls record",
                ));
            }
            Ok(read) => state.pending.extend_from_slice(&chunk[..read]),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {
                return Err(io::Error::new(io::ErrorKind::WouldBlock, "interrupted"));
            }
            Err(error) => return Err(error),
        }
        if let Some((_, total)) = Self::completed_first_record(&state.pending)? {
            return Ok(Self::deliver_record(&mut state, total, buffer));
        }
        Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            "tls record incomplete",
        ))
    }

    /// 在会话边界等待下一次 TLS ClientHello，并跳过旧会话遗留记录。
    ///
    /// 无字节空闲最多等待 `preconnect_idle_timeout`（冷启超过 10 秒仍可握手，但
    /// 不会无限占用槽位）；一旦收到首字节，半条记录补全、旧记录丢弃与后续 TLS
    /// 握手共用同一个 `handshake_timeout` 总 deadline。每轮最多做一次短读并
    /// 检查停止标志，因此 `stop` 与异常关闭都有上界。
    pub(crate) fn wait_for_client_hello(
        &self,
        stop: &AtomicBool,
        handshake_timeout: Duration,
    ) -> ProtocolResult<Option<Instant>> {
        let mut discarded = 0usize;
        // 会话边界上已预读的旧非 Handshake 记录（例如上一条会话遗留的 Close/
        // close_notify）在进入空闲等待前先有界清掉；它们不是新会话首字节，
        // 不能让正常空闲重连被 handshake deadline 立刻关闭。
        {
            let mut state = lock(&self.read);
            loop {
                match Self::completed_first_record(&state.pending)? {
                    Some((content_type, total)) if content_type != 0x16 => {
                        state.pending.drain(..total);
                        state.delivered = 0;
                        discarded += 1;
                        if discarded > MAX_STALE_TLS_RECORDS {
                            return Err(ProtocolError::ProtocolViolation {
                                reason: "too many stale tls records before handshake",
                            });
                        }
                    }
                    _ => break,
                }
            }
        }
        let idle_deadline = Instant::now() + self.preconnect_idle_timeout;
        let mut handshake_deadline = if lock(&self.read).pending.is_empty() {
            None
        } else {
            Some(Instant::now() + handshake_timeout)
        };
        loop {
            if stop.load(Ordering::Relaxed) {
                return Ok(None);
            }
            let now = Instant::now();
            let deadline = match handshake_deadline {
                Some(deadline) => {
                    if now >= deadline {
                        return Err(ProtocolError::Timeout { stage: "handshake" });
                    }
                    deadline
                }
                None => {
                    if now >= idle_deadline {
                        return Ok(None);
                    }
                    idle_deadline
                }
            };
            let slice = deadline
                .saturating_duration_since(now)
                .min(PERSISTENT_IDLE_POLL)
                .max(Duration::from_millis(1));
            self.set_read_timeout_cached(slice)
                .map_err(ProtocolError::from)?;
            self.set_write_timeout_cached(slice)
                .map_err(ProtocolError::from)?;
            let mut state = lock(&self.read);
            match Self::completed_first_record(&state.pending) {
                Ok(Some((content_type, total))) => {
                    if handshake_deadline.is_none() {
                        handshake_deadline = Some(Instant::now() + handshake_timeout);
                    }
                    if content_type == 0x16 {
                        if state.delivered != 0 {
                            return Err(ProtocolError::Tls {
                                stage: "record",
                                detail: "partial handshake record from previous session".to_owned(),
                            });
                        }
                        return Ok(handshake_deadline);
                    }
                    state.pending.drain(..total);
                    state.delivered = 0;
                    discarded += 1;
                    if discarded > MAX_STALE_TLS_RECORDS {
                        return Err(ProtocolError::ProtocolViolation {
                            reason: "too many stale tls records before handshake",
                        });
                    }
                }
                Ok(None) => {
                    let mut chunk = [0u8; 4096];
                    match (&*self.tcp).read(&mut chunk) {
                        Ok(0) => {
                            if state.pending.is_empty() {
                                return Ok(None);
                            }
                            return Err(ProtocolError::PeerClosed);
                        }
                        Ok(read) => {
                            state.pending.extend_from_slice(&chunk[..read]);
                            if handshake_deadline.is_none() && read > 0 {
                                handshake_deadline = Some(Instant::now() + handshake_timeout);
                            }
                        }
                        Err(error)
                            if matches!(
                                error.kind(),
                                io::ErrorKind::WouldBlock
                                    | io::ErrorKind::TimedOut
                                    | io::ErrorKind::Interrupted
                            ) => {}
                        Err(error) => return Err(ProtocolError::from(error)),
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::InvalidData => {
                    return Err(ProtocolError::Tls {
                        stage: "record",
                        detail: "invalid tls record framing".to_owned(),
                    });
                }
                Err(error) => return Err(ProtocolError::from(error)),
            }
        }
    }

    /// 当前是否卡在一条未读完整的 TLS 记录中或已有半条记录交给 rustls。
    ///
    /// 会话失败后若已读入/交付半条记录，继续复用同一字节流会把下一条记录边界
    /// 错位；调用方应关闭底层 TCP，让 QEMU chardev 以重连获得干净流。
    pub(crate) fn has_partial_record(&self) -> bool {
        let state = lock(&self.read);
        if state.delivered != 0 {
            return true;
        }
        if state.pending.is_empty() {
            return false;
        }
        match tls_record_header(&state.pending) {
            Ok(Some((_, payload_len))) => state.pending.len() < 5 + payload_len,
            Ok(None) => true,
            Err(_) => true,
        }
    }
}

/// 把持久流的 TLS 记录缓冲接到 rustls 的 `StreamOwned`。
///
/// 与直连通道共用相同的读/写 deadline 约束：每次底层读写前按操作 deadline
/// 与默认超时计算可等待量，慢速 TLS 分片无法在 rustls 内部循环中绕过总期限；
/// 超时仍由共享缓存仅在变化时设置到底层套接字。
struct PersistentServerSocket {
    stream: Arc<PersistentServerStream>,
    read_timeout: Duration,
    write_timeout: Duration,
    read_deadline: Option<Instant>,
    write_deadline: Option<Instant>,
}

impl Read for PersistentServerSocket {
    /// 每次最多交付一条 TLS 记录负载，防止 rustls 预读下一次会话的记录。
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let timeout = bounded_io_wait(self.read_deadline, self.read_timeout)?;
        self.stream.read_payload(buffer, timeout)
    }
}

impl Write for PersistentServerSocket {
    /// 写方向直接落到同一条持久 TCP 流，握手与会话数据共用该连接。
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        let timeout = bounded_write_wait(self.write_deadline, self.write_timeout)?;
        self.stream.set_write_timeout_cached(timeout)?;
        let mut tcp = self.stream.tcp.as_ref();
        tcp.write(buffer)
    }

    /// 刷新持久 TCP 流；TLS 记录已在 `write` 前由 rustls 组装完成。
    fn flush(&mut self) -> io::Result<()> {
        let _ = bounded_write_wait(self.write_deadline, self.write_timeout)?;
        let mut tcp = self.stream.tcp.as_ref();
        tcp.flush()
    }
}

/// 直接 TCP/TLS 通道底层的可截止 I/O 包装。
///
/// 为什么必须在 socket 层而不是外层循环限制：rustls `Stream::prepare_read`
/// 会在一次 `read` 内循环调用 `complete_io`，单个 TLS 记录被 TCP 慢速拆片时，
/// 外层 deadline 拿不到控制权。这里每次真实 `read`/`write` 都按操作 deadline
/// 重新计算剩余等待；同时缓存已设置的超时，正常 16 KiB 分块快路径不会因为
/// 微秒级剩余差异而重复 setsockopt。
struct BoundedTcpStream {
    tcp: TcpStream,
    default_read_timeout: Duration,
    default_write_timeout: Duration,
    applied_read_timeout: Option<Duration>,
    applied_write_timeout: Option<Duration>,
    read_deadline: Option<Instant>,
    write_deadline: Option<Instant>,
}

impl BoundedTcpStream {
    /// 包装已连接的 TCP，并初始化默认读写超时与已应用缓存。
    fn new(tcp: TcpStream, read_timeout: Duration, write_timeout: Duration) -> io::Result<Self> {
        let applied_read = ceil_timeout_millis(read_timeout);
        let applied_write = ceil_timeout_millis(write_timeout);
        tcp.set_read_timeout(Some(applied_read))?;
        tcp.set_write_timeout(Some(applied_write))?;
        Ok(Self {
            tcp,
            default_read_timeout: read_timeout,
            default_write_timeout: write_timeout,
            applied_read_timeout: Some(applied_read),
            applied_write_timeout: Some(applied_write),
            read_deadline: None,
            write_deadline: None,
        })
    }

    /// 更新默认读超时（仅记录，下一次读时按需应用到底层套接字）。
    fn set_default_read_timeout(&mut self, timeout: Duration) {
        self.default_read_timeout = timeout;
    }

    /// 更新默认写超时（仅记录，下一次写时按需应用到底层套接字）。
    fn set_default_write_timeout(&mut self, timeout: Duration) {
        self.default_write_timeout = timeout;
    }

    /// 设置/清除当前顶层读操作的端到端 deadline。
    fn set_read_deadline(&mut self, deadline: Option<Instant>) {
        self.read_deadline = deadline;
    }

    /// 设置/清除当前顶层写操作的端到端 deadline。
    fn set_write_deadline(&mut self, deadline: Option<Instant>) {
        self.write_deadline = deadline;
    }

    /// 仅在超时变化时设置底层读超时，避免正常分块重复系统调用。
    fn apply_read_timeout(&mut self, timeout: Duration) -> io::Result<()> {
        let timeout = ceil_timeout_millis(timeout);
        if self.applied_read_timeout == Some(timeout) {
            return Ok(());
        }
        self.tcp.set_read_timeout(Some(timeout))?;
        self.applied_read_timeout = Some(timeout);
        Ok(())
    }

    /// 仅在超时变化时设置底层写超时。
    fn apply_write_timeout(&mut self, timeout: Duration) -> io::Result<()> {
        let timeout = ceil_timeout_millis(timeout);
        if self.applied_write_timeout == Some(timeout) {
            return Ok(());
        }
        self.tcp.set_write_timeout(Some(timeout))?;
        self.applied_write_timeout = Some(timeout);
        Ok(())
    }

    /// 返回底层套接字引用，仅供关闭/拒绝收尾等不解析 TLS 的路径使用。
    fn socket(&self) -> &TcpStream {
        &self.tcp
    }

    /// 在可取消发送期间切换非阻塞模式；切换只影响就绪行为，不改变套接字超时值。
    fn set_nonblocking(&mut self, nonblocking: bool) -> io::Result<()> {
        self.tcp.set_nonblocking(nonblocking)
    }

    /// 标记外部直接修改过 socket 超时，使下一次读写重新应用缓存值。
    fn invalidate_timeout_cache(&mut self) {
        self.applied_read_timeout = None;
        self.applied_write_timeout = None;
    }
}

impl Read for BoundedTcpStream {
    /// 按当前操作 deadline 限制每次真实读取，供 rustls 内部循环检查。
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let timeout = bounded_io_wait(self.read_deadline, self.default_read_timeout)?;
        self.apply_read_timeout(timeout)?;
        self.tcp.read(buffer)
    }
}

impl Write for BoundedTcpStream {
    /// 按当前操作 deadline 限制每次真实写入，避免写方向被慢速对端拖住。
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        let timeout = bounded_write_wait(self.write_deadline, self.default_write_timeout)?;
        self.apply_write_timeout(timeout)?;
        self.tcp.write(buffer)
    }

    /// 刷新底层 TCP 流前同样检查写 deadline。
    fn flush(&mut self) -> io::Result<()> {
        let _ = bounded_write_wait(self.write_deadline, self.default_write_timeout)?;
        self.tcp.flush()
    }
}

/// TLS 通道，按方向持有对应的 rustls 状态机。
enum TlsStream {
    Client(StreamOwned<ClientConnection, BoundedTcpStream>),
    Server(StreamOwned<ServerConnection, BoundedTcpStream>),
    PersistentServer(StreamOwned<ServerConnection, PersistentServerSocket>),
}

impl TlsStream {
    /// 返回底层套接字，用于关闭与拒绝收尾。
    fn socket(&self) -> &TcpStream {
        match self {
            Self::Client(stream) => stream.sock.socket(),
            Self::Server(stream) => stream.sock.socket(),
            Self::PersistentServer(stream) => stream.sock.stream.tcp.as_ref(),
        }
    }

    /// 更新默认读超时；直连包装器在下次真实读取时才应用，避免无 I/O 时
    /// 也为每个设置调用 setsockopt。
    fn set_read_timeout(&mut self, timeout: Duration) {
        match self {
            Self::Client(stream) => stream.sock.set_default_read_timeout(timeout),
            Self::Server(stream) => stream.sock.set_default_read_timeout(timeout),
            Self::PersistentServer(stream) => stream.sock.read_timeout = timeout,
        }
    }

    /// 更新默认写超时；与读方向保持同一延迟应用缓存口径。
    fn set_write_timeout(&mut self, timeout: Duration) {
        match self {
            Self::Client(stream) => stream.sock.set_default_write_timeout(timeout),
            Self::Server(stream) => stream.sock.set_default_write_timeout(timeout),
            Self::PersistentServer(stream) => stream.sock.write_timeout = timeout,
        }
    }

    /// 设置/清除当前顶层读操作 deadline，底层每次真实读取都会重查。
    fn set_read_deadline(&mut self, deadline: Option<Instant>) {
        match self {
            Self::Client(stream) => stream.sock.set_read_deadline(deadline),
            Self::Server(stream) => stream.sock.set_read_deadline(deadline),
            Self::PersistentServer(stream) => stream.sock.read_deadline = deadline,
        }
    }

    /// 设置/清除当前顶层写操作 deadline，底层每次真实写入都会重查。
    fn set_write_deadline(&mut self, deadline: Option<Instant>) {
        match self {
            Self::Client(stream) => stream.sock.set_write_deadline(deadline),
            Self::Server(stream) => stream.sock.set_write_deadline(deadline),
            Self::PersistentServer(stream) => stream.sock.write_deadline = deadline,
        }
    }

    /// 外部直接改过底层套接字超时后清空缓存，避免下次误以为仍生效。
    fn invalidate_timeout_cache(&mut self) {
        match self {
            Self::Client(stream) => stream.sock.invalidate_timeout_cache(),
            Self::Server(stream) => stream.sock.invalidate_timeout_cache(),
            Self::PersistentServer(stream) => stream.sock.stream.invalidate_timeout_cache(),
        }
    }

    /// 在可取消发送期间切换底层 TCP 的非阻塞模式。
    ///
    /// 非阻塞写返回 `WouldBlock` 时内核未接收新密文字节，rustls 的待写游标也
    /// 未前进，因此可以安全检查取消条件后继续驱动；阻塞写超时则可能已写入
    /// 部分字节，不能重试。
    fn set_nonblocking(&mut self, nonblocking: bool) -> io::Result<()> {
        match self {
            Self::Client(stream) => stream.sock.set_nonblocking(nonblocking),
            Self::Server(stream) => stream.sock.set_nonblocking(nonblocking),
            Self::PersistentServer(stream) => stream.sock.stream.tcp.set_nonblocking(nonblocking),
        }
    }

    /// 是否仍有已加密但尚未交给套接字的 TLS 输出。
    fn wants_write(&self) -> bool {
        match self {
            Self::Client(stream) => stream.conn.wants_write(),
            Self::Server(stream) => stream.conn.wants_write(),
            Self::PersistentServer(stream) => stream.conn.wants_write(),
        }
    }

    /// 完成握手直到状态机不再需要 IO。
    fn complete_handshake(&mut self) -> ProtocolResult<()> {
        self.complete_handshake_once()
            .map_err(|error| map_handshake_error(&error))
    }

    /// 推进一次握手 IO，保留原始 IO 错误种类供持久流循环做有界重试。
    ///
    /// 直接/客户端路径仍由 [`Self::complete_handshake`] 一次性映射；持久流需要
    /// 区分超时切片（`WouldBlock`/`TimedOut`，可继续并检查停止/deadline）与真实
    /// TLS 校验失败，不能把切片超时当成交互握手失败而提前丢弃状态。
    fn complete_handshake_once(&mut self) -> io::Result<()> {
        let result = match self {
            Self::Client(stream) => {
                let StreamOwned { conn, sock } = stream;
                conn.complete_io(sock)
            }
            Self::Server(stream) => {
                let StreamOwned { conn, sock } = stream;
                conn.complete_io(sock)
            }
            Self::PersistentServer(stream) => {
                let StreamOwned { conn, sock } = stream;
                conn.complete_io(sock)
            }
        };
        result.map(|_| ())
    }

    /// 握手是否仍在进行。
    fn is_handshaking(&self) -> bool {
        match self {
            Self::Client(stream) => stream.conn.is_handshaking(),
            Self::Server(stream) => stream.conn.is_handshaking(),
            Self::PersistentServer(stream) => stream.conn.is_handshaking(),
        }
    }

    /// 协商出的 ALPN。
    fn alpn_protocol(&self) -> Option<&[u8]> {
        match self {
            Self::Client(stream) => stream.conn.alpn_protocol(),
            Self::Server(stream) => stream.conn.alpn_protocol(),
            Self::PersistentServer(stream) => stream.conn.alpn_protocol(),
        }
    }

    /// 导出通道绑定材料。
    fn exporter(&self) -> ProtocolResult<[u8; 32]> {
        let mut output = [0u8; 32];
        let result = match self {
            Self::Client(stream) => {
                stream
                    .conn
                    .export_keying_material(&mut output, EXPORTER_LABEL, None)
            }
            Self::Server(stream) => {
                stream
                    .conn
                    .export_keying_material(&mut output, EXPORTER_LABEL, None)
            }
            Self::PersistentServer(stream) => {
                stream
                    .conn
                    .export_keying_material(&mut output, EXPORTER_LABEL, None)
            }
        };
        result
            .map(|filled| *filled)
            .map_err(|error| ProtocolError::Tls {
                stage: "exporter",
                detail: error.to_string(),
            })
    }

    /// 对端证书链。
    fn peer_certificates(&self) -> Option<Vec<Vec<u8>>> {
        match self {
            Self::Client(stream) => stream
                .conn
                .peer_certificates()
                .map(|chain| chain.iter().map(|cert| cert.as_ref().to_vec()).collect()),
            Self::Server(stream) => stream
                .conn
                .peer_certificates()
                .map(|chain| chain.iter().map(|cert| cert.as_ref().to_vec()).collect()),
            Self::PersistentServer(stream) => stream
                .conn
                .peer_certificates()
                .map(|chain| chain.iter().map(|cert| cert.as_ref().to_vec()).collect()),
        }
    }

    /// 发送 close_notify 并半关闭写方向。
    ///
    /// 先刷完 TLS 记录再 shutdown 写方向：内核会先送出已排队字节再发 FIN，
    /// 对端因此可判定“本端不会再说话”，下一步的读空才有确定的终点。
    ///
    /// 持久 guestfwd 流不能写 close_notify：QEMU 没有把来宾逻辑 TCP 的关闭
    /// 转发给宿主，写出的 close_notify 在无来宾连接时可能留在 chardev 缓冲里，
    /// 被下一条来宾连接当成握手首记录而打坏新会话。这里只丢弃本端状态。
    fn finish_writes(&mut self) {
        match self {
            Self::Client(stream) => {
                stream.conn.send_close_notify();
                let _ = stream.flush();
                let _ = stream.sock.socket().shutdown(Shutdown::Write);
            }
            Self::Server(stream) => {
                stream.conn.send_close_notify();
                let _ = stream.flush();
                let _ = stream.sock.socket().shutdown(Shutdown::Write);
            }
            Self::PersistentServer(_) => {}
        }
    }

    /// 读空并丢弃对端已写入的入站字节，最多 `limit` 字节、最多
    /// [`REJECTION_DRAIN_DEADLINE`]。
    ///
    /// 这里刻意绕开 rustls 直接读原始套接字：拒绝关闭只需要把内核接收队列
    /// 清空，不需要也不应该解析对端负载。
    ///
    /// 每次读的超时都按“距截止时间还剩多少”重新设置，而不是沿用套接字的固定
    /// 读超时：慢速对端每送来一个字节就会把单次读超时重新计时，只有以单调时间
    /// 的剩余量设置超时，整体耗时才真的有上界；被信号打断（`Interrupted`）时
    /// 同样回到循环顶部重新核对剩余时间。遇到 EOF、超时或任何错误都立即停止
    /// 等待，避免对端用不结束的数据流拖住拒绝路径。
    fn discard_inbound(&mut self, limit: usize) {
        let deadline = Instant::now() + REJECTION_DRAIN_DEADLINE;
        let mut scratch = [0u8; 4096];
        let mut discarded = 0usize;
        {
            let mut socket = self.socket();
            while discarded < limit {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    break;
                }
                // 套接字读超时按毫秒计且 0 表示“无限等待”；不足 1ms 的剩余量必须
                // 抬到 1ms，否则尾段会被截断成没有上界。
                let slice = ceil_timeout_millis(remaining);
                if socket.set_read_timeout(Some(slice)).is_err() {
                    break;
                }
                match socket.read(&mut scratch) {
                    Ok(0) => break,
                    Ok(read) => discarded = discarded.saturating_add(read),
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
        }
        self.invalidate_timeout_cache();
    }

    /// 关闭套接字；调用前必须已写完并排空入站字节。
    fn close_socket(&self) {
        let _ = self.socket().shutdown(Shutdown::Both);
    }

    /// 传输进入不确定状态后的硬中止：不发 close_notify、不 flush 任何已排队
    /// TLS 密文（其中可能含已超时的半帧请求），只关闭底层套接字。
    fn abort(&mut self) {
        let _ = self.socket().shutdown(Shutdown::Both);
    }

    /// 关闭 TLS 会话状态。
    ///
    /// 普通客户端/单会话宿主仍发送 close_notify 并关闭套接字；持久宿主流只释放
    /// 本会话状态，不写 close_notify 也不关闭共享 TCP（见 `finish_writes` 说明）。
    fn shutdown(&mut self) {
        match self {
            Self::Client(stream) => {
                stream.conn.send_close_notify();
                let _ = stream.flush();
                let _ = stream.sock.socket().shutdown(Shutdown::Both);
            }
            Self::Server(stream) => {
                stream.conn.send_close_notify();
                let _ = stream.flush();
                let _ = stream.sock.socket().shutdown(Shutdown::Both);
            }
            Self::PersistentServer(_) => {}
        }
    }
}

impl Read for TlsStream {
    /// 统一读写接口，便于帧编解码复用。
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Client(stream) => stream.read(buffer),
            Self::Server(stream) => stream.read(buffer),
            Self::PersistentServer(stream) => stream.read(buffer),
        }
    }
}

impl Write for TlsStream {
    /// 统一写接口；rustls 的 `StreamOwned` 负责分片与重试。
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        match self {
            Self::Client(stream) => stream.write(buffer),
            Self::Server(stream) => stream.write(buffer),
            Self::PersistentServer(stream) => stream.write(buffer),
        }
    }

    /// 刷新底层 TLS 记录。
    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Client(stream) => stream.flush(),
            Self::Server(stream) => stream.flush(),
            Self::PersistentServer(stream) => stream.flush(),
        }
    }
}

/// 已建立的 TLS 通道。
pub(crate) struct TlsChannel {
    stream: TlsStream,
    io_timeout: Duration,
    rx_buffer: Vec<u8>,
    /// 真实发送失败后传输状态不再确定：必须禁用整条通道，禁止继续读写或
    /// 在关闭时 flush残留 TLS 缓冲。
    transport_failed: bool,
}

impl TlsChannel {
    /// 作为来宾连接宿主。
    ///
    /// `handshake_timeout` 覆盖 TCP 已连接后的 TLS 握手；握手完成后改用
    /// 会话的 IO 超时，避免把启动期等待误当成会话静默。
    pub(crate) fn connect(
        tcp: TcpStream,
        config: Arc<ClientConfig>,
        server_name: ServerName<'static>,
        handshake_timeout: Duration,
        io_timeout: Duration,
    ) -> ProtocolResult<Self> {
        // 监听得来的套接字在 Windows 上可能继承非阻塞模式；complete_io 依赖
        // 阻塞读才能等齐 TLS 1.3 的后续 flight，因此显式恢复阻塞并设初始超时。
        tcp.set_nonblocking(false).map_err(ProtocolError::from)?;
        let socket = BoundedTcpStream::new(tcp, handshake_timeout, handshake_timeout)
            .map_err(ProtocolError::from)?;
        let connection =
            ClientConnection::new(config, server_name).map_err(|error| ProtocolError::Tls {
                stage: "client-init",
                detail: error.to_string(),
            })?;
        let mut channel = Self {
            stream: TlsStream::Client(StreamOwned::new(connection, socket)),
            io_timeout,
            rx_buffer: Vec::new(),
            transport_failed: false,
        };
        channel.finish_handshake(handshake_timeout)?;
        Ok(channel)
    }

    /// 作为宿主接受来宾连接。
    pub(crate) fn accept(
        tcp: TcpStream,
        config: Arc<ServerConfig>,
        handshake_timeout: Duration,
        io_timeout: Duration,
    ) -> ProtocolResult<Self> {
        tcp.set_nonblocking(false).map_err(ProtocolError::from)?;
        let socket = BoundedTcpStream::new(tcp, handshake_timeout, handshake_timeout)
            .map_err(ProtocolError::from)?;
        let connection = ServerConnection::new(config).map_err(|error| ProtocolError::Tls {
            stage: "server-init",
            detail: error.to_string(),
        })?;
        let mut channel = Self {
            stream: TlsStream::Server(StreamOwned::new(connection, socket)),
            io_timeout,
            rx_buffer: Vec::new(),
            transport_failed: false,
        };
        channel.finish_handshake(handshake_timeout)?;
        Ok(channel)
    }

    /// 在持久宿主流上完成下一次 TLS 会话握手。
    ///
    /// 调用前必须已通过 `wait_for_client_hello` 等到完整 ClientHello 记录并取得
    /// 从首字节起算的总 deadline；这里沿用同一 deadline 与短 IO 切片完成标准
    /// 双向证书校验与 ALPN，切片间检查 `stop` 保证关闭有界。握手失败只丢弃本次
    /// rustls 状态，不改变认证策略也不关闭共享 TCP。
    pub(crate) fn accept_persistent(
        stream: Arc<PersistentServerStream>,
        config: Arc<ServerConfig>,
        stop: &AtomicBool,
        handshake_deadline: Instant,
        io_timeout: Duration,
    ) -> ProtocolResult<Self> {
        let connection = ServerConnection::new(config).map_err(|error| ProtocolError::Tls {
            stage: "server-init",
            detail: error.to_string(),
        })?;
        let mut channel = Self {
            stream: TlsStream::PersistentServer(StreamOwned::new(
                connection,
                PersistentServerSocket {
                    stream,
                    read_timeout: io_timeout,
                    write_timeout: io_timeout,
                    read_deadline: None,
                    write_deadline: None,
                },
            )),
            io_timeout,
            rx_buffer: Vec::new(),
            transport_failed: false,
        };
        channel.finish_handshake_persistent(stop, handshake_deadline)?;
        Ok(channel)
    }

    /// 完成握手并验证 ALPN；直接握手同样受总 handshake_timeout 约束。
    ///
    /// 为什么在顶层设置操作 deadline：rustls 握手 `complete_io` 内部会反复
    /// 读写 socket，单靠单次 socket 超时无法限制整个握手，慢速 TLS 分片会
    /// 延迟用户取消/认证失败收敛。
    fn finish_handshake(&mut self, timeout: Duration) -> ProtocolResult<()> {
        let deadline = Instant::now() + timeout;
        self.stream.set_read_deadline(Some(deadline));
        self.stream.set_write_deadline(Some(deadline));
        let result = self.stream.complete_handshake();
        self.stream.set_read_deadline(None);
        self.stream.set_write_deadline(None);
        result?;
        self.verify_handshake_complete()
    }

    /// 持久流握手循环：每轮最多等待一个短切片，在切片间检查停止与总期限。
    ///
    /// 为什么不能直接复用一次性 `complete_io`：持久连接在握手期可能无数据或被
    /// 对端半包滴灌；短切片重试让 `stop` 在一个切片内生效，并让“首字节起算的
    /// 总握手 deadline”同时覆盖半包补齐与所有记录等待。
    fn finish_handshake_persistent(
        &mut self,
        stop: &AtomicBool,
        handshake_deadline: Instant,
    ) -> ProtocolResult<()> {
        self.stream.set_read_deadline(Some(handshake_deadline));
        self.stream.set_write_deadline(None);
        let outcome = (|| -> ProtocolResult<()> {
            loop {
                if stop.load(Ordering::Relaxed) {
                    return Err(ProtocolError::Closed(CloseReason::ServerShutdown));
                }
                let now = Instant::now();
                if now >= handshake_deadline {
                    return Err(ProtocolError::Timeout { stage: "handshake" });
                }
                let slice = handshake_deadline
                    .saturating_duration_since(now)
                    .min(PERSISTENT_IDLE_POLL)
                    .max(Duration::from_millis(1));
                // 持久握手仍需在一个短切片内返回以检查 stop；写失败会污染
                // 传输状态，因此这里把写 deadline 也截到 slice，而不是等待
                // 整个握手总期限。
                self.stream.set_write_deadline(Some(now + slice));
                self.stream.set_read_timeout(slice);
                self.stream.set_write_timeout(slice);
                match self.stream.complete_handshake_once() {
                    Ok(()) => break,
                    Err(error)
                        if matches!(
                            error.kind(),
                            io::ErrorKind::WouldBlock
                                | io::ErrorKind::TimedOut
                                | io::ErrorKind::Interrupted
                        ) =>
                    {
                        continue;
                    }
                    Err(error) => return Err(map_handshake_error(&error)),
                }
            }
            self.verify_handshake_complete()
        })();
        self.stream.set_read_deadline(None);
        self.stream.set_write_deadline(None);
        outcome
    }

    /// 校验握手已结束且 ALPN 与协作通道一致，再恢复会话 IO 超时。
    fn verify_handshake_complete(&mut self) -> ProtocolResult<()> {
        if self.stream.is_handshaking() {
            return Err(ProtocolError::Tls {
                stage: "handshake",
                detail: "handshake did not complete".to_owned(),
            });
        }
        if self.stream.alpn_protocol() != Some(ALPN_PROTOCOL) {
            return Err(ProtocolError::Tls {
                stage: "alpn",
                detail: "unexpected application protocol".to_owned(),
            });
        }
        self.set_io_timeout(self.io_timeout)?;
        Ok(())
    }

    /// 设置会话期默认读写超时；底部包装器只在超时变化时应用系统调用。
    pub(crate) fn set_io_timeout(&mut self, timeout: Duration) -> ProtocolResult<()> {
        self.stream.set_read_timeout(timeout);
        self.stream.set_write_timeout(timeout);
        self.io_timeout = timeout;
        Ok(())
    }

    /// 导出当前 TLS 会话的通道绑定材料。
    pub(crate) fn exporter(&self) -> ProtocolResult<[u8; 32]> {
        self.stream.exporter()
    }

    /// 解析对端证书事实；证书已在握手中校验，这里仅提取已认证内容。
    pub(crate) fn peer_facts(&self) -> ProtocolResult<CertificateFacts> {
        let first = self.peer_leaf_certificate()?;
        CertificateFacts::parse(&first).map_err(ProtocolError::CertificateRejected)
    }

    /// 对端叶证书 DER（已由握手校验）。
    ///
    /// 设备刷新需要从已认证证书中取公钥验签；重新导出 DER 不会引入新的
    /// 信任输入，调用方仍必须先比对指纹与注册表。
    pub(crate) fn peer_certificate(&self) -> ProtocolResult<Vec<u8>> {
        self.peer_leaf_certificate()
    }

    /// 取链上第一张证书；缺失视为证书事实不完整。
    fn peer_leaf_certificate(&self) -> ProtocolResult<Vec<u8>> {
        let chain = self
            .stream
            .peer_certificates()
            .ok_or(ProtocolError::CertificateRejected(
                crate::error::CertificateProblem::MissingMachineIdentity,
            ))?;
        chain
            .first()
            .cloned()
            .ok_or(ProtocolError::CertificateRejected(
                crate::error::CertificateProblem::MissingMachineIdentity,
            ))
    }

    /// 通道是否因真实发送失败而进入不可复用状态。
    pub(crate) fn is_transport_failed(&self) -> bool {
        self.transport_failed
    }

    /// 拒绝在发送失败后的不确定传输上继续收发。
    fn ensure_usable(&self) -> ProtocolResult<()> {
        if self.transport_failed {
            Err(ProtocolError::ProtocolViolation {
                reason: "transport failed after send error; reconnect required",
            })
        } else {
            Ok(())
        }
    }

    /// 真实写失败后的统一隔离：标记通道 poison、清掉读缓冲和期限，并直接
    /// 中止底层套接字。不发送 close_notify、不 flush rustls 中可能残留的
    /// 旧请求密文，防止后续清理或析构把半帧请求补发出去。
    fn poison_transport(&mut self) {
        self.transport_failed = true;
        self.rx_buffer.clear();
        self.stream.set_write_deadline(None);
        self.stream.set_read_deadline(None);
        self.stream.abort();
    }

    /// 发送一帧；整帧写操作受当前默认 io_timeout 的端到端 deadline 约束。
    ///
    /// 底层包装器在每次真实写后重查 deadline，慢速/不读对端不能通过多次部分
    /// 写延长阻塞；正常分块命中超时缓存，不增加额外 setsockopt。
    pub(crate) fn send<T: Serialize>(&mut self, frame: &T) -> ProtocolResult<()> {
        let deadline = Instant::now() + self.io_timeout;
        self.send_until(frame, deadline)
    }

    /// 在显式端到端 deadline 内发送一帧。
    ///
    /// 本地序列化/帧大小预检必须先于任何流写入完成：这类错误不改变传输状态，
    /// 调用方仍可继续使用会话。只有真正开始写流后的任何超时或 IO/TLS 错误
    /// 才使传输进入不确定状态，由 `poison_transport` 统一结束并禁用通道。
    pub(crate) fn send_until<T: Serialize>(
        &mut self,
        frame: &T,
        deadline: Instant,
    ) -> ProtocolResult<()> {
        self.ensure_usable()?;
        let wire = encode_frame(frame)?;
        self.stream.set_write_deadline(Some(deadline));
        let outcome = write_encoded_frame(&mut self.stream, &wire);
        self.stream.set_write_deadline(None);
        match outcome {
            Ok(()) => Ok(()),
            Err(error) => {
                self.poison_transport();
                Err(error)
            }
        }
    }

    /// 在显式端到端期限内发送一帧，并在写就绪等待期间检查取消条件。
    ///
    /// 宿主活动会话的回复发送总期限是心跳总期限（可能达数百秒），但 stop 与
    /// 撤销仍必须在短切片内生效。不能采用阻塞写超时切片重试：阻塞写超时可能
    /// 已有部分密文字节进入内核，无法判断 rustls 待写缓冲是否能安全重试。这里
    /// 在编码完成后把底层 socket 切到非阻塞：`WouldBlock` 只表示本次调用未接收
    /// 任何新密文字节，rustls 游标未前进，可在检查取消/期限后安全继续驱动；
    /// 取消、期限到期或真实 IO/TLS 错误仍统一 poison + abort，不 flush 残留帧。
    pub(crate) fn send_until_cancellable<T, F>(
        &mut self,
        frame: &T,
        deadline: Instant,
        mut cancel: F,
    ) -> ProtocolResult<()>
    where
        T: Serialize,
        F: FnMut() -> Option<CloseReason>,
    {
        self.ensure_usable()?;
        let wire = encode_frame(frame)?;
        // 尚未触碰传输层就已满足取消条件：保持通道完好，交给宿主正常关闭。
        if let Some(reason) = cancel() {
            return Err(ProtocolError::Closed(reason));
        }
        self.stream
            .set_nonblocking(true)
            .map_err(ProtocolError::from)?;
        self.stream.set_write_deadline(Some(deadline));
        let outcome = (|| -> ProtocolResult<()> {
            let mut offset = 0usize;
            loop {
                if let Some(reason) = cancel() {
                    return Err(ProtocolError::Closed(reason));
                }
                if Instant::now() >= deadline {
                    return Err(ProtocolError::Timeout { stage: "frame" });
                }
                let mut progressed = false;
                if offset < wire.len() {
                    match self.stream.write(&wire[offset..]) {
                        Ok(0) => {}
                        Ok(written) => {
                            offset += written;
                            progressed = true;
                        }
                        Err(error) if error.kind() == io::ErrorKind::Interrupted => {
                            progressed = true;
                        }
                        Err(error)
                            if matches!(
                                error.kind(),
                                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                            ) =>
                        {
                            if Instant::now() >= deadline {
                                return Err(ProtocolError::Timeout { stage: "frame" });
                            }
                        }
                        Err(error) => return Err(map_frame_io(error)),
                    }
                }
                match self.stream.flush() {
                    Ok(()) => {
                        progressed = true;
                    }
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => {
                        progressed = true;
                    }
                    Err(error)
                        if matches!(
                            error.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                        ) =>
                    {
                        if Instant::now() >= deadline {
                            return Err(ProtocolError::Timeout { stage: "frame" });
                        }
                    }
                    Err(error) => return Err(map_frame_io(error)),
                }
                if offset == wire.len() && !self.stream.wants_write() {
                    return Ok(());
                }
                if !progressed {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        return Err(ProtocolError::Timeout { stage: "frame" });
                    }
                    std::thread::sleep(
                        remaining
                            .min(Duration::from_millis(10))
                            .max(Duration::from_millis(1)),
                    );
                }
            }
        })();
        self.stream.set_write_deadline(None);
        match outcome {
            Ok(()) => {
                if let Err(error) = self.stream.set_nonblocking(false) {
                    self.poison_transport();
                    return Err(ProtocolError::from(error));
                }
                Ok(())
            }
            Err(error) => {
                // 先尽力恢复阻塞模式再硬中止，避免持久共享流在异常退出后
                // 仍残留非阻塞状态；恢复失败也不影响随后 abort 隔离。
                let _ = self.stream.set_nonblocking(false);
                self.poison_transport();
                Err(error)
            }
        }
    }

    /// 接收一帧；整帧读取受当前默认 io_timeout 的端到端 deadline 约束。
    pub(crate) fn recv<T: DeserializeOwned>(&mut self) -> ProtocolResult<T> {
        self.ensure_usable()?;
        let deadline = Instant::now() + self.io_timeout;
        self.stream.set_read_deadline(Some(deadline));
        let outcome = read_frame_buffered(&mut self.stream, &mut self.rx_buffer);
        self.stream.set_read_deadline(None);
        outcome
    }

    /// 在端到端 deadline 内接收一个完整帧；IO 层每次真实读写都检查期限。
    ///
    /// 为什么不能只靠调用方在每次 `recv()` 之间检查：rustls `Stream::prepare_read`
    /// 会在一次 `read` 内循环 `complete_io`，单个 TLS 记录被慢速 TCP 分片时外层
    /// 拿不到控制权。这里给顶层 `stream.read` 设置总 deadline，底层包装器每次
    /// socket 读取都按剩余期限收紧等待；外侧循环只负责切片超时后继续等待和
    /// 解析缓冲帧，截止后尚未解析的字节留在缓冲区，由上层按会话失败处理。
    pub(crate) fn recv_until<T: DeserializeOwned>(
        &mut self,
        deadline: Instant,
    ) -> ProtocolResult<T> {
        self.ensure_usable()?;
        let outcome = (|| -> ProtocolResult<T> {
            loop {
                let now = Instant::now();
                if now >= deadline {
                    return Err(ProtocolError::Timeout { stage: "frame" });
                }
                if let Some(frame) = take_frame(&mut self.rx_buffer)? {
                    if Instant::now() >= deadline {
                        return Err(ProtocolError::Timeout { stage: "frame" });
                    }
                    return Ok(frame);
                }
                self.stream.set_read_deadline(Some(deadline));
                let mut chunk = [0u8; 4096];
                let read_result = self.stream.read(&mut chunk);
                self.stream.set_read_deadline(None);
                match read_result {
                    Ok(0) => return Err(ProtocolError::PeerClosed),
                    Ok(read) => self.rx_buffer.extend_from_slice(&chunk[..read]),
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                    Err(error)
                        if matches!(
                            error.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                        ) =>
                    {
                        continue;
                    }
                    Err(error) => return Err(map_frame_io(error)),
                }
            }
        })();
        self.stream.set_read_deadline(None);
        outcome
    }

    /// 做一次有界读取尝试，供需要在切片间检查 stop/撤销等状态的宿主循环使用。
    ///
    /// 返回 `Ok(Some(frame))` 表示组成完整帧，`Ok(None)` 表示等待切片到期或
    /// 只读入部分字节（`rx_buffer` 保留）；底层包装器把本次等待限制在 wait，
    /// 慢速 TLS 分片也不能占用超过该切片，调用方每次都能及时检查停止/撤销与
    /// 总 deadline。
    pub(crate) fn recv_step<T: DeserializeOwned>(
        &mut self,
        wait: Duration,
    ) -> ProtocolResult<Option<T>> {
        self.ensure_usable()?;
        if let Some(frame) = take_frame(&mut self.rx_buffer)? {
            return Ok(Some(frame));
        }
        let deadline = Instant::now() + wait;
        self.stream.set_read_deadline(Some(deadline));
        let mut chunk = [0u8; 4096];
        let read_result = self.stream.read(&mut chunk);
        self.stream.set_read_deadline(None);
        match read_result {
            Ok(0) => Err(ProtocolError::PeerClosed),
            Ok(read) => {
                self.rx_buffer.extend_from_slice(&chunk[..read]);
                Ok(take_frame(&mut self.rx_buffer)?)
            }
            Err(error)
                if error.kind() == io::ErrorKind::Interrupted
                    || matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
            {
                Ok(None)
            }
            Err(error) => Err(map_frame_io(error)),
        }
    }

    /// 是否已有读入但尚未组成完整帧的部分字节。
    ///
    /// 读超时切片只返回 `Timeout` 并保留 `rx_buffer`；调用方用它区分纯空闲
    /// 到期与已收到半帧的到期，不能丢弃部分读或从新的长度字段重新解析。
    pub(crate) fn has_partial_frame(&self) -> bool {
        !self.rx_buffer.is_empty()
    }

    /// 测试专用：把原始明文字节直接写入 TLS 流。
    ///
    /// 用于真实 TLS 夹具构造半帧、延迟补全与畸形帧；不改变线上格式，也
    /// 不暴露到非测试构建。
    #[cfg(test)]
    pub(crate) fn write_plaintext_for_test(&mut self, bytes: &[u8]) -> ProtocolResult<()> {
        self.stream.write_all(bytes).map_err(map_frame_io)?;
        self.stream.flush().map_err(map_frame_io)
    }

    /// 尽力关闭 TLS 与会话。
    ///
    /// 发送失败后通道已 poison，只能硬中止；正常关闭仍发送 close_notify
    /// 并刷新（只可能在所有帧发送成功后调用）。
    pub(crate) fn shutdown(&mut self) {
        if self.transport_failed {
            self.stream.abort();
            return;
        }
        self.stream.shutdown();
    }

    /// 拒绝后的收尾。
    ///
    /// 持久 guestfwd 流只保留已经 flush 的协议拒绝帧，不写 close_notify、
    /// 不读空/关闭共享 TCP：旧会话的入站残余记录由下一次会话前的重同步跳过，
    /// 下一次来宾连接可以继续使用同一 chardev；异常传输失败则由上层关闭 TCP。
    pub(crate) fn close_after_rejection(&mut self) {
        if self.transport_failed {
            self.stream.abort();
            return;
        }
        match &mut self.stream {
            TlsStream::PersistentServer(_) => {}
            TlsStream::Client(_) | TlsStream::Server(_) => {
                self.stream.finish_writes();
                self.stream.discard_inbound(REJECTION_DRAIN_LIMIT);
                self.stream.close_socket();
            }
        }
    }
}

impl Drop for TlsChannel {
    /// 析构兜底：poison 后绝不能再由 Drop 触发 TLS 冲洗或 close_notify；
    /// 正常通道的关闭语义仍由调用方显式 shutdown 决定。
    fn drop(&mut self) {
        if self.transport_failed {
            self.stream.abort();
        }
    }
}

/// 把 IO 错误映射为帧阶段错误；超时与断开分别保留可重试语义。
fn map_frame_io(error: io::Error) -> ProtocolError {
    match error.kind() {
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => {
            ProtocolError::Timeout { stage: "frame" }
        }
        _ => ProtocolError::from(error),
    }
}

/// 握手错误映射：超时单独归类；对端在握手期关闭（例如证书被拒）
/// 统一归为安全通道失败，避免把“身份未被接受”伪装成可重试的网络错误。
fn map_handshake_error(error: &io::Error) -> ProtocolError {
    match error.kind() {
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => {
            ProtocolError::Timeout { stage: "handshake" }
        }
        io::ErrorKind::UnexpectedEof
        | io::ErrorKind::ConnectionAborted
        | io::ErrorKind::ConnectionReset => ProtocolError::Tls {
            stage: "handshake",
            detail: HANDSHAKE_PEER_CLOSED_DETAIL.to_owned(),
        },
        _ => ProtocolError::Tls {
            stage: "handshake",
            detail: error.to_string(),
        },
    }
}

/// 把帧编码成完整线上字节（长度前缀 + JSON）并完成所有本地预检。
///
/// 为什么将编码与写流分开：序列化失败、空负载与单帧超限都属于本地确定性
/// 错误，尚未触碰传输层，调用方不能因此结束会话；只有写入已编码字节后的
/// 任何 IO/TLS 错误才会使传输状态不确定。
fn encode_frame<T: Serialize>(frame: &T) -> ProtocolResult<Vec<u8>> {
    let payload = serde_json::to_vec(frame).map_err(|_| ProtocolError::FrameInvalid {
        reason: "serialization failed",
    })?;
    if payload.is_empty() {
        return Err(ProtocolError::FrameInvalid {
            reason: "empty payload",
        });
    }
    if payload.len() > MAX_FRAME_BYTES {
        return Err(ProtocolError::FrameTooLarge {
            size: payload.len(),
            limit: MAX_FRAME_BYTES,
        });
    }
    let length = u32::try_from(payload.len()).map_err(|_| ProtocolError::FrameTooLarge {
        size: payload.len(),
        limit: MAX_FRAME_BYTES,
    })?;
    let mut wire = Vec::with_capacity(LENGTH_PREFIX + payload.len());
    wire.extend_from_slice(&length.to_be_bytes());
    wire.extend_from_slice(&payload);
    Ok(wire)
}

/// 把已编码帧写入底层并刷新；这里只可能产生真实传输错误。
fn write_encoded_frame<W: Write>(writer: &mut W, wire: &[u8]) -> ProtocolResult<()> {
    writer.write_all(wire).map_err(map_frame_io)?;
    writer.flush().map_err(map_frame_io)?;
    Ok(())
}

/// 写入带长度前缀的帧；测试夹具与原始字节写入路径使用。
///
/// 先完整编码并预检，再开始写流，避免超限请求在写出部分字节后才发现必须中止。
#[cfg(test)]
pub(crate) fn write_frame<W: Write, T: Serialize>(writer: &mut W, frame: &T) -> ProtocolResult<()> {
    let wire = encode_frame(frame)?;
    write_encoded_frame(writer, &wire)
}

/// 读取带长度前缀的帧，并在分配前检查上限。
///
/// 使用调用方持有的缓冲区：套接字读超时可能发生在“长度已读、负载未齐”
/// 的中间状态；若下次从新的长度字段重新开始读，会把负载字节误当长度，
/// 产生 `frame_too_large` 之类的伪错误。保留半帧并继续累积，才能让超时
/// 只是等待，不破坏帧边界。
pub(crate) fn read_frame_buffered<R: Read, T: DeserializeOwned>(
    reader: &mut R,
    buffer: &mut Vec<u8>,
) -> ProtocolResult<T> {
    loop {
        if let Some(frame) = take_frame(buffer)? {
            return Ok(frame);
        }
        let mut chunk = [0u8; 4096];
        match reader.read(&mut chunk) {
            Ok(0) => return Err(ProtocolError::PeerClosed),
            Ok(read) => buffer.extend_from_slice(&chunk[..read]),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(map_frame_io(error)),
        }
    }
}

/// 从缓冲区取出一个完整帧；不足一帧时返回 `None` 且不修改缓冲区。
fn take_frame<T: DeserializeOwned>(buffer: &mut Vec<u8>) -> ProtocolResult<Option<T>> {
    if buffer.len() < LENGTH_PREFIX {
        return Ok(None);
    }
    let length = u32::from_be_bytes([buffer[0], buffer[1], buffer[2], buffer[3]]) as usize;
    if length == 0 {
        return Err(ProtocolError::FrameInvalid {
            reason: "zero-length frame",
        });
    }
    if length > MAX_FRAME_BYTES {
        return Err(ProtocolError::FrameTooLarge {
            size: length,
            limit: MAX_FRAME_BYTES,
        });
    }
    let total = LENGTH_PREFIX + length;
    if buffer.len() < total {
        return Ok(None);
    }
    let payload = buffer[LENGTH_PREFIX..total].to_vec();
    buffer.drain(..total);
    serde_json::from_slice(&payload)
        .map(Some)
        .map_err(|_| ProtocolError::FrameInvalid {
            reason: "payload is not valid JSON for this message",
        })
}

/// 测试专用 TCP 字节代理：用于在真实 TLS 之外构造“单个 TLS 记录被 TCP
/// 慢速拆片”的夹具，不改变 TLS 认证或线上协议。
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
pub(crate) mod test_net {
    use std::io::{Read, Write};
    use std::net::{SocketAddr, TcpListener, TcpStream};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread::{self, JoinHandle};
    use std::time::Duration;

    /// 单向转发循环：未启用滴灌时整段转发，启用后逐字节写出并延迟，
    /// 模拟同一 TLS 记录在 TCP 层被持续缓慢送达；stop 置位后在读超时内退出。
    fn forward(
        mut source: TcpStream,
        mut destination: TcpStream,
        drip: Arc<AtomicBool>,
        stop: Arc<AtomicBool>,
    ) {
        let _ = source.set_read_timeout(Some(Duration::from_millis(20)));
        let mut buffer = [0u8; 4096];
        loop {
            if stop.load(Ordering::Relaxed) {
                break;
            }
            match source.read(&mut buffer) {
                Ok(0) => break,
                Ok(read) => {
                    if drip.load(Ordering::Relaxed) {
                        for byte in &buffer[..read] {
                            if stop.load(Ordering::Relaxed) {
                                return;
                            }
                            if destination.write_all(&[*byte]).is_err() {
                                return;
                            }
                            let _ = destination.flush();
                            thread::sleep(Duration::from_millis(20));
                        }
                    } else if destination.write_all(&buffer[..read]).is_err() {
                        return;
                    } else {
                        let _ = destination.flush();
                    }
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::WouldBlock
                            | std::io::ErrorKind::TimedOut
                            | std::io::ErrorKind::Interrupted
                    ) => {}
                Err(_) => break,
            }
        }
    }

    /// 单连接 TCP 代理；可按方向启用逐字节 20ms 滴灌并保持真实 TLS 端到端。
    pub(crate) struct DripProxy {
        /// 监听地址，客户端应连接这里。
        pub(crate) addr: SocketAddr,
        drip_to_server: Arc<AtomicBool>,
        drip_to_client: Arc<AtomicBool>,
        stop: Arc<AtomicBool>,
        join: Option<JoinHandle<()>>,
    }

    impl DripProxy {
        /// 启动代理并连接到目标地址；接受第一条连接后转发双向字节。
        pub(crate) fn start(target: SocketAddr) -> Self {
            let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
            let addr = listener.local_addr().unwrap();
            listener.set_nonblocking(true).unwrap();
            let stop = Arc::new(AtomicBool::new(false));
            let drip_to_server = Arc::new(AtomicBool::new(false));
            let drip_to_client = Arc::new(AtomicBool::new(false));
            let thread_stop = Arc::clone(&stop);
            let up_drip = Arc::clone(&drip_to_server);
            let down_drip = Arc::clone(&drip_to_client);
            let join = thread::spawn(move || {
                let deadline = std::time::Instant::now() + Duration::from_secs(5);
                let pair = loop {
                    if thread_stop.load(Ordering::Relaxed) {
                        return;
                    }
                    match listener.accept() {
                        Ok((client, _peer)) => {
                            let server = TcpStream::connect(target).unwrap();
                            break (client, server);
                        }
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            assert!(std::time::Instant::now() < deadline, "proxy accept timeout");
                            thread::sleep(Duration::from_millis(5));
                        }
                        Err(error) => panic!("proxy accept failed: {error}"),
                    }
                };
                let (client, server) = pair;
                let client_read = client.try_clone().unwrap();
                let client_write = client.try_clone().unwrap();
                let server_read = server.try_clone().unwrap();
                let server_write = server.try_clone().unwrap();
                let up_stop = Arc::clone(&thread_stop);
                let down_stop = Arc::clone(&thread_stop);
                let up = thread::spawn(move || {
                    forward(client_read, server_write, up_drip, up_stop);
                });
                let down = thread::spawn(move || {
                    forward(server_read, client_write, down_drip, down_stop);
                });
                let _ = up.join();
                let _ = down.join();
            });
            Self {
                addr,
                drip_to_server,
                drip_to_client,
                stop,
                join: Some(join),
            }
        }

        /// 启用/关闭代理向指定方向的逐字节滴灌。
        pub(crate) fn set_drip(&self, to_server: bool, to_client: bool) {
            self.drip_to_server.store(to_server, Ordering::SeqCst);
            self.drip_to_client.store(to_client, Ordering::SeqCst);
        }
    }

    impl Drop for DripProxy {
        /// 停止转发线程并等待其退出，避免测试留下后台线程。
        fn drop(&mut self) {
            self.stop.store(true, Ordering::SeqCst);
            if let Some(join) = self.join.take() {
                let _ = join.join();
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::wire::{GuestFrame, Ping};
    use std::io::{Cursor, ErrorKind, Read};

    /// 每次只返回少量字节，模拟 TCP 拆分交付。
    struct ChunkReader {
        data: Vec<u8>,
        position: usize,
        chunk: usize,
        blocked: bool,
        block_after: Option<usize>,
    }

    impl Read for ChunkReader {
        /// 阻塞标志为真时返回 WouldBlock，用于验证半帧缓冲。
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            if self.blocked || self.block_after.is_some_and(|limit| self.position >= limit) {
                return Err(std::io::Error::from(ErrorKind::WouldBlock));
            }
            let count = self
                .chunk
                .min(buffer.len())
                .min(self.data.len() - self.position);
            buffer[..count].copy_from_slice(&self.data[self.position..self.position + count]);
            self.position += count;
            Ok(count)
        }
    }

    /// 正常帧可往返，且长度前缀为大端并与负载长度一致。
    #[test]
    fn frame_round_trip() {
        let frame = GuestFrame::Ping(Ping { seq: 42 });
        let mut buffer = Vec::new();
        write_frame(&mut buffer, &frame).unwrap();
        let payload_len = buffer.len() - 4;
        assert_eq!(&buffer[..4], &(payload_len as u32).to_be_bytes());
        let mut cursor = Cursor::new(buffer);
        let decoded: GuestFrame = read_frame_buffered(&mut cursor, &mut Vec::new()).unwrap();
        assert_eq!(decoded, frame);
    }

    /// 分片交付必须重组为同一帧，而不是把负载当成长度。
    #[test]
    fn split_delivery_reassembles_frame() {
        let frame = GuestFrame::Ping(Ping { seq: 7 });
        let mut wire = Vec::new();
        write_frame(&mut wire, &frame).unwrap();
        let mut reader = ChunkReader {
            data: wire,
            position: 0,
            chunk: 3,
            blocked: false,
            block_after: None,
        };
        let decoded: GuestFrame = read_frame_buffered(&mut reader, &mut Vec::new()).unwrap();
        assert_eq!(decoded, frame);
    }

    /// 超时发生在半帧中间时，必须保留缓冲区并在下次继续，不破坏帧边界。
    #[test]
    fn timeout_preserves_partial_frame() {
        let frame = GuestFrame::Ping(Ping { seq: 9 });
        let mut wire = Vec::new();
        write_frame(&mut wire, &frame).unwrap();
        let reader = ChunkReader {
            data: wire,
            position: 0,
            chunk: 3,
            blocked: false,
            block_after: Some(3),
        };
        let mut buffer = Vec::new();
        // 第一次只读 3 字节，然后模拟读超时。
        let mut first = reader;
        first.chunk = 3;
        let partial = read_frame_buffered::<_, GuestFrame>(&mut first, &mut buffer);
        assert!(matches!(partial, Err(ProtocolError::Timeout { .. })));
        assert_eq!(buffer.len(), 3);
        first.block_after = None;
        first.chunk = 64;
        let decoded: GuestFrame = read_frame_buffered(&mut first, &mut buffer).unwrap();
        assert_eq!(decoded, frame);
    }

    /// 超过上限的长度字段必须在分配前被拒绝。
    #[test]
    fn oversized_frame_is_rejected() {
        let mut buffer = Vec::new();
        buffer.extend_from_slice(&((MAX_FRAME_BYTES + 1) as u32).to_be_bytes());
        let mut cursor = Cursor::new(buffer);
        let result = read_frame_buffered::<_, Ping>(&mut cursor, &mut Vec::new());
        assert!(matches!(
            result,
            Err(ProtocolError::FrameTooLarge { size, .. }) if size == MAX_FRAME_BYTES + 1
        ));
    }

    /// 零长度帧没有合法含义，必须拒绝。
    #[test]
    fn zero_length_frame_is_rejected() {
        let mut cursor = Cursor::new(0u32.to_be_bytes().to_vec());
        assert!(matches!(
            read_frame_buffered::<_, Ping>(&mut cursor, &mut Vec::new()),
            Err(ProtocolError::FrameInvalid { .. })
        ));
    }

    /// 负载不是合法 JSON 时失败，且错误不回显负载内容。
    #[test]
    fn invalid_payload_is_rejected_without_echo() {
        let payload = b"not-json";
        let mut buffer = (payload.len() as u32).to_be_bytes().to_vec();
        buffer.extend_from_slice(payload);
        let error =
            read_frame_buffered::<_, Ping>(&mut Cursor::new(buffer), &mut Vec::new()).unwrap_err();
        assert_eq!(error.code(), "frame_invalid");
        assert!(!error.to_string().contains("not-json"));
    }

    /// 等到内核接收队列里出现对端数据。
    ///
    /// 这是拒绝收尾测试的公共前提：只有先确认“还有未读入站数据”，后面
    /// 的关闭才真的落在现场条件上（判断时未读 Hello/SessionOpen 已在队列里）。
    /// 超时即失败，不让测试在错误前提上静默通过。
    fn wait_for_inbound(probe: &TcpStream) {
        probe
            .set_read_timeout(Some(Duration::from_millis(20)))
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut waiting = [0u8; 16];
        loop {
            match probe.peek(&mut waiting) {
                Ok(0) => panic!("guest closed before writing its frames"),
                Ok(_) => return,
                Err(error) if error.kind() == ErrorKind::Interrupted => continue,
                Err(error) if error.kind() == ErrorKind::WouldBlock => {
                    assert!(Instant::now() < deadline, "guest frames never arrived");
                }
                Err(error) => panic!("peek failed: {error}"),
            }
        }
    }

    /// 拒绝帧在“对端还有未读入站数据”时也必须被对端读到。
    ///
    /// 这固定的是 [`TlsChannel::close_after_rejection`] 的契约，也是 busy 拒绝
    /// 曾经丢原因码的根因：宿主在读取来宾首帧之前就判定拒绝，此时内核接收
    /// 队列里已有对端发出的 Hello/SessionOpen；带着未读数据直接关套接字会被
    /// 系统变成 RST，连刚写出的拒绝帧一起作废，来宾只能看到 EOF，把可重试的
    /// busy 误判成不可重试的 peer_rejected_channel。
    ///
    /// 为了不依赖调度时序，这里用真实回环 TCP + 真实 rustls 把三个条件都做成
    /// 确定性：宿主先发一帧屏障再等接收队列非空，来宾写完两帧并结束发送后
    /// 才读响应，因此“关闭时仍有未读数据”一定成立；改回直接关闭时本测试
    /// 稳定失败（拒绝帧被 RST 丢弃）。
    #[test]
    fn rejection_notice_survives_unread_inbound_data() {
        use std::net::{Shutdown, TcpListener};
        use std::sync::mpsc;
        use std::thread;

        use crate::capability::CapabilityOffer;
        use crate::error::DenialReason;
        use crate::identity::{Identity, IdentityRole};
        use crate::tls::{self, ClientPeerPolicy, ServerPeerPolicy};
        use crate::version::ProtocolRange;
        use crate::wire::{GuestFrame, Hello, HostFrame, Intent, Pong, SessionDenied, SessionOpen};

        let host = Identity::generate(IdentityRole::Host, uuid::Uuid::new_v4()).unwrap();
        let guest = Identity::generate(IdentityRole::Guest, uuid::Uuid::new_v4()).unwrap();
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let (closed_tx, closed_rx) = mpsc::channel::<()>();

        let server = thread::spawn(move || {
            let (tcp, _peer) = listener.accept().unwrap();
            let probe = tcp.try_clone().unwrap();
            let config = tls::server_config(&host, ServerPeerPolicy::AnyValidSelfSigned).unwrap();
            let mut channel =
                TlsChannel::accept(tcp, config, Duration::from_secs(5), Duration::from_secs(5))
                    .unwrap();
            // 屏障帧让来宾确认宿主的握手已经结束，之后再写 Hello/SessionOpen；
            // 这些字节因此只可能留在内核接收队列里，不会被握手的读提前消费。
            channel.send(&HostFrame::Pong(Pong { seq: 0 })).unwrap();
            wait_for_inbound(&probe);
            channel
                .send(&HostFrame::SessionDenied(SessionDenied {
                    reason: DenialReason::Busy,
                    retry_after_ms: None,
                }))
                .unwrap();
            channel.close_after_rejection();
            // 宿主已完整关闭（含读空入站数据）后才让来宾读响应：这样旧实现
            // 的 RST 不会有“刚好提前读到”的机会，回归是确定性的。
            closed_tx.send(()).unwrap();
        });

        let tcp = std::net::TcpStream::connect(addr).unwrap();
        let raw = tcp.try_clone().unwrap();
        let config = tls::client_config(&guest, ClientPeerPolicy::AnyValidSelfSigned).unwrap();
        let server_name = rustls::pki_types::ServerName::try_from("taovm-guest-test").unwrap();
        let mut channel = TlsChannel::connect(
            tcp,
            config,
            server_name,
            Duration::from_secs(5),
            Duration::from_secs(5),
        )
        .unwrap();
        assert!(matches!(
            channel.recv::<HostFrame>().unwrap(),
            HostFrame::Pong(_)
        ));

        // 这两个帧对应真实来宾在读到首个响应之前就写出的 Hello 与 SessionOpen。
        channel
            .send(&GuestFrame::Hello(Hello {
                intent: Intent::Connect,
                versions: ProtocolRange::CURRENT,
                capabilities: CapabilityOffer::implemented(),
                machine_uuid: guest.machine_uuid(),
                fingerprint: guest.fingerprint().clone(),
                client_nonce: "11".repeat(32),
                run_proof: Some("22".repeat(32)),
                refresh: None,
            }))
            .unwrap();
        channel
            .send(&GuestFrame::SessionOpen(SessionOpen {
                pairing_id: uuid::Uuid::new_v4(),
                machine_uuid: guest.machine_uuid(),
                fingerprint: guest.fingerprint().clone(),
            }))
            .unwrap();
        // 结束发送但不关闭读方向：宿主读空到 EOF 后按正常 FIN 序列关闭。
        raw.shutdown(Shutdown::Write).unwrap();
        closed_rx.recv_timeout(Duration::from_secs(5)).unwrap();

        match channel.recv::<HostFrame>() {
            Ok(HostFrame::SessionDenied(denied)) => {
                assert_eq!(denied.reason, DenialReason::Busy);
            }
            other => panic!("rejection notice was lost: {other:?}"),
        }
        channel.shutdown();
        server.join().unwrap();
    }

    /// 慢速持续写入不能延长拒绝收尾。
    ///
    /// 只有字节上限不够：对端每 50ms 送一个字节就能让单次读超时不断重新计时，
    /// 把“读空”和连接槽位拖成秒级以上。这里让来宾在收尾期间持续慢速写入，
    /// 断言宿主收尾耗时有总上界（[`REJECTION_DRAIN_DEADLINE`]），而不是等
    /// 对端停手才结束。去掉总上界时本测试会等到来宾停止写入（约 3 秒）后才
    /// 返回，断言失败。
    #[test]
    fn slow_drip_cannot_extend_rejection_close() {
        use std::net::{Shutdown, TcpListener};
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::mpsc;
        use std::thread;

        use crate::error::DenialReason;
        use crate::identity::{Identity, IdentityRole};
        use crate::tls::{self, ClientPeerPolicy, ServerPeerPolicy};
        use crate::wire::{GuestFrame, HostFrame, Pong, SessionDenied};

        let host = Identity::generate(IdentityRole::Host, uuid::Uuid::new_v4()).unwrap();
        let guest = Identity::generate(IdentityRole::Guest, uuid::Uuid::new_v4()).unwrap();
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let (elapsed_tx, elapsed_rx) = mpsc::channel::<Duration>();

        let server = thread::spawn(move || {
            let (tcp, _peer) = listener.accept().unwrap();
            let probe = tcp.try_clone().unwrap();
            let config = tls::server_config(&host, ServerPeerPolicy::AnyValidSelfSigned).unwrap();
            let mut channel =
                TlsChannel::accept(tcp, config, Duration::from_secs(5), Duration::from_secs(5))
                    .unwrap();
            channel.send(&HostFrame::Pong(Pong { seq: 0 })).unwrap();
            wait_for_inbound(&probe);
            channel
                .send(&HostFrame::SessionDenied(SessionDenied {
                    reason: DenialReason::Busy,
                    retry_after_ms: None,
                }))
                .unwrap();
            let started = Instant::now();
            channel.close_after_rejection();
            elapsed_tx.send(started.elapsed()).unwrap();
        });

        let tcp = std::net::TcpStream::connect(addr).unwrap();
        let raw = tcp.try_clone().unwrap();
        let config = tls::client_config(&guest, ClientPeerPolicy::AnyValidSelfSigned).unwrap();
        let server_name = rustls::pki_types::ServerName::try_from("taovm-guest-test").unwrap();
        let mut channel = TlsChannel::connect(
            tcp,
            config,
            server_name,
            Duration::from_secs(5),
            Duration::from_secs(5),
        )
        .unwrap();
        assert!(matches!(
            channel.recv::<HostFrame>().unwrap(),
            HostFrame::Pong(_)
        ));
        channel.send(&GuestFrame::Ping(Ping { seq: 1 })).unwrap();

        // 结束发送前的慢速持续写入：每 50ms 一个字节，持续 3 秒。收尾
        // 期间来宾不会关闭连接，所以只有总上界能终止等待。
        let stop = Arc::new(AtomicBool::new(false));
        let drip_stop = Arc::clone(&stop);
        let drip = thread::spawn(move || {
            let mut raw = raw;
            let drip_deadline = Instant::now() + Duration::from_secs(3);
            while !drip_stop.load(Ordering::Relaxed) && Instant::now() < drip_deadline {
                if raw.write_all(&[0u8]).is_err() {
                    break;
                }
                thread::sleep(Duration::from_millis(50));
            }
            let _ = raw.shutdown(Shutdown::Write);
        });

        let elapsed = elapsed_rx
            .recv_timeout(Duration::from_secs(6))
            .expect("host did not finish the rejection close");
        stop.store(true, Ordering::Relaxed);
        drip.join().unwrap();
        assert!(
            elapsed < REJECTION_DRAIN_DEADLINE + Duration::from_millis(500),
            "slow drip extended the rejection close to {elapsed:?}"
        );
        server.join().unwrap();
    }

    /// 对端恶劣断开（关闭时还有未读数据，系统发 RST）必须在收尾中立即结束。
    ///
    /// 收尾会主动读入站数据；对端带着未读的拒绝帧直接关闭时，内核发 RST，
    /// 读应当以连接错误结束并很快返回，不能等到截止时间，也不能 panic。
    /// 这里用 `peek` 确认拒绝帧已到达但故意不读，关闭时接收队列非空，
    /// 重置是确定性的（与当初 busy 被丢原因的 OS 规则同源）。
    #[test]
    fn abrupt_peer_reset_ends_rejection_close_promptly() {
        use std::net::{TcpListener, TcpStream as StdTcpStream};
        use std::sync::mpsc;
        use std::thread;

        use crate::error::DenialReason;
        use crate::identity::{Identity, IdentityRole};
        use crate::tls::{self, ClientPeerPolicy, ServerPeerPolicy};
        use crate::wire::{GuestFrame, HostFrame, Pong, SessionDenied};

        let host = Identity::generate(IdentityRole::Host, uuid::Uuid::new_v4()).unwrap();
        let guest = Identity::generate(IdentityRole::Guest, uuid::Uuid::new_v4()).unwrap();
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let (elapsed_tx, elapsed_rx) = mpsc::channel::<Duration>();
        let (closing_tx, closing_rx) = mpsc::channel::<()>();

        let server = thread::spawn(move || {
            let (tcp, _peer) = listener.accept().unwrap();
            let probe = tcp.try_clone().unwrap();
            let config = tls::server_config(&host, ServerPeerPolicy::AnyValidSelfSigned).unwrap();
            let mut channel =
                TlsChannel::accept(tcp, config, Duration::from_secs(5), Duration::from_secs(5))
                    .unwrap();
            channel.send(&HostFrame::Pong(Pong { seq: 0 })).unwrap();
            wait_for_inbound(&probe);
            channel
                .send(&HostFrame::SessionDenied(SessionDenied {
                    reason: DenialReason::Busy,
                    retry_after_ms: None,
                }))
                .unwrap();
            // 先告诉来宾“拒绝帧已写出、宿主即将进入收尾”，让它在这一刻
            // 带着未读数据关闭，保证重置发生在读入站数据的期间。
            closing_tx.send(()).unwrap();
            let started = Instant::now();
            channel.close_after_rejection();
            elapsed_tx.send(started.elapsed()).unwrap();
        });

        let tcp = StdTcpStream::connect(addr).unwrap();
        let raw = tcp.try_clone().unwrap();
        let config = tls::client_config(&guest, ClientPeerPolicy::AnyValidSelfSigned).unwrap();
        let server_name = rustls::pki_types::ServerName::try_from("taovm-guest-test").unwrap();
        let mut channel = TlsChannel::connect(
            tcp,
            config,
            server_name,
            Duration::from_secs(5),
            Duration::from_secs(5),
        )
        .unwrap();
        assert!(matches!(
            channel.recv::<HostFrame>().unwrap(),
            HostFrame::Pong(_)
        ));
        channel.send(&GuestFrame::Ping(Ping { seq: 1 })).unwrap();
        closing_rx.recv_timeout(Duration::from_secs(5)).unwrap();

        // 用 peek 确认拒绝帧已进接收队列但不消费：随后不读、不 shutdown，
        // 直接关掉两个句柄，最后一句 closesocket 带着未读数据，内核因此发
        // RST 而不是 FIN。
        raw.set_read_timeout(Some(Duration::from_millis(20)))
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut pending = [0u8; 16];
        loop {
            match raw.peek(&mut pending) {
                Ok(0) => panic!("host closed before sending the rejection notice"),
                Ok(_) => break,
                Err(error) if error.kind() == ErrorKind::Interrupted => continue,
                Err(error) if error.kind() == ErrorKind::WouldBlock => {
                    assert!(Instant::now() < deadline, "rejection notice never arrived");
                }
                Err(error) => panic!("peek failed: {error}"),
            }
        }
        drop(channel);
        drop(raw);

        let elapsed = elapsed_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("reset did not end the rejection close");
        server.join().unwrap();
        assert!(
            elapsed < Duration::from_millis(600),
            "peer reset did not end the rejection close promptly: {elapsed:?}"
        );
    }

    /// 回归：持久预连接空闲等待与首字节后的半包等待都必须有总上界。
    ///
    /// 空闲不按 10 秒握手超时断开（合法冷启可超过 10 秒），但受独立预连接
    /// 总上限约束；一旦有半条记录，补全期限从首字节起算，不能靠滴灌永久占用。
    #[test]
    fn persistent_preconnect_idle_and_partial_record_are_bounded() {
        use std::io::Write;
        use std::net::{TcpListener, TcpStream as StdTcpStream};

        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let client = StdTcpStream::connect(addr).unwrap();
        let (server_tcp, _) = listener.accept().unwrap();
        let stream = PersistentServerStream::with_preconnect_idle_timeout(
            server_tcp,
            Duration::from_millis(120),
        )
        .unwrap();
        let stop = AtomicBool::new(false);
        let started = Instant::now();
        let idle = stream
            .wait_for_client_hello(&stop, Duration::from_secs(10))
            .unwrap();
        assert!(idle.is_none(), "idle preconnect must expire cleanly");
        assert!(started.elapsed() >= Duration::from_millis(90));
        assert!(started.elapsed() < Duration::from_secs(1));
        drop(client);

        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client = StdTcpStream::connect(addr).unwrap();
        let (server_tcp, _) = listener.accept().unwrap();
        let stream = PersistentServerStream::new(server_tcp).unwrap();
        // 声明 16 KiB 负载却只发 1 字节；从首字节起必须在 handshake_timeout 内收敛。
        client
            .write_all(&[0x16, 0x03, 0x03, 0x40, 0x00, 0x01])
            .unwrap();
        let started = Instant::now();
        let result = stream.wait_for_client_hello(&stop, Duration::from_millis(180));
        assert!(matches!(
            result,
            Err(ProtocolError::Timeout { stage: "handshake" })
        ));
        assert!(started.elapsed() >= Duration::from_millis(140));
        assert!(started.elapsed() < Duration::from_secs(1));
        drop(client);
    }

    /// 回归：持续丢弃旧非 Handshake 记录也不能推迟首字节后的总 deadline。
    #[test]
    fn persistent_stale_records_trickle_hits_total_deadline() {
        use std::io::Write;
        use std::net::{TcpListener, TcpStream as StdTcpStream};
        use std::thread;

        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client = StdTcpStream::connect(addr).unwrap();
        let (server_tcp, _) = listener.accept().unwrap();
        let stream = PersistentServerStream::new(server_tcp).unwrap();
        let stop = AtomicBool::new(false);
        let writer_stop = Arc::new(AtomicBool::new(false));
        let writer_flag = Arc::clone(&writer_stop);
        let writer = thread::spawn(move || {
            for _ in 0..30 {
                if writer_flag.load(Ordering::Relaxed) {
                    break;
                }
                if client
                    .write_all(&[0x17, 0x03, 0x03, 0x00, 0x01, 0x00])
                    .is_err()
                {
                    break;
                }
                thread::sleep(Duration::from_millis(35));
            }
        });
        let started = Instant::now();
        let result = stream.wait_for_client_hello(&stop, Duration::from_millis(220));
        writer_stop.store(true, Ordering::SeqCst);
        writer.join().unwrap();
        assert!(matches!(
            result,
            Err(ProtocolError::Timeout { stage: "handshake" })
        ));
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    /// 回归：收到完整 ClientHello 进入 TLS 握手后，stop 仍必须在一个切片内退出。
    #[test]
    fn persistent_handshake_stop_is_bounded_after_client_hello() {
        use crate::identity::{Identity, IdentityRole};
        use crate::tls::{self, ClientPeerPolicy, ServerPeerPolicy};
        use std::io::Write;
        use std::net::{TcpListener, TcpStream as StdTcpStream};
        use std::thread;

        struct CaptureIo(Vec<u8>);
        impl std::io::Read for CaptureIo {
            fn read(&mut self, _buffer: &mut [u8]) -> io::Result<usize> {
                Err(io::ErrorKind::WouldBlock.into())
            }
        }
        impl std::io::Write for CaptureIo {
            fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
                self.0.extend_from_slice(buffer);
                Ok(buffer.len())
            }

            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let host = Identity::generate(IdentityRole::Host, uuid::Uuid::new_v4()).unwrap();
        let guest = Identity::generate(IdentityRole::Guest, uuid::Uuid::new_v4()).unwrap();
        let server_config =
            tls::server_config(&host, ServerPeerPolicy::AnyValidSelfSigned).unwrap();
        let client_config =
            tls::client_config(&guest, ClientPeerPolicy::AnyValidSelfSigned).unwrap();
        let server_name = rustls::pki_types::ServerName::try_from("taovm-guest-test").unwrap();
        let mut connection = ClientConnection::new(client_config, server_name).unwrap();
        let mut capture = CaptureIo(Vec::new());
        let _ = connection.complete_io(&mut capture);
        assert!(!capture.0.is_empty(), "client hello must be captured");

        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client = StdTcpStream::connect(addr).unwrap();
        let (server_tcp, _) = listener.accept().unwrap();
        client
            .set_write_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        client.write_all(&capture.0).unwrap();
        let stream = Arc::new(PersistentServerStream::new(server_tcp).unwrap());
        let stop = Arc::new(AtomicBool::new(false));
        let deadline = stream
            .wait_for_client_hello(&stop, Duration::from_secs(5))
            .unwrap()
            .expect("client hello must be ready");
        let stop_timer = Arc::clone(&stop);
        let timer = thread::spawn(move || {
            thread::sleep(Duration::from_millis(150));
            stop_timer.store(true, Ordering::SeqCst);
        });
        // 服务端处理 ClientHello 后停在等待客户端后续 flight 的握手阶段；计时器
        // 置停止后必须在一个 100ms 轮询切片附近返回，不能等待握手总超时。
        let started = Instant::now();
        let result = TlsChannel::accept_persistent(
            stream,
            server_config,
            stop.as_ref(),
            deadline,
            Duration::from_secs(2),
        );
        timer.join().unwrap();
        assert!(matches!(
            result,
            Err(ProtocolError::Closed(CloseReason::ServerShutdown))
        ));
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "handshake stop took {:?}",
            started.elapsed()
        );
        drop(client);
    }
}
