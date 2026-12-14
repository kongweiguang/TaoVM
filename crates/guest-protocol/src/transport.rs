// @author kongweiguang
//! 有界帧编解码与 TLS 通道封装。
//!
//! 帧格式为 4 字节大端长度 + JSON 负载，长度上限 64 KiB。先读长度再分配，
//! 任何超限或零长度都直接断开，避免恶意对端用长度字段拖垮内存。
//! 读写在套接字上设置超时，确保心跳静默、半开连接和宿主退出都能收敛，
//! 而不是无限阻塞。

use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, ServerConfig, ServerConnection, StreamOwned};
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::crypto::EXPORTER_LABEL;
use crate::error::{ProtocolError, ProtocolResult};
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

/// TLS 通道，按方向持有对应的 rustls 状态机。
enum TlsStream {
    Client(StreamOwned<ClientConnection, TcpStream>),
    Server(StreamOwned<ServerConnection, TcpStream>),
}

impl TlsStream {
    /// 返回底层套接字，用于设置超时与关闭。
    fn socket(&self) -> &TcpStream {
        match self {
            Self::Client(stream) => &stream.sock,
            Self::Server(stream) => &stream.sock,
        }
    }

    /// 设置读超时；帧读取依赖它把无限阻塞变成可判定的超时。
    fn set_read_timeout(&self, timeout: Option<Duration>) -> ProtocolResult<()> {
        self.socket()
            .set_read_timeout(timeout)
            .map_err(ProtocolError::from)
    }

    /// 设置写超时，避免对端停止读取时发送线程永久挂起。
    fn set_write_timeout(&self, timeout: Option<Duration>) -> ProtocolResult<()> {
        self.socket()
            .set_write_timeout(timeout)
            .map_err(ProtocolError::from)
    }

    /// 完成握手直到状态机不再需要 IO。
    fn complete_handshake(&mut self) -> ProtocolResult<()> {
        let result = match self {
            Self::Client(stream) => {
                let StreamOwned { conn, sock } = stream;
                conn.complete_io(sock)
            }
            Self::Server(stream) => {
                let StreamOwned { conn, sock } = stream;
                conn.complete_io(sock)
            }
        };
        result
            .map(|_| ())
            .map_err(|error| map_handshake_error(&error))
    }

    /// 握手是否仍在进行。
    fn is_handshaking(&self) -> bool {
        match self {
            Self::Client(stream) => stream.conn.is_handshaking(),
            Self::Server(stream) => stream.conn.is_handshaking(),
        }
    }

    /// 协商出的 ALPN。
    fn alpn_protocol(&self) -> Option<&[u8]> {
        match self {
            Self::Client(stream) => stream.conn.alpn_protocol(),
            Self::Server(stream) => stream.conn.alpn_protocol(),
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
        }
    }

    /// 发送 close_notify 并半关闭写方向。
    ///
    /// 先刷完 TLS 记录再 shutdown 写方向：内核会先送出已排队字节再发 FIN，
    /// 对端因此可判定“本端不会再说话”，下一步的读空才有确定的终点。
    fn finish_writes(&mut self) {
        match self {
            Self::Client(stream) => stream.conn.send_close_notify(),
            Self::Server(stream) => stream.conn.send_close_notify(),
        }
        let _ = self.flush();
        let _ = self.socket().shutdown(Shutdown::Write);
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
    fn discard_inbound(&self, limit: usize) {
        let mut socket = self.socket();
        let deadline = Instant::now() + REJECTION_DRAIN_DEADLINE;
        let mut scratch = [0u8; 4096];
        let mut discarded = 0usize;
        while discarded < limit {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            // 套接字读超时按毫秒计且 0 表示“无限等待”；不足 1ms 的剩余量必须
            // 抬到 1ms，否则尾段会被截断成没有上界。
            let slice = remaining.max(Duration::from_millis(1));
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

    /// 关闭套接字；调用前必须已写完并排空入站字节。
    fn close_socket(&self) {
        let _ = self.socket().shutdown(Shutdown::Both);
    }

    /// 发送 close_notify 并关闭套接字。
    fn shutdown(&mut self) {
        match self {
            Self::Client(stream) => {
                stream.conn.send_close_notify();
                let _ = stream.flush();
                let _ = stream.sock.shutdown(Shutdown::Both);
            }
            Self::Server(stream) => {
                stream.conn.send_close_notify();
                let _ = stream.flush();
                let _ = stream.sock.shutdown(Shutdown::Both);
            }
        }
    }
}

impl Read for TlsStream {
    /// 统一读写接口，便于帧编解码复用。
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Client(stream) => stream.read(buffer),
            Self::Server(stream) => stream.read(buffer),
        }
    }
}

impl Write for TlsStream {
    /// 统一写接口；rustls 的 `StreamOwned` 负责分片与重试。
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        match self {
            Self::Client(stream) => stream.write(buffer),
            Self::Server(stream) => stream.write(buffer),
        }
    }

    /// 刷新底层 TLS 记录。
    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Client(stream) => stream.flush(),
            Self::Server(stream) => stream.flush(),
        }
    }
}

/// 已建立的 TLS 通道。
pub(crate) struct TlsChannel {
    stream: TlsStream,
    io_timeout: Duration,
    rx_buffer: Vec<u8>,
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
        // 阻塞读才能等齐 TLS 1.3 的后续 flight，因此显式恢复阻塞并设超时。
        tcp.set_nonblocking(false).map_err(ProtocolError::from)?;
        tcp.set_read_timeout(Some(handshake_timeout))
            .map_err(ProtocolError::from)?;
        tcp.set_write_timeout(Some(handshake_timeout))
            .map_err(ProtocolError::from)?;
        let connection =
            ClientConnection::new(config, server_name).map_err(|error| ProtocolError::Tls {
                stage: "client-init",
                detail: error.to_string(),
            })?;
        let mut channel = Self {
            stream: TlsStream::Client(StreamOwned::new(connection, tcp)),
            io_timeout,
            rx_buffer: Vec::new(),
        };
        channel.finish_handshake()?;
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
        tcp.set_read_timeout(Some(handshake_timeout))
            .map_err(ProtocolError::from)?;
        tcp.set_write_timeout(Some(handshake_timeout))
            .map_err(ProtocolError::from)?;
        let connection = ServerConnection::new(config).map_err(|error| ProtocolError::Tls {
            stage: "server-init",
            detail: error.to_string(),
        })?;
        let mut channel = Self {
            stream: TlsStream::Server(StreamOwned::new(connection, tcp)),
            io_timeout,
            rx_buffer: Vec::new(),
        };
        channel.finish_handshake()?;
        Ok(channel)
    }

    /// 完成握手并验证 ALPN。
    ///
    /// ALPN 不一致说明对端不是同一条协作通道（例如普通 HTTPS），即使证书
    /// 有效也不能继续，否则后续帧语义没有保证。
    fn finish_handshake(&mut self) -> ProtocolResult<()> {
        self.stream.complete_handshake()?;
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

    /// 设置会话期读写超时。
    pub(crate) fn set_io_timeout(&mut self, timeout: Duration) -> ProtocolResult<()> {
        self.stream.set_read_timeout(Some(timeout))?;
        self.stream.set_write_timeout(Some(timeout))?;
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

    /// 发送一帧。
    pub(crate) fn send<T: Serialize>(&mut self, frame: &T) -> ProtocolResult<()> {
        write_frame(&mut self.stream, frame)
    }

    /// 接收一帧。
    pub(crate) fn recv<T: DeserializeOwned>(&mut self) -> ProtocolResult<T> {
        read_frame_buffered(&mut self.stream, &mut self.rx_buffer)
    }

    /// 尽力关闭 TLS 与会话。
    pub(crate) fn shutdown(&mut self) {
        self.stream.shutdown();
    }

    /// 送出拒绝帧之后收尾关闭。
    ///
    /// 为什么不能直接关套接字：`busy` 这类拒绝在读取来宾首帧之前就判定，
    /// 此时内核接收队列里通常已有对端发出的 Hello/SessionOpen。带着未读的
    /// 入站数据关闭套接字会让操作系统发 RST 并丢弃刚写出的拒绝帧，来宾只
    /// 看到干净 EOF，把可重试的 `busy` 误判成不可重试的
    /// `peer_rejected_channel`，进而给出“重新配对”的错误建议。
    ///
    /// 这里按正常 FIN 序列收尾：先 close_notify + 半关闭写方向，再把对端已
    /// 发出的字节读空（字节数与总耗时都有上限），最后关闭。这样拒绝原因
    /// 一定先于连接结束送达，且不依赖对端配合或调度时序。总耗时上界防止
    /// 慢速对端每送一个字节就重新计时，把收尾和连接槽位无限拖长。
    pub(crate) fn close_after_rejection(&mut self) {
        self.stream.finish_writes();
        self.stream.discard_inbound(REJECTION_DRAIN_LIMIT);
        self.stream.close_socket();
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
            detail: "peer closed during handshake".to_owned(),
        },
        _ => ProtocolError::Tls {
            stage: "handshake",
            detail: error.to_string(),
        },
    }
}

/// 写入带长度前缀的帧。
///
/// 先完整序列化再写长度，避免超限请求在写出部分字节后才发现必须中止。
pub(crate) fn write_frame<W: Write, T: Serialize>(writer: &mut W, frame: &T) -> ProtocolResult<()> {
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
    writer
        .write_all(&length.to_be_bytes())
        .map_err(map_frame_io)?;
    writer.write_all(&payload).map_err(map_frame_io)?;
    writer.flush().map_err(map_frame_io)?;
    Ok(())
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
}
