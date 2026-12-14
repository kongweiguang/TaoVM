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
use std::time::Duration;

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
        let chain = self
            .stream
            .peer_certificates()
            .ok_or(ProtocolError::CertificateRejected(
                crate::error::CertificateProblem::MissingMachineIdentity,
            ))?;
        let first = chain.first().ok_or(ProtocolError::CertificateRejected(
            crate::error::CertificateProblem::MissingMachineIdentity,
        ))?;
        CertificateFacts::parse(first).map_err(ProtocolError::CertificateRejected)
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
}
