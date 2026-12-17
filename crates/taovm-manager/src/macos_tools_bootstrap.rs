// @author kongweiguang

//! One-shot transfer of an explicitly verified macOS Tools package. This entry
//! owns a loopback socket and keeps its payload in memory for the download window.

use std::io::{self, IsTerminal as _, Read as _, Write as _};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use taovm_application::{ServiceError, ServiceErrorCode};
use taovm_stambha::sha256::{hash_bytes, is_sha256_hex};
use taovm_transfer::SecureDir;
use uuid::Uuid;

mod command;
#[cfg(test)]
mod tests;

const INSTALLER: &str = "Install.command";
const ARCHIVE: &str = "taovm-tools-macos-arm64.tar.gz";
// Same input budgets as the two files in macos_tools_media.
const MAX_INSTALLER: u64 = 1024 * 1024;
const MAX_ARCHIVE: u64 = 128 * 1024 * 1024;
const TTL: Duration = Duration::from_secs(300);
const HEADER_TIMEOUT: Duration = Duration::from_secs(2);
const IO_POLL: Duration = Duration::from_millis(10);
const MAX_HEADER: usize = 4096;

/// The only sources a caller can select. Both digests come from a trusted source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootstrapInput {
    pub archive: PathBuf,
    pub archive_sha256: String,
    pub installer: PathBuf,
    pub installer_sha256: String,
}

/// Owns cancellation and joins the worker before a manual close returns.
pub struct BootstrapServer {
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<io::Result<()>>>,
}

/// Kept out of Debug and of every structured output surface.
struct Offer {
    address: SocketAddr,
    token: String,
    command: String,
}

impl BootstrapServer {
    /// Expose the bearer only to the interactive operator. A redirected or JSON
    /// consumer cannot open a window and accidentally retain a token in a file.
    pub fn open_interactive(input: &BootstrapInput) -> Result<Self, ServiceError> {
        let stdout = io::stdout();
        if !stdout.is_terminal() {
            return Err(ServiceError::new(
                ServiceErrorCode::InvalidRequest,
                "macOS Tools 回环引导需要直接连接的交互终端",
            ));
        }
        let (server, offer) = Self::start(input, TTL)?;
        let mut out = stdout.lock();
        writeln!(
            out,
            "macOS Tools 下载窗口已开启（{}，每个文件可下载一次，{} 秒内有效）。\n\
             将以下一行粘贴到来宾终端。\n{}\n\
             在来宾提示处输入下载令牌（无回显）\n{}",
            offer.address,
            TTL.as_secs(),
            offer.command,
            offer.token,
        )
        .and_then(|()| out.flush())
        .map_err(|error| channel_error("输出引导命令", error))?;
        Ok(server)
    }

    /// Validate both byte streams before binding any socket. The listening port
    /// and a new bearer are unique to this invocation.
    fn start(input: &BootstrapInput, ttl: Duration) -> Result<(Self, Offer), ServiceError> {
        let bundle = Bundle {
            installer: Some(verified_bytes(
                &input.installer,
                &input.installer_sha256,
                INSTALLER,
                MAX_INSTALLER,
            )?),
            archive: Some(verified_bytes(
                &input.archive,
                &input.archive_sha256,
                ARCHIVE,
                MAX_ARCHIVE,
            )?),
        };
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .map_err(|error| channel_error("绑定回环端口", error))?;
        listener
            .set_nonblocking(true)
            .map_err(|error| channel_error("配置回环监听", error))?;
        let address = listener
            .local_addr()
            .map_err(|error| channel_error("读取回环端口", error))?;
        // UUID v4 uses the OS RNG. Two independent values carry 244 random bits.
        let token = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
        let offer = Offer {
            address,
            token: token.clone(),
            command: command::guest_line(
                address.port(),
                &input.installer_sha256,
                &input.archive_sha256,
            ),
        };
        let expires = Instant::now() + ttl;
        let stop = Arc::new(AtomicBool::new(false));
        let worker_stop = Arc::clone(&stop);
        let worker = thread::Builder::new()
            .name("taovm-tools-download".to_owned())
            .spawn(move || {
                serve(
                    listener,
                    &token,
                    bundle,
                    Window {
                        expires,
                        stop: &worker_stop,
                    },
                )
            })
            .map_err(|error| channel_error("启动下载线程", error))?;
        Ok((
            Self {
                stop,
                worker: Some(worker),
            },
            offer,
        ))
    }

    /// Join after the download count or deadline ends the standalone mode.
    pub fn wait(mut self) -> Result<(), ServiceError> {
        let worker = self.worker.take().expect("the server owns its worker");
        worker
            .join()
            .map_err(|_| {
                ServiceError::new(ServiceErrorCode::Internal, "macOS Tools 下载线程异常退出")
            })?
            .map_err(|error| channel_error("运行回环监听", error))
    }
}

impl Drop for BootstrapServer {
    /// Wake idle, reading or writing sockets through the same bounded I/O loop.
    fn drop(&mut self) {
        if let Some(worker) = self.worker.take() {
            self.stop.store(true, Ordering::Release);
            worker.thread().unpark();
            let _ = worker.join();
        }
    }
}

/// Keep OS errors separate from malformed package input without logging requests.
fn channel_error(stage: &str, error: io::Error) -> ServiceError {
    ServiceError::new(
        ServiceErrorCode::GuestChannelUnavailable,
        format!("macOS Tools {stage}失败（{}）", error.kind()),
    )
}

/// Apply the media verifier's SHA-256 primitives to the exact bytes we will
/// serve. The directory handle refuses links and the read stays within budget
/// even if a local file grows after opening.
fn verified_bytes(
    path: &Path,
    digest: &str,
    label: &str,
    limit: u64,
) -> Result<Vec<u8>, ServiceError> {
    let invalid = |reason: &str| {
        ServiceError::new(
            ServiceErrorCode::InvalidRequest,
            format!("{label} {reason}"),
        )
    };
    if !path.is_absolute() || !is_sha256_hex(digest) {
        return Err(invalid("需要绝对路径和完整的 SHA-256"));
    }
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| invalid("文件名无效"))?;
    let parent = path.parent().ok_or_else(|| invalid("需要所在目录"))?;
    let dir = SecureDir::open(parent).map_err(|_| invalid("所在目录不可安全打开"))?;
    let (file, _) = dir
        .open_file_read(name)
        .map_err(|_| invalid("必须是可读且非链接的普通文件"))?;
    let size = file
        .metadata()
        .map_err(|_| invalid("无法读取文件信息"))?
        .len();
    if size == 0 || size > limit {
        return Err(invalid("大小超出允许范围"));
    }
    let mut bytes = Vec::with_capacity(size as usize);
    file.take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| invalid("无法读取输入"))?;
    if bytes.is_empty() || bytes.len() as u64 > limit {
        return Err(invalid("大小超出允许范围"));
    }
    if !hash_bytes(&bytes).eq_ignore_ascii_case(digest) {
        return Err(invalid("与可信 SHA-256 不匹配"));
    }
    Ok(bytes)
}

struct Bundle {
    installer: Option<Vec<u8>>,
    archive: Option<Vec<u8>>,
}

#[derive(Clone, Copy)]
struct Window<'a> {
    expires: Instant,
    stop: &'a AtomicBool,
}

impl Window<'_> {
    /// The same monotonic deadline applies to idle and in-flight connections.
    fn is_open(self) -> bool {
        !self.stop.load(Ordering::Acquire) && Instant::now() < self.expires
    }

    /// Wait briefly for a nonblocking socket. Manual close wakes the thread.
    fn retry(self) {
        thread::park_timeout(IO_POLL.min(self.expires.saturating_duration_since(Instant::now())));
    }
}

/// Each file can be claimed once, even if its recipient abandons the transfer.
/// Serial delivery gives the two claims a single owner and bounds open sockets.
fn serve(
    listener: TcpListener,
    token: &str,
    mut bundle: Bundle,
    window: Window<'_>,
) -> io::Result<()> {
    while window.is_open() && (bundle.installer.is_some() || bundle.archive.is_some()) {
        match listener.accept() {
            Ok((mut stream, peer))
                if peer.ip().is_loopback() && stream.set_nonblocking(true).is_ok() =>
            {
                serve_one(&mut stream, token, &mut bundle, window);
            }
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => window.retry(),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

/// Match the raw, case-sensitive request target. No file path is derived from
/// HTTP, including for percent escapes, queries and traversal components.
fn requested_file<'a>(header: &'a [u8], token: &str) -> Option<&'a str> {
    let line = header
        .split(|byte| *byte == b'\n')
        .next()?
        .strip_suffix(b"\r")?;
    let mut fields = std::str::from_utf8(line).ok()?.split(' ');
    if fields.next()? != "GET" {
        return None;
    }
    let (presented, name) = fields.next()?.strip_prefix('/')?.split_once('/')?;
    if presented != token
        || !matches!(fields.next()?, "HTTP/1.0" | "HTTP/1.1")
        || fields.next().is_some()
    {
        return None;
    }
    Some(name)
}

/// A complete bounded header is required before a request can consume a claim.
fn read_header(stream: &mut TcpStream, buffer: &mut [u8], window: Window<'_>) -> usize {
    let window = Window {
        expires: window.expires.min(Instant::now() + HEADER_TIMEOUT),
        ..window
    };
    let mut used = 0;
    while used < buffer.len() && window.is_open() {
        match stream.read(&mut buffer[used..]) {
            Ok(0) => break,
            Ok(read) => {
                used += read;
                if let Some(end) = buffer[..used]
                    .windows(4)
                    .position(|bytes| bytes == b"\r\n\r\n")
                {
                    return end + 4;
                }
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => window.retry(),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => break,
        }
    }
    0
}

/// Close on incomplete writes. There is no keep-alive, path echo or access log.
fn serve_one(stream: &mut TcpStream, token: &str, bundle: &mut Bundle, window: Window<'_>) {
    let mut buffer = [0; MAX_HEADER];
    let used = read_header(stream, &mut buffer, window);
    if !window.is_open() {
        return;
    }
    let (status, body) = match requested_file(&buffer[..used], token) {
        Some(INSTALLER) => bundle.installer.take(),
        Some(ARCHIVE) => bundle.archive.take(),
        _ => None,
    }
    .map_or(("404 Not Found", Vec::new()), |body| ("200 OK", body));
    let headers = format!(
        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nContent-Type: application/octet-stream\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        body.len(),
    );
    if write_bounded(stream, headers.as_bytes(), window) {
        write_bounded(stream, &body, window);
    }
}

/// Check cancellation between chunks, including while the peer stops reading.
fn write_bounded(stream: &mut TcpStream, mut bytes: &[u8], window: Window<'_>) -> bool {
    while !bytes.is_empty() && window.is_open() {
        match stream.write(&bytes[..bytes.len().min(64 * 1024)]) {
            Ok(0) => break,
            Ok(written) => bytes = &bytes[written..],
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => window.retry(),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => break,
        }
    }
    bytes.is_empty()
}
