// @author kongweiguang
//!
//! Test support: a real, small HTTP/1.1 server on a random loopback port.
//!
//! The downloader is only allowed to be exercised against a real HTTP service,
//! so the tests bind `127.0.0.1:0` and let the operating system pick a free port.
//! Nothing here reaches the network: the server never resolves a name, never
//! opens a non-loopback socket and never runs for longer than one test.
//!
//! The server is deliberately minimal — one request per connection, close after
//! the response — because that is enough to test `Range`, `If-Range`, redirect,
//! truncation and stall handling without pulling in a web framework.

#![allow(dead_code)]

use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use sha2::{Digest, Sha256};

/// Handler invoked once per request. It receives the recorded request so a test
/// can branch on `Range`/`If-Range` and produce the exact response it needs.
pub type Handler = Box<dyn FnMut(&RecordedRequest) -> TestResponse + Send + 'static>;

/// A request as the server saw it. Only the fields a test asserts on are kept;
/// the body is not read because every request in these tests is a `GET`.
#[derive(Clone, Debug)]
pub struct RecordedRequest {
    /// Request method.
    pub method: String,
    /// Request target including the query string.
    pub path: String,
    /// Lower-case header names with trimmed values.
    pub headers: BTreeMap<String, String>,
}

impl RecordedRequest {
    /// Looks up a header case-insensitively.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .get(&name.to_ascii_lowercase())
            .map(String::as_str)
    }
}

/// A scripted response.
///
/// `send_bytes` and `stall` exist so a test can reproduce a connection that ends
/// early or stops sending without closing, which are the two failure shapes a
/// resumable downloader has to survive.
pub struct TestResponse {
    /// Status code.
    pub status: u16,
    /// Reason phrase.
    pub reason: String,
    /// Extra headers in wire order.
    pub headers: Vec<(String, String)>,
    /// Body that would be sent in full.
    pub body: Vec<u8>,
    /// Send only this many body bytes, then close.
    pub send_bytes: Option<usize>,
    /// Sleep for this long after sending `after` bytes, then close.
    pub stall: Option<(usize, Duration)>,
    /// Omit `Content-Length` so the body is delimited by the connection closing.
    pub omit_length: bool,
}

impl TestResponse {
    /// Creates an empty response with an explicit status.
    pub fn new(status: u16, reason: &str) -> Self {
        Self {
            status,
            reason: reason.to_owned(),
            headers: Vec::new(),
            body: Vec::new(),
            send_bytes: None,
            stall: None,
            omit_length: false,
        }
    }

    /// Creates a `200 OK` response carrying `body`.
    pub fn with_body(body: &[u8]) -> Self {
        let mut response = Self::new(200, "OK");
        response.body = body.to_vec();
        response
    }

    /// Replaces the body of a response that is already being built, so a test
    /// can construct a status/header shape first and attach bytes last.
    pub fn set_body(mut self, body: &[u8]) -> Self {
        self.body = body.to_vec();
        self
    }

    /// Adds a header.
    pub fn header(mut self, name: &str, value: impl Into<String>) -> Self {
        self.headers.push((name.to_owned(), value.into()));
        self
    }

    /// Adds the given ETag.
    pub fn etag(self, value: &str) -> Self {
        self.header("etag", value)
    }

    /// Sends only `bytes` body bytes and closes, which looks like a dropped
    /// connection to the client.
    pub fn truncated(mut self, bytes: usize) -> Self {
        self.send_bytes = Some(bytes);
        self
    }

    /// Sends `after` bytes, waits, then closes without finishing the body.
    pub fn stalling(mut self, after: usize, wait: Duration) -> Self {
        self.stall = Some((after, wait));
        self
    }

    /// Omits `Content-Length` so the body has no declared length.
    pub fn omitted_length(mut self) -> Self {
        self.omit_length = true;
        self
    }

    /// Creates a `302` redirect to `location`.
    pub fn redirect(location: &str) -> Self {
        Self::new(302, "Found").header("location", location)
    }
}

/// Serves `body` honouring `Range`/`If-Range` the way a correct origin does.
///
/// A `Range` request continues only when the `If-Range` value equals `etag` and
/// the response is a `206` whose `Content-Range` covers the tail. Without a
/// valid validator the full representation is returned, which is exactly the
/// behaviour the downloader's restart path must handle.
pub fn serve_range(
    request: &RecordedRequest,
    body: &[u8],
    etag: Option<&str>,
    honor_range: bool,
) -> TestResponse {
    let mut response = TestResponse::with_body(body);
    if let Some(etag) = etag {
        response = response
            .header("etag", etag)
            .header("last-modified", "Wed, 21 Oct 2015 07:28:00 GMT");
    }
    if !honor_range {
        return response;
    }
    let Some(range) = request.header("range") else {
        return response;
    };
    let validator_ok = request
        .header("if-range")
        .is_none_or(|value| Some(value) == etag);
    if !validator_ok {
        return response;
    }
    let Some(offset) = range
        .strip_prefix("bytes=")
        .and_then(|value| value.strip_suffix('-'))
        .and_then(|value| value.parse::<usize>().ok())
    else {
        return response;
    };
    if offset >= body.len() {
        return TestResponse::new(416, "Range Not Satisfiable");
    }
    let slice = &body[offset..];
    let mut partial = TestResponse::new(206, "Partial Content")
        .header(
            "content-range",
            format!(
                "bytes {offset}-{}/{total}",
                body.len() - 1,
                total = body.len()
            ),
        )
        .header("content-length", slice.len().to_string())
        .set_body(slice);
    if let Some(etag) = etag {
        partial = partial
            .header("etag", etag)
            .header("last-modified", "Wed, 21 Oct 2015 07:28:00 GMT");
    }
    partial
}

struct ServerState {
    handler: Handler,
    requests: Vec<RecordedRequest>,
}

/// A loopback HTTP server bound to a random port.
pub struct TestServer {
    addr: SocketAddr,
    state: Arc<Mutex<ServerState>>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl TestServer {
    /// Binds an ephemeral loopback port and starts serving on a background
    /// thread. The port is never a fixed value, so parallel tests cannot collide.
    pub fn start(handler: Handler) -> Self {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind loopback");
        let addr = listener.local_addr().expect("local address");
        let state = Arc::new(Mutex::new(ServerState {
            handler,
            requests: Vec::new(),
        }));
        let stop = Arc::new(AtomicBool::new(false));

        let worker_state = Arc::clone(&state);
        let worker_stop = Arc::clone(&stop);
        let thread = thread::spawn(move || serve(listener, &worker_state, &worker_stop));

        Self {
            addr,
            state,
            stop,
            thread: Some(thread),
        }
    }

    /// Builds an absolute `http://127.0.0.1:<port>/...` URL for the test.
    pub fn url(&self, path: &str) -> String {
        format!("http://{}{}", self.addr, path)
    }

    /// Returns every request received so far, in order.
    pub fn requests(&self) -> Vec<RecordedRequest> {
        let guard = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.requests.clone()
    }

    /// Returns how many requests were received.
    pub fn request_count(&self) -> usize {
        let guard = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.requests.len()
    }
}

impl Drop for TestServer {
    /// Stops the accept loop by connecting to it, so the thread can observe the
    /// stop flag and the test does not leak a thread or a bound port.
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.addr);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Accept loop. Each connection serves exactly one request and is then closed,
/// which keeps the server small and makes stalls and truncations explicit.
fn serve(listener: TcpListener, state: &Arc<Mutex<ServerState>>, stop: &Arc<AtomicBool>) {
    for stream in listener.incoming() {
        if stop.load(Ordering::SeqCst) {
            break;
        }
        let Ok(mut stream) = stream else {
            continue;
        };
        let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(60)));
        let Some(request) = read_request(&mut stream) else {
            continue;
        };
        let response = {
            let mut guard = state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.requests.push(request.clone());
            (guard.handler)(&request)
        };
        let _ = write_response(&mut stream, &response);
        let _ = stream.flush();
        let _ = stream.shutdown(std::net::Shutdown::Both);
    }
}

/// Reads the request line and headers with a hard size bound, so a malformed
/// request cannot make the test server allocate without limit.
fn read_request(stream: &mut TcpStream) -> Option<RecordedRequest> {
    let mut reader = BufReader::new(stream.try_clone().ok()?);
    let mut head = String::new();
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).ok()? == 0 {
            return None;
        }
        if line == "\r\n" || line == "\n" {
            break;
        }
        head.push_str(&line);
        if head.len() > 16 * 1024 {
            return None;
        }
    }

    let mut lines = head.split("\r\n");
    let request_line = lines.next()?;
    let mut parts = request_line.split(' ');
    let method = parts.next()?.to_owned();
    let path = parts.next()?.to_owned();

    let mut headers = BTreeMap::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_owned());
        }
    }
    Some(RecordedRequest {
        method,
        path,
        headers,
    })
}

/// Writes the response head and body, honouring the truncation and stall modes.
fn write_response(stream: &mut TcpStream, response: &TestResponse) -> std::io::Result<()> {
    let mut head = format!("HTTP/1.1 {} {}\r\n", response.status, response.reason);
    let has_length = response
        .headers
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case("content-length"));
    for (name, value) in &response.headers {
        head.push_str(name);
        head.push_str(": ");
        head.push_str(value);
        head.push_str("\r\n");
    }
    if !has_length && !response.omit_length {
        head.push_str(&format!("Content-Length: {}\r\n", response.body.len()));
    }
    head.push_str("Connection: close\r\n\r\n");
    stream.write_all(head.as_bytes())?;

    if let Some((after, wait)) = response.stall {
        let cut = after.min(response.body.len());
        stream.write_all(&response.body[..cut])?;
        stream.flush()?;
        thread::sleep(wait);
        return Ok(());
    }
    let end = response
        .send_bytes
        .unwrap_or(response.body.len())
        .min(response.body.len());
    stream.write_all(&response.body[..end])
}

/// A temporary directory that is removed when the test ends.
///
/// The path is under the system temp directory and carries the process id, so a
/// test never writes into the repository or into a user data directory.
pub struct TempDir(PathBuf);

impl TempDir {
    /// Creates a uniquely named directory for one test.
    pub fn new(tag: &str) -> Self {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir()
            .join("taovm-download-tests")
            .join(format!(
                "{tag}-{}-{}",
                std::process::id(),
                COUNTER.fetch_add(1, Ordering::SeqCst)
            ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("test directory");
        Self(path)
    }

    /// Returns the directory path.
    pub fn path(&self) -> &Path {
        &self.0
    }

    /// Joins a file name inside the directory.
    pub fn join(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TempDir {
    /// Removes the per-test directory so a run leaves no payload behind in the
    /// system temp directory, and a later test cannot read stale bytes.
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Deterministic pseudo-random payload.
///
/// A simple LCG keeps the bytes incompressible enough that a server cannot
/// shorten them and makes the expected SHA-256 reproducible across runs.
pub fn payload(len: usize, seed: u32) -> Vec<u8> {
    let mut state = seed.wrapping_mul(2_654_435_761).wrapping_add(1);
    let mut bytes = Vec::with_capacity(len);
    for _ in 0..len {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        bytes.push((state >> 24) as u8);
    }
    bytes
}

/// Lower-case SHA-256 of a byte slice, used to predict the published digest.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut text = String::with_capacity(64);
    for byte in digest {
        text.push_str(&format!("{byte:02x}"));
    }
    text
}
