// @author kongweiguang

//! External-client verification for the P15b control plane (protocol v2).
//!
//! This harness spawns the real executables and talks to them the way a user and
//! an AI client would: a manager host with a console on stdin, a CLI process, and
//! `taovm-mcp` over JSON-RPC on stdio. It is the only test that crosses the process
//! boundary; the in-process suite cannot prove that the shipped programs, their CLI
//! parsing, stdio framing and shutdown behave together.
//!
//! The CLI process is the package's test-only example `taovm-cli-for-test`. Cargo
//! builds examples for `cargo test`, and the example calls the real
//! `taovm_cli::main_entry`, so the test never depends on a possibly stale
//! `target/debug/taovm-cli.exe` and does not duplicate product logic.
//!
//! Everything runs against a fresh data root and two independent client homes under
//! the process temp directory. Every child is started by this test, every wait is
//! bounded, and every child is reaped through its own handle (never by name) even
//! when an assertion panics. Pairing codes are read only to type them into the
//! manager console; transcripts are redacted before they are printed, so a failing
//! run does not leave a usable code in the log.
//!
//! Run `cargo test --workspace` (or `cargo test -p taovm-mcp`) with `--nocapture`
//! to see the evidence lines. Cargo builds both the MCP binary and the CLI example
//! in that invocation; a bare `cargo test --test ...` does not build examples and
//! fails with a message naming the command to use. It never uses the user's data
//! root, client homes or grants.
//!
//! Covered here (all real processes):
//!
//! * refusal without authorization, for the CLI and for MCP tool calls;
//! * one-time pairing driven by the console, including "already paired";
//! * authorization surviving a manager restart;
//! * machine create/get/update/list/start/pause through the CLI and MCP;
//! * image library and install status read-only queries (empty / no recovery);
//! * the honest engine refusal and the invalid-state refusal;
//! * a long capability probe cancelled by an MCP `notifications/cancelled`;
//! * user takeover, revocation and refusal for both entry points;
//! * a second manager on the same data root being refused;
//! * shutdown releasing the instance lock and pipe for a fresh manager;
//! * unknown/destructive tools being rejected.

#![cfg(windows)]

use serde_json::{Value, json};
use std::{
    io::{BufRead, BufReader, Read, Write},
    path::{Path, PathBuf},
    process::{Child, ChildStdin, Command, ExitStatus, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};

/// Per-command deadline for a CLI invocation. A command that hangs is killed and
/// fails the test instead of stalling the harness.
const CLI_TIMEOUT: Duration = Duration::from_secs(30);

/// Deadline for one write to a child's stdin. Messages are small; a blocked write
/// means the child stopped reading, which must fail the test instead of hanging it.
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);

/// Bound for draining both pipe-reader threads after the child has exited.
///
/// Child exit only closes the OS pipe handles; the line-reader threads may still
/// have buffered bytes to store. Waiting on their explicit completion signals with
/// a deadline keeps transcript snapshots complete without any fixed sleep.
const READER_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

/// Replace every canonical UUID in text with `<id>`.
///
/// The harness must not print temporary client or machine identities, including in
/// failure diagnostics. This is a plain scanner (no regex dependency): a UUID is 36
/// characters with hyphens at 8/13/18/23 and hex digits elsewhere, bounded by
/// non-alphanumeric characters.
fn redact_ids(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut index = 0usize;
    while index < chars.len() {
        let fits = index + 36 <= chars.len();
        if fits
            && chars[index..index + 36]
                .iter()
                .enumerate()
                .all(|(offset, character)| {
                    if matches!(offset, 8 | 13 | 18 | 23) {
                        *character == '-'
                    } else {
                        character.is_ascii_hexdigit()
                    }
                })
            && (index == 0 || !chars[index - 1].is_ascii_alphanumeric())
            && (index + 36 == chars.len() || !chars[index + 36].is_ascii_alphanumeric())
        {
            out.push_str("<id>");
            index += 36;
            continue;
        }
        out.push(chars[index]);
        index += 1;
    }
    out
}

/// `CREATE_NO_WINDOW`: keeps hosted child processes from flashing a console
/// window during an automated run. It does not change their behaviour.
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// A spawned process with line-reader threads.
struct Session {
    name: &'static str,
    child: Child,
    stdin: Option<ChildStdin>,
    lines: mpsc::Receiver<String>,
    errors_rx: mpsc::Receiver<String>,
    collected: Arc<Mutex<Vec<String>>>,
    errors: Arc<Mutex<Vec<String>>>,
    /// Completion signals sent after each reader has stored every line it read.
    stdout_done: mpsc::Receiver<()>,
    stderr_done: mpsc::Receiver<()>,
    /// Joined after the matching completion signal, never while the pipe is open.
    stdout_reader: Option<thread::JoinHandle<()>>,
    stderr_reader: Option<thread::JoinHandle<()>>,
    /// Values that must never appear in printed transcripts (pairing codes).
    secrets: Arc<Mutex<Vec<String>>>,
}

impl Session {
    /// Spawn with piped stdio and start the reader threads.
    fn spawn(name: &'static str, exe: &Path, args: &[String]) -> Session {
        let mut command = Command::new(exe);
        command
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            command.creation_flags(CREATE_NO_WINDOW);
        }
        let mut child = command.spawn().unwrap_or_else(|error| {
            panic!("failed to start {} ({}): {error}", name, exe.display())
        });
        let stdout = child.stdout.take().expect("stdout");
        let stderr = child.stderr.take().expect("stderr");
        let stdin = child.stdin.take();
        let collected = Arc::new(Mutex::new(Vec::new()));
        let errors = Arc::new(Mutex::new(Vec::new()));
        let secrets = Arc::new(Mutex::new(Vec::new()));
        let (tx, rx) = mpsc::channel();
        let (error_tx, error_rx) = mpsc::channel();
        let (stdout_done_tx, stdout_done) = mpsc::channel();
        let (stderr_done_tx, stderr_done) = mpsc::channel();
        let stdout_reader = {
            let collected = collected.clone();
            let tx = tx.clone();
            thread::spawn(move || {
                for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                    collected.lock().expect("stdout").push(line.clone());
                    let _ = tx.send(line);
                }
                let _ = stdout_done_tx.send(());
            })
        };
        let stderr_reader = {
            let errors = errors.clone();
            thread::spawn(move || {
                for line in BufReader::new(stderr).lines().map_while(Result::ok) {
                    errors.lock().expect("stderr").push(line.clone());
                    let _ = error_tx.send(line);
                }
                let _ = stderr_done_tx.send(());
            })
        };
        Session {
            name,
            child,
            stdin,
            lines: rx,
            errors_rx: error_rx,
            collected,
            errors,
            stdout_done,
            stderr_done,
            stdout_reader: Some(stdout_reader),
            stderr_reader: Some(stderr_reader),
            secrets,
        }
    }

    /// Write one console/JSON-RPC line to the child's stdin with a bounded wait.
    ///
    /// `ChildStdin` has no write timeout. The write runs on a helper thread and the
    /// caller waits at most [`WRITE_TIMEOUT`]; on timeout the child is killed by
    /// `Drop`, which unblocks the writer. The line is never echoed in a failure.
    fn send(&mut self, line: &str) {
        let stdin = self
            .stdin
            .take()
            .unwrap_or_else(|| panic!("{} has no stdin", self.name));
        let (done_tx, done_rx) = mpsc::channel();
        let text = line.to_owned();
        let writer = thread::spawn(move || {
            let mut stdin = stdin;
            let ok = writeln!(stdin, "{text}").is_ok() && stdin.flush().is_ok();
            let _ = done_tx.send(ok);
            stdin
        });
        match done_rx.recv_timeout(WRITE_TIMEOUT) {
            Ok(true) => {
                self.stdin = Some(writer.join().expect("stdin writer"));
            }
            Ok(false) => panic!("write to {} failed", self.name),
            Err(_) => panic!("write to {} timed out after {WRITE_TIMEOUT:?}", self.name),
        }
    }

    /// Remember a value that must be redacted from every printed transcript.
    fn register_secret(&self, value: &str) {
        if value.is_empty() {
            return;
        }
        let mut secrets = self.secrets.lock().expect("secrets");
        if !secrets.iter().any(|existing| existing == value) {
            secrets.push(value.to_owned());
        }
    }

    /// Redact registered values and canonical UUIDs from one line.
    fn redact(&self, line: &str) -> String {
        let secrets = self.secrets.lock().expect("secrets");
        let redacted = secrets.iter().fold(line.to_owned(), |text, secret| {
            text.replace(secret, "<已隐去>")
        });
        redact_ids(&redacted)
    }

    /// Redacted stdout transcript.
    fn transcript(&self) -> Vec<String> {
        self.collected
            .lock()
            .expect("stdout")
            .iter()
            .map(|line| self.redact(line))
            .collect()
    }

    /// Redacted stderr transcript.
    fn error_transcript(&self) -> Vec<String> {
        self.errors
            .lock()
            .expect("stderr")
            .iter()
            .map(|line| self.redact(line))
            .collect()
    }

    /// Wait for one reader to finish storing its lines, then join it.
    ///
    /// Why wait on a channel instead of polling the mutex or sleeping: the reader
    /// sends its signal only after the final line has been pushed, so `recv_timeout`
    /// is both event-driven and bounded. A disconnected channel means the reader
    /// exited (normally without sending only on panic); the join below surfaces
    /// that panic instead of silently accepting a truncated transcript.
    fn wait_reader_done(
        stream: &str,
        done: &mpsc::Receiver<()>,
        handle: &mut Option<thread::JoinHandle<()>>,
        deadline: Instant,
    ) -> Result<(), String> {
        let remaining = deadline.saturating_duration_since(Instant::now());
        match done.recv_timeout(remaining) {
            Ok(()) | Err(mpsc::RecvTimeoutError::Disconnected) => {}
            Err(mpsc::RecvTimeoutError::Timeout) => {
                return Err(format!(
                    "{stream} reader did not drain within {READER_DRAIN_TIMEOUT:?}"
                ));
            }
        }
        if let Some(handle) = handle.take()
            && handle.join().is_err()
        {
            return Err(format!("{stream} reader panicked"));
        }
        Ok(())
    }

    /// Drain both pipe-reader threads within one shared deadline.
    ///
    /// Must only be called after the child has exited (or been killed and reaped),
    /// because a live child can keep a pipe open indefinitely. The explicit bound
    /// makes a wedged reader fail loudly rather than hang the harness.
    fn drain_readers(&mut self, timeout: Duration) -> Result<(), String> {
        let deadline = Instant::now() + timeout;
        Self::wait_reader_done(
            "stdout",
            &self.stdout_done,
            &mut self.stdout_reader,
            deadline,
        )?;
        Self::wait_reader_done(
            "stderr",
            &self.stderr_done,
            &mut self.stderr_reader,
            deadline,
        )?;
        Ok(())
    }

    /// Before formatting a failure after an early channel disconnect, drain the
    /// readers when the child has already exited so trailing stderr is not lost.
    /// A still-running child returns immediately; no sleep or blocking wait is used.
    fn drain_if_exited(&mut self) {
        if self.child.try_wait().ok().flatten().is_some() {
            let _ = self.drain_readers(READER_DRAIN_TIMEOUT);
        }
    }

    /// Wait for a line containing `needle`, returning it (unredacted for parsing).
    fn wait_for(&mut self, needle: &str, timeout: Duration) -> String {
        let deadline = Instant::now() + timeout;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                self.drain_if_exited();
                panic!(
                    "{} did not print {needle:?} within {:?}\nstdout: {:?}\nstderr: {:?}",
                    self.name,
                    timeout,
                    self.transcript(),
                    self.error_transcript(),
                );
            }
            match self.lines.recv_timeout(remaining) {
                Ok(line) if line.contains(needle) => return line,
                Ok(_) => continue,
                Err(mpsc::RecvTimeoutError::Timeout) => continue,
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    self.drain_if_exited();
                    panic!(
                        "{} exited before printing {needle:?}\nstdout: {:?}\nstderr: {:?}",
                        self.name,
                        self.transcript(),
                        self.error_transcript(),
                    )
                }
            }
        }
    }

    /// Wait for a redacted stderr line containing `needle`.
    fn wait_for_stderr(&mut self, needle: &str, timeout: Duration) -> String {
        let deadline = Instant::now() + timeout;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                self.drain_if_exited();
                panic!(
                    "{} did not write {needle:?} to stderr within {:?}\nstderr: {:?}",
                    self.name,
                    timeout,
                    self.error_transcript(),
                );
            }
            match self.errors_rx.recv_timeout(remaining) {
                Ok(line) if line.contains(needle) => return self.redact(&line),
                Ok(_) => continue,
                Err(mpsc::RecvTimeoutError::Timeout) => continue,
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    self.drain_if_exited();
                    panic!(
                        "{} exited before writing {needle:?} to stderr\nstderr: {:?}",
                        self.name,
                        self.error_transcript(),
                    )
                }
            }
        }
    }

    /// Read JSON lines until a message with the expected `id` arrives.
    fn wait_json(&mut self, id: u64, timeout: Duration) -> Value {
        let deadline = Instant::now() + timeout;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                self.drain_if_exited();
                panic!(
                    "{} did not answer request {id} within {:?}\nstdout: {:?}\nstderr: {:?}",
                    self.name,
                    timeout,
                    self.transcript(),
                    self.error_transcript(),
                );
            }
            match self.lines.recv_timeout(remaining) {
                Ok(line) => {
                    let value: Value = match serde_json::from_str(&line) {
                        Ok(value) => value,
                        Err(error) => panic!(
                            "{} wrote a non-JSON line to stdout ({error}): {}",
                            self.name,
                            self.redact(&line)
                        ),
                    };
                    if value.get("id").and_then(Value::as_u64) == Some(id) {
                        return value;
                    }
                }
                Err(mpsc::RecvTimeoutError::Timeout) => continue,
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    self.drain_if_exited();
                    panic!(
                        "{} exited before answering request {id}\nstderr: {:?}",
                        self.name,
                        self.error_transcript()
                    )
                }
            }
        }
    }

    /// Stop the process and report its exit status after bounded reader drain.
    ///
    /// A hung child is killed after the grace period so a failing assertion cannot
    /// hang the whole run. Returning only after both reader threads have drained
    /// means callers may snapshot `transcript()`/`error_transcript()` right after
    /// this call without racing the final stdout/stderr lines.
    fn finish(&mut self, grace: Duration) -> ExitStatus {
        let started = Instant::now();
        let status = loop {
            match self.child.try_wait().expect("try_wait") {
                Some(status) => break status,
                None if started.elapsed() < grace => thread::sleep(Duration::from_millis(25)),
                None => {
                    let _ = self.child.kill();
                    break self.child.wait().expect("wait after kill");
                }
            }
        };
        if let Err(message) = self.drain_readers(READER_DRAIN_TIMEOUT) {
            panic!(
                "{}: {message}\nstdout: {:?}\nstderr: {:?}",
                self.name,
                self.transcript(),
                self.error_transcript()
            );
        }
        status
    }
}

impl Drop for Session {
    /// Never leave a manager, MCP process or reader thread behind on failure.
    ///
    /// Killing and reaping closes the child's pipe handles; the bounded drain then
    /// lets the reader threads finish storing their final lines and releases their
    /// handles before the session disappears. Errors are ignored here because
    /// `Drop` must not panic during unwinding.
    fn drop(&mut self) {
        if self.child.try_wait().ok().flatten().is_none() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
        let _ = self.drain_readers(READER_DRAIN_TIMEOUT);
    }
}

/// Process-wide candidate counter for verification roots.
///
/// Why not wall-clock nanoseconds alone: Windows `SystemTime::now()` advances in
/// coarse ticks (about 100 ns here), and the integration tests in this binary run
/// in parallel under one PID. Two tests can observe the same timestamp, receive
/// the same directory, and then fight over its manager instance lock; worse, one
/// test's `Drop` deletes the other's live root and channel token. The atomic
/// sequence makes every candidate in this process distinct regardless of clock
/// resolution, while the PID separates concurrent test processes on the same host.
static NEXT_ROOT: AtomicU64 = AtomicU64::new(1);

/// One isolated verification root.
struct VerifyRoot(PathBuf);

impl VerifyRoot {
    /// Claim a fresh directory under the process temp directory.
    ///
    /// `create_dir` (not `create_dir_all`) is the atomic claim: a stale directory
    /// left by an earlier process that reused this PID makes that candidate fail
    /// with `AlreadyExists`, so the loop advances to the next sequence instead of
    /// sharing or adopting it. This makes parallel tests and repeated same-host
    /// runs independent without relying on timing or random retries.
    fn new() -> Self {
        let temp = std::env::temp_dir();
        let pid = std::process::id();
        loop {
            let sequence = NEXT_ROOT.fetch_add(1, Ordering::Relaxed);
            let path = temp.join(format!("taovm-p15-external-{pid}-{sequence}"));
            match std::fs::create_dir(&path) {
                Ok(()) => return Self(path),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => panic!(
                    "failed to create verification root {}: {error}",
                    path.display()
                ),
            }
        }
    }

    /// Data root owned by this run; the harness only writes below it.
    fn data(&self) -> PathBuf {
        self.0.join("data")
    }

    /// Per-identity directory.
    fn home(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for VerifyRoot {
    /// Remove only the directory this run created.
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Locate the test-only CLI example that Cargo builds for this test.
///
/// Why not `target/debug/taovm-cli.exe`: `cargo test` does not build another
/// package's binary, so that path can be missing on a clean tree or stale from an
/// earlier `cargo build`. Cargo builds examples of the package under test, and
/// this example calls the real `taovm_cli::main_entry`, so the external test drives
/// the current CLI sources with no duplicated logic and no file-presence fallback.
///
/// There is deliberately no environment override: the harness accepts only the
/// executable built from this workspace, never an arbitrary program path.
fn cli_exe() -> PathBuf {
    let current = std::env::current_exe().expect("test executable path");
    // .../target/debug/deps/external_client-<hash>.exe
    let debug = current
        .parent()
        .and_then(Path::parent)
        .expect("target debug directory");
    let name = if cfg!(windows) {
        "taovm-cli-for-test.exe"
    } else {
        "taovm-cli-for-test"
    };
    let candidate = debug.join("examples").join(name);
    assert!(
        candidate.is_file(),
        "the Cargo-built test CLI is missing at {}; run `cargo test --workspace` or \
         `cargo test -p taovm-mcp` (both build package examples), not a bare \
         `cargo test --test ...`",
        candidate.display()
    );
    candidate
}

/// Run the CLI to completion with a bounded wait, returning (status, stdout, stderr).
///
/// `Command::output()` has no deadline; a hung client would stall the harness. This
/// helper drains both pipes on reader threads, polls the child, and kills it on
/// timeout so the test fails fast and leaves no process behind.
fn run_cli(exe: &Path, args: &[&str]) -> (ExitStatus, String, String) {
    let mut command = Command::new(exe);
    command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(CREATE_NO_WINDOW);
    }
    let mut child = command.spawn().expect("run taovm-cli");
    let stdout = child.stdout.take().expect("stdout");
    let stderr = child.stderr.take().expect("stderr");
    let stdout_reader = thread::spawn(move || {
        let mut text = String::new();
        let mut reader = stdout;
        let _ = reader.read_to_string(&mut text);
        text
    });
    let stderr_reader = thread::spawn(move || {
        let mut text = String::new();
        let mut reader = stderr;
        let _ = reader.read_to_string(&mut text);
        text
    });
    let deadline = Instant::now() + CLI_TIMEOUT;
    let status = loop {
        match child.try_wait().expect("try_wait") {
            Some(status) => break status,
            None if Instant::now() < deadline => thread::sleep(Duration::from_millis(25)),
            None => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = stdout_reader.join();
                let _ = stderr_reader.join();
                panic!("taovm-cli timed out after {CLI_TIMEOUT:?}: {args:?}");
            }
        }
    };
    (
        status,
        stdout_reader.join().unwrap_or_default(),
        stderr_reader.join().unwrap_or_default(),
    )
}

/// Start the headless manager host.
fn start_host(root: &VerifyRoot) -> Session {
    let exe = cli_exe();
    let mut host = Session::spawn(
        "host",
        &exe,
        &[
            "host".to_owned(),
            "--data-root".to_owned(),
            root.data().display().to_string(),
        ],
    );
    host.wait_for("本地控制通道已就绪", Duration::from_secs(30));
    host
}

/// Pair one client identity: the client prints the code, the "user" types it into
/// the manager console.
///
/// The code is never printed by this harness; it is registered as a secret so a
/// later failure transcript is redacted. `kind` selects the CLI or MCP identity,
/// `home` is that identity's directory, and `label` is the name the user gives the
/// client (it must match the MCP configuration). Each client is one identity, so
/// one approval and one revocation affect exactly that client.
fn pair_identity(
    host: &mut Session,
    root: &VerifyRoot,
    home: &Path,
    kind: &str,
    label: Option<&str>,
) {
    let exe = cli_exe();
    let mut args = vec![
        "pair".to_owned(),
        "--kind".to_owned(),
        kind.to_owned(),
        "--data-root".to_owned(),
        root.data().display().to_string(),
        "--client-home".to_owned(),
        home.display().to_string(),
    ];
    if let Some(label) = label {
        args.push("--client-label".to_owned());
        args.push(label.to_owned());
    }
    let mut pair = Session::spawn("pair", &exe, &args);
    let line = pair.wait_for("配对码：", Duration::from_secs(20));
    let code = line
        .split('：')
        .nth(1)
        .map(str::trim)
        .filter(|code| code.len() == 9)
        .unwrap_or_else(|| panic!("unexpected pairing line"))
        .to_owned();
    pair.register_secret(&code);
    host.register_secret(&code);
    println!("[evidence] 客户端已显示配对码（已隐去）");
    host.send(&code);
    pair.wait_for("配对已批准", Duration::from_secs(20));
    println!("[evidence] 配对已批准（标识与码已隐去）");
    let status = pair.finish(Duration::from_secs(10));
    assert!(status.success(), "pairing client must exit 0");
}

/// Parse the `data` member of a CLI `--json` envelope, asserting success.
fn cli_json(exe: &Path, args: &[&str]) -> Value {
    let (status, stdout, stderr) = run_cli(exe, args);
    assert!(
        status.success(),
        "command {:?} failed: {}\n{}",
        args,
        redact_ids(&stderr),
        redact_ids(&stdout)
    );
    let envelope: Value = serde_json::from_str(stdout.trim())
        .unwrap_or_else(|error| panic!("non-JSON CLI output ({error}): {}", redact_ids(&stdout)));
    assert_eq!(envelope["ok"], json!(true), "envelope: {envelope}");
    envelope["data"].clone()
}

/// Parse the `error` member of a CLI `--json` envelope, asserting refusal and the
/// expected exit code.
fn cli_error(exe: &Path, args: &[&str], expected_code: u16) -> Value {
    let (status, stdout, stderr) = run_cli(exe, args);
    assert_eq!(
        status.code(),
        Some(i32::from(expected_code)),
        "unexpected exit for {:?}: {}{}",
        args,
        redact_ids(&stderr),
        redact_ids(&stdout)
    );
    let envelope: Value = serde_json::from_str(stdout.trim())
        .unwrap_or_else(|error| panic!("non-JSON CLI output ({error}): {}", redact_ids(&stdout)));
    envelope["error"].clone()
}

/// Parallel verification roots must never alias, even when workers start on the
/// same clock tick in one process.
///
/// The old timestamp-only naming can hand two workers the same path; `Drop` from
/// one then removes the other's data root while its manager still holds the
/// instance lock or before its client reads the channel token. The test keeps
/// every root alive across two rounds so any aliasing is observed directly rather
/// than masked by immediate cleanup.
#[test]
fn parallel_verification_roots_are_isolated() {
    const WORKERS: usize = 8;
    const ROOTS_PER_WORKER: usize = 16;
    const ROUNDS: usize = 2;

    for round in 0..ROUNDS {
        let barrier = Arc::new(std::sync::Barrier::new(WORKERS));
        let mut handles = Vec::new();
        for worker in 0..WORKERS {
            let barrier = barrier.clone();
            handles.push(thread::spawn(move || {
                barrier.wait();
                let mut roots = Vec::new();
                for index in 0..ROOTS_PER_WORKER {
                    let root = VerifyRoot::new();
                    let data = root.data();
                    std::fs::create_dir_all(&data).expect("create isolated data root");
                    std::fs::write(data.join("owner"), format!("worker-{worker}-root-{index}"))
                        .expect("write owner marker");
                    roots.push(root);
                }
                roots
            }));
        }
        let mut roots: Vec<VerifyRoot> = handles
            .into_iter()
            .flat_map(|handle| handle.join().expect("root worker"))
            .collect();
        assert_eq!(roots.len(), WORKERS * ROOTS_PER_WORKER, "round {round}");

        let mut paths: Vec<PathBuf> = roots.iter().map(|root| root.0.clone()).collect();
        paths.sort();
        paths.dedup();
        assert_eq!(
            paths.len(),
            roots.len(),
            "round {round}: parallel workers received an aliased verification root"
        );

        // Dropping one root must remove only that root. If another live root had
        // the same path, its marker would disappear here before cleanup.
        let dropped_root = roots.remove(0);
        let dropped = dropped_root.0.clone();
        drop(dropped_root);
        assert!(
            !dropped.exists(),
            "round {round}: dropped verification root was not removed"
        );
        for root in &roots {
            assert!(
                root.data().join("owner").is_file(),
                "round {round}: dropping one root removed a live sibling"
            );
        }
        drop(roots);
    }
}

/// Regression: `finish` must not return before both pipe-reader threads have
/// drained all buffered output.
///
/// The helper emits one line on each stream, waits for stdin, then emits a second
/// line on each stream and exits. A transcript snapshot taken only after `finish`
/// must see the trailing stdout and stderr lines without any timing sleep.
#[test]
fn finish_drains_stdout_and_stderr_readers() {
    let shell = std::env::var_os("ComSpec")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("cmd.exe"));
    let mut helper = Session::spawn(
        "stream-drain-helper",
        &shell,
        &[
            "/D".to_owned(),
            "/C".to_owned(),
            "echo first-stdout& echo first-stderr 1>&2& set /p ignored=& echo second-stdout& echo second-stderr 1>&2"
                .to_owned(),
        ],
    );
    helper.wait_for("first-stdout", Duration::from_secs(10));
    helper.wait_for_stderr("first-stderr", Duration::from_secs(10));
    helper.send("continue");
    let status = helper.finish(Duration::from_secs(10));
    assert!(status.success(), "helper command must exit 0: {status:?}");
    let stdout = helper.transcript();
    let stderr = helper.error_transcript();
    assert!(
        stdout.iter().any(|line| line.contains("second-stdout")),
        "stdout was not drained: {stdout:?}"
    );
    assert!(
        stderr.iter().any(|line| line.contains("second-stderr")),
        "stderr was not drained: {stderr:?}"
    );
}

/// End-to-end verification of the two real executables against one isolated root.
///
/// Runs the manager host, the CLI and the MCP server as separate processes, all
/// created by this test; children are only ever stopped through the handles held
/// here, never by name. The final restart proves shutdown released the data root.
#[test]
fn external_cli_and_mcp_flow() {
    let root = VerifyRoot::new();
    let data = root.data();
    let cli_home = root.home("cli-home");
    let mcp_home = root.home("mcp-home");
    let data_arg = data.display().to_string();
    let cli_home_arg = cli_home.display().to_string();
    let mcp_home_arg = mcp_home.display().to_string();
    let exe = cli_exe();

    // 1. No manager: the CLI must fail clearly and must not serve a second manager
    //    from the default location.
    let (status, _, stderr) = run_cli(
        &exe,
        &[
            "vm",
            "list",
            "--data-root",
            &data_arg,
            "--client-home",
            &cli_home_arg,
        ],
    );
    assert_eq!(status.code(), Some(1), "no manager: {stderr}");
    assert!(stderr.contains("MANAGER_UNAVAILABLE"), "{stderr}");

    // 2. Manager up but the AI entry is closed by default: the CLI is refused with
    //    exit code 2; merely starting the manager must not authorize a client.
    let mut host = start_host(&root);
    let error = cli_error(
        &exe,
        &[
            "vm",
            "list",
            "--data-root",
            &data_arg,
            "--client-home",
            &cli_home_arg,
            "--json",
        ],
        2,
    );
    assert_eq!(error["code"], json!("AI_CONTROL_STOPPED"), "{error}");

    // The user opens the entry in the manager window; only then can pairing start.
    host.send("enable");
    host.wait_for("已启用 AI 控制入口", Duration::from_secs(10));
    let error = cli_error(
        &exe,
        &[
            "vm",
            "list",
            "--data-root",
            &data_arg,
            "--client-home",
            &cli_home_arg,
            "--json",
        ],
        2,
    );
    assert_eq!(error["code"], json!("PAIRING_REQUIRED"), "{error}");

    // 3. A second manager on the same root must be refused before serving.
    let mut second = Session::spawn(
        "second-host",
        &exe,
        &[
            "host".to_owned(),
            "--data-root".to_owned(),
            data_arg.clone(),
        ],
    );
    second.wait_for_stderr("已有 TaoVM 管理器", Duration::from_secs(20));
    let status = second.finish(Duration::from_secs(10));
    // Snapshot the complete stderr only after exit and reader drain: the refusal
    // has a second hint line that may not have been stored when the first line
    // woke `wait_for_stderr`.
    let stderr = second.error_transcript();
    assert!(
        status.code().is_some_and(|code| code != 0),
        "the second manager must exit non-zero"
    );
    assert!(
        stderr.iter().any(|line| line.contains("只允许一个管理器")),
        "stderr: {stderr:?}"
    );

    // 4. One-time pairing, then an idempotent repeat.
    pair_identity(&mut host, &root, &cli_home, "cli", None);
    let (status, stdout, _) = run_cli(
        &exe,
        &[
            "pair",
            "--data-root",
            &data_arg,
            "--client-home",
            &cli_home_arg,
        ],
    );
    assert!(status.success(), "repeat pairing must be a no-op: {stdout}");
    assert!(stdout.contains("此前已配对"), "{stdout}");

    // 5. Machine management through the CLI.
    let created = cli_json(
        &exe,
        &[
            "vm",
            "create",
            "--name",
            "外部验证 Linux",
            "--guest",
            "linux",
            "--cpu",
            "2",
            "--memory-mib",
            "2048",
            "--data-root",
            &data_arg,
            "--client-home",
            &cli_home_arg,
            "--json",
        ],
    );
    let vm_id = created["id"].as_str().expect("machine id").to_owned();
    let listed = cli_json(
        &exe,
        &[
            "vm",
            "list",
            "--data-root",
            &data_arg,
            "--client-home",
            &cli_home_arg,
            "--json",
        ],
    );
    assert_eq!(listed["count"], json!(1));
    assert_eq!(listed["machines"][0]["name"], json!("外部验证 Linux"));

    let detail = cli_json(
        &exe,
        &[
            "vm",
            "get",
            &vm_id,
            "--data-root",
            &data_arg,
            "--client-home",
            &cli_home_arg,
            "--json",
        ],
    );
    assert_eq!(detail["observed"]["state"], json!("STOPPED"));

    let updated = cli_json(
        &exe,
        &[
            "vm",
            "update",
            &vm_id,
            "--memory-mib",
            "3072",
            "--data-root",
            &data_arg,
            "--client-home",
            &cli_home_arg,
            "--json",
        ],
    );
    assert_eq!(updated["machine"]["spec"]["memory_mib"], json!(3072));

    // 6. Image library and install status remain read-only and bounded.
    let images = cli_json(
        &exe,
        &[
            "image",
            "list",
            "--data-root",
            &data_arg,
            "--client-home",
            &cli_home_arg,
            "--json",
        ],
    );
    assert_eq!(images["count"], json!(0), "{images}");

    // P09 install/recovery is macOS ARM64-only. A Linux machine must receive the
    // real refusal, not a fabricated "not prepared" status.
    let not_supported = cli_error(
        &exe,
        &[
            "install",
            "status",
            &vm_id,
            "--data-root",
            &data_arg,
            "--client-home",
            &cli_home_arg,
            "--json",
        ],
        1,
    );
    assert_eq!(
        not_supported["code"],
        json!("TAOVM_APP_RESTORE_PREFLIGHT_FAILED"),
        "{not_supported}"
    );
    assert!(
        not_supported["message"]
            .as_str()
            .is_some_and(|message| message.contains("macOS ARM64")),
        "{not_supported}"
    );

    // A macOS ARM64 machine without a recovery directory is the supported case:
    // status succeeds and reports "not prepared" without starting anything.
    let mac = cli_json(
        &exe,
        &[
            "vm",
            "create",
            "--name",
            "外部验证 macOS",
            "--guest",
            "macos",
            "--cpu",
            "4",
            "--memory-mib",
            "12288",
            "--data-root",
            &data_arg,
            "--client-home",
            &cli_home_arg,
            "--json",
        ],
    );
    let mac_id = mac["id"].as_str().expect("macOS machine id").to_owned();
    let install = cli_json(
        &exe,
        &[
            "install",
            "status",
            &mac_id,
            "--data-root",
            &data_arg,
            "--client-home",
            &cli_home_arg,
            "--json",
        ],
    );
    assert_eq!(install["status"]["recovery_exists"], json!(false));
    assert_eq!(install["status"]["stage_label"], json!("尚未准备"));
    assert_eq!(install["status"]["active"], json!(false));
    let install_text = install.to_string();
    assert!(
        !install_text.contains("host_path"),
        "install status leaked a path field: {}",
        redact_ids(&install_text)
    );

    // 7. The start refusal and invalid lifecycle states are reported truthfully.
    //
    // The wire answer must agree with the engine that is actually wired: this build
    // wires the reviewed adapter on Windows x64, so a machine without a runtime is
    // refused by its own prerequisite instead of being told the engine is missing.
    let status = cli_json(
        &exe,
        &[
            "status",
            "--data-root",
            &data_arg,
            "--client-home",
            &cli_home_arg,
            "--json",
        ],
    );
    let engine_available = status["engine"]["available"] == json!(true);
    let start_error = cli_error(
        &exe,
        &[
            "vm",
            "start",
            &vm_id,
            "--data-root",
            &data_arg,
            "--client-home",
            &cli_home_arg,
            "--json",
        ],
        1,
    );
    assert!(
        matches!(
            start_error["code"].as_str(),
            Some("TAOVM_APP_RUNTIME_UNAVAILABLE") | Some("TAOVM_APP_ENGINE_UNAVAILABLE")
        ),
        "{start_error}"
    );
    let hint = start_error["hint"].as_str().unwrap_or_default();
    if engine_available {
        assert!(!hint.contains("运行引擎不可用"), "{start_error}");
    } else {
        assert!(hint.contains("运行引擎不可用"), "{start_error}");
    }
    let pause_error = cli_error(
        &exe,
        &[
            "vm",
            "pause",
            &vm_id,
            "--data-root",
            &data_arg,
            "--client-home",
            &cli_home_arg,
            "--json",
        ],
        1,
    );
    assert_eq!(pause_error["code"], json!("TAOVM_APP_INVALID_STATE"));

    let tasks = cli_json(
        &exe,
        &[
            "task",
            "list",
            "--data-root",
            &data_arg,
            "--client-home",
            &cli_home_arg,
            "--json",
        ],
    );
    assert_eq!(tasks["count"], json!(0), "{tasks}");

    // P15/P16：CLI 与 MCP/控制面共用同一用例。只读诊断不需要 VM 启动，
    // 关机的 Linux 机器上 vm_restart 必须由共享用例拒绝且保持关机。
    let runtime_list = cli_json(
        &exe,
        &[
            "runtime",
            "list",
            "--data-root",
            &data_arg,
            "--client-home",
            &cli_home_arg,
            "--json",
        ],
    );
    assert_eq!(runtime_list["count"], json!(0), "{runtime_list}");
    let network_get = cli_json(
        &exe,
        &[
            "network",
            "get",
            &vm_id,
            "--data-root",
            &data_arg,
            "--client-home",
            &cli_home_arg,
            "--json",
        ],
    );
    assert_eq!(network_get["network"]["mode"], json!("disconnected"));
    assert!(!network_get.to_string().contains(&data_arg));
    let tools_status = cli_json(
        &exe,
        &[
            "tools",
            "status",
            &vm_id,
            "--data-root",
            &data_arg,
            "--client-home",
            &cli_home_arg,
            "--json",
        ],
    );
    assert_eq!(tools_status["tools_enabled"], json!(false));
    assert_eq!(tools_status["connected"], json!(false));
    assert!(!tools_status.to_string().contains(&data_arg));
    let logs = cli_json(
        &exe,
        &[
            "vm",
            "logs",
            &vm_id,
            "--data-root",
            &data_arg,
            "--client-home",
            &cli_home_arg,
            "--json",
        ],
    );
    assert!(logs["count"].as_u64().is_some(), "{logs}");
    assert!(!logs.to_string().contains(&data_arg));
    let diagnose = cli_json(
        &exe,
        &[
            "vm",
            "diagnose",
            &vm_id,
            "--data-root",
            &data_arg,
            "--client-home",
            &cli_home_arg,
            "--json",
        ],
    );
    assert_eq!(diagnose["read_only"], json!(true));
    assert_eq!(diagnose["vm_id"], json!(vm_id));
    assert!(!diagnose.to_string().contains(&data_arg));
    let restart_error = cli_error(
        &exe,
        &[
            "vm",
            "restart",
            &vm_id,
            "--data-root",
            &data_arg,
            "--client-home",
            &cli_home_arg,
            "--json",
        ],
        1,
    );
    assert_eq!(restart_error["code"], json!("TAOVM_APP_INVALID_STATE"));
    let after_restart = cli_json(
        &exe,
        &[
            "vm",
            "get",
            &vm_id,
            "--data-root",
            &data_arg,
            "--client-home",
            &cli_home_arg,
            "--json",
        ],
    );
    assert_eq!(after_restart["observed"]["state"], json!("STOPPED"));

    // 8. Human output exists alongside --json.
    let (status, human, _) = run_cli(
        &exe,
        &[
            "vm",
            "list",
            "--data-root",
            &data_arg,
            "--client-home",
            &cli_home_arg,
        ],
    );
    assert!(status.success());
    assert!(human.contains("外部验证 Linux"), "{}", redact_ids(&human));
    assert!(human.contains("已关机"), "{}", redact_ids(&human));
    println!("[evidence] 人类输出 vm list 成功");

    let (status, human, _) = run_cli(
        &exe,
        &[
            "vm",
            "get",
            &vm_id,
            "--data-root",
            &data_arg,
            "--client-home",
            &cli_home_arg,
        ],
    );
    assert!(status.success());
    assert!(human.contains("外部验证 Linux"), "{}", redact_ids(&human));
    assert!(human.contains("处理器：2 核"), "{}", redact_ids(&human));
    assert!(
        human.contains("运行时绑定：未绑定"),
        "{}",
        redact_ids(&human)
    );
    println!("[evidence] 人类输出 vm get 成功");

    let (status, human, _) = run_cli(
        &exe,
        &[
            "status",
            "--data-root",
            &data_arg,
            "--client-home",
            &cli_home_arg,
        ],
    );
    assert!(status.success());
    assert!(
        human.contains("已配对客户端：1 个"),
        "{}",
        redact_ids(&human)
    );
    assert!(
        human.contains("授权范围：all_machines"),
        "{}",
        redact_ids(&human)
    );
    // The engine line names whatever adapter this build wires. On Windows x64 that
    // is the reviewed normal-run engine, so the line must not claim it is missing.
    assert!(
        human.contains("运行引擎：") && !human.contains("运行引擎：不可用"),
        "{}",
        redact_ids(&human)
    );
    println!("[evidence] 人类输出 status 成功");

    // 9. MCP without a client identity is refused at startup. One shared default
    //    would let a single approval authorize every MCP host, so the server
    //    requires the same selector the snippet carries.
    let mut unlabelled = Session::spawn(
        "mcp-unlabelled",
        Path::new(env!("CARGO_BIN_EXE_taovm-mcp")),
        &["--data-root".to_owned(), data_arg.clone()],
    );
    unlabelled.wait_for_stderr("--client-label", Duration::from_secs(10));
    let status = unlabelled.finish(Duration::from_secs(10));
    assert!(
        !status.success(),
        "an MCP server without a client identity must not start"
    );
    println!("[evidence] 未命名的 MCP 客户端被拒绝启动（不共享默认身份）");

    // 10. MCP: unpaired identity is refused at call time, discovery still works.
    let mut mcp = Session::spawn(
        "mcp",
        Path::new(env!("CARGO_BIN_EXE_taovm-mcp")),
        &[
            "--data-root".to_owned(),
            data_arg.clone(),
            "--client-home".to_owned(),
            mcp_home_arg.clone(),
            "--client-label".to_owned(),
            "codex".to_owned(),
        ],
    );
    let init = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": {"name": "p15-external-verifier", "version": "1"}
        }
    });
    mcp.send(&init.to_string());
    let answer = mcp.wait_json(1, Duration::from_secs(20));
    assert_eq!(
        answer["result"]["serverInfo"]["name"],
        json!("taovm"),
        "{answer}"
    );
    // The instructions are part of the AI-visible context: they must carry the
    // identity selector (so the user can pair this exact client) and must never
    // repeat a host path.
    let instructions = answer["result"]["instructions"]
        .as_str()
        .unwrap_or_default();
    assert!(instructions.contains("--client-label"), "{instructions}");
    assert!(
        instructions.contains("codex"),
        "the configured client name must be visible: {instructions}"
    );
    assert!(
        !instructions.contains(&data_arg),
        "instructions leaked the data root: {instructions}"
    );
    assert!(
        !instructions.contains(&mcp_home_arg),
        "instructions leaked the client home: {instructions}"
    );
    mcp.send(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#);

    mcp.send(r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#);
    let tools = mcp.wait_json(2, Duration::from_secs(20));
    let names: Vec<&str> = tools["result"]["tools"]
        .as_array()
        .expect("tools array")
        .iter()
        .map(|tool| tool["name"].as_str().unwrap_or_default())
        .collect();
    // 58 = P15b 的 16 项 + P16b 的 11 项屏幕/输入 + P21 的 4 项快照/克隆 + P19d 的
    // 5 项应用/窗口 + P11 的 1 项资源查询 + P16 的 5 项来宾命令/终端 + 6 项来宾文件
    // + P15/P16 的 vm_restart 与 5 项只读诊断 + 4 项远程登录操作。
    // 这个数字是外部客户端实际看到的目录长度，必须与 `ControlOp::ALL`、CLI 与文档同步。
    assert_eq!(names.len(), 58, "{names:?}");
    for expected in [
        "host_info",
        "host_capabilities",
        "vm_list",
        "vm_get",
        "vm_create",
        "vm_update",
        "vm_start",
        "vm_stop",
        "vm_restart",
        "vm_pause",
        "vm_resume",
        // P11：真实引擎进程资源采样（只读）。
        "vm_metrics",
        "task_list",
        "task_get",
        "task_cancel",
        "image_list",
        "install_status",
        "control_status",
        // P15/P16 只读诊断矩阵。
        "runtime_list",
        "network_get",
        "tools_status",
        "vm_logs",
        "vm_diagnose",
        // P16b：屏幕与唯一写入权。
        "screen_state",
        "screen_capture",
        "screen_region",
        "input_claim",
        "input_release",
        "mouse_move",
        "mouse_click",
        "mouse_drag",
        "scroll",
        "key_press",
        "hotkey",
        // P21c：停机一致性快照（只列/受理/取消）。
        "snapshot_list",
        "snapshot_create",
        "snapshot_cancel",
        // P21：从已核验快照克隆成新机器。
        "vm_clone",
        // P19d：应用目录、启动、独立窗口与聚焦。
        "app_list",
        "app_launch",
        "app_attach",
        "window_list",
        "window_focus",
        // P16：来宾命令与终端（结构化请求，宿主允许列表，不提供宿主命令）。
        "guest_exec",
        "terminal_create",
        "terminal_write",
        "terminal_read",
        "terminal_close",
        // P16：来宾显式授权根内的受控文件操作（不接受任意宿主路径）。
        "file_list",
        "file_read",
        "file_write",
        "file_upload",
        "file_download",
        "file_move",
        "remote_login_status",
        "remote_login_enable",
        "remote_login_verify",
        "remote_login_disable",
    ] {
        assert!(
            names.contains(&expected),
            "missing tool {expected}: {names:?}"
        );
    }
    // Destructive and consent-bound tools are absent by construction.
    for withheld in [
        "vm_delete",
        "share_mount",
        "share_unmount",
        "host_command",
        "install_start",
        "install_retry",
        "install_cancel",
        "task_retry",
        // P16b 同样不提供“停止控制台”与文本逃逸口（局部截图已由受控的 screen_region 提供）。
        "console_stop",
        "text_type",
        // 计划但没有接入控制面的工具不能直接出现在 tools/list。
        "host_diagnostics",
        "runtime_check",
        "runtime_install",
        "runtime_switch",
        "network_update",
        "port_forward_manage",
        "share_list",
        "tools_install_guide",
        "tools_reconnect",
        // P19d 不把应用控制扩成关窗、窗口截取或远程改尺寸。
        "app_close",
        "window_capture",
        "window_resize",
    ] {
        assert!(!names.contains(&withheld), "{withheld} must not be listed");
    }

    let call = |id: u64, name: &str, args: Value| json!({"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": {"name": name, "arguments": args}});
    mcp.send(&call(3, "vm_list", json!({})).to_string());
    let refused = mcp.wait_json(3, Duration::from_secs(20));
    assert_eq!(refused["result"]["isError"], json!(true), "{refused}");
    let refused_text = refused["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_default();
    assert!(refused_text.contains("PAIRING_REQUIRED"), "{refused}");
    // Tool text is copied into an AI transcript: it may name the identity selector
    // (so the user can pair this exact client) but never a host path.
    assert!(
        refused_text.contains("--client-home"),
        "the refusal must name this client's identity: {refused_text}"
    );
    assert!(
        !refused_text.contains(&data_arg),
        "tool text leaked the data root: {refused_text}"
    );
    assert!(
        !refused_text.contains(&mcp_home_arg),
        "tool text leaked the client home: {refused_text}"
    );

    // 11. Pair the MCP identity separately, then call real tools.
    pair_identity(&mut host, &root, &mcp_home, "mcp", Some("codex"));
    // The user-approved name is the one they configured; it is display and revoke
    // scope only, never an authorization input.
    host.wait_for("已批准客户端 codex", Duration::from_secs(10));
    mcp.send(&call(4, "host_info", json!({})).to_string());
    let info = mcp.wait_json(4, Duration::from_secs(20));
    let info_text = info["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_default();
    assert!(
        info_text.contains("\"available\": true"),
        "Windows x64 wires the reviewed run engine: {}",
        redact_ids(info_text)
    );
    assert!(
        info_text.contains("运行引擎已接入"),
        "{}",
        redact_ids(info_text)
    );
    println!("[evidence] MCP host_info 成功（标识已隐去）");

    // P16：来宾命令工具已接入真实 MCP → 控制通道 → 管理器 → 应用用例。
    // 这里不启动任何虚拟机、不执行任何命令：只验证工具存在、参数是结构化的，
    // 且请求能穿过整条链路到达应用层的“找不到虚拟机”判定（而不是未知操作/未提供）。
    let missing_vm = "00000000-0000-4000-8000-000000000001";
    mcp.send(
        &call(
            41,
            "guest_exec",
            json!({"vm_id": missing_vm, "program": "uname", "args": ["-a"]}),
        )
        .to_string(),
    );
    let exec_missing = mcp.wait_json(41, Duration::from_secs(20));
    assert_eq!(
        exec_missing["result"]["isError"],
        json!(true),
        "{}",
        redact_ids(&exec_missing.to_string())
    );
    let exec_missing_text = exec_missing["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_default();
    assert!(
        exec_missing_text.contains("TAOVM_APP_NOT_FOUND"),
        "guest_exec must reach the application layer: {}",
        redact_ids(exec_missing_text)
    );

    // 整行命令/未知字段在 MCP 侧就被拒绝，不会当成程序名或 shell 字符串送出。
    mcp.send(
        &call(
            42,
            "guest_exec",
            json!({"vm_id": missing_vm, "command": "uname -a"}),
        )
        .to_string(),
    );
    let raw_command = mcp.wait_json(42, Duration::from_secs(20));
    assert_eq!(raw_command["result"]["isError"], json!(true));
    let raw_command_text = raw_command["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_default();
    assert!(
        raw_command_text.contains("INVALID_REQUEST"),
        "a raw command string must be rejected: {}",
        redact_ids(raw_command_text)
    );

    // 只读的终端列表同样可走通控制通道（在应用层因未知机器而拒绝）。
    mcp.send(&call(43, "terminal_read", json!({"vm_id": missing_vm})).to_string());
    let read_missing = mcp.wait_json(43, Duration::from_secs(20));
    let read_missing_text = read_missing["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_default();
    assert!(
        read_missing_text.contains("TAOVM_APP_NOT_FOUND"),
        "terminal_read must reach the application layer: {}",
        redact_ids(read_missing_text)
    );

    // P16 来宾文件操作：工具目录可达应用层，但不接受任意宿主路径字段。
    mcp.send(
        &call(
            44,
            "file_list",
            json!({"vm_id": missing_vm, "root": "work"}),
        )
        .to_string(),
    );
    let file_missing = mcp.wait_json(44, Duration::from_secs(20));
    let file_missing_text = file_missing["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_default();
    assert!(
        file_missing_text.contains("TAOVM_APP_NOT_FOUND"),
        "file_list must reach the application layer: {}",
        redact_ids(file_missing_text)
    );
    mcp.send(
        &call(
            45,
            "file_write",
            json!({
                "vm_id": missing_vm,
                "root": "work",
                "path": "a.txt",
                "data_base64": "YQ==",
                "host_path": "/etc/passwd"
            }),
        )
        .to_string(),
    );
    let host_path = mcp.wait_json(45, Duration::from_secs(20));
    let host_path_text = host_path["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_default();
    assert!(
        host_path_text.contains("INVALID_REQUEST"),
        "host_path must be rejected by closed args: {}",
        redact_ids(host_path_text)
    );
    mcp.send(
        &call(
            46,
            "file_upload",
            json!({
                "vm_id": missing_vm,
                "root": "work",
                "path": "a.bin",
                "data_base64": "YQ==",
                "source_path": "/tmp/source.bin"
            }),
        )
        .to_string(),
    );
    let source_path = mcp.wait_json(46, Duration::from_secs(20));
    let source_path_text = source_path["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_default();
    assert!(
        source_path_text.contains("INVALID_REQUEST"),
        "source_path must be rejected by closed args: {}",
        redact_ids(source_path_text)
    );

    // P15/P16：MCP 外部客户端也能走通只读诊断，并将 vm_restart 落到共享应用用例。
    // 这里机器是关机的 Linux 配置：重启必须被拒绝且机器保持 STOPPED，只读诊断仍成功。
    mcp.send(&call(51, "vm_restart", json!({"vm_id": vm_id})).to_string());
    let restart = mcp.wait_json(51, Duration::from_secs(20));
    assert_eq!(restart["result"]["isError"], json!(true), "{restart}");
    let restart_text = restart["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_default();
    assert!(
        restart_text.contains("TAOVM_APP_INVALID_STATE"),
        "vm_restart must use the shared use case: {}",
        redact_ids(restart_text)
    );
    for (id, name, arguments, expected) in [
        (52, "runtime_list", json!({}), "\"count\": 0"),
        (
            53,
            "network_get",
            json!({"vm_id": vm_id}),
            "\"mode\": \"disconnected\"",
        ),
        (
            54,
            "tools_status",
            json!({"vm_id": vm_id}),
            "\"connected\": false",
        ),
        (55, "vm_logs", json!({"vm_id": vm_id}), "\"entries\""),
        (
            56,
            "vm_diagnose",
            json!({"vm_id": vm_id}),
            "\"read_only\": true",
        ),
    ] {
        mcp.send(&call(id, name, arguments).to_string());
        let answer = mcp.wait_json(id, Duration::from_secs(20));
        assert_eq!(
            answer["result"]["isError"],
            json!(false),
            "{name}: {}",
            redact_ids(&answer.to_string())
        );
        let text = answer["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or_default();
        assert!(text.contains(expected), "{name}: {}", redact_ids(text));
        assert!(!text.contains(&data_arg), "{name}: {}", redact_ids(text));
        assert!(
            !text.contains(&mcp_home_arg),
            "{name}: {}",
            redact_ids(text)
        );
    }
    mcp.send(&call(57, "control_status", json!({})).to_string());
    let matrix = mcp.wait_json(57, Duration::from_secs(20));
    assert_eq!(matrix["result"]["isError"], json!(false), "{matrix}");
    let matrix_text = matrix["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_default();
    let matrix_json: Value = serde_json::from_str(matrix_text).unwrap_or_else(|error| {
        panic!(
            "non-JSON control_status ({error}): {}",
            redact_ids(matrix_text)
        )
    });
    let ops: Vec<&str> = matrix_json["data"]["capabilities"]
        .as_array()
        .expect("capabilities")
        .iter()
        .filter_map(|entry| entry["op"].as_str())
        .collect();
    assert_eq!(ops.len(), 58, "{ops:?}");
    assert!(
        matrix_json["data"]["withheld"]
            .as_array()
            .is_some_and(|items| items.iter().any(
                |item| item["op"] == json!("vm_delete") && item["status"] == json!("withheld")
            ))
    );
    assert!(
        matrix_json["data"]["unimplemented"]
            .as_array()
            .is_some_and(|items| items
                .iter()
                .any(|item| item["op"] == json!("host_diagnostics")
                    && item["reason_code"] == json!("not_implemented")))
    );

    // A second host started from the same configuration must not run: one
    // identity is one client, so a copied config fails loudly instead of
    // sharing this approval. The pairing CLI still works (different lock).
    let mut duplicate = Session::spawn(
        "mcp-duplicate",
        Path::new(env!("CARGO_BIN_EXE_taovm-mcp")),
        &[
            "--data-root".to_owned(),
            data_arg.clone(),
            "--client-home".to_owned(),
            mcp_home_arg.clone(),
            "--client-label".to_owned(),
            "codex".to_owned(),
        ],
    );
    duplicate.wait_for_stderr("另一个进程使用", Duration::from_secs(10));
    let status = duplicate.finish(Duration::from_secs(10));
    assert!(
        !status.success(),
        "a duplicate MCP client identity must not start"
    );
    println!("[evidence] 重复的 MCP 身份被拒启动（一个身份一个客户端）");

    mcp.send(&call(5, "vm_list", json!({})).to_string());
    let listed = mcp.wait_json(5, Duration::from_secs(20));
    assert_eq!(
        listed["result"]["isError"],
        json!(false),
        "{}",
        redact_ids(&listed.to_string())
    );

    mcp.send(&call(6, "image_list", json!({})).to_string());
    let images = mcp.wait_json(6, Duration::from_secs(20));
    assert_eq!(images["result"]["isError"], json!(false), "{images}");
    assert!(
        images["result"]["content"][0]["text"]
            .as_str()
            .is_some_and(|text| text.contains("\"count\": 0")),
        "{images}"
    );

    mcp.send(&call(7, "install_status", json!({"vm_id": mac_id})).to_string());
    let install = mcp.wait_json(7, Duration::from_secs(20));
    assert_eq!(
        install["result"]["isError"],
        json!(false),
        "{}",
        redact_ids(&install.to_string())
    );
    assert!(
        install["result"]["content"][0]["text"]
            .as_str()
            .is_some_and(|text| text.contains("尚未准备")),
        "{}",
        redact_ids(&install.to_string())
    );

    // MCP must return the same P09 guest refusal for a Linux machine instead of a
    // fabricated status.
    mcp.send(&call(15, "install_status", json!({"vm_id": vm_id})).to_string());
    let not_supported = mcp.wait_json(15, Duration::from_secs(20));
    assert_eq!(
        not_supported["result"]["isError"],
        json!(true),
        "{not_supported}"
    );
    assert!(
        not_supported["result"]["content"][0]["text"]
            .as_str()
            .is_some_and(|text| text.contains("TAOVM_APP_RESTORE_PREFLIGHT_FAILED")),
        "{not_supported}"
    );

    mcp.send(&call(8, "vm_start", json!({"vm_id": vm_id})).to_string());
    let started = mcp.wait_json(8, Duration::from_secs(20));
    assert_eq!(started["result"]["isError"], json!(true), "{started}");
    let started_text = started["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_default();
    // The refusal must name the machine's own gap (no bound runtime/install), not a
    // missing engine: this host wires the reviewed engine and the tool result is the
    // use case's own error.
    assert!(
        started_text.contains("TAOVM_APP_RUNTIME_UNAVAILABLE")
            || started_text.contains("TAOVM_APP_ENGINE_UNAVAILABLE"),
        "{}",
        redact_ids(started_text)
    );
    assert!(
        !started_text.contains("运行引擎不可用"),
        "{}",
        redact_ids(started_text)
    );
    println!("[evidence] MCP vm_start 返回真实拒绝（未伪造运行状态）");

    // 11. A destructive tool name is a protocol error, not a tool result.
    mcp.send(&call(9, "vm_delete", json!({"vm_id": vm_id})).to_string());
    let unknown = mcp.wait_json(9, Duration::from_secs(20));
    assert!(
        unknown["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("未知工具")),
        "{unknown}"
    );

    // 12. Long probe cancelled through the MCP notification.
    //
    // The MCP SDK deliberately drops the response of a cancelled request, so the
    // observable proof is on the manager side: it prints "已收到取消请求", which can
    // only happen if the notification reached the in-flight use case. The probe
    // takes about six seconds on this host, so a notice within three seconds
    // cannot be a completed probe.
    let sent_cancel = Instant::now();
    mcp.send(&call(10, "host_capabilities", json!({})).to_string());
    mcp.send(r#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":10,"reason":"verification"}}"#);
    let notice = host.wait_for("已收到取消请求", Duration::from_secs(10));
    assert!(notice.contains("host_capabilities"), "{notice}");
    println!(
        "[evidence] 管理器取消记录：{notice}（{:?}）",
        sent_cancel.elapsed()
    );
    assert!(
        sent_cancel.elapsed() < Duration::from_secs(3),
        "cancellation took {:?}; the probe was not interrupted",
        sent_cancel.elapsed()
    );

    // 13. The manager keeps serving after a cancellation.
    mcp.send(&call(11, "control_status", json!({})).to_string());
    let status = mcp.wait_json(11, Duration::from_secs(20));
    assert_eq!(status["result"]["isError"], json!(false), "{status}");
    // A second capability probe is accepted only because the first one released
    // the single probe slot; a still-running probe would answer BUSY. Retry the
    // transient BUSY instead of assuming the slot was already free.
    let probe_deadline = Instant::now() + Duration::from_secs(60);
    let mut probe_id = 100u64;
    loop {
        mcp.send(&call(probe_id, "host_capabilities", json!({})).to_string());
        let probe = mcp.wait_json(probe_id, Duration::from_secs(120));
        if probe["result"]["isError"] == json!(false) {
            // The host report crosses the protocol boundary: no host absolute path
            // (PowerShell executable, volume root, ICD manifests) may reach the
            // client, while the provenance is still a plain file name.
            let text = probe["result"]["content"][0]["text"]
                .as_str()
                .unwrap_or_default();
            assert!(
                !text.contains(":\\\\"),
                "host report leaked an absolute path: {}",
                redact_ids(text)
            );
            assert!(
                text.contains("\"powershell_host\": \"pwsh.exe\"")
                    || text.contains("\"powershell_host\": \"powershell.exe\""),
                "the trusted PowerShell host must be reduced to a file name: {}",
                redact_ids(text)
            );
            break;
        }
        let text = probe["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or_default();
        assert!(
            text.contains("BUSY") && Instant::now() < probe_deadline,
            "second capability probe did not recover from cancellation: {probe}"
        );
        thread::sleep(Duration::from_millis(500));
        probe_id += 1;
    }

    // 14. Restart the manager: the entry is closed again and both identities keep
    //     their grants once the user enables it.
    host.send("quit");
    let status = host.finish(Duration::from_secs(20));
    assert!(status.success(), "host must exit cleanly on quit");
    let mut host = start_host(&root);
    let closed = cli_error(
        &exe,
        &[
            "vm",
            "list",
            "--data-root",
            &data_arg,
            "--client-home",
            &cli_home_arg,
            "--json",
        ],
        2,
    );
    assert_eq!(closed["code"], json!("AI_CONTROL_STOPPED"), "{closed}");
    host.send("enable");
    host.wait_for("已启用 AI 控制入口", Duration::from_secs(10));
    let listed = cli_json(
        &exe,
        &[
            "vm",
            "list",
            "--data-root",
            &data_arg,
            "--client-home",
            &cli_home_arg,
            "--json",
        ],
    );
    assert_eq!(listed["count"], json!(2));
    mcp.send(&call(13, "vm_list", json!({})).to_string());
    let after_restart = mcp.wait_json(13, Duration::from_secs(20));
    assert!(
        after_restart["result"]["isError"] == json!(false),
        "{}",
        redact_ids(&after_restart.to_string())
    );

    // 15. User takeover: writes are refused, reads still work.
    host.send("takeover");
    host.wait_for("已接管控制", Duration::from_secs(10));
    let paused = cli_error(
        &exe,
        &[
            "vm",
            "create",
            "--name",
            "接管期间",
            "--guest",
            "windows",
            "--data-root",
            &data_arg,
            "--client-home",
            &cli_home_arg,
            "--json",
        ],
        2,
    );
    assert_eq!(paused["code"], json!("AI_CONTROL_STOPPED"), "{paused}");
    let paused_restart = cli_error(
        &exe,
        &[
            "vm",
            "restart",
            &vm_id,
            "--data-root",
            &data_arg,
            "--client-home",
            &cli_home_arg,
            "--json",
        ],
        2,
    );
    assert_eq!(
        paused_restart["code"],
        json!("AI_CONTROL_STOPPED"),
        "{paused_restart}"
    );
    let paused_diagnose = cli_json(
        &exe,
        &[
            "vm",
            "diagnose",
            &vm_id,
            "--data-root",
            &data_arg,
            "--client-home",
            &cli_home_arg,
            "--json",
        ],
    );
    assert_eq!(paused_diagnose["read_only"], json!(true));
    let listed = cli_json(
        &exe,
        &[
            "vm",
            "list",
            "--data-root",
            &data_arg,
            "--client-home",
            &cli_home_arg,
            "--json",
        ],
    );
    assert_eq!(
        listed["count"],
        json!(2),
        "reads stay available: {}",
        redact_ids(&listed.to_string())
    );
    host.send("resume");
    host.wait_for("已恢复 AI 控制", Duration::from_secs(10));

    // 16. Revocation applies to both entry points immediately.
    host.send("revoke all");
    host.wait_for("已撤销", Duration::from_secs(10));
    let revoked = cli_error(
        &exe,
        &[
            "vm",
            "list",
            "--data-root",
            &data_arg,
            "--client-home",
            &cli_home_arg,
            "--json",
        ],
        2,
    );
    assert_eq!(revoked["code"], json!("AUTHORIZATION_REVOKED"), "{revoked}");
    mcp.send(&call(14, "vm_list", json!({})).to_string());
    let mcp_revoked = mcp.wait_json(14, Duration::from_secs(20));
    assert_eq!(
        mcp_revoked["result"]["isError"],
        json!(true),
        "{mcp_revoked}"
    );
    assert!(
        mcp_revoked["result"]["content"][0]["text"]
            .as_str()
            .is_some_and(|text| text.contains("AUTHORIZATION_REVOKED")),
        "{mcp_revoked}"
    );

    // 17. Shutdown releases the data root: a fresh manager starts on the same
    //     paths, then stops cleanly. This is the final "shutdown release" check.
    host.send("quit");
    let status = host.finish(Duration::from_secs(20));
    assert!(status.success(), "host must exit cleanly on quit");
    let mut restarted = start_host(&root);
    restarted.send("quit");
    let status = restarted.finish(Duration::from_secs(20));
    assert!(status.success(), "the restarted host must exit cleanly");
}

/// Parse the JSON envelope out of one MCP tool result's text block.
///
/// The text block and `structuredContent` carry the same envelope; parsing the
/// text keeps this harness independent of the rmcp field spelling while still
/// asserting the exact JSON an AI client reads.
#[cfg(debug_assertions)]
fn mcp_envelope(answer: &Value) -> Value {
    let text = answer["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_default();
    let envelope: Value = serde_json::from_str(text).unwrap_or_else(|error| {
        panic!("non-JSON tool text ({error}): {}", redact_ids(text));
    });
    envelope
}

/// Start the headless manager with the isolated app fixture.
///
/// Why a separate host function: the production manager reports the app channel
/// as unavailable (no macOS helper). P19d's cross-process half — a real MCP stdio
/// process calling the app tools through the real named pipe — can only be
/// exercised with the fixture adapter. The CLI example requires debug
/// assertions and an explicit `--data-root` to start in this mode.
#[cfg(debug_assertions)]
fn start_host_with_apps(root: &VerifyRoot) -> Session {
    let exe = cli_exe();
    let mut host = Session::spawn(
        "host-apps",
        &exe,
        &[
            "host".to_owned(),
            "--data-root".to_owned(),
            root.data().display().to_string(),
            "--apps-fixture".to_owned(),
        ],
    );
    host.wait_for("本地控制通道已就绪", Duration::from_secs(30));
    host
}

/// P19d：真实 MCP stdio 进程 + 隔离假助手走完应用控制路径。
///
/// 没有工作台在运行时，`app_launch` 必须停在 `accepted`，`window_list` 必须继续
/// 显示 `queued`。如果这里看到 `presented`，说明管理器伪造了窗口事实，而不是
/// 等工作台主线程回报。应用操作也不得接触宿主路径或执行宿主命令。
#[cfg(debug_assertions)]
#[test]
fn mcp_app_control_reports_accepted_without_a_workbench() {
    let root = VerifyRoot::new();
    let data_arg = root.data().display().to_string();
    let mcp_home = root.home("mcp-apps-home");
    let mcp_home_arg = mcp_home.display().to_string();
    let mut host = start_host_with_apps(&root);
    host.send("enable");
    host.wait_for("已启用 AI 控制入口", Duration::from_secs(10));
    pair_identity(&mut host, &root, &mcp_home, "mcp", Some("apps"));
    host.wait_for("已批准客户端 apps", Duration::from_secs(10));
    println!("[evidence] 应用控制：MCP 身份已配对（标识已隐去）");

    let mut mcp = Session::spawn(
        "mcp-apps",
        Path::new(env!("CARGO_BIN_EXE_taovm-mcp")),
        &[
            "--data-root".to_owned(),
            data_arg.clone(),
            "--client-home".to_owned(),
            mcp_home_arg.clone(),
            "--client-label".to_owned(),
            "apps".to_owned(),
        ],
    );
    let init = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": {"name": "p19d-app-verifier", "version": "1"}
        }
    });
    mcp.send(&init.to_string());
    let answer = mcp.wait_json(1, Duration::from_secs(20));
    assert_eq!(
        answer["result"]["serverInfo"]["name"],
        json!("taovm"),
        "{answer}"
    );
    mcp.send(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#);

    let call = |id: u64, name: &str, args: Value| json!({"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": {"name": name, "arguments": args}});

    mcp.send(
        &call(
            2,
            "vm_create",
            json!({"name": "MCP 应用通道", "guest_family": "linux"}),
        )
        .to_string(),
    );
    let created = mcp.wait_json(2, Duration::from_secs(20));
    let created = mcp_envelope(&created);
    assert_eq!(created["ok"], json!(true), "{created}");
    let vm_id = created["data"]["id"]
        .as_str()
        .expect("machine id")
        .to_owned();
    assert_eq!(created["data"]["name"], json!("MCP 应用通道"));

    // 目录：夹具被明确标出，不带宿主路径。
    mcp.send(&call(3, "app_list", json!({"vm_id": vm_id, "refresh": true})).to_string());
    let list = mcp.wait_json(3, Duration::from_secs(20));
    let list_text = list["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    assert_eq!(
        list["result"]["isError"],
        json!(false),
        "{}",
        redact_ids(&list_text)
    );
    let list = mcp_envelope(&list);
    assert_eq!(list["data"]["adapter"], json!("fixture"), "{list}");
    assert_eq!(list["data"]["adapter_label"], json!("隔离夹具"), "{list}");
    assert_eq!(list["data"]["verified"], json!(false), "{list}");
    assert_eq!(
        list["data"]["entries"].as_array().map(Vec::len),
        Some(4),
        "{list}"
    );
    assert!(
        !list_text.contains(&data_arg),
        "app_list leaked the data root: {}",
        redact_ids(&list_text)
    );
    assert!(
        !list_text.contains(&mcp_home_arg),
        "app_list leaked the client home: {}",
        redact_ids(&list_text)
    );
    println!("[evidence] MCP app_list 返回隔离夹具目录（未实机验证）");

    // 启动：没有工作台就不能声称已展示。
    mcp.send(
        &call(
            4,
            "app_launch",
            json!({
                "vm_id": vm_id,
                "bundle": "com.apple.Safari",
                "mode": "detached_window",
                "wait_ms": 100,
            }),
        )
        .to_string(),
    );
    let launch = mcp.wait_json(4, Duration::from_secs(20));
    let launch_text = launch["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    assert_eq!(
        launch["result"]["isError"],
        json!(false),
        "{}",
        redact_ids(&launch_text)
    );
    let launch = mcp_envelope(&launch);
    assert_eq!(launch["data"]["status"], json!("accepted"), "{launch}");
    assert_eq!(launch["data"]["pending"], json!(true), "{launch}");
    assert_eq!(launch["data"]["step"], json!("launch_in_guest"), "{launch}");
    assert_eq!(launch["data"]["launched"], json!(true), "{launch}");
    assert_eq!(
        launch["data"]["presentation"]["status"],
        json!("queued"),
        "{launch}"
    );
    let window_key = launch["data"]["window"]["key"]
        .as_u64()
        .expect("window key");

    // 窗口列表：仍停在 queued，没有伪造 presented。
    mcp.send(&call(5, "window_list", json!({"vm_id": vm_id})).to_string());
    let windows = mcp.wait_json(5, Duration::from_secs(20));
    let windows = mcp_envelope(&windows);
    assert_eq!(
        windows["data"]["windows"].as_array().map(Vec::len),
        Some(1),
        "{windows}"
    );
    assert_eq!(windows["data"]["windows"][0]["key"], json!(window_key));
    assert_eq!(
        windows["data"]["windows"][0]["presentation"]["status"],
        json!("queued"),
        "{windows}"
    );
    println!("[evidence] MCP window_list 显示 queued（工作台未参与，未伪造已展示）");

    // 附着未运行的应用：拒绝，不改动已启动的窗口。
    mcp.send(
        &call(
            6,
            "app_attach",
            json!({"vm_id": vm_id, "bundle": "com.apple.TextEdit", "wait_ms": 0}),
        )
        .to_string(),
    );
    let attach = mcp.wait_json(6, Duration::from_secs(20));
    assert_eq!(attach["result"]["isError"], json!(true), "{attach}");
    let attach_text = attach["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_default();
    assert!(
        attach_text.contains("TAOVM_APP_NOT_FOUND"),
        "{}",
        redact_ids(attach_text)
    );
    assert!(
        attach_text.contains("app_launch"),
        "the refusal must name the next step: {}",
        redact_ids(attach_text)
    );

    // 聚焦：工作台没有处理请求时必须明确失败，不能假装已聚焦。
    mcp.send(
        &call(
            7,
            "window_focus",
            json!({"vm_id": vm_id, "window_key": window_key, "wait_ms": 100}),
        )
        .to_string(),
    );
    let focus = mcp.wait_json(7, Duration::from_secs(20));
    assert_eq!(focus["result"]["isError"], json!(true), "{focus}");
    let focus_text = focus["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_default();
    assert!(
        focus_text.contains("TAOVM_APP_OPERATION_IN_PROGRESS")
            || focus_text.contains("TAOVM_APP_INVALID_STATE"),
        "{}",
        redact_ids(focus_text)
    );

    // 关闭 MCP 与宿主：EOF 是真实的退出路径，两个进程都必须干净退出。
    mcp.stdin = None;
    let status = mcp.finish(Duration::from_secs(15));
    assert!(
        status.success(),
        "the MCP server must exit cleanly on EOF: {status:?}"
    );
    host.stdin = None;
    let status = host.finish(Duration::from_secs(15));
    assert!(
        status.success(),
        "the host must exit cleanly on EOF: {status:?}"
    );
}
