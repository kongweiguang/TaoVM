// @author kongweiguang
//!
//! Transfer policy: the only place where limits are decided.
//!
//! Every value is a bound that exists for a specific reason, and the product
//! needs to be able to explain each one. The defaults are chosen for system
//! images (tens of gigabytes) on a desktop machine, not for web assets, so
//! `max_bytes` is generous while the queueing and retry logic stay outside this
//! crate entirely.

use std::path::PathBuf;
use std::time::Duration;

use crate::error::{DownloadError, Result};

/// Default upper bound for one download (32 GiB).
///
/// A macOS IPSW or a Windows ISO fits with room to spare, while a hostile or
/// accidentally huge response is still refused before it can fill the volume.
pub const DEFAULT_MAX_BYTES: u64 = 32 * 1024 * 1024 * 1024;

/// Hard ceiling for the redirect limit.
///
/// The limit is configurable, but not without bound: a redirect chain is a
/// network round trip each, and a long chain is a sign of a misconfigured or
/// hostile origin. Ten hops is already far beyond what official image hosts use.
pub const MAX_REDIRECTS_CAP: u32 = 20;

/// Default redirect limit.
pub const DEFAULT_MAX_REDIRECTS: u32 = 5;

/// Default connect deadline. Long enough for a slow TLS handshake, short enough
/// that a black-holed address fails while the user is still looking at the task.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// Default per-read deadline.
///
/// reqwest applies this to each read once a connection is established, which is
/// exactly the "stalled transfer" signal the UI needs; a total deadline would
/// kill a legitimate multi-hour image download.
pub const DEFAULT_READ_TIMEOUT: Duration = Duration::from_secs(60);

/// Default free-space reserve kept untouched next to a download (256 MiB).
///
/// The download must not consume the last bytes of the volume: the image
/// library, SQLite and the operating system still need room while the transfer
/// runs. The reserve is deliberately smaller than any image so it never blocks
/// a legitimate download on a well-sized disk.
pub const DEFAULT_DISK_RESERVE_BYTES: u64 = 256 * 1024 * 1024;

/// Default bounded copy buffer used when re-hashing a partial file (64 KiB).
pub const DEFAULT_BUFFER_BYTES: usize = 64 * 1024;

/// Default checkpoint interval (16 MiB).
///
/// Every interval the transfer flushes the partial file, hashes what it wrote
/// and atomically replaces the resume sidecar. That bounds the bytes that can be
/// lost between two checkpoints: after a hard kill the sidecar is at most this
/// much behind the file, so the next attempt can re-fetch a small tail instead of
/// discarding tens of gigabytes or refusing to continue.
pub const DEFAULT_CHECKPOINT_BYTES: u64 = 16 * 1024 * 1024;

/// Smallest accepted checkpoint interval (1 MiB).
///
/// A tiny interval would flush the disk and rewrite metadata thousands of times
/// for one image; the bound keeps the crash-tail guarantee meaningful without
/// turning a sequential download into a random-write workload.
pub const MIN_CHECKPOINT_BYTES: u64 = 1024 * 1024;

/// Largest accepted checkpoint interval (64 MiB).
///
/// The interval also bounds how much data a resumed transfer re-fetches after a
/// crash, so it may not grow into a meaningful fraction of a system image.
pub const MAX_CHECKPOINT_BYTES: u64 = 64 * 1024 * 1024;

/// Smallest accepted copy buffer. Smaller reads make re-hashing a 25 GB prefix
/// dominated by syscall overhead.
pub const MIN_BUFFER_BYTES: usize = 8 * 1024;

/// Largest accepted copy buffer, so a caller cannot turn the option into an
/// accidental large allocation per download.
pub const MAX_BUFFER_BYTES: usize = 1024 * 1024;

/// Which schemes the source and every redirect hop may use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    /// Production: HTTPS only, no exception.
    HttpsOnly,
    /// Test-only: additionally allows plain HTTP to a loopback literal address.
    ///
    /// This exists so the integration tests can exercise the real streaming,
    /// Range and resume logic against a real HTTP server on `127.0.0.1`. It is
    /// still restricted to loopback literals; it never allows plain HTTP to a
    /// routable host and it never relaxes TLS verification for HTTPS.
    LoopbackHttpForTesting,
}

impl Transport {
    /// Reports whether plain HTTP may be used at all under this transport.
    #[must_use]
    pub const fn allows_plain_http(self) -> bool {
        matches!(self, Self::LoopbackHttpForTesting)
    }
}

/// Limits and deadlines for one downloader instance.
///
/// The struct is plain data on purpose: the image library persists or derives
/// these values from its own settings and hands them over once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DownloadPolicy {
    /// Upper bound for the whole file, enforced from headers and from written bytes.
    pub max_bytes: u64,
    /// Maximum number of redirect hops before the transfer is refused.
    pub max_redirects: u32,
    /// Deadline for establishing the connection.
    pub connect_timeout: Duration,
    /// Deadline for each subsequent read.
    pub read_timeout: Duration,
    /// Free space that must remain on the target volume.
    pub disk_reserve_bytes: u64,
    /// Bounded buffer used when re-hashing an existing partial file.
    pub buffer_bytes: usize,
    /// How often the partial file is flushed and its checkpoint persisted.
    ///
    /// This is the crash-tail bound: a hard kill can only lose the bytes written
    /// after the last checkpoint, and the next attempt overwrites that tail from
    /// the checkpoint offset instead of deleting or truncating it.
    pub checkpoint_bytes: u64,
    /// Directories the downloader must never write into.
    ///
    /// The image library sets this to its own data root so a user cannot point a
    /// download at `images/managed/<sha>`, `machines/<uuid>` or the catalog
    /// directory and leave a `.part` inside product-owned state. Matching is
    /// done on the absolute and the canonical form, so a link or short-name
    /// alias of the data root is refused as well.
    pub reserved_roots: Vec<PathBuf>,
    /// Optional throughput ceiling for the body, in bytes per second.
    ///
    /// `None` means "no artificial limit": the transfer uses whatever the link
    /// provides. A limit is applied by pausing between bounded writes, so it
    /// never changes the bytes, only their pace. The value is per response, not
    /// per file: a resumed call starts pacing again at its own first byte, which
    /// keeps a long pause from accumulating a burst credit.
    pub max_bytes_per_second: Option<u64>,
    /// Whether the partial file is flushed to the physical medium before it is
    /// published. `true` keeps a published image from being lost on a crash;
    /// `false` is only sensible for tests.
    pub sync_before_publish: bool,
    /// Allowed schemes.
    pub transport: Transport,
}

impl Default for DownloadPolicy {
    /// The defaults are the production policy. A caller that forgets to configure
    /// anything still gets HTTPS only, a bounded file, bounded time and a reserved
    /// disk margin instead of an open-ended transfer.
    fn default() -> Self {
        Self {
            max_bytes: DEFAULT_MAX_BYTES,
            max_redirects: DEFAULT_MAX_REDIRECTS,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            read_timeout: DEFAULT_READ_TIMEOUT,
            disk_reserve_bytes: DEFAULT_DISK_RESERVE_BYTES,
            buffer_bytes: DEFAULT_BUFFER_BYTES,
            checkpoint_bytes: DEFAULT_CHECKPOINT_BYTES,
            reserved_roots: Vec::new(),
            // Unlimited by default: a fixed default would silently slow down a
            // 25 GB image for every user who never asked for one.
            max_bytes_per_second: None,
            sync_before_publish: true,
            transport: Transport::HttpsOnly,
        }
    }
}

impl DownloadPolicy {
    /// Production defaults: HTTPS only, bounded content, reserved disk space.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Test-only policy that additionally permits plain HTTP to a loopback
    /// literal. Everything else keeps the production defaults.
    ///
    /// The name is part of the contract: a caller that reads it should not use
    /// this in shipped code, and the URL checks still reject any non-loopback
    /// host for `http`.
    #[doc(hidden)]
    #[must_use]
    pub fn for_loopback_tests() -> Self {
        Self {
            transport: Transport::LoopbackHttpForTesting,
            ..Self::default()
        }
    }

    /// Validates the policy and clamps the copy buffer.
    ///
    /// Refusing impossible values is better than silently accepting them: a zero
    /// byte limit or a zero timeout would produce a download that can never
    /// succeed. The buffer is clamped instead of rejected because it is an
    /// efficiency knob, not a correctness guarantee.
    pub(crate) fn validate(&mut self) -> Result<()> {
        if self.max_bytes == 0 {
            return Err(DownloadError::InvalidPolicy {
                reason: "max_bytes must be greater than zero",
            });
        }
        if self.max_redirects > MAX_REDIRECTS_CAP {
            return Err(DownloadError::InvalidPolicy {
                reason: "max_redirects exceeds the hard cap",
            });
        }
        if self.connect_timeout.is_zero() || self.read_timeout.is_zero() {
            return Err(DownloadError::InvalidPolicy {
                reason: "timeouts must be greater than zero",
            });
        }
        self.buffer_bytes = self.buffer_bytes.clamp(MIN_BUFFER_BYTES, MAX_BUFFER_BYTES);
        self.checkpoint_bytes = self
            .checkpoint_bytes
            .clamp(MIN_CHECKPOINT_BYTES, MAX_CHECKPOINT_BYTES);
        // A zero rate would mean "sleep forever before the first byte". Refusing
        // it is better than a transfer that can never make progress; `None` is
        // the explicit way to ask for no limit.
        if self.max_bytes_per_second == Some(0) {
            return Err(DownloadError::InvalidPolicy {
                reason: "max_bytes_per_second must be greater than zero",
            });
        }
        Ok(())
    }
}
