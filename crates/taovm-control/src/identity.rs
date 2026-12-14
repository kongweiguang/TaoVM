// @author kongweiguang

//! The client's own long-term identity.
//!
//! A paired identity is a canonical UUID plus a 256-bit secret. The manager only
//! stores a copy after the user approves a one-time code, and every later
//! connection proves knowledge of the secret over a fresh nonce. The identity
//! file on the client side is DPAPI-protected, so the secret is never in a plain
//! configuration file, a command line or a log line.
//!
//! The self-reported name is decorative: it is stored for display and audit, and
//! authorization is decided solely by the secret. Renaming the client does not
//! change what it may do.
//!
//! Per-client isolation: an MCP client names itself with `--client-label` and gets
//! a stable directory derived from that name, so two MCP hosts never inherit one
//! grant. The name selects the directory at creation time; it is not a credential
//! and cannot grant access by itself. There is deliberately no shared MCP default,
//! and one live process per identity home is enforced by [`InstanceLock`].

use crate::{
    codes,
    secret::{self, IDENTITY_ENTROPY, SECRET_BYTES},
    wire::{ControlError, canonical_client_id, normalize_label, parse_client_kind},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::{
    fs::{File, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
    sync::{
        Mutex,
        atomic::{AtomicU32, Ordering},
    },
};
use zeroize::Zeroizing;

/// File name inside the client home.
pub const IDENTITY_FILE: &str = "identity.bin";

/// Cross-process guard around first-use identity creation.
///
/// The MCP server and `taovm-cli pair` can touch the same client home at the same
/// time. Without an OS lock they could both see "no file" and create two
/// different identities in one home, so the user's approval would name an id the
/// running server never uses. The lock file is not secret; the identity file
/// stays DPAPI-protected.
pub const IDENTITY_LOCK_FILE: &str = "identity.lock";

/// Process-lifetime guard for one live MCP client identity.
///
/// One identity is one client: two live processes sharing it would mean one
/// approval covers both, and one revocation disables both — the exact defect
/// per-client identities exist to prevent. The pairing CLI does **not** take this
/// lock (it only reads/creates the identity), so the user can still pair while the
/// server runs. The OS releases the lock when the process exits.
pub const INSTANCE_LOCK_FILE: &str = "instance.lock";

/// Current on-disk format.
const IDENTITY_VERSION: u32 = 1;

/// Which entry point owns this identity. Stored so the manager can show and audit
/// the holder kind without trusting a per-request claim.
pub const KIND_CLI: &str = "cli";
pub const KIND_MCP: &str = "mcp";

/// Default label shown to the user while approving a pairing.
pub const LABEL_CLI: &str = "TaoVM 命令行";
pub const LABEL_MCP: &str = "TaoVM MCP 服务";

/// How to create an identity when the home has none yet.
#[derive(Debug, Clone)]
pub struct IdentityOptions {
    pub home: PathBuf,
    pub kind: String,
    pub label: String,
}

impl IdentityOptions {
    /// Build options for one entry point. `kind` must be [`KIND_CLI`] or
    /// [`KIND_MCP`]; the label is display-only.
    pub fn new(home: PathBuf, kind: &str, label: &str) -> Self {
        Self {
            home,
            kind: kind.to_owned(),
            label: label.to_owned(),
        }
    }
}

/// A loaded identity. `secret` stays wrapped in [`Zeroizing`] for its lifetime.
#[derive(Debug)]
pub struct ClientIdentity {
    home: PathBuf,
    client_id: String,
    secret: Zeroizing<String>,
    label: String,
    kind: String,
}

/// Serialized payload (inside the DPAPI blob).
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct IdentityFile {
    version: u32,
    client_id: String,
    secret: String,
    label: String,
    kind: String,
}

/// Process-unique suffix for tests and parallel verification runs. Two runs that
/// share a client home must not silently adopt each other's identity, so the
/// file name is fixed but the home directory is chosen by the caller.
static NEXT_HOME: AtomicU32 = AtomicU32::new(1);

/// Serializes first-use identity creation inside this process.
///
/// The MCP server can run two `tools/call` requests concurrently and each one
/// loads the identity on the blocking pool. Without this guard both can observe
/// "no file", generate different client ids and race two saves: one caller would
/// keep using an id the manager never saw, and one approval would appear to
/// vanish. The guard is process-local; [`load_or_create`](ClientIdentity::load_or_create)
/// also takes an OS file lock so the guarantee holds across processes that share
/// one client home (the MCP server and the pairing CLI).
static CREATE_LOCK: Mutex<()> = Mutex::new(());

impl ClientIdentity {
    /// Load the identity from `options.home`, creating it on first use.
    ///
    /// First use intentionally happens before pairing: the client must present a
    /// stable id so the manager can remember what the user approved. Creating an
    /// unpaired identity is harmless because it grants nothing without approval.
    pub fn load_or_create(options: &IdentityOptions) -> Result<Self, ControlError> {
        let kind = if parse_client_kind(&options.kind).is_some() {
            options.kind.clone()
        } else {
            return Err(ControlError::invalid(format!(
                "客户端类型 `{}` 无效",
                options.kind
            )));
        };
        // Load and create under one process-wide lock so concurrent first use
        // cannot generate two identities; see `CREATE_LOCK`.
        let _guard = CREATE_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        // The process-wide lock is not enough across the MCP server and the
        // pairing CLI. Take an OS lock for the duration of load/create only; it
        // is released as soon as the file exists, so it never blocks a running
        // server for its whole lifetime. Uniqueness of the generated client id is
        // therefore decided by the file system, not by thread-local assumptions.
        secret::ensure_real_dir(&options.home)?;
        let create_lock = open_lock_file(&options.home.join(IDENTITY_LOCK_FILE))?;
        create_lock.lock().map_err(|error| {
            ControlError::new(
                codes::INTERNAL,
                format!("无法锁定身份目录 `{}`：{error}", options.home.display()),
            )
            .with_hint("确认客户端目录可写，且没有被其他进程占用")
        })?;
        if let Some(existing) = Self::load(&options.home)? {
            // An identity belongs to the entry point that created it. Sharing a
            // directory between the CLI and the MCP server would make one pairing
            // act for both and one revocation disable both, and it would let a
            // process present itself as the other kind. Refuse instead of
            // silently reusing the file.
            if existing.kind != kind {
                return Err(ControlError::invalid(format!(
                    "身份目录 `{}` 属于 {} 客户端，不能用于 {kind} 客户端",
                    options.home.display(),
                    existing.kind
                ))
                .with_hint("为每个入口使用独立的 --client-home；默认目录已按 cli/mcp 分开"));
            }
            return Ok(existing);
        }
        let identity = Self {
            home: options.home.clone(),
            client_id: uuid::Uuid::new_v4().hyphenated().to_string(),
            secret: secret::new_secret()?,
            label: normalize_label(&options.label),
            kind,
        };
        identity.save()?;
        Ok(identity)
    }

    /// Load an existing identity. A missing file is `Ok(None)`; a corrupt file is
    /// an error so the user can delete the client home deliberately instead of
    /// silently losing a pairing the manager still honours.
    pub fn load(home: &Path) -> Result<Option<Self>, ControlError> {
        let path = home.join(IDENTITY_FILE);
        let Some(payload) = secret::read_protected(&path, IDENTITY_ENTROPY)? else {
            return Ok(None);
        };
        let file: IdentityFile = serde_json::from_slice(&payload).map_err(|error| {
            ControlError::new(
                codes::INVALID_REQUEST,
                format!("身份文件 `{}` 格式不正确：{error}", path.display()),
            )
            .with_hint("删除该客户端目录后重新配对；不要手工编辑受保护文件")
        })?;
        if file.version != IDENTITY_VERSION {
            return Err(ControlError::new(
                codes::PROTOCOL_MISMATCH,
                format!("身份文件版本 {} 不受支持", file.version),
            ));
        }
        let client_id = canonical_client_id(&file.client_id).ok_or_else(|| {
            ControlError::new(
                codes::INVALID_REQUEST,
                "身份文件中的客户端标识不是规范 UUID",
            )
        })?;
        let secret_bytes = secret::from_hex(&file.secret).ok_or_else(|| {
            ControlError::new(codes::INVALID_REQUEST, "身份文件中的密钥格式不正确")
        })?;
        if secret_bytes.len() != SECRET_BYTES {
            return Err(ControlError::new(
                codes::INVALID_REQUEST,
                "身份文件中的密钥长度不正确",
            ));
        }
        if parse_client_kind(&file.kind).is_none() {
            return Err(ControlError::new(
                codes::INVALID_REQUEST,
                "身份文件中的客户端类型无效",
            ));
        }
        Ok(Some(Self {
            home: home.to_path_buf(),
            client_id,
            secret: Zeroizing::new(file.secret),
            label: normalize_label(&file.label),
            kind: file.kind,
        }))
    }

    /// Persist the identity with OS protection. Called on creation only; pairing
    /// does not rewrite it because the secret never changes.
    fn save(&self) -> Result<(), ControlError> {
        secret::ensure_real_dir(&self.home)?;
        let file = IdentityFile {
            version: IDENTITY_VERSION,
            client_id: self.client_id.clone(),
            secret: self.secret.as_str().to_owned(),
            label: self.label.clone(),
            kind: self.kind.clone(),
        };
        let bytes = Zeroizing::new(serde_json::to_vec(&file).map_err(|error| {
            ControlError::new(codes::INTERNAL, format!("无法序列化身份文件：{error}"))
        })?);
        secret::write_protected(
            &self.home.join(IDENTITY_FILE),
            bytes.as_slice(),
            IDENTITY_ENTROPY,
        )
    }

    /// Canonical client id presented to the manager.
    pub fn client_id(&self) -> &str {
        &self.client_id
    }

    /// Secret bytes for the challenge proof. The copy is wiped on drop.
    pub fn secret_bytes(&self) -> Result<Zeroizing<Vec<u8>>, ControlError> {
        secret::from_hex(&self.secret)
            .ok_or_else(|| ControlError::new(codes::INTERNAL, "内存中的密钥格式不正确"))
    }

    /// Hex form used only inside the pairing message (still a local pipe).
    pub fn secret_hex(&self) -> &str {
        &self.secret
    }

    /// Display label. Never used for authorization.
    pub fn label(&self) -> &str {
        &self.label
    }

    /// `cli` or `mcp`.
    pub fn kind(&self) -> &str {
        &self.kind
    }

    /// Directory that owns this identity (diagnostics only; no secrets shown).
    pub fn home(&self) -> &Path {
        &self.home
    }
}

/// An exclusive lock held for the lifetime of one MCP client process.
///
/// The guard makes a copied MCP configuration fail loudly instead of silently
/// sharing a grant: two hosts started from the same `--client-label` cannot both
/// run, and the second error tells the user to name it differently. The lock file
/// is not secret; it contains no identity data.
#[derive(Debug)]
pub struct InstanceLock {
    _file: File,
}

impl InstanceLock {
    /// Claim `home/instance.lock` without waiting.
    ///
    /// Try-once rather than block: a second host for the same identity is a
    /// configuration mistake the user must fix, not something to queue behind.
    pub fn acquire(home: &Path) -> Result<Self, ControlError> {
        secret::ensure_real_dir(home)?;
        let file = open_lock_file(&home.join(INSTANCE_LOCK_FILE))?;
        match file.try_lock() {
            Ok(()) => Ok(Self { _file: file }),
            Err(std::fs::TryLockError::WouldBlock) => Err(ControlError::new(
                codes::LIMIT_REACHED,
                "该 MCP 客户端身份正在被另一个进程使用",
            )
            .with_hint(
                "每个 MCP 客户端使用不同的 --client-label（或 --client-home）；\
                 同一身份不能同时由两个进程使用",
            )),
            Err(std::fs::TryLockError::Error(error)) => Err(ControlError::new(
                codes::INTERNAL,
                format!("无法锁定 MCP 实例目录 `{}`：{error}", home.display()),
            )
            .with_hint("确认客户端身份目录可写")),
        }
    }
}

/// Default client home for one entry point.
///
/// Kept next to the data-root default in the manager (`%LOCALAPPDATA%\TaoVM`) but
/// under `control\<kind>`, because it is process-local state, not machine data.
/// CLI and MCP must not share an identity: one pairing would otherwise authorize
/// both surfaces and one revocation would disable both.
///
/// For MCP this value is the **base** directory: each named client gets a child
/// directory from [`client_home_for_label`], so two MCP clients never inherit one
/// grant. There is deliberately no shared default identity for MCP.
pub fn default_client_home(kind: &str) -> Result<PathBuf, ControlError> {
    if parse_client_kind(kind).is_none() {
        return Err(ControlError::invalid(format!("客户端类型 `{kind}` 无效")));
    }
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("USERPROFILE")
                .map(|home| PathBuf::from(home).join("AppData").join("Local"))
        })
        .ok_or_else(|| {
            ControlError::new(codes::INVALID_REQUEST, "无法确定本地应用数据目录")
                .with_hint("用 --client-home 指定一个自有目录")
        })?;
    Ok(base.join("TaoVM").join("control").join(kind))
}

/// Test/verification helper: a unique child directory under `parent`.
///
/// Production code never calls this; it exists so parallel automated runs get
/// separate identities without sharing one mutable home.
pub fn isolated_home(parent: &Path) -> PathBuf {
    let index = NEXT_HOME.fetch_add(1, Ordering::Relaxed);
    parent.join(format!("client-{}-{index}", std::process::id()))
}

/// Normalize a user-supplied client name and reject the template placeholder.
///
/// Why the placeholder check: the settings page renders a configuration template
/// containing `<客户端名称>` while the user has not named a client. If that literal
/// were accepted, copying the template to two MCP hosts would silently hand them
/// one identity again — exactly the defect per-client identities exist to avoid.
/// Rejecting `<`/`>` makes an unedited template fail loudly at startup instead of
/// sharing a grant, and the message names the fix.
///
/// The name is display and directory derivation only; authorization is decided by
/// the approved secret and the user's pairing code, never by this string.
pub fn normalize_client_label(raw: &str) -> Result<String, ControlError> {
    if raw.trim().is_empty() {
        return Err(ControlError::invalid("客户端名称不能为空")
            .with_hint("填写一个能区分该客户端的名称，例如 codex、claude-desktop"));
    }
    let label = normalize_label(raw);
    if label.contains('<') || label.contains('>') {
        return Err(ControlError::invalid("客户端名称不能包含 < 或 >")
            .with_hint(
                "把配置模板中的 <客户端名称> 换成该客户端自己的名称（例如 codex），每个客户端用不同名称",
            ));
    }
    // The name is also copied into a shell command in pairing hints; a quote or a
    // backslash would make that hint point somewhere else when pasted.
    if label.contains('"') || label.contains('\\') {
        return Err(ControlError::invalid("客户端名称不能包含引号或反斜杠")
            .with_hint("用字母、数字、空格、- 或 _ 命名，例如 codex、claude desktop"));
    }
    Ok(label)
}

/// Stable identity directory for one named MCP client.
///
/// Why a digest instead of the name: a label may contain spaces or Chinese and
/// must not become an unsafe or unrepresentable directory name. The digest is
/// domain-separated and derived from the already-normalized label, so one name
/// always maps to the same directory (the client keeps its grant across restarts)
/// while different names do not collide in practice. The label itself lives in
/// the DPAPI-protected identity file and is the text the user approves.
pub fn client_home_for_label(base: &Path, label: &str) -> PathBuf {
    let mut hasher = Sha256::new();
    hasher.update(b"taovm.control.client-home.v1\0");
    hasher.update(label.as_bytes());
    let digest = secret::to_hex(&hasher.finalize());
    base.join(&digest[..16])
}

/// Resolve the identity directory and pairing label for one entry point.
///
/// The pairing CLI and the MCP server call this same function so they cannot pick
/// different homes for one client name. Rules:
///
/// * CLI keeps one default home; a label only changes the displayed name.
/// * MCP requires an explicit `--client-label` or `--client-home`. A label derives
///   a stable per-client home, and an explicit home wins so an automated run can
///   use an isolated directory. No default is returned on purpose: a shared
///   default would authorize every MCP host with one approval.
pub fn resolve_identity_home(
    kind: &str,
    explicit_home: Option<PathBuf>,
    explicit_label: Option<&str>,
) -> Result<(PathBuf, String), ControlError> {
    let label = match explicit_label {
        Some(raw) => normalize_client_label(raw)?,
        None => String::new(),
    };
    match kind {
        KIND_CLI => {
            let home = match explicit_home {
                Some(home) => home,
                None => default_client_home(KIND_CLI)?,
            };
            let label = if label.is_empty() {
                LABEL_CLI.to_owned()
            } else {
                label
            };
            Ok((home, label))
        }
        KIND_MCP => {
            if let Some(home) = explicit_home {
                let label = if label.is_empty() {
                    LABEL_MCP.to_owned()
                } else {
                    label
                };
                return Ok((home, label));
            }
            if label.is_empty() {
                return Err(
                    ControlError::invalid("MCP 客户端必须标明自己的身份").with_hint(
                        "使用 --client-label <名称>（每个客户端一个名称）或 --client-home <目录>；\
                     设置页 → AI 与 MCP 的配置片段已带上该参数",
                    ),
                );
            }
            let base = default_client_home(KIND_MCP)?;
            Ok((client_home_for_label(&base, &label), label))
        }
        other => Err(ControlError::invalid(format!("客户端类型 `{other}` 无效"))),
    }
}

/// Open (and possibly create) a one-byte lock file.
///
/// Windows byte-range locks reject a zero-length range, so the file is given one
/// byte on first creation. The content is irrelevant; only the lock state is, and
/// the lock is released by the OS when the process exits or the file is dropped.
fn open_lock_file(path: &Path) -> Result<File, ControlError> {
    let mut file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(path)
        .map_err(|error| {
            ControlError::new(
                codes::INTERNAL,
                format!("无法打开锁文件 `{}`：{error}", path.display()),
            )
        })?;
    let empty = file.metadata().map(|meta| meta.len() == 0).unwrap_or(true);
    if empty {
        file.write_all(b"1").map_err(|error| {
            ControlError::new(
                codes::INTERNAL,
                format!("无法初始化锁文件 `{}`：{error}", path.display()),
            )
        })?;
        file.flush().map_err(|error| {
            ControlError::new(
                codes::INTERNAL,
                format!("无法刷新锁文件 `{}`：{error}", path.display()),
            )
        })?;
    }
    Ok(file)
}
