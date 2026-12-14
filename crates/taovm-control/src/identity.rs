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

use crate::{
    codes,
    secret::{self, IDENTITY_ENTROPY, SECRET_BYTES},
    wire::{ControlError, canonical_client_id, normalize_label, parse_client_kind},
};
use serde::{Deserialize, Serialize};
use std::{
    path::{Path, PathBuf},
    sync::{
        Mutex,
        atomic::{AtomicU32, Ordering},
    },
};
use zeroize::Zeroizing;

/// File name inside the client home.
pub const IDENTITY_FILE: &str = "identity.bin";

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
/// vanish. The guard is process-local on purpose; each entry point owns its own
/// client home, and sharing one home across processes is not a supported model.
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

/// Default client home for one entry point.
///
/// Kept next to the data-root default in the manager (`%LOCALAPPDATA%\TaoVM`) but
/// under `control\<kind>`, because it is process-local state, not machine data.
/// CLI and MCP must not share an identity: one pairing would otherwise authorize
/// both surfaces and one revocation would disable both.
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
