// @author kongweiguang

//! Manager-side record of long-term paired clients.
//!
//! One grant covers every existing and future machine, so this file is the whole
//! authorization database for the control channel. It is DPAPI-protected inside
//! the data root and written atomically:
//!
//! * a corrupt or foreign-user file stops the manager from starting rather than
//!   being read as "nobody is paired" (that would silently drop user decisions);
//! * revocation keeps only the client id and timestamp, never the secret, so a
//!   revoked client gets a precise error without leaving a usable credential;
//! * the number of paired clients is capped so a misbehaving client cannot grow
//!   the file without bound.

use crate::{
    codes,
    secret::{self, CLIENTS_ENTROPY, SECRET_BYTES},
    wire::{
        ControlError, MAX_PAIRED_CLIENTS, MAX_REVOCATION_MARKERS, canonical_client_id,
        normalize_label, parse_client_kind,
    },
};
use serde::{Deserialize, Serialize};
use std::{
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;

/// File name inside the data root's `control` directory.
pub const CLIENTS_FILE: &str = "clients.bin";

const REGISTRY_VERSION: u32 = 1;

/// A paired client. `secret` is the shared key the manager verifies proofs with;
/// it never leaves this process except through the DPAPI-protected file.
#[derive(Debug, Clone)]
pub struct ClientRecord {
    pub client_id: String,
    pub label: String,
    pub kind: String,
    pub paired_at_ms: i64,
    secret: Zeroizing<String>,
}

impl ClientRecord {
    /// Create a record from an approved pairing request. The secret must already
    /// be a 64-character hex string of [`SECRET_BYTES`] bytes; anything else is
    /// rejected before it reaches the file.
    pub fn new(
        client_id: &str,
        label: &str,
        kind: &str,
        secret_hex: &str,
        paired_at_ms: i64,
    ) -> Result<Self, ControlError> {
        let client_id = canonical_client_id(client_id)
            .ok_or_else(|| ControlError::invalid("客户端标识不是规范 UUID"))?;
        let kind_ok = parse_client_kind(kind).is_some();
        if !kind_ok {
            return Err(ControlError::invalid(format!("客户端类型 `{kind}` 无效")));
        }
        let bytes = secret::from_hex(secret_hex)
            .ok_or_else(|| ControlError::invalid("配对密钥格式不正确"))?;
        if bytes.len() != SECRET_BYTES {
            return Err(ControlError::invalid("配对密钥长度不正确"));
        }
        Ok(Self {
            client_id,
            label: normalize_label(label),
            kind: kind.to_owned(),
            paired_at_ms,
            secret: Zeroizing::new(secret_hex.to_owned()),
        })
    }

    /// Secret bytes for proof verification; the copy is wiped on drop.
    pub fn secret_bytes(&self) -> Result<Zeroizing<Vec<u8>>, ControlError> {
        secret::from_hex(&self.secret)
            .ok_or_else(|| ControlError::new(codes::INTERNAL, "授权记录中的密钥无法解析"))
    }
}

/// Client information safe to show in `control_status` and the manager console:
/// ids, labels and timestamps only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicClient {
    pub client_id: String,
    pub label: String,
    pub kind: String,
    pub paired_at_ms: i64,
}

/// Revocation marker. Kept so a revoked client is told it was revoked instead of
/// looking like a client that was never paired.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Revocation {
    client_id: String,
    revoked_at_ms: i64,
}

#[derive(Debug, Serialize, Deserialize)]
struct RegistryFile {
    version: u32,
    #[serde(default)]
    clients: Vec<ClientEntry>,
    #[serde(default)]
    revoked: Vec<Revocation>,
}

#[derive(Debug, Serialize, Deserialize)]
struct ClientEntry {
    client_id: String,
    label: String,
    kind: String,
    secret: String,
    paired_at_ms: i64,
}

/// One consistent set of grants and revocation markers.
///
/// Mutations are prepared as a copy, persisted, and only then published to the
/// live registry. That order is deliberate: if the write fails, the in-memory
/// registry must not contain a grant (or a removal) that the next restart would
/// not have. Publishing first produced exactly the failure this type avoids —
/// the console said "approval failed" while the secret could already authenticate.
#[derive(Debug, Clone)]
struct Snapshot {
    clients: Vec<ClientRecord>,
    revoked: Vec<Revocation>,
}

/// Paired clients and revocation markers. Not `Clone`: the manager owns one
/// instance behind a mutex so an approval and a revocation cannot interleave.
#[derive(Debug)]
pub struct ClientRegistry {
    path: PathBuf,
    clients: Vec<ClientRecord>,
    revoked: Vec<Revocation>,
}

impl ClientRegistry {
    /// Load the registry from `control_dir`, creating the directory when needed.
    ///
    /// A missing file is a fresh install (`Ok` with no clients); a present but
    /// unreadable file is an error the host reports before accepting connections.
    pub fn open(control_dir: &Path) -> Result<Self, ControlError> {
        secret::ensure_real_dir(control_dir)?;
        let path = control_dir.join(CLIENTS_FILE);
        let mut registry = Self {
            path,
            clients: Vec::new(),
            revoked: Vec::new(),
        };
        let Some(payload) = secret::read_protected(&registry.path, CLIENTS_ENTROPY)? else {
            return Ok(registry);
        };
        let file: RegistryFile = serde_json::from_slice(&payload).map_err(|error| {
            ControlError::new(
                codes::INVALID_REQUEST,
                format!("授权记录 `{}` 格式不正确：{error}", registry.path.display()),
            )
            .with_hint("该文件受 DPAPI 保护，不要手工编辑；确认要重新配对后可删除它")
        })?;
        if file.version != REGISTRY_VERSION {
            return Err(ControlError::new(
                codes::PROTOCOL_MISMATCH,
                format!("授权记录版本 {} 不受支持", file.version),
            ));
        }
        for entry in file.clients {
            // A record that cannot be rebuilt is a damaged grant: stop instead of
            // starting with fewer permissions than the user approved.
            registry.clients.push(ClientRecord::new(
                &entry.client_id,
                &entry.label,
                &entry.kind,
                &entry.secret,
                entry.paired_at_ms,
            )?);
        }
        registry.revoked = file.revoked;
        Ok(registry)
    }

    /// Look up a paired client by its canonical id.
    pub fn get(&self, client_id: &str) -> Option<&ClientRecord> {
        self.clients
            .iter()
            .find(|record| record.client_id == client_id)
    }

    /// Whether this id was explicitly revoked.
    pub fn is_revoked(&self, client_id: &str) -> bool {
        self.revoked
            .iter()
            .any(|marker| marker.client_id == client_id)
    }

    /// Number of long-term grants (bounded by [`MAX_PAIRED_CLIENTS`]).
    pub fn len(&self) -> usize {
        self.clients.len()
    }

    /// Whether no client is paired yet.
    pub fn is_empty(&self) -> bool {
        self.clients.is_empty()
    }

    /// Display-only snapshot for `control_status`.
    pub fn public_list(&self) -> Vec<PublicClient> {
        self.clients
            .iter()
            .map(|record| PublicClient {
                client_id: record.client_id.clone(),
                label: record.label.clone(),
                kind: record.kind.clone(),
                paired_at_ms: record.paired_at_ms,
            })
            .collect()
    }

    /// Store a newly approved client and clear any earlier revocation marker for
    /// the same id: the user just approved a new grant, which supersedes it.
    ///
    /// Persist-then-publish: the record reaches memory only after the protected
    /// file was replaced successfully. A failure leaves both memory and disk at
    /// the previous state and is reported to the console.
    pub fn insert(&mut self, record: ClientRecord) -> Result<(), ControlError> {
        if self.get(&record.client_id).is_some() {
            return Err(ControlError::new(
                codes::PAIRING_BUSY,
                "该客户端已经配对，无需再次批准",
            ));
        }
        if self.clients.len() >= MAX_PAIRED_CLIENTS {
            return Err(ControlError::new(
                codes::LIMIT_REACHED,
                format!("已配对客户端达到 {MAX_PAIRED_CLIENTS} 个上限"),
            )
            .with_hint("在管理器中撤销不再使用的客户端后再配对"));
        }
        let mut next = self.snapshot();
        next.revoked
            .retain(|marker| marker.client_id != record.client_id);
        next.clients.push(record);
        self.save(&next)?;
        self.publish(next);
        Ok(())
    }

    /// Remove one grant and leave a marker. Returns whether a grant existed.
    ///
    /// Same persist-then-publish order as [`Self::insert`]: a failed write means
    /// the client is still paired in memory, in the file and on the next restart,
    /// and the console reports the failure instead of "revoked".
    pub fn revoke(&mut self, client_id: &str) -> Result<bool, ControlError> {
        if self.get(client_id).is_none() {
            return Ok(false);
        }
        let mut next = self.snapshot();
        next.clients.retain(|record| record.client_id != client_id);
        next.revoked
            .retain(|existing| existing.client_id != client_id);
        next.revoked.push(Revocation {
            client_id: client_id.to_owned(),
            revoked_at_ms: now_ms(),
        });
        if next.revoked.len() > MAX_REVOCATION_MARKERS {
            let excess = next.revoked.len() - MAX_REVOCATION_MARKERS;
            next.revoked.drain(0..excess);
        }
        self.save(&next)?;
        self.publish(next);
        Ok(true)
    }

    /// Remove every grant, marking each id as revoked. Returns how many grants
    /// were removed.
    ///
    /// One snapshot, one file replacement: a partial revoke would leave some
    /// clients revoked in memory and some after restart. If the write fails,
    /// nothing is revoked and the caller must report the error.
    pub fn revoke_all(&mut self) -> Result<usize, ControlError> {
        if self.clients.is_empty() {
            return Ok(0);
        }
        let mut next = self.snapshot();
        let removed = next.clients.len();
        let now = now_ms();
        for record in &next.clients {
            next.revoked
                .retain(|existing| existing.client_id != record.client_id);
            next.revoked.push(Revocation {
                client_id: record.client_id.clone(),
                revoked_at_ms: now,
            });
        }
        next.clients.clear();
        if next.revoked.len() > MAX_REVOCATION_MARKERS {
            let excess = next.revoked.len() - MAX_REVOCATION_MARKERS;
            next.revoked.drain(0..excess);
        }
        self.save(&next)?;
        self.publish(next);
        Ok(removed)
    }

    /// Copy the current state so a mutation can be persisted before it is
    /// published. Cloning small records (at most 16 grants) is cheaper than the
    /// risk of a half-applied authorization change.
    fn snapshot(&self) -> Snapshot {
        Snapshot {
            clients: self.clients.clone(),
            revoked: self.revoked.clone(),
        }
    }

    /// Replace the live state with a snapshot that was already written to disk.
    fn publish(&mut self, snapshot: Snapshot) {
        self.clients = snapshot.clients;
        self.revoked = snapshot.revoked;
    }

    /// Persist exactly the given snapshot through DPAPI + atomic replace.
    fn save(&self, snapshot: &Snapshot) -> Result<(), ControlError> {
        let file = RegistryFile {
            version: REGISTRY_VERSION,
            clients: snapshot
                .clients
                .iter()
                .map(|record| ClientEntry {
                    client_id: record.client_id.clone(),
                    label: record.label.clone(),
                    kind: record.kind.clone(),
                    secret: record.secret.as_str().to_owned(),
                    paired_at_ms: record.paired_at_ms,
                })
                .collect(),
            revoked: snapshot.revoked.clone(),
        };
        let bytes = Zeroizing::new(serde_json::to_vec(&file).map_err(|error| {
            ControlError::new(codes::INTERNAL, format!("无法序列化授权记录：{error}"))
        })?);
        secret::write_protected(&self.path, bytes.as_slice(), CLIENTS_ENTROPY)
    }
}

/// Wall-clock milliseconds for audit fields. Authorization decisions do not
/// depend on the clock, so the system clock is used directly here.
pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as i64)
        .unwrap_or_default()
}
