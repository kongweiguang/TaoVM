// @author kongweiguang

//! Runtime registry and per-machine runtime locks.
//!
//! Two invariants drive this module:
//!
//! 1. Installing a newer runtime never changes an existing machine. Runtimes
//!    coexist by (kind, version, build); switching is an explicit, separate act.
//! 2. A lock records the runtime *and* firmware hashes the machine actually
//!    boots. A lock without digests would let a patched EFI silently replace the
//!    reviewed one, which is the failure mode the plan calls out from the
//!    official client overwriting the AMD-compatible EFI.

use crate::{
    error::{DomainError, DomainResult, ErrorCode},
    ids::RuntimeId,
    time::Timestamp,
};
use serde::{Deserialize, Deserializer, Serialize};
use std::{collections::BTreeMap, fmt};

/// Engine family. `AppleVirtualization` is listed so the registry can store it
/// on Apple hosts; it is not implemented in P04.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeKind {
    Stambha,
    Qemu,
    AppleVirtualization,
}

impl RuntimeKind {
    /// 稳定的持久化与日志文本；未知值不会被接受。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Stambha => "stambha",
            Self::Qemu => "qemu",
            Self::AppleVirtualization => "apple_virtualization",
        }
    }

    /// 稳定的界面展示文本，不用于持久化或分支判断。
    pub const fn label(self) -> &'static str {
        match self {
            Self::Stambha => "Stambha",
            Self::Qemu => "QEMU",
            Self::AppleVirtualization => "Apple Virtualization",
        }
    }
}

impl fmt::Display for RuntimeKind {
    /// 统一以稳定文本输出，日志、错误与界面依赖该形式，不随内部结构变化。
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.label())
    }
}

/// Release channel of a runtime package.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeChannel {
    Alpha,
    Beta,
    Stable,
    Custom,
}

/// Version string of a runtime package (for example `stambha-arm64-preview.3`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct RuntimeVersion(String);

/// Deserialize through the parser so a persisted or hand-edited value keeps the
/// same charset/length constraints as a value entered at runtime.
impl<'de> Deserialize<'de> for RuntimeVersion {
    /// Re-run token validation so a stored version cannot bypass length/charset
    /// rules.
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

impl RuntimeVersion {
    /// Version text ends up in file names and the lock file, so restrict it to a
    /// portable token set instead of accepting arbitrary user strings.
    pub fn parse(value: &str) -> DomainResult<Self> {
        validate_token("运行时版本", value, 64)?;
        Ok(Self(value.to_owned()))
    }

    /// 稳定的持久化与日志文本；未知值不会被接受。
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Runtime protocol/API version (for example `0.1.0`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct RuntimeApiVersion(String);

/// API versions come from runtime manifests; reject malformed stored values
/// instead of treating them as an unknown-but-usable protocol.
impl<'de> Deserialize<'de> for RuntimeApiVersion {
    /// Re-run API-version validation on stored data.
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

impl RuntimeApiVersion {
    /// 严格解析输入；失败时返回可展示的结构化错误。
    pub fn parse(value: &str) -> DomainResult<Self> {
        validate_token("运行时 API 版本", value, 32)?;
        if !value
            .chars()
            .next()
            .is_some_and(|first| first.is_ascii_digit())
        {
            return Err(DomainError::new(
                ErrorCode::InvalidSpec,
                format!("运行时 API 版本 `{value}` 必须以数字开头"),
            ));
        }
        Ok(Self(value.to_owned()))
    }

    /// 稳定的持久化与日志文本；未知值不会被接受。
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Lowercase SHA-256 digest. Digests are compared byte-exactly and persisted as
/// lowercase hex so a "same" runtime cannot differ only by letter case.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct Sha256Hex(String);

/// Digests are compared as hex strings and used for lock identity; a malformed or
/// uppercase value in storage must fail deserialization, not silently differ from
/// the canonical form written by this module.
impl<'de> Deserialize<'de> for Sha256Hex {
    /// Normalize and validate the digest on read; invalid lengths are hard errors.
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

impl Sha256Hex {
    /// 严格解析输入；失败时返回可展示的结构化错误。
    pub fn parse(value: &str) -> DomainResult<Self> {
        if value.len() != 64 {
            return Err(DomainError::new(
                ErrorCode::InvalidSpec,
                format!("SHA-256 摘要长度必须为 64，收到 {}", value.len()),
            ));
        }
        if !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(DomainError::new(
                ErrorCode::InvalidSpec,
                "SHA-256 摘要只能包含十六进制字符",
            ));
        }
        Ok(Self(value.to_ascii_lowercase()))
    }

    /// 稳定的持久化与日志文本；未知值不会被接受。
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Sha256Hex {
    /// 统一以稳定文本输出，日志、错误与界面依赖该形式，不随内部结构变化。
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// Firmware selection. `RuntimeDefault` means "use the EFI shipped in the
/// runtime package"; `UserOverride` records an explicit user-supplied EFI with
/// its hash. The second variant is deliberately impossible to create without a
/// hash and a source label.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "source", rename_all = "snake_case")]
pub enum FirmwareSelection {
    RuntimeDefault,
    UserOverride { sha256: Sha256Hex, label: String },
}

impl FirmwareSelection {
    /// 用户固件必须带哈希与来源标签，不能只记文件名。
    pub fn user_override(sha256: Sha256Hex, label: impl Into<String>) -> DomainResult<Self> {
        let label = label.into();
        if label.trim().is_empty() || label.chars().count() > 128 {
            return Err(DomainError::new(
                ErrorCode::InvalidSpec,
                "用户固件必须说明来源（1 至 128 个字符）",
            )
            .with_hint("记录文件名或来源，便于以后核对与回退"));
        }
        Ok(Self::UserOverride { sha256, label })
    }

    /// 集中校验不变量；失败不得产生部分写入或部分状态迁移。
    pub fn validate(&self) -> DomainResult<()> {
        if let Self::UserOverride { label, .. } = self
            && (label.trim().is_empty() || label.chars().count() > 128)
        {
            return Err(DomainError::new(
                ErrorCode::InvalidSpec,
                "用户固件必须说明来源（1 至 128 个字符）",
            ));
        }
        Ok(())
    }
}

/// Firmware hashes read from a runtime manifest or a user file. They are passed
/// in by the adapter after hashing; the domain never invents them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirmwareDigests {
    pub edk2_code: Sha256Hex,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edk2_vars: Option<Sha256Hex>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boot_efi: Option<Sha256Hex>,
}

/// One installed runtime version. `verified` is false until P08 recomputes the
/// manifest hashes; an unverified runtime cannot be locked to a machine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeDescriptor {
    pub id: RuntimeId,
    pub kind: RuntimeKind,
    pub version: RuntimeVersion,
    pub build: String,
    pub api: RuntimeApiVersion,
    pub channel: RuntimeChannel,
    pub manifest_sha256: Sha256Hex,
    /// Path below the data root's `runtimes/` directory. Stored relative so the
    /// data root can be moved without rewriting rows, and validated so it cannot
    /// escape that directory.
    pub install_rel: String,
    pub verified: bool,
    pub registered_at: Timestamp,
}

impl RuntimeDescriptor {
    /// 集中校验不变量；失败不得产生部分写入或部分状态迁移。
    pub fn validate(&self) -> DomainResult<()> {
        if self.build.trim().is_empty() || self.build.chars().count() > 128 {
            return Err(DomainError::new(
                ErrorCode::InvalidSpec,
                "运行时构建标识必须为 1 至 128 个字符",
            ));
        }
        if self.build.chars().any(char::is_control) {
            return Err(DomainError::new(
                ErrorCode::InvalidSpec,
                "运行时构建标识不能包含控制字符",
            ));
        }
        validate_relative_install_path(&self.install_rel)
    }

    /// Human-readable identity used by UI and by lock mismatch messages.
    pub fn display_identity(&self) -> String {
        format!("{} {} ({})", self.kind, self.version.0, self.build)
    }
}

/// Pinned runtime, firmware and protocol for one machine. A machine boots only
/// with its lock; the lock is never silently rewritten by registry changes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeLock {
    pub runtime: RuntimeId,
    pub kind: RuntimeKind,
    pub version: RuntimeVersion,
    pub build: String,
    pub api: RuntimeApiVersion,
    pub manifest_sha256: Sha256Hex,
    pub firmware: FirmwareSelection,
    pub firmware_digests: FirmwareDigests,
    pub locked_at: Timestamp,
}

impl RuntimeLock {
    /// Create a lock from a verified descriptor. The verification flag is the
    /// only evidence P04 has; P08 replaces the flag with a full manifest check.
    pub fn pin(
        descriptor: &RuntimeDescriptor,
        firmware: FirmwareSelection,
        digests: FirmwareDigests,
        now: Timestamp,
    ) -> DomainResult<Self> {
        descriptor.validate()?;
        if !descriptor.verified {
            return Err(DomainError::new(
                ErrorCode::RuntimeNotVerified,
                format!(
                    "运行时 {} 尚未通过完整性校验，不能绑定到虚拟机",
                    descriptor.display_identity()
                ),
            )
            .with_hint("先在运行环境设置中完成校验，再创建或切换绑定"));
        }
        firmware.validate()?;
        Ok(Self {
            runtime: descriptor.id,
            kind: descriptor.kind,
            version: descriptor.version.clone(),
            build: descriptor.build.clone(),
            api: descriptor.api.clone(),
            manifest_sha256: descriptor.manifest_sha256.clone(),
            firmware,
            firmware_digests: digests,
            locked_at: now,
        })
    }

    /// Validate the lock after deserialization: build identity and firmware
    /// selection are the parts a hand-edited payload could otherwise corrupt.
    pub fn validate(&self) -> DomainResult<()> {
        if self.build.trim().is_empty() || self.build.chars().count() > 128 {
            return Err(DomainError::new(
                ErrorCode::InvalidSpec,
                "运行时锁缺少有效构建标识",
            ));
        }
        if self.build.chars().any(char::is_control) {
            return Err(DomainError::new(
                ErrorCode::InvalidSpec,
                "运行时锁构建标识不能包含控制字符",
            ));
        }
        self.firmware.validate()
    }

    /// Whether two locks describe the same boot chain. Used to treat a repeated
    /// bind as a no-op instead of a rebind.
    pub fn same_boot_chain(&self, other: &Self) -> bool {
        self.runtime == other.runtime
            && self.manifest_sha256 == other.manifest_sha256
            && self.firmware == other.firmware
            && self.firmware_digests == other.firmware_digests
            && self.api == other.api
    }

    /// 锁冲突与选择列表需要可读的运行时身份。
    pub fn display_identity(&self) -> String {
        format!(
            "{} {} ({}) · API {}",
            self.kind,
            self.version.as_str(),
            self.build,
            self.api.as_str()
        )
    }
}

/// In-memory view of installed runtimes plus the active selection per kind.
/// Persistence stores the rows; this type owns the rules.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeCatalog {
    runtimes: Vec<RuntimeDescriptor>,
    active: BTreeMap<RuntimeKind, RuntimeId>,
}

impl RuntimeCatalog {
    /// Build from stored rows and validate every entry before use. A selected id
    /// that does not exist is a storage corruption, not a fallback to "latest".
    pub fn from_parts(
        runtimes: Vec<RuntimeDescriptor>,
        active: BTreeMap<RuntimeKind, RuntimeId>,
    ) -> DomainResult<Self> {
        let catalog = Self { runtimes, active };
        catalog.validate()?;
        Ok(catalog)
    }

    /// 集中校验不变量；失败不得产生部分写入或部分状态迁移。
    pub fn validate(&self) -> DomainResult<()> {
        for (index, runtime) in self.runtimes.iter().enumerate() {
            runtime.validate()?;
            if self.runtimes[..index]
                .iter()
                .any(|other| other.id == runtime.id)
            {
                return Err(DomainError::new(
                    ErrorCode::RuntimeDuplicate,
                    format!("运行时标识 {} 重复", runtime.id),
                ));
            }
        }
        for (kind, id) in &self.active {
            let found = self.runtimes.iter().find(|runtime| runtime.id == *id);
            match found {
                Some(runtime) if runtime.kind == *kind && runtime.verified => {}
                Some(_) => {
                    return Err(DomainError::new(
                        ErrorCode::RuntimeNotVerified,
                        format!("{kind} 的活跃运行时 {id} 尚未通过校验"),
                    )
                    .with_hint("重新选择已校验的运行时"));
                }
                None => {
                    return Err(DomainError::new(
                        ErrorCode::RuntimeUnknown,
                        format!("{kind} 的活跃运行时 {id} 不存在"),
                    )
                    .with_hint("重新选择已安装且已校验的运行时"));
                }
            }
        }
        Ok(())
    }

    /// 只读运行时列表或端口访问；新增版本走注册方法。
    pub fn runtimes(&self) -> &[RuntimeDescriptor] {
        &self.runtimes
    }

    /// 按标识查询运行时；未知标识返回 None，不猜测最新版本。
    pub fn get(&self, id: RuntimeId) -> Option<&RuntimeDescriptor> {
        self.runtimes.iter().find(|runtime| runtime.id == id)
    }

    /// 列出同类运行时的全部版本，供并存展示。
    pub fn for_kind(&self, kind: RuntimeKind) -> Vec<&RuntimeDescriptor> {
        self.runtimes
            .iter()
            .filter(|runtime| runtime.kind == kind)
            .collect()
    }

    /// 查询某类运行时的活跃版本；未选择时返回 None。
    pub fn active_for(&self, kind: RuntimeKind) -> Option<&RuntimeDescriptor> {
        let id = self.active.get(&kind)?;
        self.get(*id)
    }

    /// 只读活跃选择；它不改变任何机器锁。
    pub fn active_map(&self) -> &BTreeMap<RuntimeKind, RuntimeId> {
        &self.active
    }

    /// Add one version. Existing versions stay installed and keep their ids; a
    /// new build must not replace an old row, or machine locks would dangle.
    pub fn register(&mut self, descriptor: RuntimeDescriptor) -> DomainResult<()> {
        descriptor.validate()?;
        if self.get(descriptor.id).is_some() {
            return Err(DomainError::new(
                ErrorCode::RuntimeDuplicate,
                format!("运行时 {} 已登记", descriptor.id),
            ));
        }
        if let Some(existing) = self.runtimes.iter().find(|runtime| {
            runtime.kind == descriptor.kind
                && runtime.version == descriptor.version
                && runtime.build == descriptor.build
        }) {
            return Err(DomainError::new(
                ErrorCode::RuntimeDuplicate,
                format!(
                    "{} 的 {} ({}) 已安装为 {}",
                    descriptor.kind, descriptor.version.0, descriptor.build, existing.id
                ),
            )
            .with_hint("同一个版本与构建只登记一次；新渠道请使用不同构建标识"));
        }
        self.runtimes.push(descriptor);
        Ok(())
    }

    /// Change which installed version is preferred for *new* machines. This is
    /// intentionally unable to touch any machine's lock.
    pub fn activate(&mut self, kind: RuntimeKind, id: RuntimeId) -> DomainResult<()> {
        let runtime = self.get(id).ok_or_else(|| {
            DomainError::new(
                ErrorCode::RuntimeUnknown,
                format!("{kind} 运行时 {id} 未安装"),
            )
            .with_hint("先导入并校验运行时包")
        })?;
        if runtime.kind != kind {
            return Err(DomainError::new(
                ErrorCode::RuntimeApiMismatch,
                format!(
                    "运行时 {id} 属于 {}，不能作为 {kind} 的活跃版本",
                    runtime.kind
                ),
            ));
        }
        if !runtime.verified {
            return Err(DomainError::new(
                ErrorCode::RuntimeNotVerified,
                format!("运行时 {} 尚未通过校验", runtime.display_identity()),
            ));
        }
        self.active.insert(kind, id);
        Ok(())
    }

    /// Build a lock for a stored runtime. The descriptor must still be present;
    /// removing runtime packages is not an operation P04 supports.
    pub fn lock(
        &self,
        runtime: RuntimeId,
        firmware: FirmwareSelection,
        digests: FirmwareDigests,
        now: Timestamp,
    ) -> DomainResult<RuntimeLock> {
        let descriptor = self.get(runtime).ok_or_else(|| {
            DomainError::new(
                ErrorCode::RuntimeUnknown,
                format!("运行时 {runtime} 不存在"),
            )
            .with_hint("从已安装运行时列表中选择")
        })?;
        RuntimeLock::pin(descriptor, firmware, digests, now)
    }
}

/// Shared token validation for values that flow into lock files.
fn validate_token(label: &str, value: &str, max: usize) -> DomainResult<()> {
    let trimmed = value.trim();
    let valid = value == trimmed
        && !trimmed.is_empty()
        && trimmed.chars().count() <= max
        && trimmed
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._+-".contains(&byte));
    if valid {
        return Ok(());
    }
    Err(DomainError::new(
        ErrorCode::InvalidSpec,
        format!("{label} `{value}` 只能包含字母、数字与 `._+-`，长度 1 至 {max}"),
    ))
}

/// Install paths are relative to `runtimes/`; absolute paths, drive letters,
/// `..` and separators other than `/` are rejected so a stored row cannot point
/// outside the data root.
fn validate_relative_install_path(path: &str) -> DomainResult<()> {
    let invalid = path.is_empty()
        || path.chars().count() > 512
        || path.starts_with('/')
        || path.starts_with('\\')
        || path.contains('\\')
        || path.contains(':')
        || path.chars().any(char::is_control)
        || path
            .split('/')
            .any(|segment| segment.is_empty() || segment == "." || segment == "..");
    if invalid {
        return Err(DomainError::new(
            ErrorCode::InvalidSpec,
            format!("运行时安装路径 `{path}` 必须是 runtimes/ 下的相对路径"),
        )
        .with_hint("使用形如 stambha/preview.3 的相对路径，不含盘符、反斜杠或 .."));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Synthetic digests are obviously test values, not real firmware.
    fn digest(label: &str) -> Sha256Hex {
        let seed = label.bytes().fold(0u8, |acc, byte| acc.wrapping_add(byte));
        Sha256Hex::parse(&format!("{seed:02x}").repeat(32)).unwrap()
    }

    /// 测试用运行时描述，覆盖并存、激活与锁定规则。
    fn descriptor(kind: RuntimeKind, version: &str, build: &str) -> RuntimeDescriptor {
        RuntimeDescriptor {
            id: RuntimeId::new_v4(),
            kind,
            version: RuntimeVersion::parse(version).unwrap(),
            build: build.to_owned(),
            api: RuntimeApiVersion::parse("0.1.0").unwrap(),
            channel: RuntimeChannel::Alpha,
            manifest_sha256: digest(version),
            install_rel: format!("{}/{version}", kind.as_str()),
            verified: true,
            registered_at: Timestamp::from_millis(1),
        }
    }

    /// Two versions of one kind coexist and activating the newer one leaves the
    /// older descriptor available for existing machines.
    #[test]
    fn versions_coexist_and_activation_is_additive() {
        let mut catalog = RuntimeCatalog::default();
        let older = descriptor(RuntimeKind::Stambha, "preview.3", "c3f40085");
        let newer = descriptor(RuntimeKind::Stambha, "preview.4", "aaaa1111");
        catalog.register(older.clone()).unwrap();
        catalog.register(newer.clone()).unwrap();
        catalog.activate(RuntimeKind::Stambha, newer.id).unwrap();
        assert_eq!(catalog.for_kind(RuntimeKind::Stambha).len(), 2);
        assert_eq!(
            catalog.active_for(RuntimeKind::Stambha).unwrap().id,
            newer.id
        );
        assert!(catalog.get(older.id).is_some());
    }

    /// Same version+build under a new id is a duplicate; otherwise machine locks
    /// would have two indistinct targets.
    #[test]
    fn duplicate_kind_version_build_is_rejected() {
        let mut catalog = RuntimeCatalog::default();
        catalog
            .register(descriptor(RuntimeKind::Qemu, "11.1.90", "build-1"))
            .unwrap();
        let duplicate = descriptor(RuntimeKind::Qemu, "11.1.90", "build-1");
        assert_eq!(
            catalog.register(duplicate).unwrap_err().code(),
            ErrorCode::RuntimeDuplicate
        );
    }

    /// Unverified packages cannot be activated or locked.
    #[test]
    fn unverified_runtime_cannot_be_locked() {
        let mut catalog = RuntimeCatalog::default();
        let mut runtime = descriptor(RuntimeKind::Stambha, "preview.3", "c3f40085");
        runtime.verified = false;
        catalog.register(runtime.clone()).unwrap();
        assert_eq!(
            catalog
                .activate(RuntimeKind::Stambha, runtime.id)
                .unwrap_err()
                .code(),
            ErrorCode::RuntimeNotVerified
        );
        let error = catalog
            .lock(
                runtime.id,
                FirmwareSelection::RuntimeDefault,
                FirmwareDigests {
                    edk2_code: digest("edk2"),
                    edk2_vars: None,
                    boot_efi: None,
                },
                Timestamp::from_millis(2),
            )
            .unwrap_err();
        assert_eq!(error.code(), ErrorCode::RuntimeNotVerified);
    }

    /// The installed path is untrusted input from a manifest; all escape forms
    /// must fail before anything is written under it.
    #[test]
    fn install_paths_cannot_escape_the_runtime_root() {
        for path in [
            "../stambha",
            "a/../b",
            "/abs",
            "C:/abs",
            "a\\b",
            "a//b",
            "",
            "a/./b",
        ] {
            assert!(
                validate_relative_install_path(path).is_err(),
                "{path} unexpectedly accepted"
            );
        }
        assert!(validate_relative_install_path("stambha/preview.3").is_ok());
    }

    /// A user-supplied EFI must carry both a hash and a source label; the lock
    /// is what makes that choice durable.
    #[test]
    fn user_firmware_requires_hash_and_source() {
        assert!(FirmwareSelection::user_override(digest("efi"), "  ").is_err());
        let selection =
            FirmwareSelection::user_override(digest("efi"), "stambha-amd-wire3.efi").unwrap();
        assert!(selection.validate().is_ok());
    }

    /// Re-locking the same boot chain is a no-op, while a different manifest or
    /// firmware is a different chain.
    #[test]
    fn lock_identity_includes_runtime_manifest_and_firmware() {
        let mut catalog = RuntimeCatalog::default();
        let runtime = descriptor(RuntimeKind::Stambha, "preview.3", "c3f40085");
        catalog.register(runtime.clone()).unwrap();
        let digests = FirmwareDigests {
            edk2_code: digest("edk2"),
            edk2_vars: None,
            boot_efi: None,
        };
        let lock = catalog
            .lock(
                runtime.id,
                FirmwareSelection::RuntimeDefault,
                digests.clone(),
                Timestamp::from_millis(5),
            )
            .unwrap();
        let same = catalog
            .lock(
                runtime.id,
                FirmwareSelection::RuntimeDefault,
                digests,
                Timestamp::from_millis(6),
            )
            .unwrap();
        assert!(lock.same_boot_chain(&same));

        let other_firmware = catalog
            .lock(
                runtime.id,
                FirmwareSelection::user_override(digest("amd-wire3"), "wire3.efi").unwrap(),
                FirmwareDigests {
                    edk2_code: digest("edk2"),
                    edk2_vars: None,
                    boot_efi: None,
                },
                Timestamp::from_millis(7),
            )
            .unwrap();
        assert!(!lock.same_boot_chain(&other_firmware));
    }

    /// Active selection must reference an installed, verified runtime of the
    /// same kind; a dangling id is corruption, not an invitation to pick latest.
    #[test]
    fn active_selection_must_resolve() {
        let mut active = BTreeMap::new();
        active.insert(RuntimeKind::Qemu, RuntimeId::new_v4());
        let error = RuntimeCatalog::from_parts(Vec::new(), active).unwrap_err();
        assert_eq!(error.code(), ErrorCode::RuntimeUnknown);
    }

    /// An unverified runtime cannot remain the persisted active choice; the
    /// selection must not outlive the verification that allowed it.
    #[test]
    fn active_selection_must_be_verified() {
        let mut runtime = descriptor(RuntimeKind::Qemu, "11.1.90", "build-1");
        runtime.verified = false;
        let mut active = BTreeMap::new();
        active.insert(RuntimeKind::Qemu, runtime.id);
        let error = RuntimeCatalog::from_parts(vec![runtime], active).unwrap_err();
        assert_eq!(error.code(), ErrorCode::RuntimeNotVerified);
    }

    /// Version, API and digest newtypes must validate on deserialization; a
    /// stored value is untrusted input, not a value that already passed parse.
    #[test]
    fn stored_newtypes_reject_malformed_values() {
        assert!(serde_json::from_str::<RuntimeVersion>("\"bad version\"").is_err());
        assert!(serde_json::from_str::<RuntimeVersion>("\" preview.3 \"").is_err());
        assert!(serde_json::from_str::<RuntimeApiVersion>("\"beta\"").is_err());
        assert!(serde_json::from_str::<Sha256Hex>("\"abc\"").is_err());
        let raw = format!("\"{}\"", "AB".repeat(32));
        let digest: Sha256Hex = serde_json::from_str(&raw).unwrap();
        assert_eq!(digest.as_str(), "ab".repeat(32));
    }
}
