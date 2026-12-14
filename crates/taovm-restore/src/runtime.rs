// @author kongweiguang
//!
//! preview.3 运行时包身份与完整性。
//!
//! 这里只读 `manifest.json` 与文件哈希，绝不执行 `stela-dev.exe` 或 QEMU。运行时由
//! 用户自备，TaoVM 不分发；P09 把 kind/API/manifest 哈希/固件/工具哈希写入
//! `recovery/restore-lock.json`（P08 兼容锁），而不是 P04 的 `runtime.lock` 投影。

use crate::error::{Error, ErrorCode, Result};
use crate::fsx::{
    FileDigest, ensure_existing_dir, ensure_regular_file, is_within, read_json, safe_relative_path,
    sha256_eq, sha256_file, sha256_file_with_cancel, validate_sha256_hex,
};
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

/// preview.3 的运行时 kind。
pub const STAMBHA_KIND: &str = "stambha-hosted";
/// preview.3 声明的运行时 API。
pub const STAMBHA_API: &str = "0.1.0";
/// preview.3 的 IPSW 回执只接受这个 macOS build。
pub const PREVIEW3_BUILD: &str = "26B131";
/// 清单文件名。
pub const RUNTIME_MANIFEST_FILE: &str = "manifest.json";
/// 介质制作工具，实际调用入口。
pub const STELA_DEV: &str = "bin/stela-dev.exe";
/// 生成 QEMU 启动计划的引擎。
pub const STAMBHA_ENGINE: &str = "bin/stambha-engine.exe";
/// 恢复/首次启动实际使用的 QEMU。
pub const QEMU_SYSTEM: &str = "qemu/bin/qemu-system-x86_64.exe";
/// 磁盘格式检查工具，P08 启动前使用。
pub const QEMU_IMG: &str = "qemu/bin/qemu-img.exe";
/// Stela 启动固件。
pub const FIRMWARE_EFI: &str = "firmware/stambha.efi";
/// EDK2 code。
pub const FIRMWARE_CODE: &str = "firmware/edk2-code.fd";
/// EDK2 vars。
pub const FIRMWARE_VARS: &str = "firmware/edk2-vars.fd";

/// 默认必须校验的七个文件。它们覆盖介质制作、启动计划、QEMU、固件和磁盘检查；
/// 全量 941 项校验是可选的，避免每次 UI 预检都扫描整个包。
pub const DEFAULT_CRITICAL_FILES: [&str; 7] = [
    STELA_DEV,
    STAMBHA_ENGINE,
    QEMU_SYSTEM,
    QEMU_IMG,
    FIRMWARE_EFI,
    FIRMWARE_CODE,
    FIRMWARE_VARS,
];

/// preview.3 清单的最小结构。未知字段忽略，避免上游追加字段导致无法读取。
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct RuntimeManifest {
    pub schema_version: u32,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub runtime_api: Option<String>,
    #[serde(default)]
    pub commit: String,
    #[serde(default)]
    pub full_commit: Option<String>,
    #[serde(default)]
    pub qemu_version: Option<String>,
    #[serde(default)]
    pub channel: Option<String>,
    #[serde(default)]
    pub origin: Option<String>,
    #[serde(default)]
    pub publisher: Option<String>,
    #[serde(default)]
    pub upstream_repo: Option<String>,
    #[serde(default)]
    pub capabilities: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_opt_u64")]
    pub file_count: Option<u64>,
    #[serde(default, deserialize_with = "deserialize_opt_u64")]
    pub raw_bytes: Option<u64>,
    /// 哈希键使用 `/` 分隔的相对路径，值为 64 位十六进制。
    #[serde(default)]
    pub sha256: BTreeMap<String, String>,
    #[serde(default)]
    pub components: Vec<RuntimeComponent>,
}

/// 清单中的组件来源，仅用于证据展示与许可追溯，不参与启动决策。
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct RuntimeComponent {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub repo: Option<String>,
    #[serde(default)]
    pub commit: Option<String>,
    #[serde(default)]
    pub base_commit: Option<String>,
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    pub note: Option<String>,
}

/// 单个文件的身份。相对路径使用清单中的 `/` 形式，避免平台差异。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileIdentity {
    pub relative: String,
    pub bytes: u64,
    pub sha256: String,
}

/// 运行时预检策略。默认值即 preview.3；测试与未来版本可替换，但必须显式。
#[derive(Debug, Clone)]
pub struct RuntimePolicy {
    pub expected_kind: String,
    pub expected_api: String,
    pub required_capabilities: Vec<String>,
    pub critical_files: Vec<String>,
    pub verify_all_files: bool,
    /// 外部取消位。设置后，关键文件逐个校验的循环会尽快返回 `cancelled`，
    /// 而不是等整个 200 MB 包读完。库不拥有运行时，因此不注册信号，只观察该位。
    pub cancel: Option<Arc<AtomicBool>>,
}

impl Default for RuntimePolicy {
    /// 默认策略只验证 preview.3 的七个关键文件，全量校验由调用方显式开启。
    fn default() -> Self {
        Self {
            expected_kind: STAMBHA_KIND.to_string(),
            expected_api: STAMBHA_API.to_string(),
            required_capabilities: vec![
                "stambha.uefi".to_string(),
                "stambha.qemu.boot-plan".to_string(),
                "stambha.hosted-install".to_string(),
            ],
            critical_files: DEFAULT_CRITICAL_FILES
                .iter()
                .map(|value| (*value).to_string())
                .collect(),
            verify_all_files: false,
            cancel: None,
        }
    }
}

impl RuntimePolicy {
    /// 绑定外部取消位；只读预检共用同一位，不自行创建线程或定时器。
    pub fn with_cancel(mut self, flag: Arc<AtomicBool>) -> Self {
        self.cancel = Some(flag);
        self
    }

    /// 是否已请求取消；供文件哈希的块边界检查复用同一只读标志。
    fn is_cancelled(&self) -> bool {
        self.cancel
            .as_ref()
            .is_some_and(|flag| flag.load(Ordering::Relaxed))
    }

    /// 在每个文件读取前检查一次；取消是用户决定，不伪装成校验失败。
    fn check_cancel(&self) -> Result<()> {
        if self.is_cancelled() {
            return Err(Error::new(
                ErrorCode::Cancelled,
                "restore preflight cancelled before the runtime check completed",
            )
            .with_remediation("retry when ready; no files were changed"));
        }
        Ok(())
    }
}

/// 运行时探测结果。`identity` 可直接写入 runtime.lock；`notes` 记录非阻断差异。
#[derive(Debug, Clone)]
pub struct RuntimeProbe {
    pub dir: PathBuf,
    pub manifest: RuntimeManifest,
    pub manifest_sha256: String,
    pub identity: RuntimeIdentity,
    pub notes: Vec<String>,
}

/// 绑定到一台机器的运行时身份；由 P09 `restore-lock.json` 投影使用。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RuntimeIdentity {
    pub kind: String,
    pub commit: String,
    pub full_commit: Option<String>,
    pub api: String,
    pub manifest_sha256: String,
    pub qemu_version: Option<String>,
    pub channel: Option<String>,
    pub origin: Option<String>,
    pub publisher: Option<String>,
    pub capabilities: Vec<String>,
    pub files: BTreeMap<String, FileIdentity>,
    pub full_manifest_verified: bool,
    pub manifest_file_count: Option<u64>,
    pub manifest_hash_count: usize,
}

impl RuntimeIdentity {
    /// 按清单相对路径取文件身份；调用方用于固件、工具和 boot EFI 的逐一展示。
    pub fn file(&self, relative: &str) -> Option<&FileIdentity> {
        self.files.get(relative)
    }

    /// 返回固件三件套，缺任何一项都说明 manifest 校验没有正确完成。
    pub fn firmware(&self) -> Option<(&FileIdentity, &FileIdentity, &FileIdentity)> {
        Some((
            self.file(FIRMWARE_EFI)?,
            self.file(FIRMWARE_CODE)?,
            self.file(FIRMWARE_VARS)?,
        ))
    }
}

/// 读取并校验运行时目录。先做清单/兼容性，再做关键文件哈希，最后按需全量复核。
pub fn load_and_verify(dir: &Path, policy: &RuntimePolicy) -> Result<RuntimeProbe> {
    ensure_existing_dir(dir, "runtime directory")?;
    policy.check_cancel()?;
    let manifest_path = dir.join(RUNTIME_MANIFEST_FILE);
    let bytes = ensure_regular_file(&manifest_path, "runtime manifest")?;
    if bytes == 0 {
        return Err(Error::new(
            ErrorCode::RuntimeManifestMissing,
            format!("runtime manifest is empty: {}", manifest_path.display()),
        ));
    }
    // 清单本身只有 ~116 KiB；上限防止被替换成超大文件拖垮预检。
    let manifest: RuntimeManifest = read_json(&manifest_path, 32 * 1024 * 1024)?;
    policy.check_cancel()?;
    let manifest_digest = sha256_file_with_cancel(&manifest_path, None, || policy.is_cancelled())?;
    validate_manifest(&manifest, policy, &manifest_path)?;
    if manifest.sha256.is_empty() {
        return Err(Error::new(
            ErrorCode::RuntimeManifestInvalid,
            "runtime manifest has no sha256 entries",
        ));
    }

    let mut files = BTreeMap::new();
    policy.check_cancel()?;
    for relative in &policy.critical_files {
        policy.check_cancel()?;
        let identity = verify_one(
            dir,
            &manifest,
            relative,
            "critical runtime file",
            Some(policy),
        )?;
        files.insert(relative.clone(), identity);
    }

    let mut notes = Vec::new();
    if let Some(count) = manifest.file_count
        && count != manifest.sha256.len() as u64
    {
        notes.push(format!(
            "manifest file_count={count} but sha256 entries={}; unhashed files are typically the manifest itself; critical hashes are still verified",
            manifest.sha256.len()
        ));
    }

    let full_manifest_verified = if policy.verify_all_files {
        policy.check_cancel()?;
        verify_all_inner(dir, &manifest, Some(policy))?;
        true
    } else {
        false
    };

    let identity = RuntimeIdentity {
        kind: manifest.kind.clone().unwrap_or_default(),
        commit: manifest.commit.clone(),
        full_commit: manifest.full_commit.clone(),
        api: manifest.runtime_api.clone().unwrap_or_default(),
        manifest_sha256: manifest_digest.sha256.clone(),
        qemu_version: manifest.qemu_version.clone(),
        channel: manifest.channel.clone(),
        origin: manifest.origin.clone(),
        publisher: manifest.publisher.clone(),
        capabilities: manifest.capabilities.clone(),
        files,
        full_manifest_verified,
        manifest_file_count: manifest.file_count,
        manifest_hash_count: manifest.sha256.len(),
    };
    Ok(RuntimeProbe {
        dir: dir.to_path_buf(),
        manifest,
        manifest_sha256: manifest_digest.sha256,
        identity,
        notes,
    })
}

/// 校验 kind、API、能力与 schema；这些不匹配时启动计划没有意义，必须阻断。
fn validate_manifest(
    manifest: &RuntimeManifest,
    policy: &RuntimePolicy,
    manifest_path: &Path,
) -> Result<()> {
    if manifest.schema_version < 2 {
        return Err(Error::new(
            ErrorCode::RuntimeManifestInvalid,
            format!(
                "{}: schema_version {} is older than the required 2",
                manifest_path.display(),
                manifest.schema_version
            ),
        ));
    }
    let kind = manifest.kind.as_deref().unwrap_or_default();
    if kind != policy.expected_kind {
        return Err(Error::new(
            ErrorCode::RuntimeKindMismatch,
            format!(
                "runtime kind {kind:?} does not match required {:?}",
                policy.expected_kind
            ),
        )
        .with_remediation("import a stambha-hosted runtime; do not substitute another kind"));
    }
    let api = manifest.runtime_api.as_deref().unwrap_or_default();
    if api != policy.expected_api {
        return Err(Error::new(
            ErrorCode::RuntimeApiMismatch,
            format!(
                "runtime API {api:?} does not match required {:?}",
                policy.expected_api
            ),
        )
        .with_remediation("use a runtime whose manifest declares the P08/P09 API version"));
    }
    for capability in &policy.required_capabilities {
        if !manifest.capabilities.iter().any(|item| item == capability) {
            return Err(Error::new(
                ErrorCode::RuntimeCapabilityMissing,
                format!("runtime is missing required capability {capability:?}"),
            )
            .with_remediation(
                "import a runtime package that declares stambha.hosted-install and boot-plan",
            ));
        }
    }
    Ok(())
}

/// 校验并读取一个清单条目。路径必须先通过词法安全，再确认不逃逸运行时根。
fn verify_one(
    root: &Path,
    manifest: &RuntimeManifest,
    relative: &str,
    context: &str,
    policy: Option<&RuntimePolicy>,
) -> Result<FileIdentity> {
    if let Some(policy) = policy {
        policy.check_cancel()?;
    }
    let safe = safe_relative_path(relative, context)?;
    let path = root.join(&safe);
    if !is_within(root, &path) {
        return Err(Error::new(
            ErrorCode::PathEscape,
            format!("{context}: {relative} escapes runtime directory"),
        ));
    }
    let expected = manifest.sha256.get(relative).ok_or_else(|| {
        Error::new(
            ErrorCode::RuntimeManifestMismatch,
            format!("{context}: manifest has no sha256 for {relative}"),
        )
    })?;
    validate_sha256_hex(expected, context)?;
    let bytes = ensure_regular_file(&path, context)?;
    if bytes == 0 {
        return Err(Error::new(
            ErrorCode::RuntimeFileMissing,
            format!("{context}: {relative} is empty"),
        ));
    }
    if let Some(policy) = policy {
        policy.check_cancel()?;
    }
    let digest: FileDigest = match policy {
        Some(policy) => sha256_file_with_cancel(&path, None, || policy.is_cancelled())?,
        None => sha256_file(&path, None)?,
    };
    if !sha256_eq(&digest.sha256, expected) {
        return Err(Error::new(
            ErrorCode::RuntimeHashMismatch,
            format!(
                "{context}: {relative} sha256 {} does not match manifest {}",
                digest.sha256, expected
            ),
        )
        .with_remediation(
            "re-import or repair the user-supplied runtime; never rewrite the manifest to match",
        ));
    }
    Ok(FileIdentity {
        relative: relative.to_string(),
        bytes: digest.bytes,
        sha256: digest.sha256,
    })
}

/// 全量复核 941 项清单哈希；任何缺失或不一致都阻断，用于导入/升级后的强校验。
pub fn verify_all(root: &Path, manifest: &RuntimeManifest) -> Result<()> {
    verify_all_inner(root, manifest, None)
}

/// 带可选取消策略的全量清单核验。
///
/// 取消在每个文件前与大文件的每个 1 MiB 块边界检查，并原样返回 `Cancelled`；
/// 不能把用户取消收集成“摘要不一致”或等整份运行时读完才生效。
fn verify_all_inner(
    root: &Path,
    manifest: &RuntimeManifest,
    policy: Option<&RuntimePolicy>,
) -> Result<()> {
    let mut mismatches = Vec::new();
    for relative in manifest.sha256.keys() {
        if let Some(policy) = policy {
            policy.check_cancel()?;
        }
        match verify_one(root, manifest, relative, "runtime manifest entry", policy) {
            Ok(_) => {}
            Err(error) if error.code() == ErrorCode::Cancelled => return Err(error),
            Err(error) => {
                mismatches.push(format!("{relative}: {}", error.diagnostic.message));
                if mismatches.len() >= 10 {
                    break;
                }
            }
        }
    }
    if mismatches.is_empty() {
        Ok(())
    } else {
        Err(Error::new(
            ErrorCode::RuntimeManifestMismatch,
            format!(
                "runtime manifest verification failed for {} entr{} (first {}): {}",
                manifest.sha256.len(),
                if manifest.sha256.len() == 1 {
                    "y"
                } else {
                    "ies"
                },
                mismatches.len(),
                mismatches.join("; ")
            ),
        )
        .with_remediation(
            "re-import the runtime package from its original archive; do not patch files",
        ))
    }
}

/// 兼容旧打包脚本把整数写成 JSON 浮点；只接受无小数、非负且在 u64 范围内的值。
fn deserialize_opt_u64<'de, D>(deserializer: D) -> std::result::Result<Option<u64>, D::Error>
where
    D: Deserializer<'de>,
{
    let value = Option::<serde_json::Value>::deserialize(deserializer)?;
    match value {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::Number(number)) => {
            if let Some(value) = number.as_u64() {
                return Ok(Some(value));
            }
            if let Some(value) = number.as_f64()
                && value.is_finite()
                && value >= 0.0
                && value.fract() == 0.0
                && value <= u64::MAX as f64
            {
                return Ok(Some(value as u64));
            }
            Err(serde::de::Error::custom("expected a non-negative integer"))
        }
        Some(_) => Err(serde::de::Error::custom("expected a number")),
    }
}
