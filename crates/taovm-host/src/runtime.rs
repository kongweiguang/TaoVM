// @author kongweiguang

//! 运行时目录只读核验。
//!
//! 依据 P02 技术验证清单 §2/§5：运行时清单 `manifest.json` 的 `sha256` 表
//! （schema 2；兼容旧的 `files` 表）是文件完整性的唯一依据。这里只读取清单和
//! 清单列出的文件，不扫描目录、不执行引擎、不写运行时目录。
//!
//! 安全约束：
//! - 清单条目必须是相对路径，拒绝 `..`、盘符、UNC 和根路径；
//! - 对已存在文件再做 canonicalize 包含性检查，防止通过符号链接逃出运行时目录；
//! - 清单大小、条目数和问题明细都有上限；
//! - 缺失文件、读取失败、超时和路径逃逸分开记录，避免把“没测到”说成“坏了”。

use crate::CancelToken;
use crate::error::ProbeError;
use crate::hash::{HashError, hash_bytes, hash_file};
use crate::{
    HashMismatch, IntegrityReport, ProbeState, RuntimeKeyFile, RuntimeMetadata, RuntimeReport,
};
use serde::Deserialize;
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::time::Instant;

/// 清单不允许超过 16 MiB。当前 Stambha 清单约 116 KiB，上限只防异常输入。
const MANIFEST_LIMIT: u64 = 16 * 1024 * 1024;

/// 每个问题列表最多保留 20 条，避免报告被异常清单撑大。
const DETAIL_CAP: usize = 20;

/// 本路径依赖的关键文件。清单缺失或哈希不符时运行时不满足 Stambha 启动前提。
const KEY_ROLES: &[(&str, &str)] = &[
    ("engine", "bin/stambha-engine.exe"),
    ("qemu", "qemu/bin/qemu-system-x86_64.exe"),
    ("stambha_efi", "firmware/stambha.efi"),
    ("edk2_code", "firmware/edk2-code.fd"),
    ("edk2_vars", "firmware/edk2-vars.fd"),
];

/// 只读取需要的清单字段。未知字段忽略，兼容后续 schema 增量。
#[derive(Debug, Default, Deserialize)]
struct RawManifest {
    #[serde(default)]
    schema_version: u32,
    #[serde(default)]
    name: String,
    #[serde(default)]
    platform: String,
    #[serde(default)]
    kind: String,
    #[serde(default)]
    runtime_api: String,
    #[serde(default)]
    commit: String,
    #[serde(default)]
    full_commit: Option<String>,
    #[serde(default)]
    qemu_version: Option<String>,
    #[serde(default)]
    channel: Option<String>,
    #[serde(default)]
    license: Option<String>,
    #[serde(default)]
    capabilities: Vec<String>,
    #[serde(default)]
    file_count: Option<u64>,
    #[serde(default)]
    raw_bytes: Option<u64>,
    /// schema 2 的 `sha256` 表；也可能是清单自哈希字符串，因此用 Value。
    #[serde(default)]
    sha256: Option<Value>,
    /// 早期/其他清单使用 `files` 表；保留兼容。
    #[serde(default)]
    files: Option<Value>,
}

/// 完整性校验的中间结果，保留实际哈希供关键文件报告复用。
struct VerifyOutcome {
    report: IntegrityReport,
    actuals: BTreeMap<String, (u64, String)>,
    timed_out: bool,
}

/// 核验一个显式运行时目录。
pub(crate) fn inspect_runtime(
    dir: &Path,
    deadline: Instant,
    cancel: &CancelToken,
) -> Result<RuntimeReport, ProbeError> {
    if cancel.is_cancelled() {
        return Err(ProbeError::Cancelled);
    }

    let requested_name = display_name(dir);
    let metadata = match fs::metadata(dir) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(early(
                requested_name,
                ProbeState::Unavailable,
                "运行时目录不存在",
            ));
        }
        Err(error) => {
            return Ok(early(
                requested_name,
                ProbeState::Unknown,
                format!("无法访问运行时目录: {error}"),
            ));
        }
    };
    if !metadata.is_dir() {
        return Ok(early(
            requested_name,
            ProbeState::Unavailable,
            "运行时路径不是目录",
        ));
    }

    let manifest_path = dir.join("manifest.json");
    let manifest_meta = match fs::metadata(&manifest_path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(early(
                requested_name,
                ProbeState::Unavailable,
                "运行时目录缺少 manifest.json",
            ));
        }
        Err(error) => {
            return Ok(early(
                requested_name,
                ProbeState::Unknown,
                format!("无法读取 manifest.json 元数据: {error}"),
            ));
        }
    };
    if manifest_meta.len() > MANIFEST_LIMIT {
        return Ok(early(
            requested_name,
            ProbeState::Unavailable,
            format!(
                "manifest.json 超过 {} MiB 上限，拒绝解析",
                MANIFEST_LIMIT / 1024 / 1024
            ),
        ));
    }

    let bytes = match fs::read(&manifest_path) {
        Ok(bytes) => bytes,
        Err(error) => {
            return Ok(early(
                requested_name,
                ProbeState::Unknown,
                format!("无法读取 manifest.json: {error}"),
            ));
        }
    };
    let manifest_sha256 = hash_bytes(&bytes);
    let text = match std::str::from_utf8(&bytes) {
        Ok(text) => text.strip_prefix('\u{feff}').unwrap_or(text),
        Err(error) => {
            return Ok(early_with_hash(
                requested_name,
                ProbeState::Unavailable,
                format!("manifest.json 不是 UTF-8: {error}"),
                manifest_sha256,
            ));
        }
    };
    let raw: RawManifest = match serde_json::from_str(text) {
        Ok(raw) => raw,
        Err(error) => {
            return Ok(early_with_hash(
                requested_name,
                ProbeState::Unavailable,
                format!("manifest.json 无法解析: {error}"),
                manifest_sha256,
            ));
        }
    };

    let hashes = match hash_table(&raw) {
        Ok(hashes) => hashes,
        Err(reason) => {
            return Ok(RuntimeReport {
                requested_name,
                state: ProbeState::Unavailable,
                reason: Some(reason),
                manifest_sha256: Some(manifest_sha256),
                metadata: Some(metadata_of(&raw, 0, bytes.len() as u64)),
                integrity: None,
                key_files: Vec::new(),
            });
        }
    };

    let verify = verify_files(dir, &hashes, deadline, cancel)?;
    let key_files = build_key_files(&hashes, &verify.actuals);
    let manifest_fields_ok = raw.schema_version > 0
        && !raw.kind.trim().is_empty()
        && !raw.runtime_api.trim().is_empty()
        && !raw.commit.trim().is_empty();

    let (state, reason) = if verify.timed_out {
        (
            ProbeState::Unknown,
            Some("运行时完整性校验超时；已校验的文件结果保留，未覆盖的文件不能判定".to_owned()),
        )
    } else if !manifest_fields_ok {
        (
            ProbeState::Unavailable,
            Some("清单缺少 schema_version/kind/runtime_api/commit 中的必需字段".to_owned()),
        )
    } else if !verify.report.complete {
        (
            ProbeState::Unavailable,
            Some(integrity_reason(&verify.report)),
        )
    } else {
        let missing_roles: Vec<&str> = key_files
            .iter()
            .filter(|file| file.hash_matches != Some(true))
            .map(|file| file.role.as_str())
            .collect();
        if missing_roles.is_empty() {
            (ProbeState::Available, None)
        } else {
            (
                ProbeState::Unavailable,
                Some(format!(
                    "关键文件缺失或哈希不一致: {}",
                    missing_roles.join(", ")
                )),
            )
        }
    };

    Ok(RuntimeReport {
        requested_name,
        state,
        reason,
        manifest_sha256: Some(manifest_sha256),
        metadata: Some(metadata_of(&raw, hashes.len() as u64, bytes.len() as u64)),
        integrity: Some(verify.report),
        key_files,
    })
}

/// 从清单的 `sha256` 表（优先）或 `files` 表提取路径到期望哈希的映射。
///
/// `sha256` 在 schema 2 中是对象，但也见过把清单自哈希写成字符串的变体；
/// 因此只在它是非空对象时采用，否则退回 `files`。
fn hash_table(manifest: &RawManifest) -> Result<BTreeMap<String, String>, String> {
    for candidate in [manifest.sha256.as_ref(), manifest.files.as_ref()]
        .into_iter()
        .flatten()
    {
        let Some(object) = candidate.as_object() else {
            continue;
        };
        if object.is_empty() {
            continue;
        }
        let mut hashes = BTreeMap::new();
        for (path, value) in object {
            let Some(hash) = value.as_str() else {
                return Err(format!("清单哈希条目 {path} 不是字符串"));
            };
            hashes.insert(path.clone(), hash.to_owned());
        }
        return Ok(hashes);
    }
    Err("清单缺少非空的 sha256/files 哈希表".to_owned())
}

/// 校验清单列出的每个文件。取消会终止整个探测，超时只把完整性标为未知。
fn verify_files(
    dir: &Path,
    hashes: &BTreeMap<String, String>,
    deadline: Instant,
    cancel: &CancelToken,
) -> Result<VerifyOutcome, ProbeError> {
    let canonical_root = fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    let mut report = IntegrityReport {
        checked: 0,
        verified_bytes: 0,
        missing: Vec::new(),
        mismatched: Vec::new(),
        unreadable: Vec::new(),
        rejected_paths: Vec::new(),
        truncated: false,
        complete: false,
    };
    let mut actuals = BTreeMap::new();
    let mut timed_out = false;

    for (entry, expected) in hashes {
        if cancel.is_cancelled() {
            return Err(ProbeError::Cancelled);
        }
        if Instant::now() >= deadline {
            timed_out = true;
            break;
        }

        let relative = match safe_relative_path(entry) {
            Ok(path) => path,
            Err(reason) => {
                push_capped(
                    &mut report.rejected_paths,
                    format!("{entry}: {reason}"),
                    &mut report.truncated,
                );
                continue;
            }
        };
        let full = dir.join(&relative);
        let file_meta = match fs::metadata(&full) {
            Ok(file_meta) => file_meta,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                push_capped(&mut report.missing, entry.clone(), &mut report.truncated);
                continue;
            }
            Err(error) => {
                push_capped(
                    &mut report.unreadable,
                    format!("{entry}: {error}"),
                    &mut report.truncated,
                );
                continue;
            }
        };
        if !file_meta.is_file() {
            push_capped(
                &mut report.unreadable,
                format!("{entry}: 不是普通文件"),
                &mut report.truncated,
            );
            continue;
        }
        let canonical_file = match fs::canonicalize(&full) {
            Ok(path) => path,
            Err(error) => {
                push_capped(
                    &mut report.unreadable,
                    format!("{entry}: 无法解析真实路径: {error}"),
                    &mut report.truncated,
                );
                continue;
            }
        };
        if !is_within(&canonical_root, &canonical_file) {
            push_capped(
                &mut report.rejected_paths,
                format!("{entry}: 解析后不在运行时目录内"),
                &mut report.truncated,
            );
            continue;
        }

        match hash_file(&full, cancel, deadline) {
            Ok(digest) => {
                report.checked = report.checked.saturating_add(1);
                report.verified_bytes = report.verified_bytes.saturating_add(digest.size_bytes);
                let expected_lower = expected.trim().to_ascii_lowercase();
                if digest.sha256 != expected_lower {
                    push_capped(
                        &mut report.mismatched,
                        HashMismatch {
                            path: entry.clone(),
                            expected: expected.clone(),
                            actual: digest.sha256.clone(),
                        },
                        &mut report.truncated,
                    );
                }
                actuals.insert(entry.clone(), (digest.size_bytes, digest.sha256));
            }
            Err(HashError::Cancelled) => return Err(ProbeError::Cancelled),
            Err(HashError::TimedOut) => {
                timed_out = true;
                break;
            }
            Err(HashError::Io(error)) => {
                push_capped(
                    &mut report.unreadable,
                    format!("{entry}: {error}"),
                    &mut report.truncated,
                );
            }
        }
    }

    report.complete = !timed_out
        && report.missing.is_empty()
        && report.mismatched.is_empty()
        && report.unreadable.is_empty()
        && report.rejected_paths.is_empty();

    Ok(VerifyOutcome {
        report,
        actuals,
        timed_out,
    })
}

/// 生成关键文件报告。缺失条目也保留，让 UI 能指出具体缺了哪一项。
fn build_key_files(
    hashes: &BTreeMap<String, String>,
    actuals: &BTreeMap<String, (u64, String)>,
) -> Vec<RuntimeKeyFile> {
    KEY_ROLES
        .iter()
        .map(|(role, path)| {
            let expected = hashes.get(*path).cloned();
            let actual = actuals.get(*path);
            let actual_sha256 = actual.map(|(_, hash)| hash.clone());
            let hash_matches = match (&expected, &actual_sha256) {
                (Some(expected), Some(actual)) => Some(expected.eq_ignore_ascii_case(actual)),
                (None, Some(_)) => Some(false),
                _ => None,
            };
            RuntimeKeyFile {
                role: (*role).to_owned(),
                path: (*path).to_owned(),
                declared: expected.is_some(),
                expected_sha256: expected,
                actual_sha256,
                size_bytes: actual.map(|(size, _)| *size),
                hash_matches,
            }
        })
        .collect()
}

/// 汇总完整性原因，保留数量和首个问题，便于用户先处理最明显的损坏。
fn integrity_reason(report: &IntegrityReport) -> String {
    let mut parts = Vec::new();
    if !report.missing.is_empty() {
        parts.push(format!("缺失 {} 个", report.missing.len()));
    }
    if !report.mismatched.is_empty() {
        parts.push(format!("哈希不符 {} 个", report.mismatched.len()));
    }
    if !report.unreadable.is_empty() {
        parts.push(format!("不可读 {} 个", report.unreadable.len()));
    }
    if !report.rejected_paths.is_empty() {
        parts.push(format!("路径被拒绝 {} 个", report.rejected_paths.len()));
    }
    if parts.is_empty() {
        "完整性校验未通过".to_owned()
    } else {
        format!("完整性校验未通过: {}", parts.join("，"))
    }
}

/// 构造清单元数据；字段缺失保持空值/None，不用零值冒充。
fn metadata_of(
    raw: &RawManifest,
    listed_file_count: u64,
    manifest_size_bytes: u64,
) -> RuntimeMetadata {
    RuntimeMetadata {
        schema_version: raw.schema_version,
        name: raw.name.clone(),
        kind: raw.kind.clone(),
        runtime_api: raw.runtime_api.clone(),
        commit: raw.commit.clone(),
        full_commit: raw.full_commit.clone(),
        platform: raw.platform.clone(),
        qemu_version: raw.qemu_version.clone(),
        channel: raw.channel.clone(),
        license: raw.license.clone(),
        capabilities: raw.capabilities.clone(),
        declared_file_count: raw.file_count,
        listed_file_count,
        manifest_size_bytes,
        declared_raw_bytes: raw.raw_bytes,
    }
}

/// 只回显资产的末级名称，避免把用户目录写进报告。
pub(crate) fn display_name(path: &Path) -> String {
    path.file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| path.display().to_string())
}

/// 早期失败但已知清单哈希时保留哈希，便于主控核对是否拿错目录。
fn early_with_hash(
    requested_name: String,
    state: ProbeState,
    reason: impl Into<String>,
    manifest_sha256: String,
) -> RuntimeReport {
    RuntimeReport {
        requested_name,
        state,
        reason: Some(reason.into()),
        manifest_sha256: Some(manifest_sha256),
        metadata: None,
        integrity: None,
        key_files: Vec::new(),
    }
}

/// 早期失败的统一形状。
fn early(requested_name: String, state: ProbeState, reason: impl Into<String>) -> RuntimeReport {
    RuntimeReport {
        requested_name,
        state,
        reason: Some(reason.into()),
        manifest_sha256: None,
        metadata: None,
        integrity: None,
        key_files: Vec::new(),
    }
}

/// 路径必须在运行时目录内。比较时统一小写，兼容 Windows 大小写不敏感。
pub(crate) fn is_within(root: &Path, candidate: &Path) -> bool {
    if candidate.starts_with(root) {
        return true;
    }
    let root = root.to_string_lossy().to_ascii_lowercase();
    let candidate = candidate.to_string_lossy().to_ascii_lowercase();
    if root.is_empty() || candidate.is_empty() {
        return false;
    }
    let with_backslash = if root.ends_with('\\') {
        root.clone()
    } else {
        format!("{root}\\")
    };
    let with_slash = format!("{root}/");
    candidate == root
        || candidate.starts_with(&with_backslash)
        || candidate.starts_with(&with_slash)
}

/// 校验并规范化清单条目为纯相对路径。
///
/// 约束：只允许普通目录段和 `.`；拒绝 `..`、根路径、盘符和 UNC，防止清单把
/// 校验引到运行时目录之外。返回值用于 join，不直接使用原始字符串。
fn safe_relative_path(entry: &str) -> Result<PathBuf, &'static str> {
    if entry.trim().is_empty() {
        return Err("空路径");
    }
    if entry.contains('\0') {
        return Err("包含空字符");
    }
    let path = Path::new(entry);
    if path.is_absolute() {
        return Err("绝对路径");
    }
    let mut clean = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Normal(part) => clean.push(part),
            Component::CurDir => {}
            Component::ParentDir => return Err("包含 .. 路径段"),
            Component::RootDir | Component::Prefix(_) => return Err("包含盘符或根路径"),
        }
    }
    if clean.as_os_str().is_empty() {
        return Err("路径为空");
    }
    Ok(clean)
}

/// 有上限地追加问题明细，并记录是否发生截断。
fn push_capped<T>(items: &mut Vec<T>, item: T, truncated: &mut bool) {
    if items.len() < DETAIL_CAP {
        items.push(item);
    } else {
        *truncated = true;
    }
}

#[cfg(test)]
mod tests {
    use super::{inspect_runtime, is_within, safe_relative_path};
    use crate::CancelToken;
    use crate::ProbeState;
    use crate::error::ProbeError;
    use crate::hash::hash_bytes;
    use crate::test_support::TempDir;
    use std::path::{Path, PathBuf};
    use std::time::{Duration, Instant};

    const KEY_FILES: &[(&str, &[u8])] = &[
        ("bin/stambha-engine.exe", b"engine"),
        ("qemu/bin/qemu-system-x86_64.exe", b"qemu"),
        ("firmware/stambha.efi", b"efi"),
        ("firmware/edk2-code.fd", b"code"),
        ("firmware/edk2-vars.fd", b"vars"),
    ];

    /// 正常运行时：清单与五个关键文件全部命中，状态应为可用。
    #[test]
    fn verifies_manifest_and_key_files() {
        let dir = TempDir::new("runtime-ok");
        write_runtime(&dir, KEY_FILES);
        let report = inspect_runtime(
            dir.path(),
            Instant::now() + Duration::from_secs(10),
            &CancelToken::new(),
        )
        .expect("核验不应致命失败");
        assert_eq!(report.state, ProbeState::Available);
        assert!(report.reason.is_none());
        assert!(report.manifest_sha256.is_some());
        let integrity = report.integrity.as_ref().expect("integrity");
        assert_eq!(integrity.checked, KEY_FILES.len() as u64);
        assert!(integrity.complete);
        assert!(
            report
                .key_files
                .iter()
                .all(|file| file.hash_matches == Some(true))
        );
    }

    /// 篡改一个文件必须阻止可用状态，并指出期望/实际哈希。
    #[test]
    fn detects_tampering() {
        let dir = TempDir::new("runtime-tamper");
        write_runtime(&dir, KEY_FILES);
        dir.write("bin/stambha-engine.exe", b"tampered");
        let report = inspect_runtime(
            dir.path(),
            Instant::now() + Duration::from_secs(10),
            &CancelToken::new(),
        )
        .expect("核验不应致命失败");
        assert_eq!(report.state, ProbeState::Unavailable);
        let integrity = report.integrity.as_ref().expect("integrity");
        assert_eq!(integrity.mismatched.len(), 1);
        assert_eq!(integrity.mismatched[0].path, "bin/stambha-engine.exe");
        assert!(!integrity.complete);
    }

    /// 缺失文件必须单独记录，不能只报一个笼统的“完整性失败”。
    #[test]
    fn reports_missing_file() {
        let dir = TempDir::new("runtime-missing");
        write_runtime(&dir, KEY_FILES);
        std::fs::remove_file(dir.path().join("firmware/edk2-vars.fd")).expect("删除文件");
        let report = inspect_runtime(
            dir.path(),
            Instant::now() + Duration::from_secs(10),
            &CancelToken::new(),
        )
        .expect("核验不应致命失败");
        assert_eq!(report.state, ProbeState::Unavailable);
        assert_eq!(
            report.integrity.as_ref().expect("integrity").missing,
            vec!["firmware/edk2-vars.fd".to_owned()]
        );
    }

    /// 清单条目试图逃出运行时目录时必须拒绝，且不能读取该路径。
    #[test]
    fn rejects_path_traversal_entries() {
        let dir = TempDir::new("runtime-escape");
        dir.write("README.txt", b"readme");
        let mut hashes = serde_json::Map::new();
        hashes.insert("README.txt".to_owned(), hash_bytes(b"readme").into());
        hashes.insert("../escape.txt".to_owned(), hash_bytes(b"escape").into());
        write_manifest(&dir, serde_json::Value::Object(hashes), 3, 9);
        let report = inspect_runtime(
            dir.path(),
            Instant::now() + Duration::from_secs(10),
            &CancelToken::new(),
        )
        .expect("核验不应致命失败");
        assert_eq!(report.state, ProbeState::Unavailable);
        assert_eq!(
            report
                .integrity
                .as_ref()
                .expect("integrity")
                .rejected_paths
                .len(),
            1
        );
    }

    /// 缺少 manifest.json 时目录本身不可用，但不应 panic。
    #[test]
    fn missing_manifest_is_unavailable() {
        let dir = TempDir::new("runtime-no-manifest");
        let report = inspect_runtime(
            dir.path(),
            Instant::now() + Duration::from_secs(10),
            &CancelToken::new(),
        )
        .expect("核验不应致命失败");
        assert_eq!(report.state, ProbeState::Unavailable);
        assert!(
            report
                .reason
                .as_deref()
                .is_some_and(|reason| reason.contains("manifest.json"))
        );
    }

    /// 目录存在、清单完整但关键文件一个都没有时，仍必须判为不可用。
    #[test]
    fn missing_key_role_blocks_runtime() {
        let dir = TempDir::new("runtime-no-roles");
        write_runtime(&dir, &[("README.txt", b"readme")]);
        let report = inspect_runtime(
            dir.path(),
            Instant::now() + Duration::from_secs(10),
            &CancelToken::new(),
        )
        .expect("核验不应致命失败");
        assert_eq!(report.state, ProbeState::Unavailable);
        assert!(
            report
                .reason
                .as_deref()
                .is_some_and(|reason| reason.contains("关键文件"))
        );
    }

    /// 预取消必须在读取清单前返回，不能继续做哈希。
    #[test]
    fn cancelled_before_read() {
        let dir = TempDir::new("runtime-cancel");
        write_runtime(&dir, KEY_FILES);
        let token = CancelToken::new();
        token.cancel();
        let result = inspect_runtime(dir.path(), Instant::now() + Duration::from_secs(10), &token);
        assert!(matches!(result, Err(ProbeError::Cancelled)));
    }

    /// 总截止时间已过时，已校验部分保留但状态必须是未知，不能冒充失败或成功。
    #[test]
    fn deadline_is_unknown() {
        let dir = TempDir::new("runtime-deadline");
        write_runtime(&dir, KEY_FILES);
        let past = Instant::now()
            .checked_sub(Duration::from_secs(1))
            .expect("时间可回退");
        let report =
            inspect_runtime(dir.path(), past, &CancelToken::new()).expect("核验不应致命失败");
        assert_eq!(report.state, ProbeState::Unknown);
        assert!(
            report
                .reason
                .as_deref()
                .is_some_and(|reason| reason.contains("超时"))
        );
    }

    /// 正常清单路径应保持相对并规范化。
    #[test]
    fn accepts_relative_manifest_paths() {
        assert_eq!(
            safe_relative_path("firmware/stambha.efi").expect("相对路径"),
            PathBuf::from("firmware").join("stambha.efi")
        );
        assert_eq!(
            safe_relative_path("./firmware/./edk2-code.fd").expect("相对路径"),
            PathBuf::from("firmware").join("edk2-code.fd")
        );
    }

    /// 任何可能逃出运行时目录的写法都必须拒绝，不能只靠字符串 starts_with。
    #[test]
    fn rejects_escaping_manifest_paths() {
        for entry in [
            "../outside.efi",
            "firmware/../../outside.efi",
            r"C:\Windows\System32\evil.dll",
            r"\\server\share\evil.dll",
            "/etc/passwd",
            "",
        ] {
            assert!(
                safe_relative_path(entry).is_err(),
                "应拒绝清单路径: {entry}"
            );
        }
    }

    /// 包含性检查要兼容 Windows 路径大小写与分隔符。
    #[test]
    fn containment_is_case_insensitive() {
        let root = Path::new(r"C:\TaoVM\runtimes");
        assert!(is_within(root, Path::new(r"C:\TaoVM\runtimes\pack\a.dll")));
        assert!(is_within(root, Path::new(r"c:\taovm\runtimes\pack\a.dll")));
        assert!(!is_within(
            root,
            Path::new(r"C:\TaoVM\runtimes-other\a.dll")
        ));
        assert!(!is_within(root, Path::new(r"C:\TaoVM\a.dll")));
    }

    /// 生成测试运行时：写入文件、计算真实哈希、再写清单。
    fn write_runtime(dir: &TempDir, files: &[(&str, &[u8])]) {
        let mut hashes = serde_json::Map::new();
        let mut total = 0_u64;
        for (path, bytes) in files {
            dir.write(path, bytes);
            total = total.saturating_add(bytes.len() as u64);
            hashes.insert((*path).to_owned(), hash_bytes(bytes).into());
        }
        write_manifest(
            dir,
            serde_json::Value::Object(hashes),
            files.len() as u64 + 1,
            total,
        );
    }

    /// 写一份 schema 2 清单；`sha256` 表与 Stambha preview.3 的真实字段一致。
    fn write_manifest(dir: &TempDir, hashes: serde_json::Value, file_count: u64, raw_bytes: u64) {
        let manifest = serde_json::json!({
            "schema_version": 2,
            "name": "test-runtime",
            "platform": "windows-x86_64",
            "kind": "stambha-hosted",
            "runtime_api": "0.1.0",
            "commit": "test-preview",
            "file_count": file_count,
            "raw_bytes": raw_bytes,
            "capabilities": ["stambha.uefi"],
            "sha256": hashes
        });
        let text = serde_json::to_string_pretty(&manifest).expect("清单序列化");
        dir.write("manifest.json", text.as_bytes());
    }
}
