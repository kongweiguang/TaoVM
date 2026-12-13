// @author kongweiguang
//! 运行时清单（`manifest.json`）的只读解析、相对路径防护与兼容性判定。
//!
//! 依据来源（只读核对，未复制代码）：
//! - `ref/Reims-Go/internal/runtime/runtime.go` 的 `Manifest` 字段与 `sha256` 映射；
//! - `ref/Reims-Go/internal/runtime/kinds.go` 的 `EffectiveKind`/`EffectiveRuntimeAPI`
//!   默认值、`CheckCompatibility`（kind + runtime_api 范围）与 `isSafeRuntimeRelPath`；
//! - `ref/Reims-Go/internal/macos/stambhadriver/stambha.go` 的 `StambhaRuntimeFiles()`。
//!
//! 本模块只做"读 + 判定"，不创建、不修改、不删除任何运行时文件，也不执行包内程序。
//! 所有路径在解析期就按段拒绝绝对路径、盘符、`..`、控制字符与 Windows 别名，
//! 使用时再逐段拒绝重解析点，避免"清单看似相对、实际指向别处"。

use crate::error::{Error, Result};
use crate::json;
use crate::sha256;
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};

/// 清单缺失 `kind` 时的默认值，与参考实现 `DefaultKind` 一致（旧包按 reims-vgpu 处理）。
pub const DEFAULT_KIND: &str = "reims-vgpu";
/// 清单缺失 `runtime_api` 时的默认值，与参考实现 `DefaultRuntimeAPI` 一致。
pub const DEFAULT_RUNTIME_API: &str = "1.0.0";
/// 单份清单的字节上限。preview.3 实测约 116 KiB。
pub const MAX_MANIFEST_BYTES: u64 = 4 * 1024 * 1024;
/// 单个相对路径的长度上限，防止超长路径在 Windows 上被截断/规范化后指向别处。
const MAX_REL_PATH_LEN: usize = 240;
/// 单个相对路径的段数上限。
const MAX_REL_SEGMENTS: usize = 32;

/// Stambha 运行时内与启动直接相关的固定相对路径（对齐 `StambhaRuntimeFiles()`）。
pub const REL_ENGINE: &str = "bin/stambha-engine.exe";
pub const REL_QEMU: &str = "qemu/bin/qemu-system-x86_64.exe";
pub const REL_QEMU_IMG: &str = "qemu/bin/qemu-img.exe";
pub const REL_FIRMWARE_EFI: &str = "firmware/stambha.efi";
pub const REL_FIRMWARE_CODE: &str = "firmware/edk2-code.fd";
pub const REL_FIRMWARE_VARS: &str = "firmware/edk2-vars.fd";

/// 已解析并校验过的清单。只保留本组件需要的字段：绑定与校验不需要的字段不解析成结构，
/// 避免"读得越多、越容易被畸形输入牵着走"。
#[derive(Debug, Clone)]
pub struct Manifest {
    pub schema_version: Option<u64>,
    pub name: String,
    pub platform: String,
    pub commit: String,
    pub full_commit: String,
    pub qemu_version: String,
    pub vendor_qemu_commit: String,
    pub metal2vulkan_commit: String,
    pub channel: Option<String>,
    pub origin: Option<String>,
    pub publisher: Option<String>,
    pub license: Option<String>,
    pub source_package: Option<String>,
    /// 清单声明的原始 kind；为空表示走默认值。
    pub declared_kind: Option<String>,
    /// 清单声明的原始 runtime_api；为空表示走默认值。
    pub declared_runtime_api: Option<String>,
    pub capabilities: Vec<String>,
    pub file_count: Option<u64>,
    pub dll_count: Option<u64>,
    pub raw_bytes: Option<u64>,
    /// 相对路径 -> 小写 64 位 hex SHA-256。BTreeMap 保证遍历顺序稳定，报告可复现。
    pub hashes: BTreeMap<String, String>,
    /// 清单文件自身的 SHA-256（由调用方在读取后计算并传入，用于 runtime.lock）。
    pub manifest_sha256: String,
}

impl Manifest {
    /// 解析清单字节。失败即拒绝导入/启动，不做"尽力而为"的字段猜测。
    pub fn parse(bytes: &[u8], manifest_sha256: String) -> Result<Self> {
        if bytes.len() as u64 > MAX_MANIFEST_BYTES {
            return Err(Error::TooLarge {
                path: "manifest.json".to_owned(),
                limit: MAX_MANIFEST_BYTES,
                actual: Some(bytes.len() as u64),
            });
        }
        let root = json::parse_strict(bytes, "manifest.json")
            .map_err(|err| Error::manifest(err.to_string()))?;
        if !root.is_object() {
            return Err(Error::manifest("manifest.json must be a JSON object"));
        }

        let commit = require_str(&root, "commit")?;
        if commit.chars().any(|c| c.is_control()) {
            return Err(Error::manifest(
                "manifest commit contains control characters",
            ));
        }
        if !sha256::is_sha256_hex(&manifest_sha256) {
            return Err(Error::manifest(
                "manifest digest must be a lowercase 64-character hex SHA-256",
            ));
        }

        let declared_kind = optional_trimmed(&root, "kind");
        if let Some(kind) = &declared_kind {
            validate_kind(kind)?;
        }
        let declared_runtime_api = optional_trimmed(&root, "runtime_api");
        if let Some(api) = &declared_runtime_api {
            // runtime_api 必须可解析为 SemVer，否则后续范围判定会静默失败。
            SemVer::parse(api).map_err(|err| {
                Error::manifest(format!("manifest runtime_api {api:?} is not SemVer: {err}"))
            })?;
        }

        let hashes = parse_hash_map(&root)?;
        let file_count = root.get("file_count").and_then(Value::as_u64);
        if let Some(declared) = file_count {
            // `file_count` 是打包脚本按目录统计的"文件总数"，其中包含 manifest.json 自身；
            // preview.3 实测 941 个文件 / 940 条 sha256。因此只强制"声明数不得少于哈希条目数"，
            // 反过来把缺失的哈希当作可疑清单拒掉。实测差值在校验报告里单独列示。
            if declared < hashes.len() as u64 {
                return Err(Error::manifest(format!(
                    "manifest declares file_count={declared} but lists {} sha256 entries",
                    hashes.len()
                )));
            }
        }

        Ok(Manifest {
            schema_version: root.get("schema_version").and_then(Value::as_u64),
            name: optional_trimmed(&root, "name").unwrap_or_default(),
            platform: optional_trimmed(&root, "platform").unwrap_or_default(),
            commit,
            full_commit: optional_trimmed(&root, "full_commit").unwrap_or_default(),
            qemu_version: optional_trimmed(&root, "qemu_version").unwrap_or_default(),
            vendor_qemu_commit: optional_trimmed(&root, "vendor_qemu_commit").unwrap_or_default(),
            metal2vulkan_commit: optional_trimmed(&root, "metal2vulkan_commit").unwrap_or_default(),
            channel: optional_trimmed(&root, "channel"),
            origin: optional_trimmed(&root, "origin"),
            publisher: optional_trimmed(&root, "publisher"),
            license: optional_trimmed(&root, "license"),
            source_package: optional_trimmed(&root, "source_package"),
            declared_kind,
            declared_runtime_api,
            capabilities: json::str_list(&root, "capabilities")
                .into_iter()
                .map(|c| c.trim().to_owned())
                .filter(|c| !c.is_empty())
                .collect(),
            file_count,
            dll_count: root.get("dll_count").and_then(Value::as_u64),
            raw_bytes: root.get("raw_bytes").and_then(Value::as_u64),
            hashes,
            manifest_sha256,
        })
    }

    /// 读取并解析清单文件。返回清单时其自身摘要已经算好，可直接写入 runtime.lock。
    pub fn load(path: &Path) -> Result<Self> {
        let bytes = crate::fsutil::read_bounded(path, MAX_MANIFEST_BYTES)?;
        let digest = sha256::hash_bytes(&bytes);
        Self::parse(&bytes, digest)
    }

    /// 生效 kind：声明值优先，否则回到 `reims-vgpu`（旧包兼容规则来自参考实现）。
    pub fn kind(&self) -> &str {
        self.declared_kind.as_deref().unwrap_or(DEFAULT_KIND)
    }

    /// 生效 runtime_api：声明值优先，否则回到 `1.0.0`。
    pub fn runtime_api(&self) -> &str {
        self.declared_runtime_api
            .as_deref()
            .unwrap_or(DEFAULT_RUNTIME_API)
    }

    pub fn has_capability(&self, name: &str) -> bool {
        self.capabilities
            .iter()
            .any(|c| c.eq_ignore_ascii_case(name))
    }

    /// 取某个相对路径的期望哈希（大小写敏感，和清单原文一致）。
    pub fn expected_hash(&self, rel: &str) -> Option<&str> {
        self.hashes.get(rel).map(String::as_str)
    }

    /// 三个固件文件的期望哈希；任一缺失都视为"不完整运行时"，由调用方报阻断。
    pub fn firmware_hashes(&self) -> std::result::Result<FirmwareHashes, Vec<String>> {
        let mut missing = Vec::new();
        let mut take = |rel: &str| match self.expected_hash(rel) {
            Some(hash) => Some(hash.to_owned()),
            None => {
                missing.push(rel.to_owned());
                None
            }
        };
        let edk2_code = take(REL_FIRMWARE_CODE);
        let edk2_vars = take(REL_FIRMWARE_VARS);
        let stambha_efi = take(REL_FIRMWARE_EFI);
        match (edk2_code, edk2_vars, stambha_efi) {
            (Some(edk2_code), Some(edk2_vars), Some(stambha_efi)) => Ok(FirmwareHashes {
                edk2_code,
                edk2_vars,
                stambha_efi,
            }),
            _ => Err(missing),
        }
    }
}

/// 固件三件套的期望哈希，来自清单。它描述"锁定的是什么"，不代表文件已经过磁盘复核。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirmwareHashes {
    pub edk2_code: String,
    pub edk2_vars: String,
    pub stambha_efi: String,
}

/// 启动侧对运行时的要求。`commit`/`manifest_sha256` 为 `None` 时只校验 kind 与 api 范围。
#[derive(Debug, Clone)]
pub struct RuntimeRequirement {
    pub kind: String,
    pub api_range: String,
    pub commit: Option<String>,
    pub manifest_sha256: Option<String>,
}

impl RuntimeRequirement {
    /// 本任务使用的 Stambha preview.3 要求：kind=stambha-hosted、api=0.1.0。
    /// commit 与清单摘要留空，由调用方从已核对的值填入，避免把版本写死在库里。
    pub fn stambha_hosted() -> Self {
        RuntimeRequirement {
            kind: "stambha-hosted".to_owned(),
            api_range: "0.1.0".to_owned(),
            commit: None,
            manifest_sha256: None,
        }
    }
}

/// 兼容性判定。顺序与参考实现一致：先 kind，后 api 范围，再比对可选的提交/摘要锁。
pub fn check_compatibility(req: &RuntimeRequirement, m: &Manifest) -> Result<()> {
    if !m.kind().eq_ignore_ascii_case(&req.kind) {
        return Err(Error::manifest(format!(
            "runtime kind mismatch: driver requires {:?}, runtime {} provides {:?}",
            req.kind,
            m.commit,
            m.kind()
        )));
    }
    if !matches_range(m.runtime_api(), &req.api_range) {
        return Err(Error::manifest(format!(
            "incompatible runtime_api: driver requires {}, runtime {} ({}) provides {}",
            req.api_range,
            m.commit,
            m.kind(),
            m.runtime_api()
        )));
    }
    if req
        .commit
        .as_deref()
        .is_some_and(|commit| commit != m.commit)
    {
        return Err(Error::manifest(format!(
            "runtime commit mismatch: locked {}, found {}",
            req.commit.as_deref().unwrap_or_default(),
            m.commit
        )));
    }
    if req
        .manifest_sha256
        .as_deref()
        .is_some_and(|digest| !m.manifest_sha256.eq_ignore_ascii_case(digest))
    {
        return Err(Error::manifest(format!(
            "runtime manifest digest mismatch: locked {}, found {}",
            req.manifest_sha256.as_deref().unwrap_or_default(),
            m.manifest_sha256
        )));
    }
    Ok(())
}

fn require_str(root: &Value, key: &str) -> Result<String> {
    match root.get(key).and_then(Value::as_str).map(str::trim) {
        Some(value) if !value.is_empty() => Ok(value.to_owned()),
        _ => Err(Error::manifest(format!(
            "manifest.json is missing a non-empty {key}"
        ))),
    }
}

fn optional_trimmed(root: &Value, key: &str) -> Option<String> {
    root.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
}

/// 解析 `sha256` 映射并逐条做路径与哈希格式校验。
///
/// 重复键在 `json::parse_strict` 已经拒绝，因此这里不需要再处理“后一条覆盖前一条”；
/// 本函数只负责“路径安全”与“哈希格式”两道闸门。
fn parse_hash_map(root: &Value) -> Result<BTreeMap<String, String>> {
    let raw = match root.get("sha256").and_then(Value::as_object) {
        Some(map) => map,
        None => {
            return Err(Error::manifest(
                "manifest.json is missing the sha256 file map",
            ));
        }
    };
    if raw.is_empty() {
        return Err(Error::manifest("manifest.json sha256 map is empty"));
    }
    let mut hashes = BTreeMap::new();
    for (rel, value) in raw {
        validate_rel_path(rel)?;
        let hash = value
            .as_str()
            .map(str::trim)
            .ok_or_else(|| Error::manifest(format!("sha256 for {rel:?} is not a string")))?;
        let hash = hash.to_ascii_lowercase();
        if !sha256::is_sha256_hex(&hash) {
            return Err(Error::manifest(format!(
                "sha256 for {rel:?} is not a 64-character hex digest"
            )));
        }
        hashes.insert(rel.clone(), hash);
    }
    Ok(hashes)
}

fn validate_kind(kind: &str) -> Result<()> {
    let ok = !kind.is_empty()
        && !kind.contains("..")
        && kind
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        && kind
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-'));
    if ok {
        Ok(())
    } else {
        Err(Error::manifest(format!("invalid runtime kind {kind:?}")))
    }
}

/// 校验清单里的相对路径。这里的规则是"拒绝一切可能有歧义的写法"，理由：
/// - 绝对路径 / 盘符 / UNC 会让校验读取运行时目录以外的文件；
/// - `..`、`.`、空段在 Windows 与 POSIX 上规范化结果不同，是经典逃逸面；
/// - 控制字符与 Windows 别名（`CON`、`aux.txt`、结尾点或空格）会被文件系统静默改写；
/// - 反斜杠统一当分隔符处理，避免 `a\..\b` 这类"看起来是文件名"的写法。
pub fn validate_rel_path(rel: &str) -> Result<()> {
    let fail = |reason: &str| -> Error {
        Error::PathUnsafe {
            path: rel.to_owned(),
            reason: reason.to_owned(),
        }
    };
    if rel.is_empty() {
        return Err(fail("empty path"));
    }
    if rel.len() > MAX_REL_PATH_LEN {
        return Err(fail("path is too long"));
    }
    if rel.chars().any(|c| c.is_control()) {
        return Err(fail("path contains control characters"));
    }
    if rel.contains(':') {
        return Err(fail("path contains a drive or stream separator"));
    }
    let normalized = rel.replace('\\', "/");
    if normalized.starts_with('/') {
        return Err(fail("absolute path"));
    }
    let segments: Vec<&str> = normalized.split('/').collect();
    if segments.len() > MAX_REL_SEGMENTS {
        return Err(fail("path has too many segments"));
    }
    for segment in segments {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(fail("path contains an empty, '.' or '..' segment"));
        }
        if segment.ends_with('.') || segment.ends_with(' ') {
            return Err(fail("path segment ends with a dot or space"));
        }
        if is_windows_device_name(segment) {
            return Err(fail("path segment is a reserved Windows device name"));
        }
    }
    // 最后再让标准库确认一次"是相对且本地"的路径，防止手写规则漏掉平台特性。
    let as_path = Path::new(&normalized);
    if as_path.is_absolute()
        || !as_path
            .components()
            .all(|c| matches!(c, Component::Normal(_)))
    {
        return Err(fail("path is not a plain relative path"));
    }
    Ok(())
}

fn is_windows_device_name(segment: &str) -> bool {
    let stem = segment
        .split('.')
        .next()
        .unwrap_or(segment)
        .trim_end_matches(' ')
        .to_ascii_uppercase();
    matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || (stem.len() == 4
            && (stem.starts_with("COM") || stem.starts_with("LPT"))
            && stem.as_bytes()[3].is_ascii_digit())
}

/// 把清单相对路径解析为运行时目录内的绝对路径，并逐段拒绝重解析点。
///
/// 设计取舍：只在元数据存在时检查重解析点，缺失的文件交给调用方按"缺失"处理，
/// 这样校验报告能区分"路径逃逸"和"文件不存在"，而不是笼统报错。
pub fn resolve_within(root: &Path, rel: &str) -> Result<PathBuf> {
    validate_rel_path(rel)?;
    let mut current = root.to_path_buf();
    for segment in rel.replace('\\', "/").split('/') {
        current.push(segment);
        match std::fs::symlink_metadata(&current) {
            Ok(meta) => {
                if crate::fsutil::is_reparse_point(&meta) {
                    return Err(Error::PathUnsafe {
                        path: rel.to_owned(),
                        reason: format!("{} is a reparse point", current.display()),
                    });
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => break,
            Err(err) => {
                return Err(Error::io(format!("stat {}", current.display()), &err));
            }
        }
    }
    let joined = root.join(rel.replace('\\', "/"));
    if !path_starts_with(&joined, root) {
        return Err(Error::PathUnsafe {
            path: rel.to_owned(),
            reason: "resolved path escapes the runtime directory".to_owned(),
        });
    }
    Ok(joined)
}

/// 词法包含判断。调用前已逐段拒绝 `..` 与重解析点，因此这里只做最后一道确认。
fn path_starts_with(path: &Path, root: &Path) -> bool {
    let path: Vec<Component<'_>> = path.components().collect();
    let root: Vec<Component<'_>> = root.components().collect();
    path.len() > root.len() && path[..root.len()] == root[..]
}

// ---------------------------------------------------------------------------
// SemVer：只实现判定 runtime_api 范围所需的最小语义。
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemVer {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    pub pre: Option<String>,
}

impl SemVer {
    /// 解析 `major.minor.patch[-pre][+build]`。缺段视为 0，便于容忍 `0.1`。
    pub fn parse(text: &str) -> std::result::Result<Self, String> {
        let text = text.trim();
        if text.is_empty() {
            return Err("empty version".to_owned());
        }
        let (core, rest) = match text.find(['-', '+']) {
            Some(idx) => (&text[..idx], &text[idx..]),
            None => (text, ""),
        };
        let pre = if let Some(stripped) = rest.strip_prefix('-') {
            let pre = stripped.split('+').next().unwrap_or(stripped);
            if pre.is_empty() {
                return Err("empty pre-release".to_owned());
            }
            Some(pre.to_owned())
        } else {
            if !rest.is_empty() && !rest.starts_with('+') {
                return Err(format!("invalid version suffix {rest:?}"));
            }
            None
        };
        let mut parts = core.split('.');
        let mut next = |name: &str| -> std::result::Result<u64, String> {
            match parts.next() {
                Some(value) if !value.is_empty() => value
                    .parse::<u64>()
                    .map_err(|_| format!("invalid {name} component {value:?}")),
                Some(value) => Err(format!("invalid {name} component {value:?}")),
                None => Ok(0),
            }
        };
        let major = next("major")?;
        let minor = next("minor")?;
        let patch = next("patch")?;
        if parts.next().is_some() {
            return Err(format!("too many version components in {text:?}"));
        }
        Ok(SemVer {
            major,
            minor,
            patch,
            pre,
        })
    }
}

impl PartialOrd for SemVer {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for SemVer {
    /// 预发布版本排序：无预发布 > 有预发布；有预发布时逐段比较（数字段按数值）。
    fn cmp(&self, other: &SemVer) -> std::cmp::Ordering {
        use std::cmp::Ordering;
        let core =
            (self.major, self.minor, self.patch).cmp(&(other.major, other.minor, other.patch));
        if core != Ordering::Equal {
            return core;
        }
        match (&self.pre, &other.pre) {
            (None, None) => Ordering::Equal,
            (None, Some(_)) => Ordering::Greater,
            (Some(_), None) => Ordering::Less,
            (Some(a), Some(b)) => {
                let a_parts: Vec<&str> = a.split('.').collect();
                let b_parts: Vec<&str> = b.split('.').collect();
                for (a_part, b_part) in a_parts.iter().zip(b_parts.iter()) {
                    if a_part == b_part {
                        continue;
                    }
                    let a_num = a_part.parse::<u64>();
                    let b_num = b_part.parse::<u64>();
                    return match (a_num, b_num) {
                        (Ok(a_num), Ok(b_num)) => a_num.cmp(&b_num),
                        (Ok(_), Err(_)) => Ordering::Less,
                        (Err(_), Ok(_)) => Ordering::Greater,
                        (Err(_), Err(_)) => a_part.cmp(b_part),
                    };
                }
                a_parts.len().cmp(&b_parts.len())
            }
        }
    }
}

/// 判定版本是否落在范围表达式内。语法对齐参考实现 `pluginproto.MatchesRange`：
/// `||` 析取、空白/逗号合取、运算符 `>= <= > < = ^ ~`，以及 `*`/空串表示任意。
pub fn matches_range(version: &str, expr: &str) -> bool {
    let expr = expr.trim();
    if expr.is_empty() || expr == "*" {
        return true;
    }
    let Ok(version) = SemVer::parse(version) else {
        return false;
    };
    for branch in expr.split("||") {
        let branch = branch.trim();
        if branch.is_empty() {
            continue;
        }
        let clauses: Vec<&str> = branch
            .split(|c: char| c.is_whitespace() || c == ',')
            .filter(|part| !part.is_empty())
            .collect();
        if !clauses.is_empty()
            && clauses
                .iter()
                .all(|clause| clause_matches(&version, clause))
        {
            return true;
        }
    }
    false
}

fn clause_matches(version: &SemVer, clause: &str) -> bool {
    use std::cmp::Ordering;
    let (op, rest) = if let Some(rest) = clause.strip_prefix(">=") {
        (">=", rest)
    } else if let Some(rest) = clause.strip_prefix("<=") {
        ("<=", rest)
    } else if let Some(rest) = clause.strip_prefix('>') {
        (">", rest)
    } else if let Some(rest) = clause.strip_prefix('<') {
        ("<", rest)
    } else if let Some(rest) = clause.strip_prefix('=') {
        ("=", rest)
    } else if let Some(rest) = clause.strip_prefix('^') {
        ("^", rest)
    } else if let Some(rest) = clause.strip_prefix('~') {
        ("~", rest)
    } else {
        ("=", clause)
    };
    let rest = rest.trim();
    if rest.is_empty() || rest == "*" {
        return true;
    }
    let Ok(bound) = SemVer::parse(rest) else {
        return false;
    };
    let ord = version.cmp(&bound);
    match op {
        ">=" => ord != Ordering::Less,
        "<=" => ord != Ordering::Greater,
        ">" => ord == Ordering::Greater,
        "<" => ord == Ordering::Less,
        "=" => ord == Ordering::Equal,
        "^" => {
            let upper = if bound.major > 0 {
                SemVer {
                    major: bound.major + 1,
                    minor: 0,
                    patch: 0,
                    pre: None,
                }
            } else if bound.minor > 0 {
                SemVer {
                    major: 0,
                    minor: bound.minor + 1,
                    patch: 0,
                    pre: None,
                }
            } else {
                SemVer {
                    major: 0,
                    minor: 0,
                    patch: bound.patch + 1,
                    pre: None,
                }
            };
            ord != Ordering::Less && version.cmp(&upper) == Ordering::Less
        }
        "~" => {
            let upper = SemVer {
                major: bound.major,
                minor: bound.minor + 1,
                patch: 0,
                pre: None,
            };
            ord != Ordering::Less && version.cmp(&upper) == Ordering::Less
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 构造最小清单文本，供路径与字段规则测试复用。
    fn manifest_json(body: &str) -> Vec<u8> {
        format!("{{{body}}}").into_bytes()
    }

    fn digest() -> String {
        sha256::hash_bytes(b"manifest")
    }

    #[test]
    fn applies_default_kind_and_api() {
        let bytes = manifest_json(r#""commit":"c1","sha256":{"bin/a.exe":"aa"}"#);
        let malformed = Manifest::parse(&bytes, digest());
        assert!(malformed.is_err(), "short hashes must be rejected");
        let good = manifest_json(&format!(
            r#""commit":"c1","sha256":{{"bin/a.exe":"{}"}}"#,
            "ab".repeat(32)
        ));
        let m = Manifest::parse(&good, digest()).expect("manifest");
        assert_eq!(m.kind(), DEFAULT_KIND);
        assert_eq!(m.runtime_api(), DEFAULT_RUNTIME_API);
    }

    #[test]
    fn rejects_unsafe_relative_paths() {
        for bad in [
            "../escape.exe",
            "a/../../b.exe",
            "/abs.exe",
            "C:/win.exe",
            "c:\\win.exe",
            "\\\\server\\share\\x.exe",
            "dir//file.exe",
            "./file.exe",
            "bin/aux.exe",
            "bin/trailing. ",
            "bin/file.exe:stream",
        ] {
            assert!(validate_rel_path(bad).is_err(), "{bad} must be rejected");
        }
        for good in [
            "bin/stambha-engine.exe",
            "firmware/stambha.efi",
            "licenses/GPL2.txt",
        ] {
            assert!(validate_rel_path(good).is_ok(), "{good} must be accepted");
        }
    }

    /// 声明文件数少于哈希条目数是自相矛盾的清单；声明数多于条目数则合法
    /// （打包统计含 manifest.json 自身，preview.3 实测 941 / 940）。
    #[test]
    fn rejects_file_count_smaller_than_hash_entries() {
        let bytes = manifest_json(&format!(
            r#""commit":"c1","file_count":0,"sha256":{{"a":"{}"}}"#,
            "ab".repeat(32)
        ));
        assert!(Manifest::parse(&bytes, digest()).is_err());
        let ok = manifest_json(&format!(
            r#""commit":"c1","file_count":2,"sha256":{{"a":"{}"}}"#,
            "ab".repeat(32)
        ));
        assert!(Manifest::parse(&ok, digest()).is_ok());
    }

    #[test]
    fn semver_ranges_match_reference_semantics() {
        assert!(matches_range("0.1.0", "0.1.0"));
        assert!(matches_range("0.1.0", "^0.1.0"));
        assert!(!matches_range("0.2.0", "^0.1.0"));
        assert!(matches_range("0.1.3", "~0.1.2"));
        assert!(matches_range("1.2.3", ">=1.0.0 <2.0.0"));
        assert!(matches_range("2.0.0", ">=1.0.0 || =2.0.0"));
        // 空表达式与 "*" 在参考实现里都表示"不限制"，这里保持一致。
        assert!(matches_range("1.0.0", ""));
        assert!(matches_range("1.0.0", "*"));
        assert!(!matches_range("0.1.0-alpha", "0.1.0"));
        assert!(matches_range("0.1.0-alpha", ">=0.1.0-alpha"));
    }

    #[test]
    fn compatibility_reports_kind_api_and_lock_mismatch() {
        let bytes = manifest_json(&format!(
            r#""commit":"c1","kind":"stambha-hosted","runtime_api":"0.1.0","sha256":{{"a":"{}"}}"#,
            "ab".repeat(32)
        ));
        let m = Manifest::parse(&bytes, digest()).expect("manifest");
        let mut req = RuntimeRequirement::stambha_hosted();
        assert!(check_compatibility(&req, &m).is_ok());
        req.kind = "reims-vgpu".to_owned();
        assert!(check_compatibility(&req, &m).is_err());
        let mut req = RuntimeRequirement::stambha_hosted();
        req.commit = Some("other".to_owned());
        assert!(check_compatibility(&req, &m).is_err());
        let mut req = RuntimeRequirement::stambha_hosted();
        req.manifest_sha256 = Some("cd".repeat(32));
        assert!(check_compatibility(&req, &m).is_err());
    }

    #[test]
    fn firmware_hashes_require_all_three_files() {
        let bytes = manifest_json(&format!(
            r#""commit":"c1","sha256":{{"{}":"{}"}}"#,
            REL_FIRMWARE_CODE,
            "ab".repeat(32)
        ));
        let m = Manifest::parse(&bytes, digest()).expect("manifest");
        let missing = m.firmware_hashes().expect_err("incomplete firmware");
        assert!(missing.contains(&REL_FIRMWARE_VARS.to_owned()));
        assert!(missing.contains(&REL_FIRMWARE_EFI.to_owned()));
    }
}
