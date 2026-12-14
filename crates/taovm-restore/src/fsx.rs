// @author kongweiguang
//!
//! 只读校验与“不可覆盖”写入原语。
//!
//! 恢复链路面对的是用户自备运行时、25 GB 级 IPSW 和不可重建的虚拟磁盘，所以所有
//! 新建都用 `create_new`，状态更新先校验机器身份再用同目录临时文件原子替换。哈希
//! 只使用 sha2，JSON 只使用 serde_json，不在这里拼装文本协议。

use crate::error::{Error, ErrorCode, Result};
use serde::Serialize;
use serde::de::DeserializeOwned;
use sha2::{Digest, Sha256};
use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{Read, Write};
#[cfg(windows)]
use std::os::windows::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use uuid::Uuid;

/// Windows 的 junction 与符号链接都带 reparse 属性；只检查 `is_symlink` 会漏掉
/// junction，导致 P04 机器目录或 recovery 子目录被重定向到数据根之外。
pub fn is_link_like(metadata: &Metadata) -> bool {
    if metadata.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        // FILE_ATTRIBUTE_REPARSE_POINT
        metadata.file_attributes() & 0x400 != 0
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// 文件内容摘要与大小。大小单独保存，便于在读取 JSON 前做上限判断。
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FileDigest {
    pub bytes: u64,
    pub sha256: String,
}

/// 流式计算文件 SHA-256。只读打开，不跟随写入；进度回调用于长 IPSW 的可观察性。
pub fn sha256_file(
    path: &Path,
    progress: Option<&mut (dyn FnMut(u64, u64) + '_)>,
) -> Result<FileDigest> {
    sha256_file_with_cancel(path, progress, || false)
}

/// 流式计算文件 SHA-256，并在打开前与每个 1 MiB 块边界检查取消。
///
/// 为什么需要单独入口：运行时全量校验会读取上百 MiB 引擎/固件；只在整份文件
/// 读完后再看取消标志会让取消等待完整摘要。调用方给出只读取消闭包，适配器
/// 不能替用户清除标志；取消必须返回 `Cancelled` 而不是伪装成摘要不一致。
pub fn sha256_file_with_cancel(
    path: &Path,
    mut progress: Option<&mut (dyn FnMut(u64, u64) + '_)>,
    should_cancel: impl Fn() -> bool,
) -> Result<FileDigest> {
    let cancelled = || {
        Error::new(ErrorCode::Cancelled, "file hashing cancelled")
            .with_remediation("retry when ready; no files were changed")
    };
    if should_cancel() {
        return Err(cancelled());
    }
    let mut file = File::open(path)
        .map_err(|e| Error::io(format!("open {} for hashing", path.display()), &e))?;
    let total = file
        .metadata()
        .map_err(|e| Error::io(format!("stat {}", path.display()), &e))?
        .len();
    let mut hasher = Sha256::new();
    let mut buffer = vec![0_u8; 1024 * 1024];
    let mut read_total = 0_u64;
    loop {
        if should_cancel() {
            return Err(cancelled());
        }
        let read = file
            .read(&mut buffer)
            .map_err(|e| Error::io(format!("read {}", path.display()), &e))?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
        read_total += read as u64;
        if let Some(callback) = progress.as_deref_mut() {
            callback(read_total, total);
        }
    }
    Ok(FileDigest {
        bytes: read_total,
        sha256: hex_lower(&hasher.finalize()),
    })
}

/// 计算内存中小块数据的摘要，用于 install.json 回执和参数指纹。
pub fn sha256_bytes(bytes: &[u8]) -> String {
    hex_lower(&Sha256::digest(bytes))
}

/// 把摘要字节转成小写十六进制；比较时统一大小写，避免清单写法差异造成误判。
fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

/// 校验清单里的 SHA-256 必须是 64 位十六进制；其余内容一律拒绝，避免宽松比较。
pub fn validate_sha256_hex(value: &str, context: &str) -> Result<()> {
    if value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit()) {
        Ok(())
    } else {
        Err(Error::new(
            ErrorCode::InvalidInput,
            format!("{context}: expected 64 hexadecimal characters"),
        ))
    }
}

/// 大小写无关比较两个 SHA-256 字符串；调用前应先校验格式。
pub fn sha256_eq(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
}

/// 读取有大小上限的 JSON。运行时清单可能很大，但状态与回执不应无限增长。
pub fn read_json<T: DeserializeOwned>(path: &Path, max_bytes: u64) -> Result<T> {
    let metadata = fs::symlink_metadata(path)
        .map_err(|e| Error::io(format!("stat {}", path.display()), &e))?;
    if is_link_like(&metadata) {
        return Err(Error::new(
            ErrorCode::PathConflict,
            format!("refusing to read link/reparse point {}", path.display()),
        ));
    }
    if !metadata.is_file() {
        return Err(Error::new(
            ErrorCode::InvalidPath,
            format!("not a regular file: {}", path.display()),
        ));
    }
    if metadata.len() > max_bytes {
        return Err(Error::new(
            ErrorCode::InvalidInput,
            format!(
                "{} is {} bytes, above the {} byte limit",
                path.display(),
                metadata.len(),
                max_bytes
            ),
        ));
    }
    let file = File::open(path).map_err(|e| Error::io(format!("open {}", path.display()), &e))?;
    let mut raw = Vec::with_capacity(metadata.len() as usize);
    file.take(max_bytes + 1)
        .read_to_end(&mut raw)
        .map_err(|e| Error::io(format!("read {}", path.display()), &e))?;
    if raw.len() as u64 > max_bytes {
        return Err(Error::new(
            ErrorCode::InvalidInput,
            format!("{} grew above the read limit", path.display()),
        ));
    }
    serde_json::from_slice(&raw).map_err(|e| Error::json(format!("parse {}", path.display()), &e))
}

/// 两个已打开的文件句柄是否指向同一个文件对象。
///
/// 只比较身份（Windows 卷序列号 + 文件索引，Unix 设备 + inode），不读内容；因此能
/// 认出“硬链接指向同一份数据”这种**没有重解析属性**的情况。用句柄而不是路径比较，
/// 是为了避免“检查完再按路径打开”之间被换掉的窗口。
///
/// 身份读不到时返回 `Err`：调用方必须 fail closed，不能把“不知道”当成“相互独立”。
pub fn same_file_handles(left: &File, right: &File) -> Result<bool> {
    let left = left
        .try_clone()
        .map_err(|error| Error::io("clone file handle for identity check", &error))?;
    let right = right
        .try_clone()
        .map_err(|error| Error::io("clone file handle for identity check", &error))?;
    let left = same_file::Handle::from_file(left)
        .map_err(|error| Error::io("identify file object", &error))?;
    let right = same_file::Handle::from_file(right)
        .map_err(|error| Error::io("identify file object", &error))?;
    Ok(left == right)
}

/// 用 `create_new` 写一个全新 JSON 文件；目标已存在时失败，绝不覆盖用户文件。
pub fn write_json_new<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    let bytes = serialize_json(value)?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|e| {
            if e.kind() == std::io::ErrorKind::AlreadyExists {
                Error::new(
                    ErrorCode::PathConflict,
                    format!("refusing to overwrite {}", path.display()),
                )
            } else {
                Error::io(format!("create {}", path.display()), &e)
            }
        })?;
    if let Err(error) = file.write_all(&bytes).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(path);
        return Err(Error::io(format!("write {}", path.display()), &error));
    }
    Ok(())
}

/// 以“同目录唯一临时文件 → 冲刷并回读校验 → 不可覆盖发布”的方式新增一个 JSON 文件。
///
/// 为什么不直接对目标名 `create_new` 再写：那会让“文件存在”与“内容完整”之间存在
/// 一个崩溃窗口，半截 JSON 会永久占住目标名（重试拒绝覆盖、列表又把它当现场）。
/// 这里把 `create_new` 留在不可预测的临时名上，写入并 `sync_all` 后再从磁盘回读
/// 比对字节；只有完全一致才用 `hard_link` 以**不替换**语义发布目标名。目标已存在
/// 时失败并**保留原文件**；失败只清理本次自己创建的临时文件，不碰目录里任何
/// 其它内容。
pub fn write_json_publish_new<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    let bytes = serialize_json(value)?;
    let parent = path.parent().ok_or_else(|| {
        Error::new(
            ErrorCode::InvalidPath,
            format!("{} has no parent directory", path.display()),
        )
    })?;
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| Error::new(ErrorCode::InvalidPath, "target has no file name"))?;
    let temp = parent.join(format!(".{name}.{}.tmp", Uuid::new_v4().simple()));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temp)
        .map_err(|error| Error::io(format!("create {}", temp.display()), &error))?;
    if let Err(error) = file.write_all(&bytes).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(&temp);
        return Err(Error::io(format!("write {}", temp.display()), &error));
    }
    drop(file);
    let read_back = match fs::read(&temp) {
        Ok(bytes) => bytes,
        Err(error) => {
            let _ = fs::remove_file(&temp);
            return Err(Error::io(format!("verify {}", temp.display()), &error));
        }
    };
    if read_back != bytes {
        let _ = fs::remove_file(&temp);
        return Err(Error::new(
            ErrorCode::Io,
            format!("{} was not written completely", temp.display()),
        )
        .with_remediation("keep the directory and retry; the temporary file was removed"));
    }
    // `hard_link` 在目标已存在时失败，因此天然不可覆盖；它也不要求目标名先不存在。
    let published = fs::hard_link(&temp, path);
    let _ = fs::remove_file(&temp);
    match published {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => Err(Error::new(
            ErrorCode::PathConflict,
            format!("refusing to overwrite {}", path.display()),
        )),
        Err(error) => Err(Error::io(format!("publish {}", path.display()), &error)),
    }
}

/// 原子替换一个由本组件拥有的 JSON 文件。调用方必须先读取旧文件并核对机器 ID，
/// 否则这里会覆盖别人的状态；临时文件与目标同目录，避免跨卷 rename 失败。
pub fn write_json_atomic<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    let parent = path.parent().ok_or_else(|| {
        Error::new(
            ErrorCode::InvalidPath,
            format!("{} has no parent directory", path.display()),
        )
    })?;
    if !parent.is_dir() {
        return Err(Error::new(
            ErrorCode::InvalidPath,
            format!("parent directory missing: {}", parent.display()),
        ));
    }
    let parent_metadata = fs::symlink_metadata(parent)
        .map_err(|e| Error::io(format!("stat {}", parent.display()), &e))?;
    if is_link_like(&parent_metadata) {
        return Err(Error::new(
            ErrorCode::PathConflict,
            format!("parent is a link/reparse point: {}", parent.display()),
        ));
    }
    // 投影只能替换普通文件；链接/目录必须报告而不能被 rename 覆盖。
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            if is_link_like(&metadata) {
                return Err(Error::new(
                    ErrorCode::PathConflict,
                    format!("refusing to replace link/reparse point {}", path.display()),
                ));
            }
            if !metadata.is_file() {
                return Err(Error::new(
                    ErrorCode::PathConflict,
                    format!("refusing to replace non-file {}", path.display()),
                ));
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(Error::io(format!("stat {}", path.display()), &error)),
    }
    let bytes = serialize_json(value)?;
    let temp = parent.join(format!(
        ".{}.{}.tmp",
        path.file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("state"),
        uuid::Uuid::new_v4()
    ));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temp)
        .map_err(|e| Error::io(format!("create {}", temp.display()), &e))?;
    if let Err(error) = file.write_all(&bytes).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(&temp);
        return Err(Error::io(format!("write {}", temp.display()), &error));
    }
    drop(file);
    if let Err(error) = fs::rename(&temp, path) {
        let _ = fs::remove_file(&temp);
        return Err(Error::io(
            format!("publish {} -> {}", temp.display(), path.display()),
            &error,
        ));
    }
    Ok(())
}

/// 统一 JSON 序列化格式：缩进输出便于人工核对，末尾换行便于按行工具读取。
fn serialize_json<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    let mut bytes = serde_json::to_vec_pretty(value)
        .map_err(|e| Error::new(ErrorCode::Json, format!("serialize state: {e}")))?;
    bytes.push(b'\n');
    Ok(bytes)
}

/// 创建一个全新的目录。使用 `create_dir` 而不是 `create_dir_all`，让已存在的
/// UUID 目录立即失败，避免把新机器写进旧机器目录。
pub fn create_dir_new(path: &Path) -> Result<()> {
    fs::create_dir(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            Error::new(
                ErrorCode::MachineExists,
                format!("refusing to reuse existing directory {}", path.display()),
            )
        } else {
            Error::io(format!("create directory {}", path.display()), &e)
        }
    })
}

/// 确保目录存在且不是符号链接；用于数据根和父目录，不用于新建 UUID 目录。
pub fn ensure_existing_dir(path: &Path, context: &str) -> Result<()> {
    let metadata = fs::symlink_metadata(path)
        .map_err(|e| Error::io(format!("{context}: stat {}", path.display()), &e))?;
    if is_link_like(&metadata) {
        return Err(Error::new(
            ErrorCode::PathConflict,
            format!("{context}: {} is a link/reparse point", path.display()),
        ));
    }
    if !metadata.is_dir() {
        return Err(Error::new(
            ErrorCode::InvalidPath,
            format!("{context}: not a directory: {}", path.display()),
        ));
    }
    Ok(())
}

/// 拒绝符号链接并确认是普通文件，校验运行时文件与 IPSW 前调用。
pub fn ensure_regular_file(path: &Path, context: &str) -> Result<u64> {
    let metadata = fs::symlink_metadata(path)
        .map_err(|e| Error::io(format!("{context}: stat {}", path.display()), &e))?;
    if is_link_like(&metadata) {
        return Err(Error::new(
            ErrorCode::PathConflict,
            format!("{context}: {} is a link/reparse point", path.display()),
        ));
    }
    if !metadata.is_file() {
        return Err(Error::new(
            ErrorCode::InvalidPath,
            format!("{context}: not a regular file: {}", path.display()),
        ));
    }
    Ok(metadata.len())
}

/// 判断路径是否存在，不跟随符号链接；预检中用于“目录必须尚不存在”的检查。
pub fn path_absent(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(false),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(true),
        Err(e) => Err(Error::io(format!("stat {}", path.display()), &e)),
    }
}

/// 规范化一个已存在路径；失败时保留原路径上下文，便于定位权限或损坏问题。
/// Windows 的 `canonicalize` 会返回 `\\?\C:\...` 扩展前缀，MinGW 工具和状态
/// 比较都不适合直接使用；这里统一去掉 verbatim 前缀（UNC 转换回 `\\server\share`）。
pub fn canonicalize_existing(path: &Path, context: &str) -> Result<PathBuf> {
    let canonical = fs::canonicalize(path)
        .map_err(|e| Error::io(format!("{context}: {}", path.display()), &e))?;
    Ok(strip_verbatim_prefix(canonical))
}

/// 去掉 Windows verbatim 前缀，保留普通盘符/UNC 形式；非 Windows 原样返回。
fn strip_verbatim_prefix(path: PathBuf) -> PathBuf {
    #[cfg(windows)]
    {
        let text = path.to_string_lossy();
        if let Some(rest) = text.strip_prefix(r"\\?\") {
            if let Some(unc) = rest.strip_prefix("UNC\\") {
                return PathBuf::from(format!(r"\\{unc}"));
            }
            return PathBuf::from(rest);
        }
    }
    path
}

/// 向上找到最近的已存在祖先，用于数据根尚未创建时的卷空间查询。
pub fn nearest_existing_ancestor(path: &Path) -> Result<PathBuf> {
    let mut current = absolutize(path)?;
    loop {
        match fs::symlink_metadata(&current) {
            Ok(_) => return Ok(current),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(Error::io(format!("stat {}", current.display()), &e)),
        }
        match current.parent() {
            Some(parent) => current = parent.to_path_buf(),
            None => {
                return Err(Error::new(
                    ErrorCode::InvalidPath,
                    format!("no existing ancestor for {}", path.display()),
                ));
            }
        }
    }
}

/// 把相对路径变为绝对路径，不要求目标存在；用于比较数据根与输出目录。
pub fn absolutize(path: &Path) -> Result<PathBuf> {
    if path.is_absolute() {
        Ok(normalize_lexical(path))
    } else {
        let cwd = std::env::current_dir().map_err(|e| Error::io("read current directory", &e))?;
        Ok(normalize_lexical(&cwd.join(path)))
    }
}

/// 词法规范化 `.` 与 `..`，不访问文件系统；安全比较必须建立在受控相对路径上。
fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// 安全地把清单键转成相对路径：拒绝绝对路径、反斜杠、冒号、空段和 `..`。
/// 这是阻止运行时包通过哈希清单逃逸到用户目录的最后一道词法检查。
pub fn safe_relative_path(relative: &str, context: &str) -> Result<PathBuf> {
    if relative.is_empty() || relative.contains('\0') {
        return Err(Error::new(
            ErrorCode::PathEscape,
            format!("{context}: empty or NUL path"),
        ));
    }
    if relative.starts_with('/')
        || relative.starts_with('\\')
        || relative.contains('\\')
        || relative.contains(':')
    {
        return Err(Error::new(
            ErrorCode::PathEscape,
            format!("{context}: absolute or Windows-specific path {relative:?}"),
        ));
    }
    let mut out = PathBuf::new();
    for part in relative.split('/') {
        if part.is_empty() || part == "." || part == ".." {
            return Err(Error::new(
                ErrorCode::PathEscape,
                format!("{context}: unsafe path segment in {relative:?}"),
            ));
        }
        if part.chars().any(|c| c.is_control()) {
            return Err(Error::new(
                ErrorCode::PathEscape,
                format!("{context}: control character in {relative:?}"),
            ));
        }
        out.push(part);
    }
    Ok(out)
}

/// 判断 `candidate` 是否位于 `root` 内（含 root 本身）。Windows 路径大小写不敏感，
/// 这里用统一分隔符和小写比较；只用于本组件生成的受控路径。
pub fn is_within(root: &Path, candidate: &Path) -> bool {
    let root_key = path_key(root);
    let candidate_key = path_key(candidate);
    candidate_key == root_key
        || candidate_key.starts_with(&(root_key + std::path::MAIN_SEPARATOR_STR))
}

/// 生成比较用的路径键：绝对化、折叠分隔符、Windows 下转小写。
fn path_key(path: &Path) -> String {
    let normalized = path
        .to_string_lossy()
        .replace('/', std::path::MAIN_SEPARATOR_STR);
    #[cfg(windows)]
    {
        normalized
            .trim_end_matches(std::path::MAIN_SEPARATOR)
            .to_lowercase()
    }
    #[cfg(not(windows))]
    {
        normalized
            .trim_end_matches(std::path::MAIN_SEPARATOR)
            .to_string()
    }
}

/// 比较两个已存在路径是否指向同一文件；先规范化，再按平台规则比较。
/// 硬链接无法仅靠路径识别，调用方应把它当作“可能相同”并保留谨慎。
pub fn same_canonical_path(a: &Path, b: &Path, context: &str) -> Result<bool> {
    let ca = canonicalize_existing(a, context)?;
    let cb = canonicalize_existing(b, context)?;
    Ok(path_key(&ca) == path_key(&cb))
}

/// 读取文件头部少量字节，用于识别 plist 是 XML 还是二进制格式。
pub fn read_head(path: &Path, max_bytes: usize) -> Result<Vec<u8>> {
    let mut file =
        File::open(path).map_err(|e| Error::io(format!("open {}", path.display()), &e))?;
    let mut buffer = vec![0_u8; max_bytes];
    let read = file
        .read(&mut buffer)
        .map_err(|e| Error::io(format!("read {}", path.display()), &e))?;
    buffer.truncate(read);
    Ok(buffer)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    /// 用唯一临时目录隔离每个测试，避免测试之间互相看到残留文件。
    fn unique_temp_dir() -> PathBuf {
        let dir = std::env::temp_dir().join(format!("taovm-restore-fsx-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&dir).expect("create temp dir");
        dir
    }

    /// 验证 create_new 在目标已存在时失败且保留原内容，这是不可覆盖约束的核心。
    #[test]
    fn json_new_refuses_existing_file() {
        let dir = unique_temp_dir();
        let path = dir.join("state.json");
        write_json_new(&path, &serde_json::json!({"value": 1})).expect("first write");
        let error = write_json_new(&path, &serde_json::json!({"value": 2})).expect_err("must fail");
        assert_eq!(error.code(), ErrorCode::PathConflict);
        let raw = fs::read_to_string(&path).expect("read original");
        assert!(raw.contains("\"value\": 1"));
        let _ = fs::remove_dir_all(&dir);
    }

    /// 发布新文件：先在同目录唯一临时文件写完并回读校验，再以不替换方式发布。
    ///
    /// 两个断言缺一不可：成功路径不留下临时文件；目标已存在时失败且原内容一字不改。
    #[test]
    fn publish_new_is_atomic_and_refuses_existing_file() {
        let dir = unique_temp_dir();
        let path = dir.join("manifest.json");
        write_json_publish_new(&path, &serde_json::json!({"value": 1})).expect("publish");
        let raw = fs::read_to_string(&path).expect("read");
        assert!(raw.contains("\"value\": 1"));
        let leftovers: Vec<_> = fs::read_dir(&dir)
            .expect("list")
            .flatten()
            .filter(|entry| entry.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(leftovers.is_empty(), "temporary file must be removed");

        let error = write_json_publish_new(&path, &serde_json::json!({"value": 2}))
            .expect_err("must not overwrite");
        assert_eq!(error.code(), ErrorCode::PathConflict);
        let raw = fs::read_to_string(&path).expect("read original");
        assert!(raw.contains("\"value\": 1"), "{raw}");
        let _ = fs::remove_dir_all(&dir);
    }

    /// 长文件摘要必须在 1 MiB 块边界响应取消，不能等整份文件读完。
    #[test]
    fn cancellable_hash_stops_at_a_block_boundary() {
        let dir = unique_temp_dir();
        let path = dir.join("large.bin");
        fs::write(&path, vec![0x5A_u8; 3 * 1024 * 1024]).expect("write fixture");
        let calls = std::sync::atomic::AtomicUsize::new(0);
        let error = sha256_file_with_cancel(&path, None, || {
            calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) >= 2
        })
        .expect_err("cancel must stop hashing");
        assert_eq!(error.code(), ErrorCode::Cancelled);
        assert!(
            calls.load(std::sync::atomic::Ordering::SeqCst) >= 3,
            "应在读完首个 1 MiB 块后于下一块边界取消"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    /// 验证安全相对路径拒绝目录穿越与 Windows 盘符，避免清单键写出数据根。
    #[test]
    fn safe_paths_reject_escapes() {
        assert!(safe_relative_path("../evil", "test").is_err());
        assert!(safe_relative_path("a/../../evil", "test").is_err());
        assert!(safe_relative_path("C:/evil", "test").is_err());
        assert!(safe_relative_path("a\\b", "test").is_err());
        assert!(safe_relative_path("a//b", "test").is_err());
        assert_eq!(
            safe_relative_path("firmware/stambha.efi", "test").expect("valid"),
            PathBuf::from("firmware").join("stambha.efi")
        );
    }

    /// 验证包含关系不会把同级 `abc-evil` 误判成 `abc` 的子目录。
    #[test]
    fn containment_is_component_aware() {
        let root = std::env::temp_dir().join("taovm-root");
        let abc = root.join("machines").join("abc");
        let abc_evil = root.join("machines").join("abc-evil");
        assert!(is_within(&root, &abc));
        assert!(is_within(&abc, &abc));
        assert!(!is_within(&abc, &abc_evil));
    }

    /// 验证原子替换保留目标文件位置且内容完整，模拟状态提交。
    #[test]
    fn atomic_json_replaces_owned_file() {
        let dir = unique_temp_dir();
        let path = dir.join("state.json");
        write_json_new(&path, &serde_json::json!({"revision": 1})).expect("initial");
        write_json_atomic(&path, &serde_json::json!({"revision": 2})).expect("update");
        let raw = fs::read_to_string(&path).expect("read");
        assert!(raw.contains("\"revision\": 2"));
        let _ = fs::remove_dir_all(&dir);
    }

    /// 验证哈希与字节数一致，并确认读取不会改变文件长度。
    #[test]
    fn hashes_file_without_modifying_it() {
        let dir = unique_temp_dir();
        let path = dir.join("payload.bin");
        let mut file = File::create(&path).expect("create");
        file.write_all(b"taovm").expect("write");
        drop(file);
        let digest = sha256_file(&path, None).expect("hash");
        assert_eq!(digest.bytes, 5);
        assert_eq!(digest.sha256.len(), 64);
        assert_eq!(fs::metadata(&path).expect("stat").len(), 5);
        let _ = fs::remove_dir_all(&dir);
    }

    /// 验证 Windows 规范化结果不带 `\\?\` 前缀，避免 MinGW 工具拒绝扩展路径。
    #[test]
    fn canonical_paths_are_not_verbatim() {
        let dir = unique_temp_dir();
        let canonical = canonicalize_existing(&dir, "test dir").expect("canonical");
        assert!(!canonical.to_string_lossy().starts_with(r"\\?\"));
        let _ = fs::remove_dir_all(&dir);
    }
}
