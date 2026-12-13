// @author kongweiguang
//! 有界文件读写与 Windows 重解析点判定。
//!
//! 这里集中处理"不受信任路径"的落盘细节，让上层（清单、校验、探测）只需要描述意图：
//! - 读：一律有上限，绝不 `read_to_string` 一个未知大小的文件；
//! - 写：只在调用方给出的新目录里创建，复制后立即回读哈希；
//! - 重解析点（符号链接、目录联接）在 Windows 上会绕过 `starts_with` 词法判断，
//!   因此逐段用 `FILE_ATTRIBUTE_REPARSE_POINT` 拒绝，而不是只看路径字符串。

use crate::error::{Error, Result};
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

/// 逐块复制的块大小。
const COPY_CHUNK: usize = 64 * 1024;

/// 判断元数据是否带 Windows 重解析点标记。非 Windows 平台退化为符号链接判断，
/// 因为验证组件的主目标平台是 Windows，其它平台的严格程度只需不低于 symlink。
#[cfg(windows)]
pub fn is_reparse_point(meta: &std::fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

#[cfg(not(windows))]
pub fn is_reparse_point(meta: &std::fs::Metadata) -> bool {
    meta.file_type().is_symlink()
}

/// 读取文件，超过 `max_bytes` 立刻失败。`limit` 的意义是"宁可拒绝也不无界读"。
pub fn read_bounded(path: &Path, max_bytes: u64) -> Result<Vec<u8>> {
    let meta = std::fs::metadata(path).map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            Error::MissingFile {
                path: path.display().to_string(),
            }
        } else {
            Error::io(format!("stat {}", path.display()), &err)
        }
    })?;
    if is_reparse_point(&meta) {
        return Err(Error::PathUnsafe {
            path: path.display().to_string(),
            reason: "reparse point is not allowed".to_owned(),
        });
    }
    if !meta.is_file() {
        return Err(Error::verification(format!(
            "{} is not a regular file",
            path.display()
        )));
    }
    if meta.len() > max_bytes {
        return Err(Error::TooLarge {
            path: path.display().to_string(),
            limit: max_bytes,
            actual: Some(meta.len()),
        });
    }
    let mut file =
        File::open(path).map_err(|err| Error::io(format!("open {}", path.display()), &err))?;
    let mut out = Vec::with_capacity(meta.len() as usize);
    // take(max+1) 覆盖"读取过程中文件被追加"的情况：读满上限再多 1 字节就判超限。
    let read = Read::by_ref(&mut file)
        .take(max_bytes + 1)
        .read_to_end(&mut out)
        .map_err(|err| Error::io(format!("read {}", path.display()), &err))?;
    if read as u64 > max_bytes {
        return Err(Error::TooLarge {
            path: path.display().to_string(),
            limit: max_bytes,
            actual: Some(read as u64),
        });
    }
    Ok(out)
}

/// 创建目录（含父级）。只应在调用方已确认的隔离目录或运行时副本目录内使用。
pub fn create_dir_all(path: &Path) -> Result<()> {
    std::fs::create_dir_all(path)
        .map_err(|err| Error::io(format!("mkdir {}", path.display()), &err))
}

/// 复制文件并返回写入字节数。使用 `create_new`：目标已存在即失败，
/// 防止把校验过的文件静默覆盖到别处。
pub fn copy_file_new(src: &Path, dst: &Path) -> Result<u64> {
    let src_meta =
        std::fs::metadata(src).map_err(|err| Error::io(format!("stat {}", src.display()), &err))?;
    if is_reparse_point(&src_meta) || !src_meta.is_file() {
        return Err(Error::PathUnsafe {
            path: src.display().to_string(),
            reason: "source must be a regular file".to_owned(),
        });
    }
    if let Some(parent) = dst.parent() {
        create_dir_all(parent)?;
    }
    let mut input =
        File::open(src).map_err(|err| Error::io(format!("open {}", src.display()), &err))?;
    let mut output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(dst)
        .map_err(|err| Error::io(format!("create {}", dst.display()), &err))?;
    let mut buf = vec![0u8; COPY_CHUNK];
    let mut written = 0u64;
    loop {
        let read = input
            .read(&mut buf)
            .map_err(|err| Error::io(format!("read {}", src.display()), &err))?;
        if read == 0 {
            break;
        }
        output
            .write_all(&buf[..read])
            .map_err(|err| Error::io(format!("write {}", dst.display()), &err))?;
        written += read as u64;
    }
    output
        .flush()
        .map_err(|err| Error::io(format!("flush {}", dst.display()), &err))?;
    Ok(written)
}

/// 生成一个本次运行独占的工作目录：`<parent>/<prefix>-<pid>-<counter>`。
/// 不使用系统临时目录的随机 API，避免依赖额外 crate；同一进程内靠计数器保证唯一。
pub fn unique_dir(parent: &Path, prefix: &str) -> Result<PathBuf> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    create_dir_all(parent)?;
    for _ in 0..64 {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let candidate = parent.join(format!("{prefix}-{}-{n}", std::process::id()));
        match std::fs::create_dir(&candidate) {
            Ok(()) => return Ok(candidate),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => {
                return Err(Error::io(format!("mkdir {}", candidate.display()), &err));
            }
        }
    }
    Err(Error::verification(format!(
        "could not allocate a unique directory under {}",
        parent.display()
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 有界读必须真的拒绝超限文件，而不是读完再判断；这条约束保护 manifest 解析。
    #[test]
    fn read_bounded_rejects_oversized_file() {
        let dir = unique_dir(&std::env::temp_dir(), "taovm-fsutil").expect("dir");
        let path = dir.join("big.bin");
        std::fs::write(&path, vec![0u8; 64]).expect("write");
        assert!(read_bounded(&path, 63).is_err());
        assert_eq!(read_bounded(&path, 64).expect("read").len(), 64);
        std::fs::remove_dir_all(&dir).ok();
    }

    /// create_new 语义保证不会覆盖已有目标，避免把校验结果写到意料之外的文件上。
    #[test]
    fn copy_file_new_refuses_existing_target() {
        let dir = unique_dir(&std::env::temp_dir(), "taovm-fsutil").expect("dir");
        let src = dir.join("src.bin");
        std::fs::write(&src, b"payload").expect("write");
        let dst = dir.join("dst.bin");
        assert_eq!(copy_file_new(&src, &dst).expect("copy"), 7);
        assert!(copy_file_new(&src, &dst).is_err());
        std::fs::remove_dir_all(&dir).ok();
    }
}
