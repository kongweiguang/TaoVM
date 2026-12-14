// @author kongweiguang
//! 窄 Windows 文件身份适配。
//!
//! 为什么需要本模块：共享目录的授权不能只绑定路径。Windows 上稳定身份是
//! `BY_HANDLE_FILE_INFORMATION` 里的卷序列号 + 文件索引，硬链接计数则来自
//! `FILE_STANDARD_INFO`；两者都只能从已打开句柄读取，std 的稳定 API 尚未
//! 提供。这里把 FFI 收在一个具体文件里，并使用
//! `FILE_FLAG_OPEN_REPARSE_POINT` 打开路径本身，避免检查时跟随链接。
//!
//! 约束：只在 `cfg(windows)` 编译；除本模块明确的删除处置、只读属性回退与
//! 已核验句柄的相对改名外不修改文件；不执行任何外部命令。机器目录安全清理也
//! 复用这里：每个目录/条目先以 no-follow 句柄打开且不共享 DELETE，从而在清理
//! 期间钉住对象、拒绝被替换为 junction/符号链接，并按句柄硬链接计数阻断树外
//! 硬链接。回滚/移入隔离区同样在钉住的根句柄上先核对完整清单再改名，消除
//! “核验后释放句柄、再按路径改名”的换入窗口。

#![allow(unsafe_code)]

use std::fs::{File, OpenOptions};
use std::io::{self, Read as _};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::path::Path;

use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, DELETE, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_READONLY,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_BASIC_INFO, FILE_DISPOSITION_FLAG_DELETE,
    FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE, FILE_DISPOSITION_INFO,
    FILE_DISPOSITION_INFO_EX, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES, FILE_RENAME_INFO, FILE_RENAME_INFO_0,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_STANDARD_INFO,
    FILE_WRITE_ATTRIBUTES, FileBasicInfo, FileDispositionInfo, FileDispositionInfoEx,
    FileRenameInfo, FileStandardInfo, GetFileInformationByHandle, GetFileInformationByHandleEx,
    SetFileInformationByHandle,
};

/// 一次句柄查询得到的稳定事实。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct WindowsFileInformation {
    /// 卷序列号。
    pub(crate) volume: u64,
    /// 文件索引；同一卷内唯一。
    pub(crate) file: u64,
    /// 硬链接数；普通文件 > 1 表示目录外可能还有同一份内容。
    pub(crate) links: u32,
    /// 创建时间（FILETIME）；与卷/索引一起防止文件 ID 被立即复用。
    pub(crate) created: u64,
    /// 是否为重解析点/链接。调用方必须拒绝，不跟随。
    pub(crate) reparse: bool,
    /// 是否为目录；清理递归必须与打开时的期望类型一致。
    pub(crate) directory: bool,
    /// 普通文件逻辑字节数；目录为 0。
    pub(crate) size: u64,
    /// Windows 文件属性位；只读回退需要保留其它属性。
    pub(crate) attributes: u32,
}

/// 打开路径本身而不是它指向的目标。
///
/// `FILE_FLAG_BACKUP_SEMANTICS` 让目录也能取得句柄；`FILE_FLAG_OPEN_REPARSE_POINT`
/// 让符号链接/目录联接返回链接自身的句柄，随后由 [`file_information`] 的
/// attributes 判定并拒绝。这里不授予写权限，也不请求删除共享。
pub(crate) fn open_no_follow(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        // 只请求属性访问，不要求文件内容可读；共享目录内可能有只写/无读权限
        // 的对象，身份检查不应因为“不能读内容”而误报或提前失败。
        .access_mode(0)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
}

/// 从已打开句柄读取稳定身份、链接数与重解析点属性。
///
/// 为什么分两次查询：`BY_HANDLE_FILE_INFORMATION` 提供卷/索引，但不提供
/// 准确的硬链接数；`FILE_STANDARD_INFO` 提供链接数。两次都基于同一句柄，
/// 中间不能被路径替换改变对象。
pub(crate) fn file_information(file: &File) -> io::Result<WindowsFileInformation> {
    let handle = file.as_raw_handle() as HANDLE;
    let mut basic = unsafe { std::mem::zeroed::<BY_HANDLE_FILE_INFORMATION>() };
    let ok = unsafe { GetFileInformationByHandle(handle, &mut basic) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut standard = unsafe { std::mem::zeroed::<FILE_STANDARD_INFO>() };
    let ok = unsafe {
        GetFileInformationByHandleEx(
            handle,
            FileStandardInfo,
            (&mut standard as *mut FILE_STANDARD_INFO).cast(),
            std::mem::size_of::<FILE_STANDARD_INFO>() as u32,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let file_index = (u64::from(basic.nFileIndexHigh) << 32) | u64::from(basic.nFileIndexLow);
    let created = (u64::from(basic.ftCreationTime.dwHighDateTime) << 32)
        | u64::from(basic.ftCreationTime.dwLowDateTime);
    let size = (u64::from(basic.nFileSizeHigh) << 32) | u64::from(basic.nFileSizeLow);
    Ok(WindowsFileInformation {
        volume: u64::from(basic.dwVolumeSerialNumber),
        file: file_index,
        links: standard.NumberOfLinks,
        created,
        reparse: basic.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0,
        directory: basic.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0,
        size,
        attributes: basic.dwFileAttributes,
    })
}

/// 以“打开路径本身且不共享 DELETE”的方式打开句柄，用于钉住目录/条目，
/// 阻止其它进程在检查与操作之间把它替换成 junction/符号链接或改名移走。
/// `access` 只包含本模块需要的最小权限；`directory` 决定是否使用目录句柄语义。
fn open_pinned(path: &Path, access: u32, directory: bool) -> io::Result<File> {
    let flags = FILE_FLAG_OPEN_REPARSE_POINT
        | if directory {
            FILE_FLAG_BACKUP_SEMANTICS
        } else {
            0
        };
    OpenOptions::new()
        .access_mode(access)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(flags)
        .open(path)
}

/// 清理/预检扫描使用的只读句柄：读取属性与身份，同时排除 DELETE 共享以钉住对象。
/// 不读取文件内容，也不修改任何属性。
pub(crate) fn open_pinned_inspect(path: &Path) -> io::Result<File> {
    open_pinned(path, FILE_READ_ATTRIBUTES, true)
}

/// 打开需要递归清理的目录句柄：请求 DELETE 以在关闭时删除目录本身，
/// 同时钉住目录直到所有子条目处理完。
pub(crate) fn open_pinned_dir_for_delete(path: &Path) -> io::Result<File> {
    open_pinned(
        path,
        DELETE | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES | FILE_LIST_DIRECTORY,
        true,
    )
}

/// 打开待删除普通文件句柄：请求 DELETE 与写属性权限（只用于旧系统回退清除
/// 只读位），排除 DELETE 共享以防路径在处置前被替换。
pub(crate) fn open_pinned_file_for_delete(path: &Path) -> io::Result<File> {
    open_pinned(
        path,
        DELETE | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES,
        false,
    )
}

/// 仅用于钉住根目录的祖先，防止顶层隔离目录路径解析被父目录软链/改名改写。
/// 不请求 DELETE，避免对祖先目录做过强权限要求；share 排除 DELETE 仍会
/// 阻止其它进程重命名/删除该祖先目录。
pub(crate) fn open_pinned_ancestor(path: &Path) -> io::Result<File> {
    open_pinned(path, FILE_READ_ATTRIBUTES, true)
}

/// 以只读、no-follow 且排除 DELETE 共享的句柄读取小文件内容（仅用于归属标记等
/// 固定小文件）；限制最大字节数，避免恶意超大文件拖垮内存。
///
/// 根目录句柄已钉住期间，用该句柄读取可以证明读到的是当前树内的普通文件，
/// 而不是清理前被替换的链接/重解析点。
pub(crate) fn read_pinned_file_bytes(path: &Path, max_bytes: usize) -> io::Result<Vec<u8>> {
    // 读标记时调用方通常已持有同路径的删除/检查句柄（其共享模式排除
    // DELETE）；这里共享模式需兼容该句柄已获得的写入属性/DELETE 访问，
    // 防重命名由调用方已持有的 no-follow 句柄继续承担。
    let file = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    let info = file_information(&file)?;
    if info.reparse || info.directory {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "拒绝通过链接、重解析点或目录读取归属内容",
        ));
    }
    let mut bytes = Vec::new();
    file.take(max_bytes as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "文件超过允许的大小上限",
        ));
    }
    Ok(bytes)
}

/// 在已打开并核验过身份的目录句柄上原子改名，目标已存在时失败而不覆盖。
///
/// 为什么不调用 `std::fs::rename`：路径改名会重新打开源路径，给已核验目录
/// 在改名前的换入留下窗口；本函数直接对已钉住且持有 DELETE 权限的句柄调用
/// `SetFileInformationByHandle(FileRenameInfo)`，目标父目录另由调用方句柄钉住，
/// 名称冲突时系统拒绝覆盖而非替换。
///
/// 仅用于受管删除目标在数据根内的移入隔离区/回滚，不执行递归或跨卷操作。
pub(crate) fn rename_pinned_handle(
    file: &File,
    info: &WindowsFileInformation,
    destination: &Path,
) -> io::Result<()> {
    use std::os::windows::ffi::OsStrExt as _;
    if info.reparse || !info.directory {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "只允许对已验证的真实目录句柄执行改名",
        ));
    }
    let wide: Vec<u16> = destination.as_os_str().encode_wide().collect();
    if wide.is_empty() || wide.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "改名目标路径为空或包含非法字符",
        ));
    }
    let name_offset = std::mem::offset_of!(FILE_RENAME_INFO, FileName);
    let name_bytes = wide.len().saturating_mul(std::mem::size_of::<u16>());
    // 额外保留 UTF-16 NUL 终止符，避免不同名称长度恰好对齐时内核/兼容层
    // 继续读取缓冲区尾部造成目标路径不确定。
    let total_bytes = name_offset
        .saturating_add(name_bytes)
        .saturating_add(std::mem::size_of::<u16>());
    if total_bytes > u32::MAX as usize {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "改名目标路径超过 API 长度上限",
        ));
    }
    // 以 usize 分配保证 FILE_RENAME_INFO 指针对齐；缓冲区只在本调用内使用。
    let words = total_bytes.div_ceil(std::mem::size_of::<usize>());
    let mut buffer = vec![0usize; words];
    let pointer = buffer.as_mut_ptr().cast::<u8>();
    let handle = file.as_raw_handle() as HANDLE;
    let ok = unsafe {
        let header = pointer.cast::<FILE_RENAME_INFO>();
        (*header).Anonymous = FILE_RENAME_INFO_0 { ReplaceIfExists: 0 };
        (*header).RootDirectory = 0 as HANDLE;
        (*header).FileNameLength = name_bytes as u32;
        std::ptr::copy_nonoverlapping(
            wide.as_ptr(),
            pointer.add(name_offset).cast::<u16>(),
            wide.len(),
        );
        SetFileInformationByHandle(handle, FileRenameInfo, pointer.cast(), total_bytes as u32)
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// 对已打开且验证过的句柄设置删除处置；只在该句柄关闭时删除对象。
///
/// 根因说明：路径式 `remove_file`/`remove_dir` 会重新解析中间目录，若目录在
/// 检查后被替换为 junction，就会删除树外内容。这里始终基于已钉住的句柄，并
/// 优先使用 `FileDispositionInfoEx` 的 `IGNORE_READONLY_ATTRIBUTE`，不再按路径
/// 清除硬链接共享的只读属性；旧系统不支持时回退到句柄级 FileBasicInfo 清位
/// 再设置传统 disposition，整个过程都不跟随链接。
pub(crate) fn mark_handle_for_delete(file: &File, info: &WindowsFileInformation) -> io::Result<()> {
    if info.reparse {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "拒绝删除链接或重解析点",
        ));
    }
    let handle = file.as_raw_handle() as HANDLE;
    let disposition = FILE_DISPOSITION_INFO_EX {
        Flags: FILE_DISPOSITION_FLAG_DELETE | FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE,
    };
    let ok = unsafe {
        SetFileInformationByHandle(
            handle,
            FileDispositionInfoEx,
            (&disposition as *const FILE_DISPOSITION_INFO_EX).cast(),
            std::mem::size_of::<FILE_DISPOSITION_INFO_EX>() as u32,
        )
    };
    if ok != 0 {
        return Ok(());
    }
    let first_error = io::Error::last_os_error();
    // 旧系统可能不支持 FileDispositionInfoEx；回退前只清除当前句柄对象自己的
    // 只读位（已按句柄验证无树外硬链接），保留目录/隐藏/系统等其它属性。
    if info.attributes & FILE_ATTRIBUTE_READONLY != 0 {
        let basic = FILE_BASIC_INFO {
            CreationTime: 0,
            LastAccessTime: 0,
            LastWriteTime: 0,
            ChangeTime: 0,
            FileAttributes: info.attributes & !FILE_ATTRIBUTE_READONLY,
        };
        let ok = unsafe {
            SetFileInformationByHandle(
                handle,
                FileBasicInfo,
                (&basic as *const FILE_BASIC_INFO).cast(),
                std::mem::size_of::<FILE_BASIC_INFO>() as u32,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
    }
    let fallback = FILE_DISPOSITION_INFO { DeleteFile: 1 };
    let ok = unsafe {
        SetFileInformationByHandle(
            handle,
            FileDispositionInfo,
            (&fallback as *const FILE_DISPOSITION_INFO).cast(),
            std::mem::size_of::<FILE_DISPOSITION_INFO>() as u32,
        )
    };
    if ok != 0 {
        Ok(())
    } else {
        let error = io::Error::last_os_error();
        // 若回退也失败，保留更有信息量的错误；两者都表明没有完成删除。
        if error.raw_os_error() == first_error.raw_os_error() {
            Err(error)
        } else {
            Err(io::Error::new(
                error.kind(),
                format!("{first_error}; fallback: {error}"),
            ))
        }
    }
}
