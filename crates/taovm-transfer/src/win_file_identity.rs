// @author kongweiguang
//! 窄 Windows 文件身份适配。
//!
//! 为什么需要本模块：共享目录的授权不能只绑定路径。Windows 上稳定身份是
//! `BY_HANDLE_FILE_INFORMATION` 里的卷序列号 + 文件索引，硬链接计数则来自
//! `FILE_STANDARD_INFO`；两者都只能从已打开句柄读取，std 的稳定 API 尚未
//! 提供。这里把 FFI 收在一个具体文件里，并使用
//! `FILE_FLAG_OPEN_REPARSE_POINT` 打开路径本身，避免检查时跟随链接。
//!
//! 约束：只在 `cfg(windows)` 编译；只读查询，不修改文件；只暴露
//! [`file_information`] 与 [`open_no_follow`]；不执行任何外部命令。

#![allow(unsafe_code)]

use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::path::Path;

use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_STANDARD_INFO, FileStandardInfo, GetFileInformationByHandle,
    GetFileInformationByHandleEx,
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
    Ok(WindowsFileInformation {
        volume: u64::from(basic.dwVolumeSerialNumber),
        file: file_index,
        links: standard.NumberOfLinks,
        created,
        reparse: basic.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0,
    })
}
