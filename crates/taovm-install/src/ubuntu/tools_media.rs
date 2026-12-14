// @author kongweiguang
//!
//! Ubuntu Continue 显式选择的 Tools 只读 ISO：按当前 schema 完整校验、按机器隔离
//! 持久化选择记录，并在每次启动前重新复核同一份字节。
//!
//! 设计约束：
//! - 复用 `taovm_linux_media::verify_iso_file_cancellable`（与 `cargo xtask
//!   linux-media verify` 同一解析器），不复制 ISO/ELF/模板/schema 校验，也不让产品
//!   依赖 xtask；
//! - 只接受普通、非链接 `.iso` 且旁挂 `.sha256` 与包内 `SHA256SUMS`/`manifest.json`
//!   全部通过；清单自称的包身份/签名状态只是待校验输入，未被验证前不保存；
//! - 选择记录只写 `<machine-dir>/ubuntu/tools-media.json`，不复制 ISO、不执行介质
//!   内程序、不创建任何配对授权；移除只删除本机选择记录，不删除用户 ISO；
//! - 校验失败不覆盖此前已验证的选择；取消在写入选择记录前检查，避免半写入状态。

use super::verify::verify_media_identity;
use crate::cancel::InstallCancelToken;
use crate::error::{Result, blocked};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use taovm_linux_media::{
    CURRENT_MANIFEST_SCHEMA, UNSIGNED_SIGNATURE_NOTE, VerifyIsoError, verify_iso_file_cancellable,
};
use taovm_restore::ErrorCode;
use taovm_restore::fsx;

/// 本机 Tools 只读介质选择记录 schema；字段语义变化时必须递增。记录不是 ISO
/// 的信任根，只是绑定用户选择过的路径与实际校验得到的摘要，启动前仍会重新完整校验。
pub const UBUNTU_TOOLS_MEDIA_SCHEMA: u32 = 1;
/// 每台机器自己的选择记录相对机器目录的位置；不放在共享数据根，避免多机串用。
pub const UBUNTU_TOOLS_MEDIA_FILE: &str = "ubuntu/tools-media.json";
pub const MAX_TOOLS_MEDIA_RECORD_BYTES: u64 = 64 * 1024;
const MANIFEST_RECORD_NAME: &str = "tools-media.json";

/// 一台 Ubuntu 机器显式选择的 Tools 只读 ISO 记录。
///
/// 字段全部来自实际文件读取/计算后的校验结果；`path` 必须是绝对路径，但每次启动
/// 仍重新校验当前字节，不能只凭这份缓存跳过验证。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UbuntuToolsMediaSelection {
    pub schema: u32,
    /// 用户通过文件选择器明确选中的 ISO 绝对路径。
    pub path: String,
    pub size_bytes: u64,
    pub iso_sha256: String,
    pub manifest_schema: u32,
    pub manifest_sha256: String,
    pub version: String,
    pub signature_status: String,
    pub signature_reason: String,
}

impl UbuntuToolsMediaSelection {
    /// 记录结构与固定契约自检；损坏记录不能被当成“没有选择”。
    pub fn validate(&self) -> Result<()> {
        if self.schema != UBUNTU_TOOLS_MEDIA_SCHEMA {
            return Err(blocked(
                ErrorCode::StateCorrupt,
                format!("Tools 只读介质选择记录 schema {} 不受支持", self.schema),
                "移除这台机器的 Tools 只读介质选择后重新选择；不要手工编辑记录",
            ));
        }
        if self.path.is_empty() || self.path.contains('\0') {
            return Err(blocked(
                ErrorCode::StateCorrupt,
                "Tools 只读介质选择记录缺少有效路径",
                "移除后重新选择经校验的 Tools 只读 ISO",
            ));
        }
        let path = Path::new(&self.path);
        if !path.is_absolute() || path.file_name().is_none() {
            return Err(blocked(
                ErrorCode::StateCorrupt,
                "Tools 只读介质选择记录不是绝对文件路径",
                "移除后重新选择经校验的 Tools 只读 ISO",
            ));
        }
        fsx::validate_sha256_hex(&self.iso_sha256, "Tools ISO 摘要")?;
        fsx::validate_sha256_hex(&self.manifest_sha256, "Tools 清单摘要")?;
        if self.size_bytes == 0 {
            return Err(blocked(
                ErrorCode::StateCorrupt,
                "Tools 只读介质选择记录的 ISO 大小为 0",
                "移除后重新选择经校验的 Tools 只读 ISO",
            ));
        }
        if self.manifest_schema != CURRENT_MANIFEST_SCHEMA {
            return Err(blocked(
                ErrorCode::StateCorrupt,
                format!(
                    "Tools 只读介质选择记录 schema {} 与当前 schema {CURRENT_MANIFEST_SCHEMA} 不一致",
                    self.manifest_schema
                ),
                "用当前 Linux 打包工具重新生成并验证介质后再选择",
            ));
        }
        if self.signature_status != "unsigned" || self.signature_reason != "no-signing-certificate"
        {
            return Err(blocked(
                ErrorCode::StateCorrupt,
                "Tools 只读介质选择记录不是已校验的开发未签名状态",
                "用当前 Linux 打包工具重新生成并验证介质后再选择",
            ));
        }
        if self.version.is_empty()
            || self.version.len() > 64
            || !self
                .version
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-'))
        {
            return Err(blocked(
                ErrorCode::StateCorrupt,
                "Tools 只读介质选择记录的版本号不合法",
                "移除后重新选择经校验的 Tools 只读 ISO",
            ));
        }
        Ok(())
    }
}

/// 选择记录文件路径。
pub fn tools_media_record_path(machine_dir: &Path) -> PathBuf {
    machine_dir.join(UBUNTU_TOOLS_MEDIA_FILE)
}

/// 校验机器目录与其 `ubuntu` 子目录都是真实目录，拒绝链接/重解析点。
///
/// 为什么安装层也要重复检查：Manager 的 `verify_machine_dir` 负责 marker 与 UUID
/// 归属，但本模块可被单独调用，且从哈希检查到写盘之间目录可能被替换。返回的
/// `Some(ubuntu)` 保证路径只经过真实目录；`None` 表示允许缺失且尚未创建 `ubuntu`。
fn verified_ubuntu_dir(
    machine_dir: &Path,
    allow_machine_missing: bool,
    create_ubuntu: bool,
) -> Result<Option<PathBuf>> {
    let machine_metadata = match std::fs::symlink_metadata(machine_dir) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound && allow_machine_missing => {
            return Ok(None);
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(blocked(
                ErrorCode::PathConflict,
                format!("机器目录不存在：{}", machine_dir.display()),
                "检查数据根；不要把机器目录指向其它位置",
            ));
        }
        Err(error) => {
            return Err(blocked(
                ErrorCode::Io,
                format!("读取机器目录 {} 失败：{error}", machine_dir.display()),
                "检查数据根权限",
            ));
        }
    };
    if fsx::is_link_like(&machine_metadata) || !machine_metadata.is_dir() {
        return Err(blocked(
            ErrorCode::PathConflict,
            format!("机器目录不是真实目录：{}", machine_dir.display()),
            "检查数据根；不要把机器目录指向其它位置",
        ));
    }
    let directory = machine_dir.join("ubuntu");
    match std::fs::symlink_metadata(&directory) {
        Ok(metadata) => {
            if fsx::is_link_like(&metadata) || !metadata.is_dir() {
                return Err(blocked(
                    ErrorCode::PathConflict,
                    format!("{} 不是真实目录", directory.display()),
                    "检查机器目录；不要用链接重定向 Tools 介质选择记录",
                ));
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound && !create_ubuntu => {
            return Ok(None);
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            match std::fs::create_dir(&directory) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => {
                    return Err(blocked(
                        ErrorCode::Io,
                        format!("创建 {} 失败：{error}", directory.display()),
                        "确认机器目录可写",
                    ));
                }
            }
            let metadata = std::fs::symlink_metadata(&directory).map_err(|error| {
                blocked(
                    ErrorCode::Io,
                    format!("读取 {} 失败：{error}", directory.display()),
                    "检查机器目录权限",
                )
            })?;
            if fsx::is_link_like(&metadata) || !metadata.is_dir() {
                return Err(blocked(
                    ErrorCode::PathConflict,
                    format!("{} 不是真实目录", directory.display()),
                    "检查机器目录；不要用链接重定向 Tools 介质选择记录",
                ));
            }
        }
        Err(error) => {
            return Err(blocked(
                ErrorCode::Io,
                format!("读取 {} 失败：{error}", directory.display()),
                "检查机器目录权限",
            ));
        }
    }
    // 创建子目录后再次核对机器目录本身，确保返回前没有变成链接/重解析点。
    let machine_metadata = std::fs::symlink_metadata(machine_dir).map_err(|error| {
        blocked(
            ErrorCode::Io,
            format!("读取机器目录 {} 失败：{error}", machine_dir.display()),
            "检查数据根权限",
        )
    })?;
    if fsx::is_link_like(&machine_metadata) || !machine_metadata.is_dir() {
        return Err(blocked(
            ErrorCode::PathConflict,
            format!("机器目录不是真实目录：{}", machine_dir.display()),
            "检查数据根；不要把机器目录指向其它位置",
        ));
    }
    Ok(Some(directory))
}

/// 检查选择记录路径立即可安全写入：父链真实且记录位为空或普通文件。
fn ensure_record_target_writable(machine_dir: &Path) -> Result<()> {
    let Some(directory) = verified_ubuntu_dir(machine_dir, false, false)? else {
        return Ok(());
    };
    let path = directory.join(MANIFEST_RECORD_NAME);
    match std::fs::symlink_metadata(&path) {
        Ok(metadata) => {
            if fsx::is_link_like(&metadata) || !metadata.is_file() {
                return Err(blocked(
                    ErrorCode::PathConflict,
                    format!("Tools 只读介质选择记录不是普通文件：{}", path.display()),
                    "先移除该链接/特殊文件后重新选择；TaoVM 不会跟随它写入",
                ));
            }
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(blocked(
            ErrorCode::Io,
            format!("读取 Tools 只读介质选择记录失败：{error}"),
            "检查机器目录权限",
        )),
    }
}

/// 选择入口当前是否可用：机器目录链真实且记录位可安全替换。
///
/// 损坏为链接/目录的记录不能原地覆盖，必须先由移除入口（或用户）安全清理；
/// 状态页据此不显示必失败的选择/移除按钮。
pub fn tools_media_storage_ready(machine_dir: &Path) -> bool {
    ensure_record_target_writable(machine_dir).is_ok()
}

/// 记录位是否可安全移除：普通文件或链接本身（不跟随目标），普通目录不可。
pub fn tools_media_record_clearable(machine_dir: &Path) -> bool {
    let Ok(Some(directory)) = verified_ubuntu_dir(machine_dir, false, false) else {
        return false;
    };
    match std::fs::symlink_metadata(directory.join(MANIFEST_RECORD_NAME)) {
        Ok(metadata) => fsx::is_link_like(&metadata) || metadata.is_file(),
        Err(_) => false,
    }
}

/// 读取这台机器的 Tools ISO 选择记录；缺失返回 `None`，损坏/链接必须报错。
pub fn read_tools_media(machine_dir: &Path) -> Result<Option<UbuntuToolsMediaSelection>> {
    let Some(directory) = verified_ubuntu_dir(machine_dir, true, false)? else {
        return Ok(None);
    };
    let path = directory.join(MANIFEST_RECORD_NAME);
    match std::fs::symlink_metadata(&path) {
        Ok(metadata) => {
            if fsx::is_link_like(&metadata) || !metadata.is_file() {
                return Err(blocked(
                    ErrorCode::PathConflict,
                    format!("Tools 只读介质选择记录不是普通文件：{}", path.display()),
                    "移除后重新选择；不要让记录指向宿主其它文件",
                ));
            }
            if metadata.len() > MAX_TOOLS_MEDIA_RECORD_BYTES {
                return Err(blocked(
                    ErrorCode::StateCorrupt,
                    "Tools 只读介质选择记录异常过大",
                    "移除后重新选择；不要向记录写入额外内容",
                ));
            }
            let selection: UbuntuToolsMediaSelection =
                fsx::read_json(&path, MAX_TOOLS_MEDIA_RECORD_BYTES)?;
            selection.validate()?;
            Ok(Some(selection))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(blocked(
            ErrorCode::Io,
            format!("读取 Tools 只读介质选择记录失败：{error}"),
            "检查机器目录权限",
        )),
    }
}

/// 校验用户新选择的 Tools ISO，返回待提交选择记录但不写盘。
///
/// Manager 在完整哈希前后都要重新核对机器目录 marker、活动权限与选择记录位；
/// 因此将“只读验证”与“提交写入”拆开，避免检查与写入之间目录/会话被改变。
pub fn prepare_tools_media_selection(
    machine_dir: &Path,
    iso_path: &Path,
    cancel: &InstallCancelToken,
) -> Result<UbuntuToolsMediaSelection> {
    if cancel.is_cancelled() {
        return Err(blocked(
            ErrorCode::Cancelled,
            "已取消校验 Tools 只读 ISO",
            "重新选择并校验；此前已通过校验的选择未被替换",
        ));
    }
    // 进入长哈希前先确认机器目录链与记录位可写；哈希后由 Manager/写入函数再核对。
    let _ = verified_ubuntu_dir(machine_dir, false, false)?;
    ensure_record_target_writable(machine_dir)?;
    if !iso_path.is_absolute() {
        return Err(blocked(
            ErrorCode::InvalidPath,
            format!("Tools 只读 ISO 必须是绝对路径：{}", iso_path.display()),
            "通过文件选择器选择一个经 TaoVM Linux 打包工具生成并校验的 .iso 文件",
        ));
    }
    let path_text = iso_path.to_str().ok_or_else(|| {
        blocked(
            ErrorCode::InvalidPath,
            "Tools 只读 ISO 路径不是 UTF-8",
            "将介质放在可表示的本地路径后重新选择",
        )
    })?;
    if path_text.contains('\0') || path_text.contains('\n') || path_text.contains('\r') {
        return Err(blocked(
            ErrorCode::InvalidPath,
            "Tools 只读 ISO 路径包含控制字符",
            "重新选择本地普通文件",
        ));
    }
    let verification = verify_iso_file_cancellable(iso_path, || cancel.is_cancelled()).map_err(
        |error| match error {
            VerifyIsoError::Cancelled => blocked(
                ErrorCode::Cancelled,
                "已取消校验 Tools 只读 ISO",
                "重新选择并校验；此前已通过校验的选择未被替换",
            ),
            VerifyIsoError::Rejected(reason) => blocked(
                ErrorCode::MediaReceiptMismatch,
                format!("Tools 只读 ISO 校验失败：{reason}"),
                "只选择经 cargo xtask linux-media 生成并通过当前 schema 2 完整校验的 ISO；不要修改 ISO 或旁挂 .sha256",
            ),
        },
    )?;
    if verification.schema != CURRENT_MANIFEST_SCHEMA
        || verification.signature_status != "unsigned"
        || verification.signature_reason != "no-signing-certificate"
    {
        return Err(blocked(
            ErrorCode::MediaReceiptMismatch,
            "Tools 只读 ISO 的清单 schema 或未签名状态与当前契约不一致",
            "用当前 Linux 打包工具重新生成并验证介质后再选择",
        ));
    }
    let Some(iso_sha256) = verification.iso_sha256 else {
        return Err(blocked(
            ErrorCode::MediaReceiptMismatch,
            "Tools 只读 ISO 校验未返回实际摘要",
            "重新选择并校验 ISO 文件",
        ));
    };
    let Some(size_bytes) = verification.iso_size_bytes else {
        return Err(blocked(
            ErrorCode::MediaReceiptMismatch,
            "Tools 只读 ISO 校验未返回实际大小",
            "重新选择并校验 ISO 文件",
        ));
    };
    // 与安装介质/系统盘共用同一条路径边界：ISO 不能在机器目录内，避免把可写
    // 机器目录里的文件伪装成只读介质。
    verify_media_identity(machine_dir, Some(iso_path), None)?;
    if cancel.is_cancelled() {
        return Err(blocked(
            ErrorCode::Cancelled,
            "已取消校验 Tools 只读 ISO",
            "重新选择并校验；此前已通过校验的选择未被替换",
        ));
    }
    let selection = UbuntuToolsMediaSelection {
        schema: UBUNTU_TOOLS_MEDIA_SCHEMA,
        path: path_text.to_owned(),
        size_bytes,
        iso_sha256,
        manifest_schema: verification.schema,
        manifest_sha256: verification.manifest_sha256,
        version: verification.version,
        signature_status: verification.signature_status,
        signature_reason: verification.signature_reason,
    };
    selection.validate()?;
    Ok(selection)
}

/// 提交已校验的选择记录；再次核对机器目录链与记录位，拒绝跟随链接/覆盖目录。
///
/// 与 `prepare_tools_media_selection` 分开是刻意设计：完整 ISO 哈希可能耗时，
/// 调用方必须在检查与真正落盘之间重新核对权限、目录身份与取消，避免旧检查结果
/// 被用于写入已变化的路径。
pub fn write_tools_media_selection(
    machine_dir: &Path,
    selection: &UbuntuToolsMediaSelection,
) -> Result<()> {
    selection.validate()?;
    write_tools_media(machine_dir, selection)
}

/// 校验用户新选择的 Tools ISO 并原子替换本机选择记录。
///
/// 只有完整校验通过且取消未发生时才写记录；失败或取消保留旧选择。这里只读 ISO
/// 字节并写本机 JSON 记录，不执行介质中的程序、不挂载 ISO、不生成配对授权。
pub fn select_tools_media(
    machine_dir: &Path,
    iso_path: &Path,
    cancel: &InstallCancelToken,
) -> Result<UbuntuToolsMediaSelection> {
    let selection = prepare_tools_media_selection(machine_dir, iso_path, cancel)?;
    if cancel.is_cancelled() {
        return Err(blocked(
            ErrorCode::Cancelled,
            "已取消校验 Tools 只读 ISO",
            "重新选择并校验；此前已通过校验的选择未被替换",
        ));
    }
    write_tools_media_selection(machine_dir, &selection)?;
    Ok(selection)
}

/// 原子写入本机选择记录；拒绝覆盖链接/非普通文件，保证不会顺着链接写宿主其它路径。
fn write_tools_media(machine_dir: &Path, selection: &UbuntuToolsMediaSelection) -> Result<()> {
    ensure_record_target_writable(machine_dir)?;
    let directory = verified_ubuntu_dir(machine_dir, false, true)?
        .ok_or_else(|| blocked(ErrorCode::PathConflict, "机器目录不存在", "检查数据根"))?;
    let path = directory.join(MANIFEST_RECORD_NAME);
    // 创建 ubuntu 目录后再检查记录位与父链，落盘前保持与检查结果一致。
    ensure_record_target_writable(machine_dir)?;
    let current = verified_ubuntu_dir(machine_dir, false, false)?
        .ok_or_else(|| blocked(ErrorCode::PathConflict, "机器目录不存在", "检查数据根"))?;
    if current != directory {
        return Err(blocked(
            ErrorCode::PathConflict,
            "Tools 只读介质目录在写入前发生变化",
            "重新选择 Tools 只读 ISO",
        ));
    }
    fsx::write_json_atomic(&path, selection)
}

/// 只移除链接本身，不跟随到目标；Windows 目录链接/联接用 remove_dir 仅删重解析点。
fn remove_record_link(path: &Path) -> Result<()> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(file_error) => match std::fs::remove_dir(path) {
            Ok(()) => Ok(()),
            Err(directory_error) => Err(blocked(
                ErrorCode::Io,
                format!(
                    "移除 Tools 只读介质记录链接失败：{file_error}（目录链接：{directory_error}）"
                ),
                "确认机器目录权限；TaoVM 只移除链接本身，不跟随目标",
            )),
        },
    }
}

/// 移除本机 Tools 只读介质选择记录；只删除记录本身，绝不删除用户选择的 ISO。
///
/// 普通文件直接删除；链接/重解析点只移除链接入口而不跟随目标。普通目录或其他
/// 特殊文件不能安全移除，明确拒绝而不是递归删除未知内容。
pub fn clear_tools_media(machine_dir: &Path) -> Result<()> {
    let Some(directory) = verified_ubuntu_dir(machine_dir, true, false)? else {
        return Ok(());
    };
    let path = directory.join(MANIFEST_RECORD_NAME);
    match std::fs::symlink_metadata(&path) {
        Ok(metadata) => {
            if fsx::is_link_like(&metadata) {
                let current = verified_ubuntu_dir(machine_dir, false, false)?;
                if current.as_deref() != Some(directory.as_path()) {
                    return Ok(());
                }
                remove_record_link(&path)
            } else if metadata.is_file() {
                let current = verified_ubuntu_dir(machine_dir, false, false)?;
                if current.as_deref() != Some(directory.as_path()) {
                    return Ok(());
                }
                match std::fs::remove_file(&path) {
                    Ok(()) => Ok(()),
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
                    Err(error) => Err(blocked(
                        ErrorCode::Io,
                        format!("移除 Tools 只读介质选择记录失败：{error}"),
                        "确认机器目录可写；不会删除用户 ISO 文件",
                    )),
                }
            } else {
                Err(blocked(
                    ErrorCode::PathConflict,
                    format!(
                        "Tools 只读介质选择记录不是普通文件或链接：{}；不能安全移除",
                        path.display()
                    ),
                    "检查机器目录；TaoVM 不会递归删除目录或特殊文件",
                ))
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(blocked(
            ErrorCode::Io,
            format!("读取 Tools 只读介质选择记录失败：{error}"),
            "检查机器目录权限",
        )),
    }
}

/// 启动前重新完整校验已选择介质，并与选择记录逐项绑定。
///
/// 返回的仍是选择记录（实际摘要已与现场计算值比较一致）；任何字节/schema/版本/
/// 未签名状态变化都拒绝启动，而不是静默不挂载或使用缓存摘要。
pub fn verify_selected_tools_media(
    machine_dir: &Path,
    selection: &UbuntuToolsMediaSelection,
    cancel: &InstallCancelToken,
) -> Result<UbuntuToolsMediaSelection> {
    selection.validate()?;
    let _ = verified_ubuntu_dir(machine_dir, false, false)?;
    if cancel.is_cancelled() {
        return Err(blocked(
            ErrorCode::Cancelled,
            "已取消复核 Tools 只读 ISO",
            "重新启动并等待校验完成",
        ));
    }
    let path = Path::new(&selection.path);
    let verification = verify_iso_file_cancellable(path, || cancel.is_cancelled()).map_err(
        |error| match error {
            VerifyIsoError::Cancelled => blocked(
                ErrorCode::Cancelled,
                "已取消复核 Tools 只读 ISO",
                "重新启动并等待校验完成",
            ),
            VerifyIsoError::Rejected(reason) => blocked(
                ErrorCode::MediaReceiptMismatch,
                format!("Tools 只读 ISO 启动前复核失败：{reason}"),
                "重新选择或移除 Tools 只读介质后重试；不会用已变化/未经校验的介质启动",
            ),
        },
    )?;
    if verification.schema != selection.manifest_schema
        || verification.iso_sha256.as_deref() != Some(selection.iso_sha256.as_str())
        || verification.iso_size_bytes != Some(selection.size_bytes)
        || verification.manifest_sha256 != selection.manifest_sha256
        || verification.version != selection.version
        || verification.signature_status != selection.signature_status
        || verification.signature_reason != selection.signature_reason
    {
        return Err(blocked(
            ErrorCode::MediaReceiptMismatch,
            "所选 Tools 只读 ISO 的内容或清单已与选择时不同",
            "重新选择或移除 Tools 只读介质后重试；TaoVM 不会信任变化后的介质",
        ));
    }
    verify_media_identity(machine_dir, Some(path), None)?;
    Ok(selection.clone())
}

/// 轻量检查已选文件是否仍是原大小/普通非链接文件；不代替启动前完整校验。
///
/// 状态页只用来提前提示文件缺失/明显变化，避免每次刷新都哈希数百 MiB；真正启动前
/// 仍调用 `verify_selected_tools_media` 逐字节校验。
pub fn lightweight_tools_media_problem(selection: &UbuntuToolsMediaSelection) -> Option<String> {
    let path = Path::new(&selection.path);
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(_) => return Some("所选 Tools 只读 ISO 已不存在或无法读取；重新选择或移除".to_owned()),
    };
    if fsx::is_link_like(&metadata) {
        return Some("所选 Tools 只读 ISO 已变成链接/重解析点；重新选择或移除".to_owned());
    }
    if !metadata.is_file() {
        return Some("所选 Tools 只读 ISO 不再是普通文件；重新选择或移除".to_owned());
    }
    if metadata.len() != selection.size_bytes {
        return Some("所选 Tools 只读 ISO 大小已变化；重新选择或移除".to_owned());
    }
    None
}

/// 对外展示的固定未签名提示，避免界面/文档各自拼出可能被误解为“已签名”的文案。
pub const TOOLS_MEDIA_UNSIGNED_NOTE: &str = UNSIGNED_SIGNATURE_NOTE;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// 隔离临时目录；测试结束只清理本次临时文件，不触碰用户数据或 ISO 原文件。
    struct TempRoot {
        path: PathBuf,
    }

    impl TempRoot {
        /// 创建唯一临时目录。
        fn new(label: &str) -> Self {
            let path = std::env::temp_dir().join(format!(
                "taovm-ubuntu-tools-media-{label}-{}",
                uuid::Uuid::new_v4()
            ));
            std::fs::create_dir_all(&path).unwrap();
            Self { path }
        }

        /// 临时根路径。
        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempRoot {
        /// 仅删除本测试创建的临时目录。
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    /// 仓库根只用于读取 packaging/linux 的正式模板；不写仓库源码。
    fn repository_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .expect("workspace root")
            .to_path_buf()
    }

    /// 写 ELF 程序头，供合成可执行夹具使用。
    #[allow(clippy::too_many_arguments)]
    fn write_phdr(
        bytes: &mut [u8],
        offset: usize,
        p_type: u32,
        p_flags: u32,
        p_offset: u64,
        p_vaddr: u64,
        p_filesz: u64,
        p_memsz: u64,
        p_align: u64,
    ) {
        bytes[offset..offset + 4].copy_from_slice(&p_type.to_le_bytes());
        bytes[offset + 4..offset + 8].copy_from_slice(&p_flags.to_le_bytes());
        bytes[offset + 8..offset + 16].copy_from_slice(&p_offset.to_le_bytes());
        bytes[offset + 16..offset + 24].copy_from_slice(&p_vaddr.to_le_bytes());
        bytes[offset + 24..offset + 32].copy_from_slice(&0u64.to_le_bytes());
        bytes[offset + 32..offset + 40].copy_from_slice(&p_filesz.to_le_bytes());
        bytes[offset + 40..offset + 48].copy_from_slice(&p_memsz.to_le_bytes());
        bytes[offset + 48..offset + 56].copy_from_slice(&p_align.to_le_bytes());
    }

    /// 写 ELF64 节头；只填共享校验器读取的字段。
    fn write_shdr(
        bytes: &mut [u8],
        offset: usize,
        sh_type: u32,
        sh_addr: u64,
        sh_offset: u64,
        sh_size: u64,
        sh_link: u32,
    ) {
        bytes[offset + 4..offset + 8].copy_from_slice(&sh_type.to_le_bytes());
        bytes[offset + 16..offset + 24].copy_from_slice(&sh_addr.to_le_bytes());
        bytes[offset + 24..offset + 32].copy_from_slice(&sh_offset.to_le_bytes());
        bytes[offset + 32..offset + 40].copy_from_slice(&sh_size.to_le_bytes());
        bytes[offset + 40..offset + 44].copy_from_slice(&sh_link.to_le_bytes());
    }

    /// 构造带动态运行时元数据的最小 ELF64 夹具；只读字节，不执行。
    fn fixture_elf(marker: &[u8]) -> Vec<u8> {
        const INTERP_OFFSET: usize = 232;
        const DYNSTR_OFFSET: usize = 285;
        const DYNAMIC_OFFSET: usize = 320;
        const VERNEED_OFFSET: usize = 432;
        const SHOFF_OFFSET: usize = 480;
        const MARKER_OFFSET: usize = 704;
        const TOTAL_SIZE: usize = 1024;
        let interp = b"/lib64/ld-linux-x86-64.so.2\0";
        let mut dynstr = Vec::new();
        dynstr.extend_from_slice(b"libc.so.6\0");
        let libgcc_offset = dynstr.len() as u64;
        dynstr.extend_from_slice(b"libgcc_s.so.1\0");
        let glibc_name_offset = dynstr.len() as u32;
        dynstr.extend_from_slice(b"GLIBC_2.30\0");
        let mut bytes = vec![0u8; TOTAL_SIZE];
        bytes[0..4].copy_from_slice(b"\x7fELF");
        bytes[4] = 2;
        bytes[5] = 1;
        bytes[6] = 1;
        bytes[16..18].copy_from_slice(&3u16.to_le_bytes());
        bytes[18..20].copy_from_slice(&62u16.to_le_bytes());
        bytes[20..24].copy_from_slice(&1u32.to_le_bytes());
        bytes[32..40].copy_from_slice(&64u64.to_le_bytes());
        bytes[40..48].copy_from_slice(&(SHOFF_OFFSET as u64).to_le_bytes());
        bytes[52..54].copy_from_slice(&64u16.to_le_bytes());
        bytes[54..56].copy_from_slice(&56u16.to_le_bytes());
        bytes[56..58].copy_from_slice(&3u16.to_le_bytes());
        bytes[58..60].copy_from_slice(&64u16.to_le_bytes());
        bytes[60..62].copy_from_slice(&3u16.to_le_bytes());
        write_phdr(
            &mut bytes,
            64,
            1,
            5,
            0,
            0,
            TOTAL_SIZE as u64,
            TOTAL_SIZE as u64,
            0x1000,
        );
        write_phdr(
            &mut bytes,
            120,
            3,
            4,
            INTERP_OFFSET as u64,
            0,
            interp.len() as u64,
            interp.len() as u64,
            1,
        );
        write_phdr(&mut bytes, 176, 2, 6, DYNAMIC_OFFSET as u64, 0, 112, 112, 8);
        bytes[INTERP_OFFSET..INTERP_OFFSET + interp.len()].copy_from_slice(interp);
        bytes[DYNSTR_OFFSET..DYNSTR_OFFSET + dynstr.len()].copy_from_slice(&dynstr);
        let dynamic_entries = [
            (1i64, 0u64),
            (1i64, libgcc_offset),
            (5i64, DYNSTR_OFFSET as u64),
            (10i64, dynstr.len() as u64),
            (0x6fff_fffei64, VERNEED_OFFSET as u64),
            (0x6fff_ffffi64, 1u64),
            (0i64, 0u64),
        ];
        for (index, (tag, value)) in dynamic_entries.iter().enumerate() {
            let offset = DYNAMIC_OFFSET + index * 16;
            bytes[offset..offset + 8].copy_from_slice(&tag.to_le_bytes());
            bytes[offset + 8..offset + 16].copy_from_slice(&value.to_le_bytes());
        }
        bytes[VERNEED_OFFSET..VERNEED_OFFSET + 2].copy_from_slice(&1u16.to_le_bytes());
        bytes[VERNEED_OFFSET + 2..VERNEED_OFFSET + 4].copy_from_slice(&1u16.to_le_bytes());
        bytes[VERNEED_OFFSET + 8..VERNEED_OFFSET + 12].copy_from_slice(&16u32.to_le_bytes());
        bytes[VERNEED_OFFSET + 12..VERNEED_OFFSET + 16].copy_from_slice(&0u32.to_le_bytes());
        bytes[VERNEED_OFFSET + 16 + 8..VERNEED_OFFSET + 16 + 12]
            .copy_from_slice(&glibc_name_offset.to_le_bytes());
        bytes[VERNEED_OFFSET + 16 + 12..VERNEED_OFFSET + 16 + 16]
            .copy_from_slice(&0u32.to_le_bytes());
        write_shdr(
            &mut bytes,
            SHOFF_OFFSET + 64,
            3,
            DYNSTR_OFFSET as u64,
            DYNSTR_OFFSET as u64,
            dynstr.len() as u64,
            0,
        );
        write_shdr(
            &mut bytes,
            SHOFF_OFFSET + 128,
            0x6fff_fffe,
            VERNEED_OFFSET as u64,
            VERNEED_OFFSET as u64,
            32,
            1,
        );
        bytes[MARKER_OFFSET..MARKER_OFFSET + marker.len()].copy_from_slice(marker);
        bytes
    }

    /// 用正式打包入口生成一份真实通过 schema 2 校验的合成 Tools ISO。
    fn pack_fixture(temp: &TempRoot, marker: &[u8]) -> PathBuf {
        let binary = temp.path().join("taovm-tools");
        std::fs::write(&binary, fixture_elf(marker)).unwrap();
        let out = temp.path().join("media-out");
        let args = vec![
            "pack".to_owned(),
            "--binary".to_owned(),
            binary.to_string_lossy().into_owned(),
            "--version".to_owned(),
            "0.1.0".to_owned(),
            "--out".to_owned(),
            out.to_string_lossy().into_owned(),
        ];
        taovm_linux_media::run(&repository_root(), &args).unwrap();
        out.join("TaoVM-Tools-0.1.0-linux-x64.iso")
    }

    /// 选择 -> 读取 -> 启动前复核 -> 移除；记录按机器隔离，移除不删除 ISO。
    #[test]
    fn select_verify_clear_roundtrip_and_machine_isolation() {
        let temp = TempRoot::new("roundtrip");
        let iso = pack_fixture(&temp, b"media-roundtrip");
        let machine_a = temp.path().join("machines").join("a");
        let machine_b = temp.path().join("machines").join("b");
        std::fs::create_dir_all(&machine_a).unwrap();
        std::fs::create_dir_all(&machine_b).unwrap();
        let cancel = InstallCancelToken::new();
        let selection = select_tools_media(&machine_a, &iso, &cancel).unwrap();
        assert_eq!(selection.schema, UBUNTU_TOOLS_MEDIA_SCHEMA);
        assert_eq!(selection.manifest_schema, CURRENT_MANIFEST_SCHEMA);
        assert_eq!(selection.signature_status, "unsigned");
        assert_eq!(selection.signature_reason, "no-signing-certificate");
        assert_eq!(selection.size_bytes, std::fs::metadata(&iso).unwrap().len());
        assert_eq!(
            read_tools_media(&machine_a).unwrap().as_ref(),
            Some(&selection)
        );
        assert!(read_tools_media(&machine_b).unwrap().is_none());
        assert!(tools_media_record_path(&machine_a).is_file());
        assert!(!tools_media_record_path(&machine_b).exists());
        assert!(lightweight_tools_media_problem(&selection).is_none());
        assert_eq!(
            verify_selected_tools_media(&machine_a, &selection, &cancel).unwrap(),
            selection
        );

        clear_tools_media(&machine_a).unwrap();
        assert!(read_tools_media(&machine_a).unwrap().is_none());
        assert!(iso.is_file(), "移除选择绝不能删除用户 ISO");
        assert!(clear_tools_media(&machine_a).is_ok(), "重复移除应幂等");
    }

    /// 失败或取消的选择保留旧记录；ISO 内容变化会在启动前复核被拒绝。
    #[test]
    fn failed_or_cancelled_selection_preserves_previous_and_rejects_tampering() {
        let temp = TempRoot::new("preserve");
        let iso = pack_fixture(&temp, b"media-preserve");
        let machine = temp.path().join("machines").join("a");
        std::fs::create_dir_all(&machine).unwrap();
        let cancel = InstallCancelToken::new();
        let original = select_tools_media(&machine, &iso, &cancel).unwrap();

        let invalid = temp.path().join("invalid.iso");
        std::fs::write(&invalid, b"not an iso").unwrap();
        assert!(select_tools_media(&machine, &invalid, &cancel).is_err());
        assert_eq!(read_tools_media(&machine).unwrap(), Some(original.clone()));

        let cancelled = InstallCancelToken::new();
        cancelled.cancel();
        let error = select_tools_media(&machine, &iso, &cancelled).unwrap_err();
        assert_eq!(error.code(), ErrorCode::Cancelled);
        assert_eq!(read_tools_media(&machine).unwrap(), Some(original.clone()));

        let mut bytes = std::fs::read(&iso).unwrap();
        let marker = b"media-preserve";
        let position = bytes
            .windows(marker.len())
            .position(|window| window == marker)
            .expect("marker");
        bytes[position] ^= 0xff;
        std::fs::write(&iso, &bytes).unwrap();
        let error = verify_selected_tools_media(&machine, &original, &cancel).unwrap_err();
        assert_eq!(error.code(), ErrorCode::MediaReceiptMismatch);
        assert_eq!(read_tools_media(&machine).unwrap(), Some(original.clone()));
        // 大小仍相同：轻量提示不冒充完整校验；启动前复核已经拒绝。
        assert!(lightweight_tools_media_problem(&original).is_none());
        std::fs::write(&iso, b"short").unwrap();
        assert!(lightweight_tools_media_problem(&original).is_some());
    }

    /// 相对路径、目录、机器目录内的 ISO 与损坏记录都被拒绝，不能被当成空选择。
    #[test]
    fn invalid_paths_and_corrupt_records_fail_closed() {
        let temp = TempRoot::new("invalid");
        let iso = pack_fixture(&temp, b"media-invalid");
        let machine = temp.path().join("machines").join("a");
        std::fs::create_dir_all(&machine).unwrap();
        let cancel = InstallCancelToken::new();
        assert!(select_tools_media(&machine, Path::new("relative.iso"), &cancel).is_err());
        assert!(select_tools_media(&machine, temp.path(), &cancel).is_err());

        let inside_out = machine.join("media");
        let binary = temp.path().join("taovm-tools-outside");
        std::fs::write(&binary, fixture_elf(b"media-inside")).unwrap();
        let args = vec![
            "pack".to_owned(),
            "--binary".to_owned(),
            binary.to_string_lossy().into_owned(),
            "--version".to_owned(),
            "0.1.0".to_owned(),
            "--out".to_owned(),
            inside_out.to_string_lossy().into_owned(),
        ];
        taovm_linux_media::run(&repository_root(), &args).unwrap();
        let inside_iso = inside_out.join("TaoVM-Tools-0.1.0-linux-x64.iso");
        let error = select_tools_media(&machine, &inside_iso, &cancel).unwrap_err();
        assert_eq!(error.code(), ErrorCode::PathEscape);
        assert!(read_tools_media(&machine).unwrap().is_none());

        std::fs::create_dir_all(machine.join("ubuntu")).unwrap();
        std::fs::write(tools_media_record_path(&machine), b"not-json").unwrap();
        assert!(read_tools_media(&machine).is_err());
        let mut corrupt = select_tools_media(&machine, &iso, &cancel).unwrap();
        corrupt.schema = 99;
        std::fs::write(
            tools_media_record_path(&machine),
            serde_json::to_vec(&corrupt).unwrap(),
        )
        .unwrap();
        assert_eq!(
            read_tools_media(&machine).unwrap_err().code(),
            ErrorCode::StateCorrupt
        );
        clear_tools_media(&machine).unwrap();
        assert!(read_tools_media(&machine).unwrap().is_none());
    }

    /// 创建目录链接夹具；环境不允许链接时返回 Err，测试不得伪装通过。
    fn create_dir_link(target: &Path, link: &Path) -> std::io::Result<()> {
        #[cfg(windows)]
        {
            std::os::windows::fs::symlink_dir(target, link)
        }
        #[cfg(not(windows))]
        {
            std::os::unix::fs::symlink(target, link)
        }
    }

    /// 创建文件链接夹具；环境不允许链接时返回 Err，测试不得伪装通过。
    fn create_file_link(target: &Path, link: &Path) -> std::io::Result<()> {
        #[cfg(windows)]
        {
            std::os::windows::fs::symlink_file(target, link)
        }
        #[cfg(not(windows))]
        {
            std::os::unix::fs::symlink(target, link)
        }
    }

    /// 只移除本次测试创建的目录链接入口，不触碰目标。
    fn remove_dir_link(link: &Path) {
        #[cfg(windows)]
        {
            let _ = std::fs::remove_dir(link);
        }
        #[cfg(not(windows))]
        {
            let _ = std::fs::remove_file(link);
        }
    }

    /// 合成可达现场：机器目录/ubuntu 链为文件或链接时，读/选择/移除都拒绝且不触碰外部目标。
    #[test]
    fn machine_directory_chain_links_and_non_dirs_fail_closed() {
        let temp = TempRoot::new("chain-safety");
        let iso = pack_fixture(&temp, b"chain-safety");
        let cancel = InstallCancelToken::new();
        let machines = temp.path().join("machines");
        std::fs::create_dir_all(&machines).unwrap();

        // 机器目录是普通文件：不能当目录读写。
        let not_dir = machines.join("not-dir");
        std::fs::write(&not_dir, b"not a directory").unwrap();
        assert_eq!(
            read_tools_media(&not_dir).unwrap_err().code(),
            ErrorCode::PathConflict
        );
        assert_eq!(
            select_tools_media(&not_dir, &iso, &cancel)
                .unwrap_err()
                .code(),
            ErrorCode::PathConflict
        );
        assert_eq!(
            clear_tools_media(&not_dir).unwrap_err().code(),
            ErrorCode::PathConflict
        );
        assert!(!tools_media_storage_ready(&not_dir));
        assert!(!tools_media_record_clearable(&not_dir));

        // 机器目录是链接：不得跟随到外部目录写/读/删。
        let outside = temp.path().join("outside-machine");
        std::fs::create_dir_all(outside.join("ubuntu")).unwrap();
        std::fs::write(
            outside.join("ubuntu").join("tools-media.json"),
            b"outside-keep",
        )
        .unwrap();
        let linked_machine = machines.join("linked-machine");
        if create_dir_link(&outside, &linked_machine).is_ok() {
            assert_eq!(
                read_tools_media(&linked_machine).unwrap_err().code(),
                ErrorCode::PathConflict
            );
            assert_eq!(
                select_tools_media(&linked_machine, &iso, &cancel)
                    .unwrap_err()
                    .code(),
                ErrorCode::PathConflict
            );
            assert_eq!(
                clear_tools_media(&linked_machine).unwrap_err().code(),
                ErrorCode::PathConflict
            );
            assert_eq!(
                std::fs::read(outside.join("ubuntu").join("tools-media.json")).unwrap(),
                b"outside-keep"
            );
            assert!(!tools_media_storage_ready(&linked_machine));
            assert!(!tools_media_record_clearable(&linked_machine));
            remove_dir_link(&linked_machine);
        } else {
            eprintln!("symlink fixture unavailable; machine-dir link assertion skipped");
        }

        // ubuntu 子目录是链接：同样在进入哈希前拒绝，外部记录不变。
        let machine = machines.join("ubuntu-link");
        std::fs::create_dir_all(&machine).unwrap();
        if create_dir_link(&outside, &machine.join("ubuntu")).is_ok() {
            assert_eq!(
                read_tools_media(&machine).unwrap_err().code(),
                ErrorCode::PathConflict
            );
            assert_eq!(
                select_tools_media(&machine, &iso, &cancel)
                    .unwrap_err()
                    .code(),
                ErrorCode::PathConflict
            );
            assert_eq!(
                clear_tools_media(&machine).unwrap_err().code(),
                ErrorCode::PathConflict
            );
            assert_eq!(
                std::fs::read(outside.join("ubuntu").join("tools-media.json")).unwrap(),
                b"outside-keep"
            );
            assert!(!tools_media_storage_ready(&machine));
            assert!(!tools_media_record_clearable(&machine));
            remove_dir_link(&machine.join("ubuntu"));
        } else {
            eprintln!("symlink fixture unavailable; ubuntu-dir link assertion skipped");
        }
    }

    /// 损坏记录入口与实际能力一致：普通文件/链接可移除，目录不可移除且不递归删除。
    #[test]
    fn damaged_record_entry_matches_clear_capability() {
        let temp = TempRoot::new("record-entry");
        let iso = pack_fixture(&temp, b"record-entry");
        let machine = temp.path().join("machines").join("a");
        std::fs::create_dir_all(&machine).unwrap();
        let cancel = InstallCancelToken::new();
        select_tools_media(&machine, &iso, &cancel).unwrap();
        assert!(tools_media_storage_ready(&machine));
        assert!(tools_media_record_clearable(&machine));

        // 记录位被替换成普通目录：不能覆盖也不能递归删除，工具入口必须如实拒绝。
        let record = tools_media_record_path(&machine);
        std::fs::remove_file(&record).unwrap();
        std::fs::create_dir(&record).unwrap();
        std::fs::write(record.join("keep.txt"), b"keep").unwrap();
        assert_eq!(
            read_tools_media(&machine).unwrap_err().code(),
            ErrorCode::PathConflict
        );
        assert!(!tools_media_storage_ready(&machine));
        assert!(!tools_media_record_clearable(&machine));
        assert_eq!(
            select_tools_media(&machine, &iso, &cancel)
                .unwrap_err()
                .code(),
            ErrorCode::PathConflict
        );
        assert_eq!(
            clear_tools_media(&machine).unwrap_err().code(),
            ErrorCode::PathConflict
        );
        assert!(record.join("keep.txt").is_file());
        std::fs::remove_dir_all(&record).unwrap();

        // 记录位是文件链接：只移除链接本身，目标文件保持不变。
        let target = temp.path().join("outside-record-target");
        std::fs::write(&target, b"outside-target-keep").unwrap();
        if create_file_link(&target, &record).is_ok() {
            assert_eq!(
                read_tools_media(&machine).unwrap_err().code(),
                ErrorCode::PathConflict
            );
            assert!(!tools_media_storage_ready(&machine));
            assert!(tools_media_record_clearable(&machine));
            clear_tools_media(&machine).unwrap();
            assert_eq!(std::fs::read(&target).unwrap(), b"outside-target-keep");
            assert!(std::fs::symlink_metadata(&record).is_err());
            assert!(tools_media_storage_ready(&machine));
            assert!(!tools_media_record_clearable(&machine));
        } else {
            eprintln!("symlink fixture unavailable; record link assertion skipped");
        }

        // 损坏但仍是普通 JSON 文件：可覆盖选择也可安全移除。
        std::fs::write(&record, b"not-json").unwrap();
        assert_eq!(
            read_tools_media(&machine).unwrap_err().code(),
            ErrorCode::Json
        );
        assert!(tools_media_storage_ready(&machine));
        assert!(tools_media_record_clearable(&machine));
        clear_tools_media(&machine).unwrap();
        assert!(read_tools_media(&machine).unwrap().is_none());
    }

    /// 提交前重新检查机器目录链：准备后替换为链接必须拒绝且不写外部目录。
    #[test]
    fn commit_rechecks_machine_directory_chain_after_preparation() {
        let temp = TempRoot::new("commit-recheck");
        let iso = pack_fixture(&temp, b"commit-recheck");
        let machines = temp.path().join("machines");
        let machine = machines.join("a");
        std::fs::create_dir_all(&machine).unwrap();
        let cancel = InstallCancelToken::new();
        let selection = prepare_tools_media_selection(&machine, &iso, &cancel).unwrap();
        assert!(!tools_media_record_path(&machine).exists());

        let backup = machines.join("backup");
        std::fs::rename(&machine, &backup).unwrap();
        let outside = temp.path().join("outside-commit");
        std::fs::create_dir_all(&outside).unwrap();
        if create_dir_link(&outside, &machine).is_ok() {
            assert_eq!(
                write_tools_media_selection(&machine, &selection)
                    .unwrap_err()
                    .code(),
                ErrorCode::PathConflict
            );
            assert!(!outside.join("ubuntu").exists());
            remove_dir_link(&machine);
            std::fs::rename(&backup, &machine).unwrap();
        } else {
            std::fs::rename(&backup, &machine).unwrap();
            eprintln!("symlink fixture unavailable; commit recheck assertion skipped");
        }
    }
}
