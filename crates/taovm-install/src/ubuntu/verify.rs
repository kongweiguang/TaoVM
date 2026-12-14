// @author kongweiguang
//!
//! Ubuntu x64 的三项现场复核：受信运行时、安装介质、本机系统盘。
//!
//! 为什么每次启动都重新复核：`machine.json` 与镜像库都是可被外部改写的文件，
//! 而 P20c 的执行结果是一个能读写本机文件的 QEMU 进程。因此这里不信任任何
//! “上次已经验过”的标记：
//!
//! 1. 运行时：走 P08 的批准条目 + 执行前闸门，再与机器 `runtime.lock` 里记录的
//!    清单摘要与 EDK2 摘要逐项对比；只接受 QEMU 与 EDK2，不使用 Stambha EFI。
//! 2. 介质：路径必须是普通文件（不是链接/重解析点），大小与流式 SHA-256 必须
//!    等于镜像库绑定的值；取消在读取之间被检查。
//! 3. 系统盘：只创建一次，已存在的任何文件都不覆盖；容量不足在写盘之前阻断。
//!
//! 独立 variables 副本：QEMU 的 pflash unit=1 必须是本机可写文件，不能直接用
//! 受信运行时里的模板（那会让所有机器共享一份 NVRAM，来宾写入就会污染运行时）。

use crate::error::{Result, blocked};
use crate::trust::{RuntimeTrust, TrustedRuntime, verify_trusted_runtime};
use std::fs::OpenOptions;
use std::path::{Component, Path, PathBuf};
use taovm_restore::ErrorCode;
use taovm_restore::fsx;

/// 系统盘相对机器目录的固定位置。界面只展示这个相对路径，不展示绝对路径。
pub const SYSTEM_DISK_REL: &str = "disks/system.raw";
/// EDK2 vars 副本相对机器目录的固定位置。
pub const UEFI_VARS_REL: &str = "firmware/uefi-vars.fd";
/// 创建系统盘时保留的余量（GiB）。安装器会在盘内解压 squashfs，宿主还必须留出
/// 自己的缓存与日志空间；没有余量时“刚好够大”的盘会以不可解释的 I/O 错误失败。
pub const DISK_FREE_SPACE_RESERVE_GIB: u64 = 2;
/// 系统盘容量的合理范围。上限防止把异常输入变成一个巨大的稀疏文件。
pub const MIN_DISK_GIB: u32 = 8;
pub const MAX_DISK_GIB: u32 = 4096;

/// 计算运行时相对 `<data-root>/runtimes/` 的路径，供会话许可与同映像扫描使用。
///
/// 为什么不直接 `runtime_root.strip_prefix(data_root.join("runtimes"))`：
/// Manager 的数据根可能来自调用方的 `fs::canonicalize`，Windows 上仍带
/// `\\?\` verbatim 前缀；而 `verify_trusted_runtime` 返回的 root 已经过
/// `canonicalize_existing`，前缀被去掉。两者指向同一目录，但 `Path` 的 Prefix
/// 组件不同，直接比较会得到空串，误报“不在 runtimes/ 下”。
///
/// 这里先把数据根规范化，再做组件级同根比较；仍然只接受 `runtimes/` 下的
/// 普通相对段，不接受 `..` 或根/前缀组件。Windows 上组件按文件系统语义忽略
/// ASCII 大小写，非 Windows 精确比较；不放宽包含关系。
pub(crate) fn runtime_rel_under(data_root: &Path, runtime_root: &Path) -> Result<String> {
    let data_root = fsx::canonicalize_existing(data_root, "TaoVM data root")?;
    let runtimes_root = fsx::canonicalize_existing(&data_root.join("runtimes"), "runtime root")?;
    let runtime_root = fsx::canonicalize_existing(runtime_root, "runtime directory")?;
    let root_parts: Vec<_> = runtimes_root.components().collect();
    let runtime_parts: Vec<_> = runtime_root.components().collect();
    let matches = runtime_parts.len() > root_parts.len()
        && root_parts
            .iter()
            .zip(&runtime_parts)
            .all(|(left, right)| components_match(*left, *right));
    if !matches {
        return Err(blocked(
            ErrorCode::RuntimeManifestMissing,
            "运行时目录不在数据根的 runtimes/ 下",
            "重新导入受信运行时；不要从任意目录执行 QEMU",
        ));
    }
    let mut parts = Vec::with_capacity(runtime_parts.len() - root_parts.len());
    for component in &runtime_parts[root_parts.len()..] {
        match component {
            Component::Normal(part) => parts.push(part.to_string_lossy().into_owned()),
            _ => {
                return Err(blocked(
                    ErrorCode::RuntimeManifestMissing,
                    "运行时相对路径包含非法段",
                    "重新导入受信运行时；不要手工移动 runtimes/ 内的副本",
                ));
            }
        }
    }
    Ok(parts.join("/"))
}

/// 比较路径组件。Windows 文件系统不区分大小写，而 `Path::strip_prefix` 是
/// 逐字节比较；这里按 Windows 语义忽略 ASCII 大小写，避免同一副本因盘符/目录
/// 大小写不同而无法计算相对路径。非 Windows 保持精确比较。
fn components_match(left: Component<'_>, right: Component<'_>) -> bool {
    #[cfg(windows)]
    {
        left.as_os_str()
            .to_string_lossy()
            .eq_ignore_ascii_case(&right.as_os_str().to_string_lossy())
    }
    #[cfg(not(windows))]
    {
        left == right
    }
}

/// 机器绑定的运行时。全部字段来自 P04 的 `runtime.lock`，不是调用方自报。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UbuntuRuntimePin {
    /// 运行时根目录（`<data-root>/runtimes/<install_rel>`）。引擎仍会复核包含性。
    pub root: PathBuf,
    pub manifest_sha256: String,
    pub edk2_code: String,
    pub edk2_vars: String,
}

/// 复核通过的运行时证据。只包含实际读取并比较过的值。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UbuntuRuntime {
    pub root: PathBuf,
    pub manifest_sha256: String,
    pub engine: PathBuf,
    pub engine_sha256: String,
    pub code: PathBuf,
    pub code_sha256: String,
    pub vars_template: PathBuf,
    pub vars_sha256: String,
    pub share: Option<PathBuf>,
    pub verified_files: usize,
    pub verified_bytes: u64,
}

/// 已校验的安装介质。字段来自镜像库绑定快照。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UbuntuIsoMedium {
    pub path: PathBuf,
    pub sha256: String,
    pub size_bytes: u64,
}

/// 复核结果：实际读到的摘要与字节数。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UbuntuIsoReceipt {
    pub sha256: String,
    pub bytes: u64,
}

/// 系统盘规格与观察结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UbuntuDiskSpec {
    pub disk_gib: u32,
}

/// 校验运行时并返回 QEMU/EDK2 现场证据。
///
/// 为什么复用 `verify_trusted_runtime` 而不是自己读清单：P08 的三层事实（副本
/// 标记、清单哈希与批准条目、全量执行前闸门）已经覆盖“目录被替换/文件被追加/
/// 清单被改写”这些失败模式；这里再加一条本模块的约束——记录里锁定的清单与
/// 固件摘要必须与现场一致，否则说明安装后换绑过运行时。
pub fn verify_ubuntu_runtime(data_root: &Path, pin: &UbuntuRuntimePin) -> Result<UbuntuRuntime> {
    for (label, value) in [
        ("运行时清单摘要", &pin.manifest_sha256),
        ("EDK2 code 摘要", &pin.edk2_code),
        ("EDK2 vars 摘要", &pin.edk2_vars),
    ] {
        fsx::validate_sha256_hex(value, label)?;
    }
    let TrustedRuntime {
        root,
        manifest_sha256,
        engine_sha256,
        firmware,
        verified_files,
        verified_bytes,
        ..
    } = verify_trusted_runtime(&pin.root, &RuntimeTrust::preview3(), data_root)?;
    if !fsx::sha256_eq(&manifest_sha256, &pin.manifest_sha256) {
        return Err(blocked(
            ErrorCode::RuntimeManifestMismatch,
            format!(
                "运行时清单与机器锁不一致：现场 {manifest_sha256}，锁定 {}",
                pin.manifest_sha256
            ),
            "重新绑定这台机器的运行时；不要手工改 runtime.lock",
        ));
    }
    if !fsx::sha256_eq(&firmware.edk2_code, &pin.edk2_code) {
        return Err(blocked(
            ErrorCode::RuntimeHashMismatch,
            "EDK2 code 与机器锁记录不一致",
            "重新绑定运行时；不要用另一份固件启动这台机器",
        ));
    }
    if !fsx::sha256_eq(&firmware.edk2_vars, &pin.edk2_vars) {
        return Err(blocked(
            ErrorCode::RuntimeHashMismatch,
            "EDK2 vars 模板与机器锁记录不一致",
            "重新绑定运行时；独立 vars 副本只能从锁定模板初始化",
        ));
    }
    let engine = root.join("qemu").join("bin").join("qemu-system-x86_64.exe");
    let code = root.join("firmware").join("edk2-code.fd");
    let vars_template = root.join("firmware").join("edk2-vars.fd");
    let share = crate::supervise::qemu_share_dir_for(&root)?;
    Ok(UbuntuRuntime {
        root,
        manifest_sha256,
        engine,
        engine_sha256,
        code,
        code_sha256: firmware.edk2_code,
        vars_template,
        vars_sha256: firmware.edk2_vars,
        share,
        verified_files,
        verified_bytes,
    })
}

/// 重新校验安装介质：普通文件、大小一致、流式 SHA-256 一致。
///
/// 取消只在读取之间检查（`taovm_images::hash_file` 的契约），因此用户在 4 GB
/// 哈希中途取消时，本函数返回 `Cancelled` 而不是伪造一个成功摘要。
pub fn verify_iso_medium(
    medium: &UbuntuIsoMedium,
    cancel: &taovm_images::CancelToken,
) -> Result<UbuntuIsoReceipt> {
    fsx::validate_sha256_hex(&medium.sha256, "镜像内容摘要")?;
    if !medium.path.is_absolute() {
        return Err(blocked(
            ErrorCode::InvalidPath,
            format!("安装介质必须是绝对路径：{}", medium.path.display()),
            "从镜像库选择已导入的 ISO；不要手写相对路径",
        ));
    }
    let metadata = std::fs::symlink_metadata(&medium.path).map_err(|error| {
        blocked(
            ErrorCode::IpswMissing,
            format!("读取安装介质 {} 失败：{error}", medium.path.display()),
            "在镜像库中重新定位这个 ISO，或重新导入",
        )
    })?;
    if fsx::is_link_like(&metadata) {
        return Err(blocked(
            ErrorCode::IpswNotRegular,
            format!("安装介质是链接：{}", medium.path.display()),
            "使用 ISO 原文件；不要用符号链接/重解析点指向宿主其它位置",
        ));
    }
    if !metadata.is_file() {
        return Err(blocked(
            ErrorCode::IpswNotRegular,
            format!("安装介质不是普通文件：{}", medium.path.display()),
            "选择一个 ISO 文件；目录或设备不能作为安装介质",
        ));
    }
    if metadata.len() != medium.size_bytes {
        return Err(blocked(
            ErrorCode::IpswHashMismatch,
            format!(
                "安装介质大小与绑定记录不一致：现场 {} 字节，绑定 {} 字节",
                metadata.len(),
                medium.size_bytes
            ),
            "文件已被替换或截断；在镜像库重新校验后再启动",
        ));
    }
    let mut sink = taovm_images::NoopProgress;
    let report = taovm_images::hash_file(
        &medium.path,
        &taovm_images::HashOptions {
            buffer_bytes: taovm_images::DEFAULT_HASH_BUFFER_BYTES,
            cancel: cancel.clone(),
        },
        &mut sink,
    )
    .map_err(|error| crate::error::map_image("校验安装介质", error))?;
    let actual = hex_lower(report.digest.as_bytes());
    if !fsx::sha256_eq(&actual, &medium.sha256) {
        return Err(blocked(
            ErrorCode::IpswHashMismatch,
            format!(
                "安装介质 SHA-256 与绑定记录不一致：现场 {actual}，绑定 {}",
                medium.sha256
            ),
            "文件内容已变化；在镜像库重新导入或校验这个 ISO",
        ));
    }
    Ok(UbuntuIsoReceipt {
        sha256: actual,
        bytes: report.bytes_hashed,
    })
}

/// 准备本机独立的 EDK2 vars 副本。
///
/// 首次调用从锁定模板 `create_new` 复制并核对摘要；之后只接受“机器目录内的
/// 普通文件”。已有副本不会因为内容变化而被拒绝：来宾写 NVRAM 是正常行为，
/// 拒绝会让一台装好的机器再也启动不了。仍然拒绝链接与非普通文件，因为那会把
/// 写入重定向到宿主任意位置。
pub fn ensure_independent_vars(
    runtime: &UbuntuRuntime,
    machine_dir: &Path,
) -> Result<(PathBuf, String)> {
    let firmware_dir = machine_dir.join("firmware");
    let dest = machine_dir.join(UEFI_VARS_REL);
    match std::fs::symlink_metadata(&dest) {
        Ok(metadata) => {
            if fsx::is_link_like(&metadata) || !metadata.is_file() {
                return Err(blocked(
                    ErrorCode::PathConflict,
                    format!("vars 副本不是普通文件：{}", dest.display()),
                    "检查这台机器的 firmware 目录；不要把 NVRAM 指向宿主文件",
                ));
            }
            let digest = fsx::sha256_file(&dest, None)?;
            Ok((dest, digest.sha256))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let template_meta =
                std::fs::symlink_metadata(&runtime.vars_template).map_err(|error| {
                    blocked(
                        ErrorCode::RuntimeFileMissing,
                        format!(
                            "读取运行时 vars 模板 {} 失败：{error}",
                            runtime.vars_template.display()
                        ),
                        "重新导入受信运行时；vars 模板缺失时不能用空文件冒充",
                    )
                })?;
            if fsx::is_link_like(&template_meta) || !template_meta.is_file() {
                return Err(blocked(
                    ErrorCode::PathConflict,
                    "运行时 vars 模板不是普通文件",
                    "重新导入受信运行时；不要使用链接的固件模板",
                ));
            }
            let template_digest = fsx::sha256_file(&runtime.vars_template, None)?;
            if !fsx::sha256_eq(&template_digest.sha256, &runtime.vars_sha256) {
                return Err(blocked(
                    ErrorCode::RuntimeHashMismatch,
                    "运行时 vars 模板在复核之后发生变化",
                    "重新导入受信运行时；不要用被替换的模板初始化 NVRAM",
                ));
            }
            std::fs::create_dir_all(&firmware_dir).map_err(|error| {
                blocked(
                    ErrorCode::Io,
                    format!("创建 {} 失败：{error}", firmware_dir.display()),
                    "确认机器目录可写",
                )
            })?;
            copy_new(&runtime.vars_template, &dest)?;
            let digest = fsx::sha256_file(&dest, None)?;
            if !fsx::sha256_eq(&digest.sha256, &runtime.vars_sha256) {
                return Err(blocked(
                    ErrorCode::RuntimeHashMismatch,
                    "vars 副本与模板摘要不一致",
                    "删除这台机器的 firmware/uefi-vars.fd 后重试；不要手工编辑 NVRAM",
                ));
            }
            Ok((dest, digest.sha256))
        }
        Err(error) => Err(blocked(
            ErrorCode::Io,
            format!("读取 vars 副本 {} 失败：{error}", dest.display()),
            "检查机器目录权限",
        )),
    }
}

/// `create_new` 复制：目标已存在就失败，绝不覆盖。
fn copy_new(source: &Path, dest: &Path) -> Result<()> {
    let mut input = std::fs::File::open(source).map_err(|error| {
        blocked(
            ErrorCode::Io,
            format!("打开 {} 失败：{error}", source.display()),
            "重新导入受信运行时",
        )
    })?;
    let mut output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(dest)
        .map_err(|error| {
            blocked(
                ErrorCode::Io,
                format!("创建 {} 失败：{error}", dest.display()),
                "目标已存在时不覆盖；检查机器目录内容",
            )
        })?;
    std::io::copy(&mut input, &mut output).map_err(|error| {
        blocked(
            ErrorCode::Io,
            format!("写入 {} 失败：{error}", dest.display()),
            "确认磁盘空间与权限后重试",
        )
    })?;
    output.sync_all().map_err(|error| {
        blocked(
            ErrorCode::Io,
            format!("同步 {} 失败：{error}", dest.display()),
            "确认磁盘可写后重试",
        )
    })?;
    Ok(())
}

/// 创建这台机器的系统盘。
///
/// 三个约束按顺序执行：范围检查、空间检查、`create_new`。任何一步不满足都不
/// 写入文件——特别是“空间不足”必须发生在创建之前，否则会留下一个看起来存在、
/// 实际写不进去的空盘。
pub fn create_system_disk(
    machine_dir: &Path,
    spec: UbuntuDiskSpec,
) -> Result<crate::ubuntu::UbuntuDiskInfo> {
    if !(MIN_DISK_GIB..=MAX_DISK_GIB).contains(&spec.disk_gib) {
        return Err(blocked(
            ErrorCode::InvalidInput,
            format!(
                "系统盘容量 {} GiB 超出 {}..={} GiB",
                spec.disk_gib, MIN_DISK_GIB, MAX_DISK_GIB
            ),
            "Ubuntu 服务器安装至少需要 8 GiB；按宿主剩余空间选择容量",
        ));
    }
    let disks_dir = machine_dir.join("disks");
    ensure_private_dir(&disks_dir)?;
    let disk = machine_dir.join(SYSTEM_DISK_REL);
    if std::fs::symlink_metadata(&disk).is_ok() {
        return Err(blocked(
            ErrorCode::MachineExists,
            format!("这台机器已经有系统盘：{}", disk.display()),
            "已存在的磁盘不会被覆盖；要重新安装请新建一台虚拟机",
        ));
    }
    let bytes = u64::from(spec.disk_gib) * 1024 * 1024 * 1024;
    let available = fs2::available_space(&disks_dir).map_err(|error| {
        blocked(
            ErrorCode::Io,
            format!("读取 {} 可用空间失败：{error}", disks_dir.display()),
            "确认数据目录所在卷可访问",
        )
    })?;
    verify_capacity(
        spec.disk_gib,
        available,
        DISK_FREE_SPACE_RESERVE_GIB * 1024 * 1024 * 1024,
    )?;
    create_disk_file(&disk, bytes)?;
    let disk = inspect_system_disk(machine_dir)?.ok_or_else(|| {
        blocked(
            ErrorCode::Io,
            "系统盘创建后无法读取",
            "检查数据目录；不要手工创建同名文件",
        )
    })?;
    Ok(disk)
}

/// 容量闸门：所需字节 + 保留余量必须小于可用空间。
///
/// 单独抽出便于用数字做确定性回归；真实磁盘创建不依赖测试环境恰好有多少空间。
pub(crate) fn verify_capacity(disk_gib: u32, available: u64, reserve: u64) -> Result<()> {
    let bytes = u64::from(disk_gib) * 1024 * 1024 * 1024;
    if available < bytes.saturating_add(reserve) {
        return Err(blocked(
            ErrorCode::DiskSpaceInsufficient,
            format!(
                "需要 {} GiB 系统盘并保留 {} GiB 余量，当前可用 {:.1} GiB",
                disk_gib,
                reserve / (1024 * 1024 * 1024),
                available as f64 / (1024.0 * 1024.0 * 1024.0)
            ),
            "释放空间或改小容量后重试；TaoVM 不会替你删除任何文件",
        ));
    }
    Ok(())
}

/// 创建稀疏系统盘文件。`create_new` 保证不覆盖任何已存在文件；
/// 创建后设置长度失败时删除本轮刚创建的空文件并保留原始错误。
fn create_disk_file(path: &Path, bytes: u64) -> Result<()> {
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|error| {
            blocked(
                ErrorCode::Io,
                format!("创建 {} 失败：{error}", path.display()),
                "确认数据目录可写；已存在的磁盘不会被覆盖",
            )
        })?;
    let created = file.set_len(bytes);
    drop(file);
    if let Err(error) = created {
        let _ = std::fs::remove_file(path);
        return Err(blocked(
            ErrorCode::Io,
            format!("初始化系统盘大小失败：{error}"),
            "确认卷支持稀疏/大文件；必要时换一个数据目录",
        ));
    }
    Ok(())
}

/// 只读观察系统盘。缺失就是缺失，不是错误。
pub fn inspect_system_disk(machine_dir: &Path) -> Result<Option<crate::ubuntu::UbuntuDiskInfo>> {
    let disk = machine_dir.join(SYSTEM_DISK_REL);
    match std::fs::symlink_metadata(&disk) {
        Ok(metadata) => {
            if fsx::is_link_like(&metadata) || !metadata.is_file() {
                return Err(blocked(
                    ErrorCode::PathConflict,
                    format!("系统盘不是普通文件：{}", disk.display()),
                    "检查机器 disks 目录；不要把磁盘指向宿主文件",
                ));
            }
            Ok(Some(crate::ubuntu::UbuntuDiskInfo {
                rel_path: SYSTEM_DISK_REL.to_owned(),
                size_bytes: metadata.len(),
            }))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(blocked(
            ErrorCode::Io,
            format!("读取系统盘状态失败：{error}"),
            "检查机器目录权限",
        )),
    }
}

/// 机器私有目录必须是真实目录：链接会把磁盘与 NVRAM 写到别的卷。
fn ensure_private_dir(directory: &Path) -> Result<()> {
    match std::fs::symlink_metadata(directory) {
        Ok(metadata) => {
            if fsx::is_link_like(&metadata) || !metadata.is_dir() {
                return Err(blocked(
                    ErrorCode::PathConflict,
                    format!("{} 不是真实目录", directory.display()),
                    "检查机器目录；不要用链接重定向磁盘目录",
                ));
            }
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            std::fs::create_dir_all(directory).map_err(|error| {
                blocked(
                    ErrorCode::Io,
                    format!("创建 {} 失败：{error}", directory.display()),
                    "确认机器目录可写",
                )
            })
        }
        Err(error) => Err(blocked(
            ErrorCode::Io,
            format!("读取 {} 失败：{error}", directory.display()),
            "检查机器目录权限",
        )),
    }
}

/// 复核“安装介质”与“系统盘”是两个不同的真实文件，且系统盘位于本机 `disks/`。
///
/// 为什么在参数白名单之外还需要这一步：白名单比较的是字符串。大小写差异、目录
/// junction、符号链接都能让同一个文件以两个字符串出现；`same-file` 用打开后的
/// 卷序号 + 文件索引比较，不依赖路径写法。引擎在 spawn 前调用，失败不执行。
pub fn verify_media_identity(
    machine_dir: &Path,
    iso: Option<&Path>,
    disk: Option<&Path>,
) -> Result<()> {
    if let Some(disk) = disk {
        let canonical_disk = fsx::canonicalize_existing(disk, "系统盘")?;
        let disks_dir = fsx::canonicalize_existing(&machine_dir.join("disks"), "磁盘目录")?;
        if !fsx::is_within(&disks_dir, &canonical_disk) {
            return Err(blocked(
                ErrorCode::PathEscape,
                format!("系统盘不在本机磁盘目录内：{}", canonical_disk.display()),
                "系统盘只能来自这台机器的 disks/；不要指向宿主其它位置",
            ));
        }
        if let Some(iso) = iso {
            let canonical_iso = fsx::canonicalize_existing(iso, "安装介质")?;
            if canonical_iso == canonical_disk {
                return Err(blocked(
                    ErrorCode::PathConflict,
                    "安装介质与系统盘是同一个文件",
                    "ISO 与系统盘必须是两个不同文件；请重新选择镜像",
                ));
            }
            let same =
                same_file::is_same_file(&canonical_iso, &canonical_disk).map_err(|error| {
                    blocked(
                        ErrorCode::Io,
                        format!("比较安装介质与系统盘身份失败：{error}"),
                        "确认两个文件仍可访问；不要用链接替换任一方",
                    )
                })?;
            if same {
                return Err(blocked(
                    ErrorCode::PathConflict,
                    "安装介质与系统盘指向同一个文件身份（链接或硬链接）",
                    "ISO 与系统盘必须是两个不同文件；请重新选择镜像",
                ));
            }
        }
    }
    if let Some(iso) = iso {
        // ISO 不得位于该机器目录内：磁盘目录里的文件可能被当成系统盘，且会让
        // “镜像 / 磁盘”两个角色共享同一个可写目录。
        let canonical_iso = fsx::canonicalize_existing(iso, "安装介质")?;
        let canonical_machine = fsx::canonicalize_existing(machine_dir, "机器目录")?;
        if fsx::is_within(&canonical_machine, &canonical_iso) {
            return Err(blocked(
                ErrorCode::PathEscape,
                "安装介质位于这台机器的目录内",
                "ISO 应保留在镜像库引用处；不要在机器目录里自建介质",
            ));
        }
    }
    Ok(())
}

/// 复核 Tools 只读 ISO 与系统盘是两个不同文件，且 ISO 不在机器目录内。
///
/// 参数白名单比较的是路径字符串；链接、junction 或大小写差异可能让同一文件
/// 以两个字符串出现，因此引擎/选择入口都用真实文件身份再核对一次。
pub fn verify_tools_media_identity(
    machine_dir: &Path,
    tools_iso: Option<&Path>,
    disk: Option<&Path>,
) -> Result<()> {
    let Some(tools_iso) = tools_iso else {
        return Ok(());
    };
    let canonical_iso = fsx::canonicalize_existing(tools_iso, "Tools 只读介质")?;
    let canonical_machine = fsx::canonicalize_existing(machine_dir, "机器目录")?;
    if fsx::is_within(&canonical_machine, &canonical_iso) {
        return Err(blocked(
            ErrorCode::PathEscape,
            "Tools 只读介质位于这台机器的目录内",
            "ISO 应保留在用户选择的位置；不要在机器目录里伪造只读介质",
        ));
    }
    if let Some(disk) = disk {
        let canonical_disk = fsx::canonicalize_existing(disk, "系统盘")?;
        if canonical_iso == canonical_disk {
            return Err(blocked(
                ErrorCode::PathConflict,
                "Tools 只读介质与系统盘是同一个文件",
                "Tools ISO 与系统盘必须是两个不同文件；重新选择介质",
            ));
        }
        let same = same_file::is_same_file(&canonical_iso, &canonical_disk).map_err(|error| {
            blocked(
                ErrorCode::Io,
                format!("比较 Tools 介质与系统盘身份失败：{error}"),
                "确认两个文件仍可访问；不要用链接替换任一方",
            )
        })?;
        if same {
            return Err(blocked(
                ErrorCode::PathConflict,
                "Tools 只读介质与系统盘指向同一个文件身份（链接或硬链接）",
                "Tools ISO 与系统盘必须是两个不同文件；重新选择介质",
            ));
        }
    }
    Ok(())
}

/// 小写十六进制文本，供与镜像库/运行时摘要做字节级比较。
fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}
