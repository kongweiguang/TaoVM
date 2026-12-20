// @author kongweiguang

//! 快照来源的只读核对：从安装记录、介质回执与机器记录里取出可复核的事实。
//!
//! 这一层的职责是“收集事实”，不决定能不能拍快照（那在
//! `taovm_application::evaluate_quiescence`）。所有读取都走 P09 已审核的严格读取器：
//! - `RecoveryLayout::open` 核对 P04 目录/标记/投影；
//! - `store::read_record` 再核对身份、投影一致性与状态机不变量；
//! - `MediaReceipt::verify_installed_identity` 只核文件对象与硬链接身份，不重算
//!   安装时的 30 GiB 介质摘要（系统盘安装后已被来宾写入，原始摘要不再成立）。
//!
//! 刻意不读的东西：运行时目录（不重跑 940 文件哈希）、安装器介质内容、用户共享目录、
//! 来宾配对身份与运行秘密。快照只需要“这条安装链的绑定事实”。

use super::manifest::ConfigurationFacts;
use std::path::{Path, PathBuf};
use taovm_application::{InstallStateFact, InstallUnreadableReason};
use taovm_domain::{DisplayMode, Machine, NetworkMode, RuntimeLock};
use taovm_restore::ErrorCode;
use taovm_restore::image::IpswIdentity;
use taovm_restore::layout::RecoveryLayout;
use taovm_restore::runtime::RuntimeIdentity;
use taovm_restore::state::{InstallRecord, MediaReceipt, ResourcePlan};

/// 安装记录里的镜像与运行时绑定事实。只保留摘要与阶段，不含绝对路径。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct InstallFacts {
    pub schema_version: u32,
    pub revision: u64,
    pub stage: String,
    pub media_receipt_sha256: String,
    pub runtime_manifest_sha256: String,
    pub engine_sha256: String,
    pub edk2_code_sha256: String,
    pub edk2_vars_sha256: Option<String>,
}

/// 一次来源探测：一致性事实 + （安装就绪时）可复制的路径与配置。
///
/// `record` 保留原始安装记录，因为一致性门禁需要 `restore.process` /
/// `post_install.process` 的进程事实；它不离开本适配器。
#[derive(Debug)]
pub(crate) struct SourceProbe {
    /// 安装状态事实，直接进 [`taovm_application::QuiescenceFacts`]。
    pub install: InstallStateFact,
    /// 可读的安装记录；读不出来时为 `None`。
    pub record: Option<InstallRecord>,
    /// 只有安装就绪且全部核对通过才有值。
    pub source: Option<SnapshotSource>,
}

/// 来源核对失败的稳定分类。
///
/// 底层错误（`stat`、绝对路径、`os error 2`）不得进入界面；这里只保留“下一步”。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SourceProblem {
    /// 安装记录就绪但系统盘文件不存在。
    MissingDisk,
    /// 恢复目录/记录/系统盘不可访问（权限）。
    PermissionDenied,
    /// 记录损坏、链接/非普通文件、路径不符等。
    Corrupt,
    /// 系统盘身份与安装记录不符。
    IdentityMismatch,
    /// 固件模板与安装记录里运行时批准的 edk2-vars 摘要不符。
    FirmwareTemplateMismatch,
}

impl SourceProblem {
    /// 转成安装状态事实；不携带底层错误文本。
    fn install_fact(self) -> InstallStateFact {
        match self {
            Self::MissingDisk => InstallStateFact::InstalledDiskMissing,
            Self::PermissionDenied => InstallStateFact::Unreadable {
                reason: InstallUnreadableReason::PermissionDenied,
            },
            Self::Corrupt => InstallStateFact::Unreadable {
                reason: InstallUnreadableReason::Corrupt,
            },
            Self::IdentityMismatch => InstallStateFact::Unreadable {
                reason: InstallUnreadableReason::IdentityMismatch,
            },
            Self::FirmwareTemplateMismatch => InstallStateFact::FirmwareTemplateMismatch,
        }
    }
}

/// 已核对通过的快照来源。
#[derive(Debug, Clone)]
pub(crate) struct SnapshotSource {
    pub machine_revision: u64,
    pub configuration: ConfigurationFacts,
    pub install: InstallFacts,
    pub disk_path: PathBuf,
    pub disk_relative: String,
    pub disk_name: String,
    /// 每机固件变量副本；缺失时为空（不影响快照本身，但会写进清单）。
    pub firmware_vars: Option<(PathBuf, String)>,
    /// 真实可写 NVRAM `recovery/uefi-vars.fd`；模板不能替代。
    pub nvram: Option<(PathBuf, String)>,
    /// 已安装的引导卷目录；v2 快照会把它复制进快照，克隆据此重建启动链。
    pub boot_volume_path: PathBuf,
    pub boot_volume_relative: Option<String>,
    pub boot_volume_stela_cfg_sha256: Option<String>,
    /// 快照时机器锁定的运行时/固件；缺失时快照仍可创建，但不能克隆。
    pub runtime_lock: Option<RuntimeLock>,
    /// 安装记录的完整运行时身份；克隆用它构造新的安装记录。
    pub runtime: RuntimeIdentity,
    pub resources: ResourcePlan,
    pub image: IpswIdentity,
    /// 克隆要继承的机器配置（不含授权/端口/共享目录，克隆时再清洗）。
    pub spec: taovm_domain::MachineSpec,
}

/// 探测安装与介质事实。任何读取失败都变成 `InstallStateFact` 的具名分类，不会
/// 被当成“大概是好的”，也不把底层 `stat`/`os error`/绝对路径带进界面。
///
/// 为什么不让它返回 `Err`：页面每次打开都要显示“为什么不能创建快照”，把原因塞进
/// 导入错误会让界面只剩一句“操作失败”。
pub(crate) fn probe(machine: &Machine, machine_dir: &Path) -> SourceProbe {
    probe_with_policy(machine, machine_dir, false)
}

/// 就地恢复专用的只读来源探测。
///
/// 与普通快照/启动门禁唯一的区别：允许当前每机固件变量模板与安装记录不一致时
/// 仍返回来源路径，因为恢复会用已按快照运行时核验通过的模板替换它。系统盘身份、
/// 引导卷与其他安装记录不变量仍按同一严格读取器核对，不合格仍然阻断。
pub(crate) fn probe_for_restore(machine: &Machine, machine_dir: &Path) -> SourceProbe {
    probe_with_policy(machine, machine_dir, true)
}

/// 带“是否允许修复被替换固件模板”策略的探测实现；普通入口固定 `false`。
fn probe_with_policy(
    machine: &Machine,
    machine_dir: &Path,
    allow_firmware_template_mismatch: bool,
) -> SourceProbe {
    let unreadable = |reason: InstallUnreadableReason| SourceProbe {
        install: InstallStateFact::Unreadable { reason },
        record: None,
        source: None,
    };
    let layout = match RecoveryLayout::open(machine_dir) {
        Ok(layout) => layout,
        // P04 目录/标记不成立：这不是“没安装”，而是机器目录本身不可核对。
        Err(_) => return unreadable(InstallUnreadableReason::Corrupt),
    };
    // recovery 及其下任何中间目录出现链接/重解析点时，恢复状态与磁盘路径都可能
    // 指向机器外；在读取任何安装事实之前按“不可核对”拒绝，而不是跟随链接。
    if super::ensure_path_chain_no_links(machine_dir, layout.recovery_dir(), "recovery 目录")
        .is_err()
    {
        return unreadable(InstallUnreadableReason::Corrupt);
    }

    // 1) recovery 目录不存在 = 从未开始安装/准备。
    let recovery_dir = layout.recovery_dir();
    match std::fs::symlink_metadata(recovery_dir) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return SourceProbe {
                install: InstallStateFact::NotStarted,
                record: None,
                source: None,
            };
        }
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
            return unreadable(InstallUnreadableReason::PermissionDenied);
        }
        Err(_) => return unreadable(InstallUnreadableReason::Unknown),
        Ok(metadata) if taovm_restore::fsx::is_link_like(&metadata) || !metadata.is_dir() => {
            return unreadable(InstallUnreadableReason::Corrupt);
        }
        Ok(_) => {}
    }

    // 2) recovery 已建立但没有状态文件：准备开始后中断，仍是“未完成”。
    let state_path = layout.state_path();
    match std::fs::symlink_metadata(&state_path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return SourceProbe {
                install: InstallStateFact::Incomplete,
                record: None,
                source: None,
            };
        }
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
            return unreadable(InstallUnreadableReason::PermissionDenied);
        }
        Err(_) => return unreadable(InstallUnreadableReason::Unknown),
        Ok(metadata) if taovm_restore::fsx::is_link_like(&metadata) || !metadata.is_file() => {
            return unreadable(InstallUnreadableReason::Corrupt);
        }
        Ok(_) => {}
    }

    let record = match taovm_restore::store::read_record(machine_dir) {
        Ok(record) => record,
        Err(error) => {
            let reason = match error.code() {
                ErrorCode::StateIdentityMismatch => InstallUnreadableReason::IdentityMismatch,
                ErrorCode::StateCorrupt | ErrorCode::Json => InstallUnreadableReason::Corrupt,
                ErrorCode::StateMissing => {
                    return SourceProbe {
                        install: InstallStateFact::Incomplete,
                        record: None,
                        source: None,
                    };
                }
                ErrorCode::Io => {
                    // 状态文件能 stat 但读不了：权限不足与其它 I/O 错误要分开。
                    match std::fs::File::open(&state_path) {
                        Err(open) if open.kind() == std::io::ErrorKind::PermissionDenied => {
                            InstallUnreadableReason::PermissionDenied
                        }
                        Err(open) if open.kind() == std::io::ErrorKind::NotFound => {
                            return SourceProbe {
                                install: InstallStateFact::Incomplete,
                                record: None,
                                source: None,
                            };
                        }
                        _ => InstallUnreadableReason::Unknown,
                    }
                }
                _ => InstallUnreadableReason::Unknown,
            };
            return unreadable(reason);
        }
    };
    if !record.stage.is_terminal_success() {
        return SourceProbe {
            install: InstallStateFact::Incomplete,
            record: Some(record),
            source: None,
        };
    }
    match source_from_record(machine, &layout, &record, allow_firmware_template_mismatch) {
        Ok(source) => SourceProbe {
            install: InstallStateFact::Ready,
            record: Some(record),
            source: Some(source),
        },
        Err(problem) => SourceProbe {
            install: problem.install_fact(),
            record: Some(record),
            source: None,
        },
    }
}

/// 从已就绪的安装记录构造来源事实。
///
/// 介质回执必须仍然指向回执绑定的那个系统盘文件对象：快照来源不能是“同名但被换
/// 掉的文件”，否则复制出来的内容与安装链无关。
fn source_from_record(
    machine: &Machine,
    layout: &RecoveryLayout,
    record: &InstallRecord,
    allow_firmware_template_mismatch: bool,
) -> Result<SnapshotSource, SourceProblem> {
    let receipt: &MediaReceipt = record.media.as_ref().ok_or(SourceProblem::Corrupt)?;
    let machine_dir = layout.machine_dir();
    let disk_path = receipt.system_path.clone();
    // 回执可能来自旧记录或合成读取器，路径形式与 canonical 的机器目录不同；
    // 归属比较双侧规范化，下面的原始路径链检查仍负责拒绝链接/重解析点。
    if !taovm_restore::fsx::is_within_canonical(machine_dir, &disk_path, "snapshot source disk")
        .map_err(|_| SourceProblem::Corrupt)?
    {
        return Err(SourceProblem::Corrupt);
    }
    // 回执里的系统盘、引导卷、固件模板与 NVRAM 路径都可能是经 junction/symlink
    // 拼出的；祖先链含重解析点即视为安装记录不可核对，防止快照/恢复/克隆越界。
    let nvram_path = layout.recovery_dir().join("uefi-vars.fd");
    for (path, label) in [
        (&disk_path, "系统盘路径"),
        (&receipt.boot_volume_path, "引导卷路径"),
        (&layout.firmware_vars(), "固件变量路径"),
        (
            &layout.install_dir().join("system.raw.taovm-id"),
            "系统盘身份路径",
        ),
    ] {
        super::ensure_path_chain_no_links(machine_dir, path, label)
            .map_err(|_| SourceProblem::Corrupt)?;
    }
    super::ensure_path_chain_no_links(machine_dir, &nvram_path, "NVRAM 路径")
        .map_err(|_| SourceProblem::Corrupt)?;
    // 先分“缺失/不可访问/不是普通文件”，再核对身份；顺序反过来会把缺盘报成
    // 身份不符，把权限错误报成记录损坏。
    match std::fs::symlink_metadata(&disk_path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(SourceProblem::MissingDisk);
        }
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
            return Err(SourceProblem::PermissionDenied);
        }
        Err(_) => return Err(SourceProblem::Corrupt),
        Ok(metadata) if taovm_restore::fsx::is_link_like(&metadata) || !metadata.is_file() => {
            return Err(SourceProblem::Corrupt);
        }
        Ok(_) => {}
    }
    receipt
        .verify_installed_identity()
        .map_err(|_| SourceProblem::IdentityMismatch)?;

    let disk_relative = relative_to(machine_dir, &disk_path).map_err(|_| SourceProblem::Corrupt)?;
    // 快照目录里只使用单段文件名：先把绝对路径的最后一段取出来，再对这一段做
    // 字符校验（`safe_disk_name` 拒绝多段路径，而这里的输入本来就是绝对路径）。
    let disk_file_name = disk_path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or(SourceProblem::Corrupt)?;
    let disk_name = super::manifest::safe_disk_name(Path::new(disk_file_name))
        .map_err(|_| SourceProblem::Corrupt)?;

    let edk2_code = record
        .runtime
        .file(taovm_restore::runtime::FIRMWARE_CODE)
        .map(|file| file.sha256.clone())
        .ok_or(SourceProblem::Corrupt)?;
    let edk2_vars = record
        .runtime
        .file(taovm_restore::runtime::FIRMWARE_VARS)
        .map(|file| file.sha256.clone());

    let firmware_vars_path = layout.firmware_vars();
    let firmware_vars = match std::fs::symlink_metadata(&firmware_vars_path) {
        Ok(metadata) if !taovm_restore::fsx::is_link_like(&metadata) && metadata.is_file() => {
            // 前置核验：源机模板若已被替换，必须在复制整盘之前就阻断；不能等
            // `materialize_firmware` 在整盘副本写完之后才失败。
            let expected = edk2_vars
                .as_deref()
                .ok_or(SourceProblem::FirmwareTemplateMismatch)?;
            let digest = taovm_restore::fsx::sha256_file(&firmware_vars_path, None)
                .map_err(|_| SourceProblem::Corrupt)?;
            if !allow_firmware_template_mismatch
                && !taovm_restore::fsx::sha256_eq(&digest.sha256, expected)
            {
                return Err(SourceProblem::FirmwareTemplateMismatch);
            }
            let name = firmware_vars_path
                .file_name()
                .and_then(|name| name.to_str())
                .map(str::to_owned)
                .ok_or(SourceProblem::Corrupt)?;
            Some((firmware_vars_path, name))
        }
        Ok(_) => return Err(SourceProblem::Corrupt),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(_) => return Err(SourceProblem::Corrupt),
    };

    // 真实 NVRAM 由 supervise 从模板初始化；模板不能替代它。缺失时快照仍可
    // 创建，但 clone_readiness 会阻断（不能证明新机器能按原 NVRAM 启动）。
    let nvram = match std::fs::symlink_metadata(&nvram_path) {
        Ok(metadata) if !taovm_restore::fsx::is_link_like(&metadata) && metadata.is_file() => {
            let name = nvram_path
                .file_name()
                .and_then(|name| name.to_str())
                .map(str::to_owned)
                .ok_or(SourceProblem::Corrupt)?;
            Some((nvram_path, name))
        }
        Ok(_) => None,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(_) => None,
    };

    let boot_volume_relative = relative_to(machine_dir, &receipt.boot_volume_path).ok();
    let boot_volume_stela_cfg_sha256 = receipt
        .boot_volume_path
        .join("EFI")
        .join("stela")
        .join("stela.cfg")
        .is_file()
        .then(|| {
            taovm_restore::fsx::sha256_file(
                &receipt
                    .boot_volume_path
                    .join("EFI")
                    .join("stela")
                    .join("stela.cfg"),
                None,
            )
            .ok()
            .map(|digest| digest.sha256)
        })
        .flatten();

    Ok(SnapshotSource {
        machine_revision: machine.revision(),
        configuration: configuration_facts(machine),
        install: InstallFacts {
            schema_version: record.schema_version,
            revision: record.revision,
            stage: record.stage.as_str().to_owned(),
            media_receipt_sha256: receipt.receipt_sha256.clone(),
            runtime_manifest_sha256: record.runtime.manifest_sha256.clone(),
            engine_sha256: record
                .runtime
                .file(taovm_restore::runtime::STAMBHA_ENGINE)
                .map(|file| file.sha256.clone())
                .unwrap_or_default(),
            edk2_code_sha256: edk2_code,
            edk2_vars_sha256: edk2_vars,
        },
        disk_path,
        disk_relative,
        disk_name,
        firmware_vars,
        nvram,
        boot_volume_path: receipt.boot_volume_path.clone(),
        boot_volume_relative,
        boot_volume_stela_cfg_sha256,
        runtime_lock: machine.runtime().cloned(),
        runtime: record.runtime.clone(),
        resources: record.resources.clone(),
        image: record.image.clone(),
        spec: clone_safe_spec(machine.spec()),
    })
}

/// 清单里的机器配置投影。
///
/// 绝不能直接写 `MachineSpec`：它包含 `shares[].host_path`、`image.path`、桥接
/// 网卡名与端口转发。清单要求不含宿主路径/共享目录/端口；克隆也会在创建目标时
/// 重新清洗这些字段，但清单本身必须先从源头移除。
pub(super) fn clone_safe_spec(spec: &taovm_domain::MachineSpec) -> taovm_domain::MachineSpec {
    // 复用领域层的单一投影规则，避免克隆、快照清单与便携导出各自维护清字段列表。
    spec.portable_copy_spec()
}

/// 配置投影：只保留重建机器所需的项，绝不含宿主路径。
///
/// 为什么用“当前已保存配置”而不是“下次启动生效的待改值”：快照描述的是这台机器
/// 现在的形态，待生效值还没作用到任何实际内容上。
fn configuration_facts(machine: &Machine) -> ConfigurationFacts {
    let spec = machine.spec();
    ConfigurationFacts {
        display_name: spec.name.as_str().to_owned(),
        guest_family: spec.guest.family.as_str().to_owned(),
        guest_arch: spec.guest.arch.as_str().to_owned(),
        cpus: u32::from(spec.cpu_count),
        memory_mib: spec.memory_mib,
        disk_gib: spec.disk_gib,
        display_mode: match spec.display {
            DisplayMode::Auto => "auto".to_owned(),
            DisplayMode::Fixed { width, height } => format!("fixed:{width}x{height}"),
        },
        // 桥接网卡名属于宿主环境，按“不克隆宿主细节”原则只记录模式。
        network_mode: match spec.network {
            NetworkMode::Nat => "nat",
            NetworkMode::Bridged { .. } => "bridged",
            NetworkMode::HostOnly => "host_only",
            NetworkMode::Disconnected => "disconnected",
        }
        .to_owned(),
    }
}

/// 机器目录内的相对路径（`/` 分隔），用于清单；绝对路径不落盘。
///
/// 调用方必须已用 `ensure_path_chain_no_links` 检查原始路径链；这里才双侧规范化
/// 消除 8.3 短/长路径差异，避免把 canonicalization 当作链接检查的替代。
/// 失败只返回 `()`：调用方将其归入 `SourceProblem::Corrupt`，不把路径带进界面。
fn relative_to(root: &Path, path: &Path) -> Result<String, ()> {
    let root = taovm_restore::fsx::canonicalize_for_compare(root, "snapshot source root")
        .map_err(|_| ())?;
    let path = taovm_restore::fsx::canonicalize_for_compare(path, "snapshot source path")
        .map_err(|_| ())?;
    let relative = path.strip_prefix(&root).map_err(|_| ())?;
    let mut text = String::new();
    for component in relative.components() {
        if !text.is_empty() {
            text.push('/');
        }
        text.push_str(&component.as_os_str().to_string_lossy());
    }
    Ok(text)
}
