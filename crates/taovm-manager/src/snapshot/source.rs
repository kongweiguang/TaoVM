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
use taovm_domain::{DisplayMode, Machine, NetworkMode};
use taovm_restore::ErrorCode;
use taovm_restore::layout::RecoveryLayout;
use taovm_restore::state::{InstallRecord, MediaReceipt};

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
    pub boot_volume_relative: Option<String>,
    pub boot_volume_stela_cfg_sha256: Option<String>,
}

/// 探测安装与介质事实。任何读取失败都变成 `InstallStateFact` 的具名分类，不会
/// 被当成“大概是好的”，也不把底层 `stat`/`os error`/绝对路径带进界面。
///
/// 为什么不让它返回 `Err`：页面每次打开都要显示“为什么不能创建快照”，把原因塞进
/// 导入错误会让界面只剩一句“操作失败”。
pub(crate) fn probe(machine: &Machine, machine_dir: &Path) -> SourceProbe {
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
    match source_from_record(machine, &layout, &record) {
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
) -> Result<SnapshotSource, SourceProblem> {
    let receipt: &MediaReceipt = record.media.as_ref().ok_or(SourceProblem::Corrupt)?;
    let machine_dir = layout.machine_dir();
    let disk_path = receipt.system_path.clone();
    if !taovm_restore::fsx::is_within(machine_dir, &disk_path) {
        return Err(SourceProblem::Corrupt);
    }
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
    let firmware_vars = if firmware_vars_path.is_file() {
        let name = firmware_vars_path
            .file_name()
            .and_then(|name| name.to_str())
            .map(str::to_owned)
            .ok_or(SourceProblem::Corrupt)?;
        Some((firmware_vars_path, name))
    } else {
        None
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
        boot_volume_relative,
        boot_volume_stela_cfg_sha256,
    })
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
/// 失败只返回 `()`：调用方将其归入 `SourceProblem::Corrupt`，不把路径带进界面。
fn relative_to(root: &Path, path: &Path) -> Result<String, ()> {
    let relative = path.strip_prefix(root).map_err(|_| ())?;
    let mut text = String::new();
    for component in relative.components() {
        if !text.is_empty() {
            text.push('/');
        }
        text.push_str(&component.as_os_str().to_string_lossy());
    }
    Ok(text)
}
