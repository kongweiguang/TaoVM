// @author kongweiguang

//! P21b 停机一致性快照适配器：来源验证、复制、列举与校验。
//!
//! 为什么这些代码在装配层（`taovm-manager`）：它需要同时接触 P04 机器记录、P09
//! 安装记录、P10 运行许可、两把 OS 锁和文件系统。应用层禁止 `std::fs`，领域层禁止
//! 一切 I/O，所以“真正读磁盘的那一步”只能落在适配器里；能不能做由应用层的纯策略
//! [`taovm_application::evaluate_quiescence`] 决定，适配器只负责收集事实并执行。
//!
//! 本阶段的安全边界：
//! - 只读打开源盘；从不写回、移动或删除源盘、安装介质与恢复状态。
//! - **从不以可写方式打开任何既存文件**：暂存文件名不可预测、只用 `create_new` 建立，
//!   句柄一路带到发布；已存在的文件只在只读下完整核验，核验通过就沿用、不通过就阻断。
//! - 进度与校验记录按尝试/时间**追加**写入新文件；清单 `create_new` 写一次。
//! - 快照是**独立复制**出来的新文件，不使用硬链接/符号链接；发布后置为只读。
//! - 不克隆密钥、来宾配对身份、运行秘密、活动会话、日志、用户共享目录与宿主路径。
//! - 不提供恢复/覆盖/删除/克隆入口；失败与取消只保留现场，由用户显式重试。
//! - 空间不足、来源变化、校验不一致一律中止并保留现场，绝不做“清理后继续”。

mod boot;
mod clone;
mod copy;
mod delete;
mod manifest;
mod portable;
mod restore;
mod source;
pub(crate) mod tasks;

pub(crate) use clone::{clone_start_blocker, reconcile_interrupted};
pub(crate) use delete::{
    delete_journal_blocks_cleanup, delete_start_blocker, reconcile_delete_at_start,
};
pub(crate) use portable::{import_start_blocker, reconcile_import_interrupted};
pub(crate) use restore::{
    reconcile_restore_at_start, restore_journal_blocks_cleanup, restore_start_blocker,
};

#[cfg(test)]
mod tests;

use crate::ServiceError;
use copy::CopyLimits;
use manifest::{
    DirectoryCopy, ImageFacts, MAX_DOCUMENT_BYTES, SnapshotAttempt, SnapshotLayout,
    SnapshotManifest, VerifyRecord, verify_record,
};
use std::fs::OpenOptions;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use taovm_application::{
    CancelToken, Clock, InstallProcessFact, MAX_SNAPSHOTS_PER_MACHINE, MachineOperationLock,
    QuiescenceFacts, RecoveryLockFact, RunPermitFact, SNAPSHOT_ISSUE_TEXT_MAX_CHARS,
    SNAPSHOT_MIN_CLONE_SCHEMA, SNAPSHOT_SCHEMA_VERSION, ServiceErrorCode, SnapshotBlocker,
    SnapshotBlockerCode, SnapshotCloneObserver, SnapshotCloneReadiness, SnapshotCloneReport,
    SnapshotCloneRequest, SnapshotCloneStatus, SnapshotCreateRequest, SnapshotEntry,
    SnapshotEntryIssue, SnapshotIssue, SnapshotLibrary, SnapshotObserver, SnapshotPhase,
    SnapshotProgress, SnapshotReadiness, SnapshotState, SnapshotVerifyReport, SnapshotWorkspace,
    default_snapshot_label, evaluate_quiescence, normalize_snapshot_label,
};
use taovm_domain::{GuestFamily, LifecycleState, Machine, MachineId, SnapshotId};
use taovm_infrastructure::FileOperationLock;
use taovm_install::SessionEvidence;
use taovm_restore::store::RecoveryRunLock;
use taovm_stambha::process::{ProcessProbe, probe_process};

/// 快照清单里固定写明的“刻意没有克隆”的内容。
///
/// 为什么写进清单而不是只写在文档里：恢复阶段与安全审查需要能逐条核对“这台机器的
/// 密钥/共享目录确实没被带进快照”，而不是依赖读代码。
const EXCLUDED_ITEMS: [&str; 8] = [
    "guest_pairing_identity",     // 来宾配对身份与证书
    "run_session_credentials",    // 本次运行的秘密与租户令牌
    "active_sessions",            // 活动会话、租约与控制台状态
    "host_control_authorization", // 控制通道授权、客户端身份与撤销记录
    "port_forwards",              // 宿主回环端口转发规则
    "user_shared_folders",        // 用户共享目录及其宿主路径
    "logs_and_diagnostics",       // 串口/QEMU 日志与诊断包
    "install_media",              // 安装器介质（只记录回执事实，不复制）
];

/// 单 PID 身份探测函数；生产固定使用真实进程表，测试注入确定事实。
type ProbeFn = dyn Fn(u32) -> ProcessProbe + Send + Sync;

/// 快照适配器。所有方法都在后台线程调用，界面不做磁盘 I/O。
pub(crate) struct SnapshotStore {
    /// 数据根；所有路径都从它推导，不接受调用方拼接。
    data_root: taovm_infrastructure::DataRoot,
    /// 机器记录的唯一权威（SQLite + 投影）；用于读取机器状态与当前配置。
    service: Arc<taovm_application::MachineService>,
    /// P04 每机 OS 锁；与启动/停止/安装共用同一把。
    lock: FileOperationLock,
    clock: Arc<dyn Clock>,
    probe: Arc<ProbeFn>,
    limits: CopyLimits,
}

impl std::fmt::Debug for SnapshotStore {
    /// 不打印探测函数或路径；诊断只需要知道数据根。
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SnapshotStore")
            .field("data_root", &self.data_root.root())
            .field("reserve_bytes", &self.limits.reserve_bytes)
            .finish()
    }
}

impl SnapshotStore {
    /// 生产装配：真实进程表探测 + 默认空间余量 + 实测空间。
    pub(crate) fn new(
        data_root: taovm_infrastructure::DataRoot,
        service: Arc<taovm_application::MachineService>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            lock: FileOperationLock::new(data_root.clone()),
            data_root,
            service,
            clock,
            probe: Arc::new(probe_process),
            limits: CopyLimits::default(),
        }
    }

    /// 测试装配：注入确定的进程事实与更小的空间余量，使“空间不足”可复现。
    #[cfg(test)]
    pub(crate) fn with_probe(
        mut self,
        probe: Arc<dyn Fn(u32) -> ProcessProbe + Send + Sync>,
        limits: CopyLimits,
    ) -> Self {
        self.probe = probe;
        self.limits = limits;
        self
    }

    /// 机器目录；只推导，不创建。
    fn layout(&self, machine_id: MachineId) -> Result<SnapshotLayout, ServiceError> {
        let machine_dir = self
            .data_root
            .machine_dir(machine_id)
            .map_err(ServiceError::from)?;
        Ok(SnapshotLayout::new(machine_dir))
    }

    /// 收集一致性事实。锁由调用方决定是否长期持有：
    /// - `readiness` 取得后立刻释放，只用于展示；
    /// - `create` 从检查到发布一直持有，避免检查完被启动流程抢走。
    fn facts(
        &self,
        machine_id: MachineId,
        held: &HeldLocks,
    ) -> Result<(QuiescenceFacts, Option<source::SnapshotSource>), ServiceError> {
        let machine = self.service.get_machine(machine_id)?;
        let layout = self.layout(machine_id)?;
        let probe = source::probe(&machine, layout.machine_dir());
        Ok(self.facts_from_probe(&layout, &machine, held, probe))
    }

    /// 就地恢复专用的一致性事实：允许当前固件模板与审批摘要不一致（恢复会用
    /// 已核验快照里的受信模板替换），其余安装/进程/锁事实与创建快照完全相同。
    fn facts_for_restore(
        &self,
        machine_id: MachineId,
        held: &HeldLocks,
    ) -> Result<(QuiescenceFacts, Option<source::SnapshotSource>), ServiceError> {
        let machine = self.service.get_machine(machine_id)?;
        let layout = self.layout(machine_id)?;
        let probe = source::probe_for_restore(&machine, layout.machine_dir());
        Ok(self.facts_from_probe(&layout, &machine, held, probe))
    }

    /// 把来源探测结果与安装进程/运行许可事实合成一致性输入。
    fn facts_from_probe(
        &self,
        layout: &SnapshotLayout,
        machine: &taovm_domain::Machine,
        held: &HeldLocks,
        probe: source::SourceProbe,
    ) -> (QuiescenceFacts, Option<source::SnapshotSource>) {
        let install_process = match probe.record.as_ref() {
            Some(record) => {
                let probe_fn = self.probe.clone();
                match taovm_install::install_process_gate(record, &|pid| probe_fn(pid)) {
                    taovm_install::InstallProcessGate::Clear => InstallProcessFact::Clear,
                    taovm_install::InstallProcessGate::Exited { phase, detail } => {
                        InstallProcessFact::Exited {
                            detail: format!("{phase}进程{detail}"),
                        }
                    }
                    taovm_install::InstallProcessGate::Blocked { phase, detail } => {
                        InstallProcessFact::Active {
                            detail: format!("{phase}：{detail}"),
                        }
                    }
                }
            }
            // 记录读不出来时安装状态本身就是 Unreadable，这一项不会被当成好消息。
            None => InstallProcessFact::Clear,
        };
        let run_permit = self.run_permit(layout);
        let facts = QuiescenceFacts {
            machine_lock_held: held.machine,
            recovery_lock: held.recovery,
            machine_state: machine.state(),
            install: probe.install,
            install_process,
            run_permit,
        };
        (facts, probe.source)
    }

    /// 只读分类 P10 运行许可。
    ///
    /// 与 P10 启动路径使用同一个分类器，因此“能启动”与“能快照”不会对同一份许可
    /// 得出相反结论。
    fn run_permit(&self, layout: &SnapshotLayout) -> RunPermitFact {
        match taovm_install::classify_run_permit(layout.machine_dir(), &self.probe) {
            Ok(None) => RunPermitFact::Absent,
            Ok(Some((record, evidence))) => match evidence {
                SessionEvidence::Gone { detail } => RunPermitFact::Exited { detail },
                SessionEvidence::Live { pid, identity } => RunPermitFact::Live {
                    detail: format!(
                        "运行时 QEMU 仍被证明存活（pid {pid}，{}）",
                        identity.describe()
                    ),
                },
                SessionEvidence::Unknown { detail } => {
                    // 许可已写但没有进程身份，与“许可损坏”是两种事实：前者可能刚
                    // spawn 完还没 ACK，必须让用户去看进程表，而不是让他重试。
                    if record.phase == taovm_install::RunSessionPhase::Launching {
                        RunPermitFact::Launching { detail }
                    } else {
                        RunPermitFact::Unreadable { detail }
                    }
                }
            },
            Err(_) => RunPermitFact::Unreadable {
                // 不把底层 `stat <path>` 带进阻断文案：用户需要的是下一步，
                // 而不是运行许可文件在哪。
                detail: "运行许可文件无法读取".to_owned(),
            },
        }
    }
}

/// 已取得的锁事实。`true` 表示“本次持有排它锁”，`false` 表示“没能证明空闲”。
struct HeldLocks {
    machine: bool,
    recovery: RecoveryLockFact,
}

/// 只读分类 recovery 锁：目录不存在、被占用、权限不足、锁缺失/损坏要分开。
///
/// 旧实现用 `RecoveryRunLock::acquire(..).ok()`，把“目录不存在（从未安装）”
/// 也当成“锁被占用”报告；这正是未安装机器出现假结论的根因。
fn recovery_lock_fact(machine_dir: &Path) -> (RecoveryLockFact, Option<RecoveryRunLock>) {
    let recovery_dir = machine_dir.join("recovery");
    match std::fs::symlink_metadata(&recovery_dir) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return (RecoveryLockFact::Absent, None);
        }
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
            return (RecoveryLockFact::PermissionDenied, None);
        }
        Err(_) => return (RecoveryLockFact::Unreadable, None),
        Ok(metadata) if taovm_restore::fsx::is_link_like(&metadata) || !metadata.is_dir() => {
            return (RecoveryLockFact::Unreadable, None);
        }
        Ok(_) => {}
    }
    match RecoveryRunLock::acquire(machine_dir) {
        Ok(lock) => (RecoveryLockFact::Held, Some(lock)),
        Err(error) => match error.code() {
            taovm_restore::ErrorCode::MachineBusy => (RecoveryLockFact::Busy, None),
            taovm_restore::ErrorCode::Io => {
                // 打不开锁文件时只有 PermissionDenied 才报权限；其余按不可读。
                let lock_path = recovery_dir.join("restore.lock");
                match std::fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(&lock_path)
                {
                    Err(open) if open.kind() == std::io::ErrorKind::PermissionDenied => {
                        (RecoveryLockFact::PermissionDenied, None)
                    }
                    _ => (RecoveryLockFact::Unreadable, None),
                }
            }
            _ => (RecoveryLockFact::Unreadable, None),
        },
    }
}

impl SnapshotStore {
    /// 取回仍处于活动列表的机器；已从列表移除的记录不可用，必须给出可行动的
    /// 反馈而不是静默当作普通停机机器操作快照。
    fn ensure_machine_active(
        &self,
        machine_id: MachineId,
    ) -> Result<taovm_domain::Machine, ServiceError> {
        let machine = self.service.get_machine(machine_id)?;
        if machine.is_removed() {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                "这台虚拟机已从列表移除，快照操作不可用",
            )
            .with_hint(
                "先在侧栏“已移除”分组把虚拟机恢复到列表，再操作快照；已移除记录不会被启动或修改",
            ));
        }
        Ok(machine)
    }

    /// 适配器层可独立看到的 Ubuntu 不安全状态（领域状态、持久运行许可与目录身份）。
    ///
    /// 为什么还要在适配器里再查一次：管理器入口会额外检查进程内启动标记与 Tools
    /// 会话登记，但仓储/适配器直调路径没有那些内存事实；领域 `Starting/Running/
    /// Unknown` 或未结算到 `Exited` 的 Ubuntu 许可同样不能复制、恢复或删除。返回
    /// `Some` 时调用方必须以快照阻断拒绝，不能等到“仅支持 macOS”才顺带失败。
    /// 读取持久许可前用 `verify_machine_dir` 复核真实目录与机器标记，避免沿
    /// junction/被替换目录读到数据根之外的记录。
    fn ubuntu_quiescence_blocker(
        &self,
        machine: &Machine,
    ) -> Result<Option<SnapshotBlocker>, ServiceError> {
        if machine.spec().guest.family != GuestFamily::Linux {
            return Ok(None);
        }
        if !machine.state().is_settled() {
            let code = if matches!(machine.state(), LifecycleState::Unknown) {
                SnapshotBlockerCode::MachineUnconfirmed
            } else {
                SnapshotBlockerCode::MachineActive
            };
            return Ok(Some(SnapshotBlocker::new(
                code,
                format!(
                    "Ubuntu 当前状态为「{}」，尚未确认停机，不能创建/恢复/删除快照",
                    machine.state().label()
                ),
                "先确认 Ubuntu 会话已退出并刷新状态；启动中/运行中/未知状态不会被视为可快照",
            )));
        }
        let machine_dir = self
            .data_root
            .verify_machine_dir(machine.id())
            .map_err(ServiceError::from)?;
        match taovm_install::ubuntu::read_session_record(&machine_dir) {
            Ok(Some(record)) if record.phase != taovm_install::ubuntu::UbuntuRunPhase::Exited => {
                Ok(Some(SnapshotBlocker::new(
                    SnapshotBlockerCode::MachineActive,
                    format!(
                        "Ubuntu 运行许可尚未结算（{}），无法证明系统盘静止，不能创建/恢复/删除快照",
                        record.phase.as_str()
                    ),
                    "刷新 Ubuntu 卡片确认会话已退出后再操作快照；TaoVM 不会在未确认时复制或覆盖系统盘",
                )))
            }
            Ok(_) => Ok(None),
            Err(error) => Ok(Some(SnapshotBlocker::new(
                SnapshotBlockerCode::MachineUnconfirmed,
                format!("无法读取 Ubuntu 运行许可：{error}"),
                "检查机器目录权限；不要手工删除 Ubuntu 运行许可",
            ))),
        }
    }

    /// 只读一致性检查：尝试取得两把锁再立刻释放，因此不会挡住随后的启动。
    fn readiness_inner(&self, machine_id: MachineId) -> Result<SnapshotReadiness, ServiceError> {
        // 机器记录必须先能读出来；读不出来是机器级故障，不是“不能拍快照”。
        let machine = self.service.get_machine(machine_id)?;
        if machine.is_removed() {
            return Ok(SnapshotReadiness {
                ready: false,
                blockers: vec![SnapshotBlocker::new(
                    SnapshotBlockerCode::MachineRemoved,
                    "这台虚拟机已从列表移除，快照不可用",
                    "先在侧栏“已移除”分组恢复到列表；已移除记录不会创建、恢复或删除快照",
                )],
                evidence: Vec::new(),
            });
        }
        // Ubuntu 启动中/运行中/未确认即使最终仍不支持快照，也要先给出真实的
        // 不安全状态，而不是让用户误以为等“支持 macOS 以外家族”就能操作。
        if let Some(blocker) = self.ubuntu_quiescence_blocker(&machine)? {
            return Ok(SnapshotReadiness {
                ready: false,
                blockers: vec![blocker],
                evidence: Vec::new(),
            });
        }
        // P20d：当前快照实现只复制 P09 的 macOS 系统盘。Linux 机器要给出准确的
        // “不支持”事实，不能沿用“还没有安装系统”的 macOS 结论。macOS 路径不变。
        if machine.spec().guest.family != GuestFamily::Macos {
            return Ok(SnapshotReadiness {
                ready: false,
                blockers: vec![SnapshotBlocker::new(
                    SnapshotBlockerCode::UnsupportedFamily,
                    "停机一致性快照目前只支持 macOS",
                    "Ubuntu 机器暂不支持快照；只读试用、安装与从系统盘启动不受影响",
                )],
                evidence: Vec::new(),
            });
        }
        if let Some(reason) = restore::restore_start_blocker(&self.data_root, machine_id)? {
            return Ok(SnapshotReadiness {
                ready: false,
                blockers: vec![SnapshotBlocker::new(
                    SnapshotBlockerCode::RestoreInProgress,
                    "快照恢复事务尚未结算，当前不能读取/创建/删除快照",
                    format!("{reason}；重开管理器会先执行安全回退"),
                )],
                evidence: Vec::new(),
            });
        }
        if let Some(reason) = delete::delete_start_blocker(&self.data_root, machine_id)? {
            return Ok(SnapshotReadiness {
                ready: false,
                blockers: vec![SnapshotBlocker::new(
                    SnapshotBlockerCode::DeleteInProgress,
                    "快照删除事务尚未结算，当前不能创建/恢复快照",
                    format!("{reason}；重开管理器会先安全收敛"),
                )],
                evidence: Vec::new(),
            });
        }
        let layout = self.layout(machine_id)?;
        let machine_lock = match self.lock.try_acquire(machine_id) {
            Ok(lock) => lock,
            // 锁存在但无法取得（权限/IO）：这不是“被占用”的同义词。
            Err(_) => {
                return Ok(SnapshotReadiness {
                    ready: false,
                    blockers: vec![SnapshotBlocker::new(
                        SnapshotBlockerCode::MachineLockUnreadable,
                        "无法取得这台机器的操作锁",
                        "检查数据目录权限；若另一个 TaoVM 正在操作这台机器，等它结束后刷新",
                    )],
                    evidence: Vec::new(),
                });
            }
        };
        let (recovery_fact, recovery_lock) = recovery_lock_fact(layout.machine_dir());
        let held = HeldLocks {
            machine: machine_lock.is_some(),
            recovery: recovery_fact,
        };
        let (facts, _source) = self.facts(machine_id, &held)?;
        let readiness = evaluate_quiescence(&facts);
        // 锁随 guard 释放；显式 drop 让“检查用的锁不会长期持有”可读。
        drop(recovery_lock);
        drop(machine_lock);
        Ok(readiness)
    }

    /// 读取一个快照目录。
    ///
    /// 顺序：清单（已发布，权威）→ 最近一条进度记录（未完成）→ 目录问题。目录里其它
    /// 东西（旧暂存文件、历史进度记录）不构成快照，也不被删除。
    fn read_entry(
        &self,
        layout: &SnapshotLayout,
        id: SnapshotId,
        machine_id: MachineId,
    ) -> Result<SnapshotEntry, SnapshotIssue> {
        let dir_name = id.canonical();
        // 目录祖先链（含 snapshots/ 根与快照目录本身）必须先证明没有重解析点；
        // 否则 read_manifest/attempts/verifications 会穿过 junction 读到机器外数据。
        if ensure_path_chain_no_links(layout.machine_dir(), &layout.snapshot_dir(id), "快照目录")
            .is_err()
        {
            return Err(SnapshotIssue::new(
                dir_name,
                "TAOVM_SNAPSHOT_LINKED_ENTRY",
                "快照目录或其父级包含链接/重解析点；现场已保留，TaoVM 不会跟随或删除",
            ));
        }
        let verification = latest_verification(layout, id);
        match read_manifest(&layout.manifest_path(id)) {
            Ok(manifest) => {
                if let Err(reason) = manifest.validate(id, machine_id) {
                    return Err(SnapshotIssue::new(
                        dir_name,
                        "TAOVM_SNAPSHOT_MANIFEST_INVALID",
                        format!(
                            "快照清单不可信（{reason}）；现场已保留，不会被删除或覆盖。请保留该目录并创建一个新快照；不要手工编辑或删除清单。"
                        ),
                    ));
                }
                let mut issue = None;
                let mut issue_kind = None;
                let disk_path = layout.disk_path(id, &manifest.disk.name);
                match std::fs::symlink_metadata(&disk_path) {
                    Ok(metadata) => {
                        // 链接/共享先于长度：一个被替换成链接的文件不能因为长度恰好
                        // 不符就被报成“长度不一致”，那会掩盖更严重的替换。
                        let linked = taovm_restore::fsx::is_link_like(&metadata);
                        let shared = copy::link_count(&metadata).is_some_and(|count| count != 1);
                        if let Some((kind, message)) =
                            classify_copy(linked, shared, metadata.len(), manifest.disk.bytes)
                        {
                            issue_kind = Some(kind);
                            issue = Some(message);
                        }
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                        issue_kind = Some(SnapshotEntryIssue::CopyMissing);
                        issue = Some("副本文件缺失".to_owned());
                    }
                    Err(error) => {
                        issue_kind = Some(SnapshotEntryIssue::CopyUnreadable);
                        issue = Some(format!("无法读取副本信息：{error}"));
                    }
                }
                let mut boot_issue_kind = None;
                let mut boot_issue = None;
                let mut boot_volume_bytes = 0_u64;
                if let Some(boot) = manifest.boot_volume.as_ref() {
                    boot_volume_bytes = boot.bytes;
                    match std::fs::symlink_metadata(layout.boot_root(id)) {
                        Ok(metadata)
                            if !taovm_restore::fsx::is_link_like(&metadata)
                                && metadata.is_dir() => {}
                        Ok(_) => {
                            boot_issue_kind = Some(SnapshotEntryIssue::BootInvalid);
                            boot_issue = Some("引导卷副本不是真实目录".to_owned());
                        }
                        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                            boot_issue_kind = Some(SnapshotEntryIssue::BootMissing);
                            boot_issue = Some("引导卷副本缺失".to_owned());
                        }
                        Err(error) => {
                            boot_issue_kind = Some(SnapshotEntryIssue::BootInvalid);
                            boot_issue = Some(format!("无法读取引导卷副本信息：{error}"));
                        }
                    }
                } else if manifest.schema >= 2 {
                    boot_issue_kind = Some(SnapshotEntryIssue::BootMissing);
                    boot_issue = Some("清单没有引导卷副本，无法克隆".to_owned());
                }
                let verified = verification.as_ref().is_some_and(|record| {
                    record.ok
                        && record.schema == SNAPSHOT_SCHEMA_VERSION
                        && record.checksum_sha256.as_deref() == Some(manifest.disk.sha256.as_str())
                        && record.checked_bytes == manifest.disk.bytes
                        && manifest.digest().ok().as_deref() == record.manifest_sha256.as_deref()
                });
                let clone_ready = manifest.schema >= SNAPSHOT_MIN_CLONE_SCHEMA
                    && manifest.boot_volume.is_some()
                    && manifest.firmware_vars.is_some()
                    && manifest.nvram.is_some()
                    && manifest.runtime_lock.is_some()
                    && manifest.runtime.is_some()
                    && manifest.spec.is_some()
                    && verified
                    && issue_kind.is_none()
                    && boot_issue_kind.is_none();
                let clone_blocker = if clone_ready {
                    None
                } else if manifest.schema < SNAPSHOT_MIN_CLONE_SCHEMA {
                    Some("快照由旧版本创建，未包含引导卷与运行时身份；请重新创建快照".to_owned())
                } else if manifest.boot_volume.is_none() {
                    Some("快照没有引导卷副本；无法安全重建启动链，请重新创建快照".to_owned())
                } else if manifest.firmware_vars.is_none() {
                    Some("快照没有固件变量模板；无法安全重建启动链，请重新创建快照".to_owned())
                } else if manifest.nvram.is_none() {
                    Some("快照没有真实 NVRAM；无法证明克隆能按原固件变量启动".to_owned())
                } else if manifest.runtime_lock.is_none() || manifest.runtime.is_none() {
                    Some(
                        "快照没有记录运行时绑定；请先在安装设置中绑定运行时再重新创建快照"
                            .to_owned(),
                    )
                } else if !verified {
                    Some("快照尚未通过显式校验；请先在列表中执行“校验”".to_owned())
                } else if boot_issue.is_some() || issue.is_some() {
                    Some("快照内容不完整；保留现场并创建一个新快照".to_owned())
                } else {
                    Some("快照不能作为克隆来源".to_owned())
                };
                Ok(SnapshotEntry {
                    id,
                    machine_id,
                    // 清单虽由我们写，但仍是磁盘上的文件：手改后可能带控制字符或
                    // 超长名称。展示前统一清洗，与手改进度记录同等对待。
                    label: bounded_label(&manifest.label, "未命名快照"),
                    state: manifest.state,
                    attempt: manifest.attempt,
                    schema_version: manifest.schema,
                    created_at: manifest.created_at,
                    updated_at: manifest.updated_at,
                    disk_bytes: manifest.disk.bytes,
                    stored_bytes: manifest.disk.stored_bytes,
                    checksum_sha256: Some(manifest.disk.sha256.clone()),
                    disk_name: Some(manifest.disk.name.clone()),
                    verified_at: verification.as_ref().map(|record| record.verified_at),
                    verify_ok: verification.as_ref().map(|record| record.ok),
                    boot_volume_bytes,
                    clone_ready,
                    clone_blocker,
                    issue_kind: issue_kind.or(boot_issue_kind),
                    issue: issue.or(boot_issue),
                    warnings: Vec::new(),
                })
            }
            Err(manifest_error) => {
                // 清单文件**存在**但读不出来：这是“发布边界上残缺”的现场，不是
                // “还没写清单、可以重试”的未完成条目。把它降级成可重试会让界面
                // 显示“可以重试”，而重试又因“已有清单”被拒，形成死结。
                if manifest_present(layout, id) {
                    return Err(SnapshotIssue::new(
                        dir_name,
                        "TAOVM_SNAPSHOT_MANIFEST_INCOMPLETE",
                        format!(
                            "快照清单存在但不完整或无法解析（{}）；现场已保留，不会被删除或覆盖。请保留该目录并创建一个新快照；不要手工编辑或删除清单。",
                            manifest_error.as_str()
                        ),
                    ));
                }
                match latest_attempt(layout, id, machine_id) {
                    Ok(Some(attempt)) => {
                        // 理由文本可能来自磁盘（不可信）：截断到上限，另给结构化类别。
                        let reason = attempt
                            .reason
                            .clone()
                            .map(|text| truncate_issue_text(&text))
                            .unwrap_or_else(|| {
                                format!("未完成（{}），可以重试", attempt.phase.label())
                            });
                        Ok(SnapshotEntry {
                            id,
                            machine_id,
                            // 名称来自磁盘上的进度记录（可手改）：清控制字符并限长，
                            // 避免 512 KiB 的名字进入列表与控制通道。
                            label: bounded_label(&attempt.label, "未命名快照"),
                            state: attempt.state,
                            attempt: attempt.attempt,
                            schema_version: attempt.schema,
                            created_at: attempt.started_at,
                            updated_at: attempt.updated_at,
                            disk_bytes: attempt.disk_bytes.unwrap_or(0),
                            stored_bytes: 0,
                            checksum_sha256: None,
                            disk_name: Some(attempt.disk_name.clone()),
                            verified_at: None,
                            verify_ok: None,
                            boot_volume_bytes: 0,
                            clone_ready: false,
                            clone_blocker: Some("未完成的快照不能克隆".to_owned()),
                            issue_kind: Some(SnapshotEntryIssue::from_attempt_state(attempt.state)),
                            issue: Some(reason),
                            warnings: Vec::new(),
                        })
                    }
                    Ok(None) => Err(SnapshotIssue::new(
                        dir_name,
                        "TAOVM_SNAPSHOT_UNREADABLE",
                        format!(
                            "既没有可读清单（{}）也没有可读进度记录",
                            manifest_error.as_str()
                        ),
                    )),
                    Err(reason) => Err(SnapshotIssue::new(
                        dir_name,
                        "TAOVM_SNAPSHOT_PROGRESS_UNREADABLE",
                        reason,
                    )),
                }
            }
        }
    }
}

/// 截断不可信的说明文本，并标注被截断。
///
/// 只做长度约束，不做内容判断：类别由 [`SnapshotEntryIssue`] 的结构化值回答。
pub(crate) fn truncate_issue_text(text: &str) -> String {
    let limit = SNAPSHOT_ISSUE_TEXT_MAX_CHARS;
    let mut out: String = text.chars().take(limit).collect();
    if text.chars().count() > limit {
        out.push('…');
    }
    out
}

/// 清洗磁盘来的快照名称：去掉控制字符、限长，空名称使用固定回退。
///
/// 名称只用于展示，不参与路径；但清单/进度记录都可能被手改，因此不能把
/// 512 KiB 的字符串或换行控制字符直接带进列表、CLI 与控制通道。
fn bounded_label(raw: &str, fallback: &str) -> String {
    let cleaned: String = raw.chars().filter(|ch| !ch.is_control()).collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        return fallback.to_owned();
    }
    trimmed
        .chars()
        .take(taovm_application::SNAPSHOT_LABEL_MAX_CHARS)
        .collect()
}

/// 副本文件的问题分类。
///
/// 顺序是契约：链接/共享优先于长度。一个被替换成符号链接或硬链接的文件即使
/// 长度也不同，也必须报“不是独立副本”，而不是把它当成一次普通长度不符。
fn classify_copy(
    linked: bool,
    shared: bool,
    actual_bytes: u64,
    expected_bytes: u64,
) -> Option<(SnapshotEntryIssue, String)> {
    if linked {
        return Some((
            SnapshotEntryIssue::CopyLinked,
            "副本是链接或重解析点，不能当作快照内容".to_owned(),
        ));
    }
    if shared {
        return Some((
            SnapshotEntryIssue::CopyShared,
            "副本被硬链接共享，不是独立副本".to_owned(),
        ));
    }
    if actual_bytes != expected_bytes {
        return Some((
            SnapshotEntryIssue::CopyLength,
            format!("副本长度 {actual_bytes} 与清单记录的 {expected_bytes} 不一致"),
        ));
    }
    None
}

/// 读取并解析已发布清单。
///
/// 为什么要抹掉底层读取器拼进来的路径：`taovm_restore::fsx::read_json` 的错误文本带
/// `path.display()`（绝对路径），而这条消息会进入列表 issue 并原样出现在 CLI/MCP
/// 输出里。快照的对外文案只允许有动作名与系统错误文本，不允许把宿主目录结构发出去。
fn read_manifest(path: &Path) -> Result<SnapshotManifest, ReadError> {
    taovm_restore::fsx::read_json(path, MAX_DOCUMENT_BYTES)
        .map_err(|error| ReadError::new(redact_manifest_path(&error.diagnostic.message, path)))
}

/// 把清单路径从一条错误文本里换成占位符。
///
/// 只做精确字符串替换，不做“路径探测”：换掉的只能是这次调用自己传下去的路径，
/// 因此不会把其它内容误伤成占位符。
fn redact_manifest_path(message: &str, path: &Path) -> String {
    let literal = path.display().to_string();
    if literal.is_empty() {
        return message.to_owned();
    }
    message.replace(&literal, "快照清单")
}

/// 追加一条进度记录。
///
/// **只新建文件**：文件名带 attempt/seq 与不可预测 token，从不覆盖已有记录。写入失败
/// 直接失败（断点恢复依赖这条记录存在）。
fn append_attempt(
    layout: &SnapshotLayout,
    attempt: &mut SnapshotAttempt,
) -> Result<(), ServiceError> {
    let path = layout.attempt_path(attempt.snapshot_id, attempt.attempt, attempt.seq);
    taovm_restore::fsx::write_json_new(&path, attempt).map_err(|error| {
        ServiceError::new(
            ServiceErrorCode::SnapshotFailed,
            format!("无法写回快照进度（{:?}）", error.code()),
        )
        .with_hint("检查数据目录权限；进度记录是断点恢复的唯一依据")
    })?;
    attempt.seq = attempt.seq.saturating_add(1);
    Ok(())
}

/// 读取最新一条进度记录（最大 `(attempt, seq)`）。
///
/// 解析失败的历史记录被跳过：它们只可能是本组件自己写坏/写一半的文件，不影响“当前
/// 这次尝试”的事实；而清单是否存在才是“是否已发布”的唯一判据。
fn latest_attempt(
    layout: &SnapshotLayout,
    id: SnapshotId,
    machine_id: MachineId,
) -> Result<Option<SnapshotAttempt>, String> {
    let dir = layout.attempts_dir(id);
    let entries = match std::fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(format!("无法读取进度记录目录：{error}")),
    };
    let mut best: Option<SnapshotAttempt> = None;
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(record) =
            taovm_restore::fsx::read_json::<SnapshotAttempt>(&path, MAX_DOCUMENT_BYTES)
        else {
            continue;
        };
        if record.validate(id, machine_id).is_err() {
            continue;
        }
        let better = match &best {
            None => true,
            Some(current) => (record.attempt, record.seq) > (current.attempt, current.seq),
        };
        if better {
            best = Some(record);
        }
    }
    Ok(best)
}

/// 读取最新一条显式校验记录（按 `verified_at`）。
fn latest_verification(layout: &SnapshotLayout, id: SnapshotId) -> Option<VerifyRecord> {
    let dir = layout.verifications_dir(id);
    let entries = std::fs::read_dir(&dir).ok()?;
    let mut best: Option<VerifyRecord> = None;
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(record) = taovm_restore::fsx::read_json::<VerifyRecord>(&path, MAX_DOCUMENT_BYTES)
        else {
            continue;
        };
        if record.schema != SNAPSHOT_SCHEMA_VERSION || record.snapshot_id != id {
            continue;
        }
        let better = match &best {
            None => true,
            Some(current) => record.verified_at > current.verified_at,
        };
        if better {
            best = Some(record);
        }
    }
    best
}

/// 只保留消息的读取错误；路径不进界面文案。
#[derive(Debug)]
struct ReadError(String);

impl ReadError {
    fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }

    fn as_str(&self) -> &str {
        &self.0
    }
}

impl SnapshotWorkspace for SnapshotStore {
    /// 只读一致性检查入口。
    fn readiness(&self, machine_id: MachineId) -> Result<SnapshotReadiness, ServiceError> {
        self.readiness_inner(machine_id)
    }

    /// 列举快照目录。
    ///
    /// 一个坏目录不能遮蔽其余快照：无法解析的条目进 `issues`，其余照常返回，界面
    /// 因此能同时显示“有 3 个完整快照”和“第 4 个目录损坏”。
    fn library(&self, machine_id: MachineId) -> Result<SnapshotLibrary, ServiceError> {
        self.ensure_machine_active(machine_id)?;
        let layout = self.layout(machine_id)?;
        let root = layout.root();
        ensure_path_chain_no_links(layout.machine_dir(), &root, "快照根目录")?;
        let mut library = SnapshotLibrary::default();
        match std::fs::symlink_metadata(&root) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(library),
            Ok(metadata) if taovm_restore::fsx::is_link_like(&metadata) || !metadata.is_dir() => {
                return Err(ServiceError::new(
                    ServiceErrorCode::SnapshotBlocked,
                    "快照根目录是链接/重解析点或不是真实目录；拒绝读取或删除",
                )
                .with_hint("保留现场并移除链接/重解析点；TaoVM 不会跟随链接读取快照"));
            }
            Ok(_) => {}
            Err(error) => {
                return Err(ServiceError::new(
                    ServiceErrorCode::SnapshotBlocked,
                    format!("无法读取快照根目录信息：{error}"),
                )
                .with_hint("检查数据目录权限；不要手工创建或删除快照目录"));
            }
        }
        let entries = match std::fs::read_dir(&root) {
            Ok(entries) => entries,
            Err(error) => {
                return Err(ServiceError::new(
                    ServiceErrorCode::SnapshotBlocked,
                    format!("无法读取快照目录：{error}"),
                )
                .with_hint("检查数据目录权限；不要手工创建或删除快照目录"));
            }
        };
        for entry in entries {
            let entry = match entry {
                Ok(entry) => entry,
                Err(error) => {
                    library.issues.push(SnapshotIssue::new(
                        String::new(),
                        "TAOVM_SNAPSHOT_ENUMERATE_FAILED",
                        format!("无法读取快照目录中的条目：{error}"),
                    ));
                    continue;
                }
            };
            let name = entry.file_name().to_string_lossy().to_string();
            let metadata = match std::fs::symlink_metadata(entry.path()) {
                Ok(metadata) => metadata,
                Err(error) => {
                    library.issues.push(SnapshotIssue::new(
                        name,
                        "TAOVM_SNAPSHOT_ENUMERATE_FAILED",
                        format!("无法读取条目类型：{error}"),
                    ));
                    continue;
                }
            };
            if taovm_restore::fsx::is_link_like(&metadata) {
                library.issues.push(SnapshotIssue::new(
                    name,
                    "TAOVM_SNAPSHOT_LINKED_ENTRY",
                    "快照目录里出现链接/重解析点；TaoVM 不会跟随、读取或删除它",
                ));
                continue;
            }
            if !metadata.is_dir() {
                // 目录外的散落文件不是快照；报告而不删除。
                library.issues.push(SnapshotIssue::new(
                    name,
                    "TAOVM_SNAPSHOT_FOREIGN_ENTRY",
                    "快照目录里出现了非目录条目；TaoVM 不会删除它",
                ));
                continue;
            }
            let id = match SnapshotId::parse(&name) {
                Ok(id) => id,
                Err(_) => {
                    library.issues.push(SnapshotIssue::new(
                        name,
                        "TAOVM_SNAPSHOT_NAME_INVALID",
                        "目录名不是规范快照标识；TaoVM 不会接管或删除该目录",
                    ));
                    continue;
                }
            };
            match self.read_entry(&layout, id, machine_id) {
                Ok(entry) => library.entries.push(entry),
                Err(issue) => library.issues.push(issue),
            }
        }
        library.entries.sort_by(|left, right| {
            right
                .created_at
                .cmp(&left.created_at)
                .then(left.id.cmp(&right.id))
        });
        library
            .issues
            .sort_by(|left, right| left.name.cmp(&right.name));
        Ok(library)
    }

    /// 创建快照。
    fn create(
        &self,
        request: &SnapshotCreateRequest,
        cancel: &CancelToken,
        observer: &dyn SnapshotObserver,
    ) -> Result<SnapshotEntry, ServiceError> {
        observer.observe(SnapshotProgress::starting(SnapshotPhase::Preparing));
        let layout = self.layout(request.machine_id)?;
        // 与只读就绪判定同一事实：非 macOS 家族不存在可复制的 P09 系统盘，
        // 在写任何目录之前拒绝，避免直调入口得到“未安装”的误导文案。
        let machine = self.ensure_machine_active(request.machine_id)?;
        if let Some(blocker) = self.ubuntu_quiescence_blocker(&machine)? {
            return Err(
                ServiceError::new(ServiceErrorCode::SnapshotBlocked, blocker.message)
                    .with_hint(blocker.hint)
                    .retryable(true),
            );
        }
        if machine.spec().guest.family != GuestFamily::Macos {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                "停机一致性快照目前只支持 macOS",
            )
            .with_hint("Ubuntu 机器暂不支持快照；只读试用、安装与从系统盘启动不受影响"));
        }
        if let Some(reason) = restore::restore_start_blocker(&self.data_root, request.machine_id)? {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                format!("恢复事务尚未结算，拒绝创建快照：{reason}"),
            )
            .with_hint("保留现场；重开管理器会先执行安全回退，结算前不会复制或改写任何磁盘"));
        }
        if let Some(reason) = delete::delete_start_blocker(&self.data_root, request.machine_id)? {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                format!("删除事务尚未结算，拒绝创建快照：{reason}"),
            )
            .with_hint("保留现场；重开管理器会先收敛删除事务，结算前不会复制或改写任何磁盘"));
        }
        ensure_path_chain_no_links(layout.machine_dir(), &layout.root(), "快照根目录")?;
        // 写锁之前先做一次只读来源探测：从未安装/未完成/缺盘/记录不可读时直接
        // 返回干净的安装阻断，避免把“恢复目录不存在”的 stat/os error 当成用户错误。
        let early = source::probe(&machine, layout.machine_dir());
        if !early.install.is_ready() {
            let readiness = evaluate_quiescence(&QuiescenceFacts {
                machine_lock_held: false,
                recovery_lock: RecoveryLockFact::Absent,
                machine_state: machine.state(),
                install: early.install,
                install_process: InstallProcessFact::Clear,
                run_permit: RunPermitFact::Absent,
            });
            return Err(blocked_error(&readiness));
        }
        // 锁必须从检查一直持有到发布：中途释放会让启动流程在“检查通过”和“开始
        // 复制”之间插入第二个 QEMU。
        let machine_lock = match self.lock.try_acquire(request.machine_id) {
            Ok(Some(lock)) => lock,
            Ok(None) => return Err(busy_hint("这台机器正被另一个操作占用")),
            Err(_) => {
                return Err(ServiceError::new(
                    ServiceErrorCode::SnapshotBlocked,
                    "无法取得这台机器的操作锁",
                )
                .retryable(true)
                .with_hint("检查数据目录权限；若另一个 TaoVM 正在操作这台机器，等它结束后重试"));
            }
        };
        let recovery_lock = RecoveryRunLock::acquire(layout.machine_dir()).map_err(|_| {
            ServiceError::new(ServiceErrorCode::SnapshotBlocked, "无法取得恢复目录排它锁")
                .retryable(true)
                .with_hint("等安装/恢复或正常运行会话结束后再创建快照")
        })?;
        let held = HeldLocks {
            machine: true,
            recovery: RecoveryLockFact::Held,
        };
        cancel.check()?;
        let (facts, probe_source) = self.facts(request.machine_id, &held)?;
        let readiness = evaluate_quiescence(&facts);
        if !readiness.ready {
            return Err(blocked_error(&readiness));
        }
        let source = probe_source.ok_or_else(|| {
            ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                "一致性检查通过但取不到可复制的来源；拒绝在来源不明时写入快照",
            )
            .with_hint("重新准备这台机器后再试")
        })?;

        // 目录与进度记录都**在后**：先做只读规划与空间判定，被阻断时机器目录不应该
        // 多出一个空快照目录或残留记录。
        let (id, attempt_no, label) = match request.retry_of {
            Some(retry_id) => {
                let dir = layout.snapshot_dir(retry_id);
                // 只要清单文件存在就拒绝重试：即使它无法解析，也不能假设里面是废弃
                // 数据。
                if manifest_present(&layout, retry_id) {
                    return Err(ServiceError::new(
                        ServiceErrorCode::SnapshotBlocked,
                        "该快照目录已有清单（可能不完整），本阶段不提供覆盖、修复或删除",
                    )
                    .with_hint(
                        "保留现场并创建一个新快照；重试只适用于没有清单的目录，不要手工编辑或删除清单",
                    ));
                }
                require_real_dir(&dir)?;
                let previous = latest_attempt(&layout, retry_id, request.machine_id)
                    .map_err(|reason| {
                        ServiceError::new(ServiceErrorCode::SnapshotBlocked, reason)
                            .with_hint("保留该目录并创建一个新快照；TaoVM 不会猜测目录内容")
                    })?
                    .ok_or_else(|| {
                        ServiceError::new(
                            ServiceErrorCode::SnapshotBlocked,
                            "未完成快照缺少可读进度记录，拒绝在其中重写内容",
                        )
                        .with_hint("保留该目录并创建一个新快照；TaoVM 不会猜测目录内容")
                    })?;
                if !previous.state.is_retriable() {
                    return Err(ServiceError::new(
                        ServiceErrorCode::SnapshotBlocked,
                        format!("该快照状态为 {}，不能重试", previous.state.label()),
                    )
                    .with_hint("已完成的快照不会被覆盖；请创建新快照"));
                }
                let label = match request.label.as_deref().and_then(normalize_snapshot_label) {
                    Some(label) => label,
                    // 旧名称来自磁盘上的进度记录（可手改）：不能原样写进新清单。
                    None => bounded_label(&previous.label, "未命名快照"),
                };
                (retry_id, previous.attempt.saturating_add(1), label)
            }
            None => {
                let existing = self.library(request.machine_id)?;
                // 本阶段没有删除入口：快照只会增加。到上限时在建立任何目录之前拒绝，
                // 而不是让用户拷到一半才发现卷快满了。
                if existing.entries.len() >= MAX_SNAPSHOTS_PER_MACHINE {
                    return Err(ServiceError::new(
                        ServiceErrorCode::SnapshotBlocked,
                        format!(
                            "这台机器已有 {} 个快照，达到本阶段上限 {MAX_SNAPSHOTS_PER_MACHINE} 个",
                            existing.entries.len()
                        ),
                    )
                    .with_hint(
                        "本阶段不提供删除入口；请自行处理不再需要的快照目录后重试，\
                         TaoVM 不会自动删除快照",
                    ));
                }
                let id = SnapshotId::new_v4();
                let label = request
                    .label
                    .as_deref()
                    .and_then(normalize_snapshot_label)
                    .unwrap_or_else(|| default_snapshot_label(existing.entries.len()));
                (id, 1, label)
            }
        };

        let started_at = self.clock.now();

        // ---- 只读规划：精确写入量 + 内容摘要（还没有写任何字节）----
        observer.observe(SnapshotProgress::starting(SnapshotPhase::Planning));
        let plan = copy::plan_source(
            &source.disk_path,
            cancel,
            self.limits,
            &mut |done, total, payload| {
                observer.observe(SnapshotProgress {
                    phase: SnapshotPhase::Planning,
                    bytes_done: done,
                    bytes_total: total,
                    written_bytes: payload,
                })
            },
        )?;

        // ---- 空间门禁：必须在写任何字节之前做结论 ----
        // 按**最坏逻辑尺寸**计算：NTFS 未设 sparse 时洞会被零填充分配，所以“可能占用”
        // 的上界是源盘尺寸而不是跳过零块后的写入量。每次尝试都新建暂存文件，因此不
        // 做旧文件的抵扣。
        let staging_path = layout.staging_path(id);
        copy::ensure_space_for(&staging_path, plan.logical_bytes, self.limits)?;

        // ---- 以下的写操作都有断点记录 ----
        ensure_snapshot_dir(&layout, id, request.retry_of.is_some())?;
        let mut attempt = SnapshotAttempt {
            schema: SNAPSHOT_SCHEMA_VERSION,
            snapshot_id: id,
            machine_id: request.machine_id,
            state: SnapshotState::Creating,
            attempt: attempt_no,
            seq: 0,
            phase: SnapshotPhase::Planning,
            label: label.clone(),
            disk_name: source.disk_name.clone(),
            started_at,
            updated_at: self.clock.now(),
            reason: None,
            disk_bytes: Some(plan.logical_bytes),
            payload_bytes: Some(plan.payload_bytes),
        };
        append_attempt(&layout, &mut attempt)?;

        let outcome =
            self.copy_and_publish(&layout, &source, &plan, &mut attempt, cancel, observer);
        match outcome {
            Ok(entry) => Ok(entry),
            Err(error) => {
                // 取消与失败都写回真实状态；已写出的暂存文件保留（不删除、不覆盖）。
                let cancelled = error.code() == ServiceErrorCode::Cancelled;
                attempt.state = if cancelled {
                    SnapshotState::Cancelled
                } else {
                    SnapshotState::Failed
                };
                attempt.updated_at = self.clock.now();
                attempt.reason = Some(error.message().to_owned());
                // 写回失败不掩盖原始错误：原始错误更能说明用户该做什么。
                let _ = append_attempt(&layout, &mut attempt);
                drop(recovery_lock);
                drop(machine_lock);
                Err(error)
            }
        }
    }

    /// 重新读取副本并核对摘要。
    fn verify(
        &self,
        machine_id: MachineId,
        id: SnapshotId,
        cancel: &CancelToken,
        observer: &dyn SnapshotObserver,
    ) -> Result<SnapshotVerifyReport, ServiceError> {
        let machine = self.ensure_machine_active(machine_id)?;
        if let Some(blocker) = self.ubuntu_quiescence_blocker(&machine)? {
            return Err(
                ServiceError::new(ServiceErrorCode::SnapshotBlocked, blocker.message)
                    .with_hint(blocker.hint)
                    .retryable(true),
            );
        }
        if let Some(reason) = restore::restore_start_blocker(&self.data_root, machine_id)? {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                format!("快照恢复事务尚未结算，拒绝校验快照：{reason}"),
            )
            .with_hint("保留现场；重开管理器会先收敛恢复事务"));
        }
        if let Some(reason) = delete::delete_start_blocker(&self.data_root, machine_id)? {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                format!("快照删除事务尚未结算，拒绝校验快照：{reason}"),
            )
            .with_hint("保留现场；重开管理器会先收敛删除事务"));
        }
        let layout = self.layout(machine_id)?;
        ensure_path_chain_no_links(layout.machine_dir(), &layout.snapshot_dir(id), "快照目录")?;
        let manifest = read_manifest(&layout.manifest_path(id)).map_err(|error| {
            let hint = if manifest_present(&layout, id) {
                "清单存在但不完整或无法解析：现场已保留，不会被删除或覆盖。请保留该目录并创建一个新快照；不要手工编辑或删除清单"
            } else {
                "这个目录还没有清单（未完成快照）；请先在快照页重试创建，TaoVM 不会校验半成品"
            };
            ServiceError::new(
                ServiceErrorCode::SnapshotVerifyFailed,
                format!("没有可校验的完整快照清单：{}", error.as_str()),
            )
            .with_hint(hint)
        })?;
        manifest.validate(id, machine_id).map_err(|reason| {
            ServiceError::new(
                ServiceErrorCode::SnapshotVerifyFailed,
                format!("快照清单不可信：{reason}"),
            )
            .with_hint("现场已保留；请保留该目录并创建一个新快照，不要手工编辑或删除清单")
        })?;
        observer.observe(SnapshotProgress::starting(SnapshotPhase::Verifying));
        let disk = layout.disk_path(id, &manifest.disk.name);
        // 独立性核对必须 fail closed：源盘缺失、不可访问或路径不可核对都算
        // “无法证明”，不能当成“独立副本”放过。
        let (source_disk, source_issue) = match source_disk_path(&layout, &manifest) {
            Ok(path) => (Some(path), None),
            Err(reason) => (None, Some(reason)),
        };
        let (disk_ok, checked, mut issues) = copy::verify_existing(
            &disk,
            manifest.disk.bytes,
            &manifest.disk.sha256,
            source_disk.as_deref(),
            cancel,
            |done, total| {
                observer.observe(SnapshotProgress {
                    phase: SnapshotPhase::Verifying,
                    bytes_done: done,
                    bytes_total: total,
                    written_bytes: done,
                })
            },
        )?;
        if let Some(reason) = source_issue {
            issues.push(reason);
        }
        if let Some(firmware) = manifest.firmware_vars.as_ref() {
            let path = layout.firmware_path(id, &firmware.name);
            let (ok, _, firmware_issues) = copy::verify_existing(
                &path,
                firmware.bytes,
                &firmware.sha256,
                None,
                cancel,
                |_, _| {},
            )?;
            if !ok {
                issues.extend(
                    firmware_issues
                        .into_iter()
                        .map(|issue| format!("固件变量：{issue}")),
                );
            }
        }
        if let Some(boot) = manifest.boot_volume.as_ref() {
            let (ok, _boot_checked, boot_issues) =
                boot::verify_directory(&layout.boot_root(id), boot, cancel)?;
            if !ok {
                issues.extend(boot_issues);
            }
        } else {
            issues.push("快照没有引导卷副本；无法用于克隆".to_owned());
        }
        if let Some(nvram) = manifest.nvram.as_ref() {
            let (ok, _, nvram_issues) = copy::verify_existing(
                &layout.nvram_path(id),
                nvram.bytes,
                &nvram.sha256,
                None,
                cancel,
                |_, _| {},
            )?;
            if !ok {
                issues.extend(
                    nvram_issues
                        .into_iter()
                        .map(|issue| format!("NVRAM：{issue}")),
                );
            }
        }
        let manifest_sha256 = manifest.digest().map_err(|reason| {
            ServiceError::new(
                ServiceErrorCode::SnapshotVerifyFailed,
                format!("无法计算快照清单摘要：{reason}"),
            )
            .with_hint("保留现场并创建一个新快照；不要手工编辑清单")
        })?;
        let report = SnapshotVerifyReport {
            machine_id,
            id,
            ok: disk_ok && issues.is_empty(),
            checked_bytes: checked,
            checksum_sha256: Some(manifest.disk.sha256.clone()),
            manifest_sha256: Some(manifest_sha256),
            verified_at: self.clock.now(),
            issues,
        };
        // 校验记录按时间追加：不覆盖上一次结果，最新的生效。
        if ensure_real_dir(&layout.verifications_dir(id)).is_ok() {
            let path = layout.verification_path(id, report.verified_at);
            let _ = taovm_restore::fsx::write_json_new(&path, &verify_record(&report));
        }
        Ok(report)
    }

    /// 只读克隆判定；所有阻断都在创建任何目标机器之前给出。
    fn clone_readiness(
        &self,
        machine_id: MachineId,
        id: SnapshotId,
    ) -> Result<SnapshotCloneReadiness, ServiceError> {
        self.clone_readiness_inner(machine_id, id)
    }

    /// 从已核验快照克隆成新机器。
    fn clone_from_snapshot(
        &self,
        request: &SnapshotCloneRequest,
        cancel: &CancelToken,
        observer: &dyn SnapshotCloneObserver,
    ) -> Result<SnapshotCloneReport, ServiceError> {
        self.clone_inner(request, cancel, observer)
    }

    /// 目标机器上的持久克隆现场。
    fn clone_status(
        &self,
        target_machine_id: MachineId,
    ) -> Result<Option<SnapshotCloneStatus>, ServiceError> {
        self.service.get_machine(target_machine_id)?;
        self.read_journal(target_machine_id)
    }

    /// 便携导出的只读预检。
    fn portable_export_readiness(
        &self,
        source_machine_id: MachineId,
        snapshot_id: SnapshotId,
    ) -> Result<taovm_application::SnapshotPortableExportReadiness, ServiceError> {
        self.portable_export_readiness_inner(source_machine_id, snapshot_id)
    }

    /// 从已核验停机快照导出单文件便携包。
    fn portable_export(
        &self,
        request: &taovm_application::SnapshotPortableExportRequest,
        cancel: &CancelToken,
        observer: &dyn taovm_application::SnapshotObserver,
    ) -> Result<taovm_application::SnapshotPortableExportReport, ServiceError> {
        self.portable_export_inner(request, cancel, observer)
    }

    /// 便携包的只读预检。
    fn portable_import_readiness(
        &self,
        package_path: &str,
    ) -> Result<taovm_application::SnapshotPortableImportReadiness, ServiceError> {
        self.portable_import_readiness_inner(package_path, None)
    }

    /// 可取消的便携包只读预检。
    fn portable_import_readiness_cancellable(
        &self,
        package_path: &str,
        cancel: &CancelToken,
    ) -> Result<taovm_application::SnapshotPortableImportReadiness, ServiceError> {
        self.portable_import_readiness_inner(package_path, Some(cancel))
    }

    /// 从便携包导入为新 UUID 机器，保留原机与原包。
    fn portable_import(
        &self,
        request: &taovm_application::SnapshotPortableImportRequest,
        cancel: &CancelToken,
        observer: &dyn taovm_application::SnapshotObserver,
    ) -> Result<taovm_application::SnapshotPortableImportReport, ServiceError> {
        self.portable_import_inner(request, cancel, observer)
    }

    /// 目标机器上的便携导入现场。
    fn portable_import_status(
        &self,
        target_machine_id: MachineId,
    ) -> Result<Option<taovm_application::SnapshotPortableImportStatus>, ServiceError> {
        self.portable_import_status_inner(target_machine_id)
    }

    /// 就地恢复一份已核验停机快照。
    fn restore(
        &self,
        request: &taovm_application::SnapshotRestoreRequest,
        cancel: &CancelToken,
        observer: &dyn SnapshotObserver,
    ) -> Result<taovm_application::SnapshotRestoreReport, ServiceError> {
        self.restore_inner(request, cancel, observer)
    }

    /// 最近一次恢复事务状态。
    fn restore_status(
        &self,
        machine_id: MachineId,
    ) -> Result<Option<taovm_application::SnapshotRestoreStatus>, ServiceError> {
        self.restore_status_inner(machine_id)
    }

    /// 删除一份本机快照目录。
    fn delete(
        &self,
        request: &taovm_application::SnapshotDeleteRequest,
        cancel: &CancelToken,
        observer: &dyn SnapshotObserver,
    ) -> Result<taovm_application::SnapshotDeleteReport, ServiceError> {
        self.delete_inner(request, cancel, observer)
    }
}

impl SnapshotStore {
    /// 复制内容并原子发布清单。
    ///
    /// 顺序固定：暂存复制 → 自检 → 只读改名 → `create_new` 写清单 → 进度写成完成。
    /// 任何一步失败都不会产生一份“看起来完整”的快照：清单不存在就永远不是完成状态。
    ///
    /// 崩溃窗口（改名成功、清单未写）不靠“替换”收尾：下次尝试先只读核验那个正式名，
    /// 能证明是本快照产物就沿用它发布清单，不能就保留现场并阻断。
    fn copy_and_publish(
        &self,
        layout: &SnapshotLayout,
        source: &source::SnapshotSource,
        plan: &copy::CopyPlan,
        attempt: &mut SnapshotAttempt,
        cancel: &CancelToken,
        observer: &dyn SnapshotObserver,
    ) -> Result<SnapshotEntry, ServiceError> {
        let id = attempt.snapshot_id;
        let disk = self.materialize_disk(layout, source, plan, attempt, cancel, observer)?;
        let firmware_vars = self.materialize_firmware(layout, source, attempt, cancel)?;
        let nvram = self.materialize_nvram(layout, source, attempt, cancel)?;
        let boot_volume = self.materialize_boot(layout, source, attempt, cancel, observer)?;

        attempt.phase = SnapshotPhase::Publishing;
        attempt.updated_at = self.clock.now();
        append_attempt(layout, attempt)?;
        observer.observe(SnapshotProgress::starting(SnapshotPhase::Publishing));

        let manifest = SnapshotManifest {
            schema: SNAPSHOT_SCHEMA_VERSION,
            kind: manifest::MANIFEST_KIND.to_owned(),
            state: SnapshotState::Complete,
            snapshot_id: id,
            machine_id: attempt.machine_id,
            label: attempt.label.clone(),
            attempt: attempt.attempt,
            created_at: attempt.started_at,
            updated_at: self.clock.now(),
            disk,
            firmware_vars,
            nvram,
            boot_volume,
            source: manifest::SourceFacts {
                system_disk_relative: source.disk_relative.clone(),
                system_disk_bytes: plan.logical_bytes,
                install_record_schema: source.install.schema_version,
                install_record_revision: source.install.revision,
                install_stage: source.install.stage.clone(),
                media_receipt_sha256: source.install.media_receipt_sha256.clone(),
                machine_revision: source.machine_revision,
                runtime_manifest_sha256: source.install.runtime_manifest_sha256.clone(),
                engine_sha256: source.install.engine_sha256.clone(),
                edk2_code_sha256: source.install.edk2_code_sha256.clone(),
                edk2_vars_sha256: source.install.edk2_vars_sha256.clone(),
                boot_volume_relative: source.boot_volume_relative.clone(),
                boot_volume_stela_cfg_sha256: source.boot_volume_stela_cfg_sha256.clone(),
            },
            configuration: source.configuration.clone(),
            spec: Some(source.spec.clone()),
            runtime_lock: source.runtime_lock.clone(),
            runtime: Some(source.runtime.clone()),
            resources: Some(source.resources.clone()),
            image: Some(image_facts(&source.image)),
            excluded: EXCLUDED_ITEMS
                .iter()
                .map(|item| (*item).to_owned())
                .collect(),
            product_version: env!("CARGO_PKG_VERSION").to_owned(),
        };
        // 发布前先做完整校验：schema、kind、身份、状态、文件名与摘要形态。任何一项
        // 不成立都在写入之前失败，不产生“已发布但不可信”的清单。
        manifest
            .validate(id, attempt.machine_id)
            .map_err(|reason| {
                ServiceError::new(
                    ServiceErrorCode::SnapshotFailed,
                    format!("快照清单在发布前校验失败：{reason}"),
                )
                .with_hint("保留现场；这属于内部构造错误，不要手工编辑清单")
            })?;
        // 先在同目录唯一临时文件上写完、冲刷并回读比对，再以**不替换**方式发布清单。
        // 这样“清单存在”始终意味着“内容完整”，不会留下半截 JSON 占住目标名。
        taovm_restore::fsx::write_json_publish_new(&layout.manifest_path(id), &manifest).map_err(
            |error| {
                ServiceError::new(
                    ServiceErrorCode::SnapshotFailed,
                    format!(
                        "无法发布快照清单（{:?}）；该目录可能已有清单，TaoVM 不会覆盖已发布的快照",
                        error.code()
                    ),
                )
                .with_hint("保留现场；刷新列表会显示磁盘上的真实状态")
            },
        )?;

        // 从这一行起清单已提交：后续失败只能作为告警，不能把成功报成失败（那会让
        // 用户重复创建一份整盘副本），也不能静默吞掉（告警会随条目返回并要求校验）。
        let mut warnings = Vec::new();
        attempt.state = SnapshotState::Complete;
        attempt.reason = None;
        attempt.updated_at = self.clock.now();
        if let Err(error) = append_attempt(layout, attempt) {
            warnings.push(format!(
                "快照已发布，但进度记录未能写回（{}）；建议在快照页执行“校验”",
                error.message()
            ));
        }

        // 回读校验：确认磁盘上的清单就是刚提交的那一份。失败不回滚、不删除，
        // 但必须留下可核验的告警，并让随后的列表把损坏目录报告为 issue。
        match read_manifest(&layout.manifest_path(id)) {
            Ok(stored) => {
                if let Err(reason) = stored.validate(id, attempt.machine_id) {
                    warnings.push(format!(
                        "清单已提交但回读校验未通过（{reason}）；请保留现场并检查磁盘"
                    ));
                }
            }
            Err(error) => warnings.push(format!(
                "清单已提交但无法回读（{}）；请保留现场并检查磁盘",
                error.as_str()
            )),
        }
        Ok(SnapshotEntry {
            id,
            machine_id: manifest.machine_id,
            label: bounded_label(&manifest.label, "未命名快照"),
            state: manifest.state,
            attempt: manifest.attempt,
            schema_version: manifest.schema,
            created_at: manifest.created_at,
            updated_at: manifest.updated_at,
            disk_bytes: manifest.disk.bytes,
            stored_bytes: manifest.disk.stored_bytes,
            checksum_sha256: Some(manifest.disk.sha256.clone()),
            disk_name: Some(manifest.disk.name.clone()),
            verified_at: None,
            verify_ok: None,
            boot_volume_bytes: 0,
            clone_ready: false,
            clone_blocker: Some("快照刚刚发布，尚未通过显式校验".to_owned()),
            issue_kind: None,
            issue: None,
            warnings,
        })
    }

    /// 把已安装引导卷复制进快照。
    ///
    /// 引导卷是 QEMU 启动链的一部分，但通常只有几十到几百 MiB；它和系统盘一样
    /// 必须成为**独立副本**，否则克隆会通过源目录的后续变化拿到另一份引导内容。
    fn materialize_boot(
        &self,
        layout: &SnapshotLayout,
        source: &source::SnapshotSource,
        attempt: &mut SnapshotAttempt,
        cancel: &CancelToken,
        observer: &dyn SnapshotObserver,
    ) -> Result<Option<DirectoryCopy>, ServiceError> {
        if !source.boot_volume_path.is_dir() {
            // 安装记录就绪但引导卷缺失：不把快照标成可克隆。快照本身仍可创建，
            // 由 clone_readiness 给出“缺少引导卷”的明确阻断。
            return Ok(None);
        }
        attempt.phase = SnapshotPhase::Copying;
        attempt.updated_at = self.clock.now();
        append_attempt(layout, attempt)?;
        let plan = boot::plan_directory(
            &source.boot_volume_path,
            cancel,
            self.limits,
            |done, total| {
                observer.observe(SnapshotProgress {
                    phase: SnapshotPhase::Copying,
                    bytes_done: done,
                    bytes_total: total,
                    written_bytes: done,
                })
            },
        )?;
        let id = attempt.snapshot_id;
        ensure_real_dir(&layout.snapshot_dir(id))?;
        let destination = layout.boot_root(id);
        boot::copy_directory(
            &source.boot_volume_path,
            &destination,
            &plan,
            cancel,
            self.limits,
            |done, total, written| {
                observer.observe(SnapshotProgress {
                    phase: SnapshotPhase::Copying,
                    bytes_done: done,
                    bytes_total: total,
                    written_bytes: written,
                })
            },
        )?;
        Ok(Some(plan.to_manifest("installed-boot")))
    }

    /// 把系统盘落成发布就绪的正式副本。
    ///
    /// 三条分支：
    /// 1. 正式名已存在且**只读核验通过**（崩溃恢复）→ 沿用，不再复制、不改属性；
    /// 2. 正式名已存在但核验不通过 → 阻断并保留现场（不删除、不覆盖）；
    /// 3. 正式名不存在 → 写不可预测的暂存文件 → 自检 → 只读改名。
    fn materialize_disk(
        &self,
        layout: &SnapshotLayout,
        source: &source::SnapshotSource,
        plan: &copy::CopyPlan,
        attempt: &mut SnapshotAttempt,
        cancel: &CancelToken,
        observer: &dyn SnapshotObserver,
    ) -> Result<manifest::FileCopy, ServiceError> {
        let id = attempt.snapshot_id;
        let final_path = layout.disk_path(id, &source.disk_name);

        if final_path.exists() {
            return adopt_existing(
                &final_path,
                Some(&source.disk_path),
                plan,
                &source.disk_name,
                cancel,
            );
        }

        attempt.phase = SnapshotPhase::Copying;
        attempt.updated_at = self.clock.now();
        append_attempt(layout, attempt)?;
        let staging_path = layout.staging_path(id);
        let staged = copy::copy_planned(
            &source.disk_path,
            &staging_path,
            plan,
            cancel,
            self.limits,
            &mut |done, total, written| {
                observer.observe(SnapshotProgress {
                    phase: SnapshotPhase::Copying,
                    bytes_done: done,
                    bytes_total: total,
                    written_bytes: written,
                })
            },
        )?;

        attempt.phase = SnapshotPhase::Verifying;
        attempt.updated_at = self.clock.now();
        append_attempt(layout, attempt)?;
        let (verified, _checked, issues) = copy::verify_existing(
            &staging_path,
            plan.logical_bytes,
            &plan.sha256,
            Some(&source.disk_path),
            cancel,
            |done, total| {
                observer.observe(SnapshotProgress {
                    phase: SnapshotPhase::Verifying,
                    bytes_done: done,
                    bytes_total: total,
                    written_bytes: staged.report().stored_bytes,
                })
            },
        )?;
        if !verified || !issues.is_empty() {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotVerifyFailed,
                format!("副本自检未通过：{}", issues.join("；")),
            )
            .with_hint("保留该未完成快照并点“重试”；若重复失败请检查磁盘健康状态"));
        }

        let report = staged.report().clone();
        staged.publish(&final_path)?;
        Ok(manifest::FileCopy {
            name: source.disk_name.clone(),
            bytes: report.logical_bytes,
            stored_bytes: report.stored_bytes,
            sha256: report.sha256,
        })
    }

    /// 把真实 NVRAM 复制进快照。模板 `edk2-vars.fd` 只在首次初始化时使用；
    /// 已运行过的机器 NVRAM 可能包含启动项与固件变量，必须作为独立副本保存。
    fn materialize_nvram(
        &self,
        layout: &SnapshotLayout,
        source: &source::SnapshotSource,
        attempt: &mut SnapshotAttempt,
        cancel: &CancelToken,
    ) -> Result<Option<manifest::FileCopy>, ServiceError> {
        let Some((path, name)) = source.nvram.as_ref() else {
            return Ok(None);
        };
        let id = attempt.snapshot_id;
        ensure_real_dir(&layout.snapshot_dir(id))?;
        let target = layout.nvram_path(id);
        let plan = copy::plan_source(path, cancel, self.limits, &mut |_, _, _| {})?;
        if target.exists() {
            return adopt_existing(&target, Some(path), &plan, name, cancel).map(Some);
        }
        let staging = layout.snapshot_dir(id).join(format!(
            "{}{}.part",
            manifest::STAGING_PREFIX,
            manifest::new_token()
        ));
        let staged = copy::copy_planned(
            path,
            &staging,
            &plan,
            cancel,
            CopyLimits {
                reserve_bytes: 0,
                ..self.limits
            },
            &mut |_, _, _| {},
        )?;
        let (verified, _checked, issues) = copy::verify_existing(
            &staging,
            plan.logical_bytes,
            &plan.sha256,
            Some(path),
            cancel,
            |_, _| {},
        )?;
        if !verified || !issues.is_empty() {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotVerifyFailed,
                format!("NVRAM 副本自检未通过：{}", issues.join("；")),
            )
            .with_hint("保留该未完成快照并重试；若重复失败请检查磁盘健康状态"));
        }
        let report = staged.report().clone();
        staged.publish(&target)?;
        Ok(Some(manifest::FileCopy {
            name: name.clone(),
            bytes: report.logical_bytes,
            stored_bytes: report.stored_bytes,
            sha256: report.sha256,
        }))
    }

    /// 把每机固件变量副本落成发布就绪的正式文件（规则与系统盘一致）。
    fn materialize_firmware(
        &self,
        layout: &SnapshotLayout,
        source: &source::SnapshotSource,
        attempt: &mut SnapshotAttempt,
        cancel: &CancelToken,
    ) -> Result<Option<manifest::FileCopy>, ServiceError> {
        let Some((path, name)) = source.firmware_vars.as_ref() else {
            return Ok(None);
        };
        let id = attempt.snapshot_id;
        ensure_real_dir(&layout.snapshot_dir(id).join(manifest::FIRMWARE_DIR))?;
        let target = layout.firmware_path(id, name);

        // 先核对固件模板与安装记录里的已批准 edk2-vars 摘要：源机模板被替换后
        // 不能快照/克隆，否则启动时 `ensure_uefi_vars_for` 会因模板哈希不符拒绝。
        let plan = copy::plan_source(path, cancel, self.limits, &mut |_, _, _| {})?;
        if let Some(expected) = source.runtime.file(taovm_restore::runtime::FIRMWARE_VARS)
            && !taovm_restore::fsx::sha256_eq(&plan.sha256, &expected.sha256)
        {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                "固件变量模板与安装记录批准的运行时副本不一致",
            )
            .with_hint("恢复受信运行时或重新准备恢复目录；不要用被替换的 edk2-vars 模板创建快照"));
        }
        if target.exists() {
            return adopt_existing(&target, Some(path), &plan, name, cancel).map(Some);
        }
        let staging = layout
            .snapshot_dir(id)
            .join(manifest::FIRMWARE_DIR)
            .join(format!(
                "{}{}.part",
                manifest::STAGING_PREFIX,
                manifest::new_token()
            ));
        let staged = copy::copy_planned(
            path,
            &staging,
            &plan,
            cancel,
            CopyLimits {
                // 固件变量只有几十 KiB，宿主卷上已经有安装目录，不再要求第二个 8 GiB
                // 余量；它仍然走同一份“规划 → 写入 → 自检”实现。
                reserve_bytes: 0,
                ..self.limits
            },
            &mut |_, _, _| {},
        )?;
        let (verified, _checked, issues) = copy::verify_existing(
            &staging,
            plan.logical_bytes,
            &plan.sha256,
            Some(path),
            cancel,
            |_, _| {},
        )?;
        if !verified || !issues.is_empty() {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotVerifyFailed,
                format!("固件变量副本自检未通过：{}", issues.join("；")),
            )
            .with_hint("保留该未完成快照并重试；若重复失败请检查磁盘健康状态"));
        }
        let report = staged.report().clone();
        staged.publish(&target)?;
        Ok(Some(manifest::FileCopy {
            name: name.clone(),
            bytes: report.logical_bytes,
            stored_bytes: report.stored_bytes,
            sha256: report.sha256,
        }))
    }
}

/// 崩溃恢复分支：只接受“只读核验通过”的已有文件。
///
/// 证明条件：普通文件、非链接、与来源不是同一文件对象、（Unix）链接数 1、长度与摘要
/// 都与本次规划一致。全部成立时直接沿用它（不再复制、不改属性）；任何一项不成立都
/// 阻断并保留现场——把“到底是谁的文件”留给用户判断。
fn adopt_existing(
    path: &Path,
    source: Option<&Path>,
    plan: &copy::CopyPlan,
    name: &str,
    cancel: &CancelToken,
) -> Result<manifest::FileCopy, ServiceError> {
    let (ok, _checked, issues) = copy::verify_existing(
        path,
        plan.logical_bytes,
        &plan.sha256,
        source,
        cancel,
        |_, _| {},
    )?;
    if !ok || !issues.is_empty() {
        return Err(existing_refusal(&issues));
    }
    Ok(manifest::FileCopy {
        name: name.to_owned(),
        bytes: plan.logical_bytes,
        stored_bytes: plan.payload_bytes,
        sha256: plan.sha256.clone(),
    })
}

/// 已有一个不能证明归属的输出文件：不删除、不覆盖、不猜测。
fn existing_refusal(issues: &[String]) -> ServiceError {
    let detail = if issues.is_empty() {
        String::new()
    } else {
        format!("（{}）", issues.join("；"))
    };
    ServiceError::new(
        ServiceErrorCode::SnapshotBlocked,
        format!("快照目录里已有同名输出文件，但不能证明它是本快照的副本{detail}"),
    )
    .with_hint("保留现场并创建一个新快照；本阶段不提供覆盖或删除")
}

/// 确保快照目录是一个真实目录（`create` 只建这一层，不建整棵路径）。
///
/// `retry` 为 true 表示重试：目录必须已经存在且是真实目录；否则新建，已存在即失败
/// （不复用）。
fn ensure_snapshot_dir(
    layout: &SnapshotLayout,
    id: SnapshotId,
    retry: bool,
) -> Result<(), ServiceError> {
    let dir = layout.snapshot_dir(id);
    if retry {
        require_real_dir(&dir)?;
    } else {
        ensure_snapshots_root(layout)?;
        std::fs::create_dir(&dir)
            .map_err(|error| {
                ServiceError::new(
                    ServiceErrorCode::SnapshotFailed,
                    if error.kind() == std::io::ErrorKind::AlreadyExists {
                        "快照目录已存在，拒绝复用".to_owned()
                    } else {
                        format!("无法创建快照目录：{error}")
                    },
                )
                .retryable(true)
                .with_hint("确认数据目录可写；已有目录不会被复用")
            })
            .and_then(|()| require_real_dir(&dir))?;
    }
    // 进度记录目录：追加式写入的前提，同样必须是真实目录。
    ensure_real_dir(&layout.attempts_dir(id))
}

/// 要求路径已经是一个真实目录（不创建、不跟随链接）。
fn require_real_dir(path: &Path) -> Result<(), ServiceError> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if !taovm_restore::fsx::is_link_like(&metadata) && metadata.is_dir() => Ok(()),
        Ok(_) => Err(ServiceError::new(
            ServiceErrorCode::SnapshotBlocked,
            "要重试的快照目录不是真实目录，拒绝在其中写入",
        )
        .with_hint("保留现场并创建一个新快照；TaoVM 不会穿过链接写入")),
        Err(_) => Err(ServiceError::new(
            ServiceErrorCode::SnapshotBlocked,
            "要重试的快照目录已不存在",
        )
        .with_hint("刷新列表后重新创建；TaoVM 不会创建空目录来顶替")),
    }
}

/// 要求路径是一个真实目录（不跟随链接）。已存在时必须是目录；不存在时新建一层。
fn ensure_real_dir(path: &Path) -> Result<(), ServiceError> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) => {
            if taovm_restore::fsx::is_link_like(&metadata) || !metadata.is_dir() {
                return Err(ServiceError::new(
                    ServiceErrorCode::SnapshotBlocked,
                    "快照子目录是链接/重解析点或不是目录，拒绝写入",
                )
                .with_hint("保留现场并检查该目录；TaoVM 不会通过链接写入"));
            }
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => std::fs::create_dir(path)
            .map_err(|error| {
                ServiceError::new(
                    ServiceErrorCode::SnapshotFailed,
                    format!("无法创建快照子目录：{error}"),
                )
                .retryable(true)
            })
            .and_then(|()| ensure_real_dir(path)),
        Err(error) => Err(ServiceError::new(
            ServiceErrorCode::SnapshotFailed,
            format!("无法读取快照子目录：{error}"),
        )
        .retryable(true)),
    }
}

/// 从已核对机器目录到目标路径逐段拒绝链接/重解析点与穿越。
///
/// 为什么必须查祖先而不只查叶子：Windows junction / Unix symlink 出现在中间目录
/// （例如 `snapshots/` 或 `recovery/install`）时，叶子的 `symlink_metadata` 已经穿过了
/// 重解析点；只查叶子会把对外部目录的读写/删除误当成机器内操作。缺失的后续路径
/// 不会跟随链接，因此遇到 NotFound 停止；存在但非目录的中间段一律拒绝。
/// 原始 `base` 必须先通过 `symlink_metadata` 检查，再用统一规范化基准处理
/// Windows 8.3 短路径与长路径混用；逐段检查仍沿原始子路径进行，避免 canonicalize
/// 把指向机器内部的链接也一并掩盖。返回的错误只含动作与类别标签，不含宿主绝对路径。
pub(super) fn ensure_path_chain_no_links(
    base: &Path,
    target: &Path,
    label: &str,
) -> Result<(), ServiceError> {
    let base_metadata = std::fs::symlink_metadata(base).map_err(|error| {
        ServiceError::new(
            ServiceErrorCode::SnapshotBlocked,
            format!("无法读取机器目录信息以核对{label}：{error}"),
        )
        .with_hint("检查数据目录权限；无法证明归属时不会继续")
    })?;
    if taovm_restore::fsx::is_link_like(&base_metadata) || !base_metadata.is_dir() {
        return Err(ServiceError::new(
            ServiceErrorCode::SnapshotBlocked,
            format!("机器目录不是真实目录，无法安全定位{label}"),
        )
        .with_hint("保留现场并检查数据根目录；TaoVM 不会穿过链接操作"));
    }
    let relative = match target.strip_prefix(base) {
        Ok(relative) => relative,
        Err(_) => mixed_form_relative(base, target, label)?,
    };
    let parts: Vec<_> = relative.components().collect();
    if parts.is_empty() {
        return Err(ServiceError::new(
            ServiceErrorCode::SnapshotBlocked,
            format!("{label}不能指向机器目录本身"),
        )
        .with_hint("保留现场并检查路径来源"));
    }
    let mut current = base.to_path_buf();
    for (index, component) in parts.iter().enumerate() {
        let text = match component {
            std::path::Component::Normal(value) => value.to_str().ok_or_else(|| {
                ServiceError::new(
                    ServiceErrorCode::SnapshotBlocked,
                    format!("{label}路径不是有效 UTF-8"),
                )
                .with_hint("保留现场并检查路径来源")
            })?,
            _ => {
                return Err(ServiceError::new(
                    ServiceErrorCode::SnapshotBlocked,
                    format!("{label}包含 `..`、根或前缀片段"),
                )
                .with_hint("保留现场并检查路径来源"));
            }
        };
        current.push(text);
        let metadata = match std::fs::symlink_metadata(&current) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => {
                return Err(ServiceError::new(
                    ServiceErrorCode::SnapshotBlocked,
                    format!("无法读取{label}路径信息：{error}"),
                )
                .with_hint("检查数据目录权限；无法证明无链接时不会继续"));
            }
        };
        if taovm_restore::fsx::is_link_like(&metadata) {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                format!("{label}的路径包含链接/重解析点，拒绝操作"),
            )
            .with_hint("保留现场并移除链接/重解析点后重试；TaoVM 不会跟随链接操作"));
        }
        let is_last = index + 1 == parts.len();
        if !is_last && !metadata.is_dir() {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                format!("{label}的父级路径不是真实目录，拒绝操作"),
            )
            .with_hint("保留现场并检查机器目录"));
        }
    }
    Ok(())
}

/// 处理原始基目录与目标使用不同短/长路径形式的情况；调用方必须已检查原始 `base`。
///
/// 规范化只用于归属比较和定位目标所用的基目录别名，返回给调用方的仍是目标
/// 原始相对路径，因此后续 `symlink_metadata` 不会因 canonicalize 而漏掉内部链接。
/// 选择最外层同目录祖先，并逐段检查该别名及其祖先，防止任何链接把自己隐藏。
fn mixed_form_relative<'a>(
    base: &Path,
    target: &'a Path,
    label: &str,
) -> Result<&'a Path, ServiceError> {
    let normalize_error = || {
        ServiceError::new(
            ServiceErrorCode::SnapshotBlocked,
            format!("无法规范化{label}路径以核对机器目录归属"),
        )
        .with_hint("检查数据目录权限与路径形式；无法证明归属时不会继续")
    };
    let outside_error = || {
        ServiceError::new(
            ServiceErrorCode::SnapshotBlocked,
            format!("{label}不在机器目录内，拒绝操作"),
        )
        .with_hint("保留现场并检查路径来源；不要手工编辑事务日志")
    };
    let canonical_base =
        taovm_restore::fsx::canonicalize_for_compare(base, label).map_err(|_| normalize_error())?;
    let canonical_target = taovm_restore::fsx::canonicalize_for_compare(target, label)
        .map_err(|_| normalize_error())?;
    if !taovm_restore::fsx::is_within(&canonical_base, &canonical_target) {
        return Err(outside_error());
    }

    let ancestors: Vec<_> = target.ancestors().collect();
    let mut chain_base = None;
    for ancestor in ancestors.into_iter().rev() {
        // 只 canonicalize 末级会漏掉「父级 junction + 真实末级目录」别名；
        // 回退路径因此从根开始同时检查原始祖先，发现链接立即失败关闭。
        let metadata = std::fs::symlink_metadata(ancestor).map_err(|error| {
            ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                format!("无法读取{label}的祖先目录信息：{error}"),
            )
            .with_hint("检查数据目录权限；无法证明归属时不会继续")
        })?;
        if taovm_restore::fsx::is_link_like(&metadata) || !metadata.is_dir() {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                format!("{label}的祖先路径包含链接/重解析点或非目录，拒绝操作"),
            )
            .with_hint("保留现场并移除链接/重解析点后重试；TaoVM 不会跟随链接操作"));
        }
        let canonical = taovm_restore::fsx::canonicalize_for_compare(ancestor, label)
            .map_err(|_| normalize_error())?;
        if taovm_restore::fsx::is_within(&canonical_base, &canonical)
            && taovm_restore::fsx::is_within(&canonical, &canonical_base)
        {
            chain_base = Some(ancestor);
            break;
        }
    }
    let chain_base = chain_base.ok_or_else(&outside_error)?;
    target.strip_prefix(chain_base).map_err(|_| outside_error())
}

/// 把目录项变化落盘，建立日志/改名/移位的持久顺序。
///
/// 仅 `sync_all` 临时文件并不能保证重命名后的目录项在断电后保留；事务日志与提交
/// 顺序依赖目录条目持久化，因此在每次写日志、改名、移入备份/目标后都同步受影响
/// 的父目录。Unix 直接打开目录同步；Windows 以 `FILE_FLAG_BACKUP_SEMANTICS` 打开
/// 目录句柄再同步（不引入 `unsafe`），失败时返回可重试错误而不是假装已持久化。
pub(super) fn sync_directory(path: &Path) -> Result<(), ServiceError> {
    #[cfg(unix)]
    let file = std::fs::File::open(path);
    #[cfg(windows)]
    let file = {
        use std::os::windows::fs::OpenOptionsExt as _;
        const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
        let open = |write: bool| {
            let mut options = OpenOptions::new();
            options.read(true);
            if write {
                options.write(true);
            }
            options.custom_flags(FILE_FLAG_BACKUP_SEMANTICS);
            options.open(path)
        };
        open(true).or_else(|_| open(false))
    };
    #[cfg(not(any(unix, windows)))]
    let file = std::fs::File::open(path);
    let file = file.map_err(|error| {
        ServiceError::new(
            ServiceErrorCode::SnapshotFailed,
            format!("无法打开事务目录以落盘元数据：{error}"),
        )
        .retryable(true)
        .with_hint("检查目录权限与占用后重试；不会把未落盘的日志当作已完成提交")
    })?;
    file.sync_all().map_err(|error| {
        ServiceError::new(
            ServiceErrorCode::SnapshotFailed,
            format!("无法落盘事务目录元数据：{error}"),
        )
        .retryable(true)
        .with_hint("确认数据目录可写且未被占用后重试；未完成日志会由重开安全收敛")
    })
}

/// 确保 `snapshots/` 根目录存在。
///
/// 只在真正要写新快照时调用：被门禁阻断的请求不应该给机器目录留下一个空目录。
/// 只建这一层，不建整棵路径：上级目录必须已经存在（否则机器目录本身就不对）。
fn ensure_snapshots_root(layout: &SnapshotLayout) -> Result<(), ServiceError> {
    let root = layout.root();
    match std::fs::symlink_metadata(&root) {
        Ok(metadata) => {
            if taovm_restore::fsx::is_link_like(&metadata) || !metadata.is_dir() {
                return Err(ServiceError::new(
                    ServiceErrorCode::SnapshotBlocked,
                    "快照根目录是链接/重解析点或不是目录，拒绝写入",
                )
                .with_hint("保留现场并检查该目录；TaoVM 不会通过链接写入"));
            }
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => std::fs::create_dir(&root)
            .map_err(|error| {
                ServiceError::new(
                    ServiceErrorCode::SnapshotFailed,
                    format!("无法创建快照根目录：{error}"),
                )
                .retryable(true)
                .with_hint("确认机器目录可写")
            }),
        Err(error) => Err(ServiceError::new(
            ServiceErrorCode::SnapshotFailed,
            format!("无法读取快照根目录：{error}"),
        )
        .retryable(true)),
    }
}

/// 清单目录项是否存在。
///
/// 用 `symlink_metadata` 而不是 `Path::exists()`：后者会跟随链接，一个悬空链接或
/// 目录条目会被当成“不存在”，从而把不可解析的发布现场误归为“可以重试”。
/// 元数据读不出来（不是 NotFound）时也按“存在”处理：宁可让用户保留现场并新建，
/// 也不要把一个无法确认的目录重新写入。
fn manifest_present(layout: &SnapshotLayout, id: SnapshotId) -> bool {
    match std::fs::symlink_metadata(layout.manifest_path(id)) {
        Ok(_) => true,
        Err(error) => error.kind() != std::io::ErrorKind::NotFound,
    }
}

/// 写出清单里记录的源盘路径。
///
/// 用途只是“副本是否与源盘同一文件对象”的独立性核对，不拿它读内容；路径从清单的
/// 相对路径重建并做越界/链接校验。源盘**缺失也返回路径**，由 `verify_existing` 报
/// “源盘不存在”；只有路径本身不可核对时才返回 Err（同样 fail closed）。
fn source_disk_path(
    layout: &SnapshotLayout,
    manifest: &SnapshotManifest,
) -> Result<PathBuf, String> {
    let relative = taovm_restore::fsx::safe_relative_path(
        &manifest.source.system_disk_relative,
        "snapshot source disk",
    )
    .map_err(|_| "清单记录的源盘相对路径不可核对，无法证明副本与源独立".to_owned())?;
    let path = layout.machine_dir().join(relative);
    if !taovm_restore::fsx::is_within(layout.machine_dir(), &path) {
        return Err("清单记录的源盘路径越过机器目录，无法证明副本与源独立".to_owned());
    }
    // 源盘缺失仍然返回路径：由 `verify_existing` 报“源盘不存在”，而不是静默跳过。
    match std::fs::symlink_metadata(&path) {
        Ok(metadata) if taovm_restore::fsx::is_link_like(&metadata) => {
            Err("源盘是链接或重解析点，无法证明副本与源独立".to_owned())
        }
        Ok(_) => Ok(path),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(path),
        Err(error) => Err(format!("无法读取源盘信息（{error}），无法证明副本与源独立")),
    }
}

/// “另一操作进行中”的标准错误。
fn busy_hint(message: &str) -> ServiceError {
    ServiceError::new(ServiceErrorCode::SnapshotBlocked, message)
        .retryable(true)
        .with_hint("等当前操作结束；有活动会话时不会复制系统盘")
}

/// 把安装记录里的镜像身份转成不含宿主路径的清单事实。
fn image_facts(image: &taovm_restore::image::IpswIdentity) -> ImageFacts {
    ImageFacts {
        bytes: image.bytes,
        modified_unix_ms: image.modified_unix_ms,
        platform: image.platform.clone(),
        product_version: image.product_version.clone(),
        product_build: image.product_build.clone(),
        display_name: image.display_name.clone(),
        models: image.models.clone(),
        architectures: image.architectures.clone(),
        manifest_entry: image.manifest_entry.clone(),
        manifest_sha256: image.manifest_sha256.clone(),
        manifest_bytes: image.manifest_bytes,
        archive_entries: image.archive_entries,
        warnings: image.warnings.clone(),
        verified_content_sha256: image.verified_content_sha256.clone(),
    }
}

/// 把一致性判定转成带首条原因与码列表的阻断错误。
///
/// 文案已经由应用层清理过（无路径/`stat`/`os error`），这里只负责拼接。
fn blocked_error(readiness: &SnapshotReadiness) -> ServiceError {
    let first = readiness
        .blockers
        .first()
        .map(|blocker| (blocker.message.clone(), blocker.hint.clone()))
        .unwrap_or_else(|| ("一致性检查未通过".to_owned(), String::new()));
    ServiceError::new(
        ServiceErrorCode::SnapshotBlocked,
        format!(
            "{}（{}）",
            first.0,
            readiness
                .blockers
                .iter()
                .map(|blocker| blocker.code.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ),
    )
    .with_hint(first.1)
}
