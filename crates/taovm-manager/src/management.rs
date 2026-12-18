// @author kongweiguang

//! 虚拟机列表管理、打开所在目录与永久删除的装配层实现。
//!
//! 设计约束：
//! - 打开目录/无损移除/永久删除都先证明“记录存在、目录在数据根内、标记 UUID
//!   匹配、没有链接别名”，再执行动作；无法证明时阻断而不是猜测。
//! - 无损移除只写聚合标记；永久删除必须由工作台确认框提供本机确认、目标完整
//!   名称、当前修订与预检令牌，控制通道/MCP 不暴露该能力。
//! - 永久删除先写持久删除日志，再原子改名到数据根隔离区，然后 CAS 删除数据库
//!   行并清理隔离目录；中断点由 `reconcile_pending_deletions` 在重开时恢复或续清。
//! - 清理只 unlink 已验证树内的普通文件/目录；链接/重解析点在扫描阶段阻断，
//!   外部镜像、共享目录与其它机器目录通过规范路径重叠检查保护。

use crate::ManagerBackend;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
};
use taovm_application::{
    CancelToken, MachineDeletionPlan, MachineDeletionReceipt, MachineDeletionRequest,
    MachineDirectoryOpen, MachineManagementBlocker, MachineManagementBlockerCode,
    MachineOperationLock, MachineRepository, ServiceError, ServiceErrorCode,
};
use taovm_domain::{GuestFamily, Machine, MachineId};
use taovm_infrastructure::{
    FileOperationLock, SqliteStore,
    atomic::is_link_like,
    machine_removal::{
        self, DeletionJournal, OwnedMachineTree, generate_tombstone_name,
        resolve_owned_machine_dir, verify_owned_machine_tree, verify_tombstone_dir,
    },
    paths::MACHINE_MARKER,
};
use taovm_transfer::machine_tree::{self, TreeErrorKind, TreeGuardError, TreeGuardStats};
use uuid::Uuid;

// 测试专用：在永久删除把机器目录移入墓碑后、删除数据库行前暂停，让并发用例
// 能确定性地尝试重命名/改配置/能力刷新，而不依赖线程时序碰运气。
#[cfg(test)]
std::thread_local! {
    static DELETION_AFTER_TOMBSTONE_HOOK: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        std::cell::RefCell::new(None);
}

/// 测试专用：安装当前线程在删除墓碑窗口执行的阻塞回调。
///
/// 使用线程局部槽而不是全局静态，避免并行测试之间互相触发；生产构建不包含该钩子。
#[cfg(test)]
pub(crate) fn set_deletion_after_tombstone_hook(hook: Option<Box<dyn FnOnce()>>) {
    DELETION_AFTER_TOMBSTONE_HOOK.with(|slot| *slot.borrow_mut() = hook);
}

/// 测试专用：消费并执行墓碑窗口回调；回调只执行一次，避免后续删除误触发。
#[cfg(test)]
fn run_deletion_after_tombstone_hook() {
    let hook = DELETION_AFTER_TOMBSTONE_HOOK.with(|slot| slot.borrow_mut().take());
    if let Some(hook) = hook {
        hook();
    }
}

/// 一次预检留在进程内的目标绑定。进程重开后必须重新预检，避免旧页面/旧令牌
/// 在没有重新核对目录与阻塞项的情况下直接删除。
#[derive(Debug, Clone)]
pub(crate) struct PendingDeletePlan {
    pub expected_revision: u64,
    pub plan_token: String,
    pub fingerprint: Option<String>,
    pub canonical_dir: Option<PathBuf>,
    pub entry_count: usize,
    pub file_bytes: u64,
    /// 预检时绑定的根身份与完整条目清单；确认时重新扫描必须完全一致，
    /// 删除日志与恢复续清也按该清单核对，防止换入真实目录或新增文件。
    pub manifest: Option<machine_tree::TreeManifest>,
}

/// 清理未完成的永久删除日志时使用的目录存在性检查；读取失败（权限/链接）
/// 与“不存在”必须区分，前者 fail closed。
fn path_exists_checked(path: &Path) -> Result<bool, ServiceError> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(ServiceError::new(
            ServiceErrorCode::MachineDeletionBlocked,
            format!("无法检查未完成的删除现场：{error}"),
        )
        .with_hint("保留删除日志与隔离目录并检查数据目录权限/链接后再重开")),
    }
}

/// 把传输层的树守卫错误映射为管理阻断；不把安全链路失败包装成成功。
fn tree_guard_blocker(error: &TreeGuardError) -> MachineManagementBlocker {
    let code = match error.kind() {
        TreeErrorKind::HardLink => MachineManagementBlockerCode::UnsafeTreeEntry,
        TreeErrorKind::LinkOrReparse | TreeErrorKind::UnsafeRoot => {
            MachineManagementBlockerCode::PathAliasOrLink
        }
        TreeErrorKind::IdentityMismatch
        | TreeErrorKind::Io
        | TreeErrorKind::UnsupportedPlatform => MachineManagementBlockerCode::UnsafeTreeEntry,
    };
    MachineManagementBlocker::new(
        code,
        format!("无法证明受管目录树可安全清理：{}", error.message()),
        "保留现场并检查目录中的链接/重解析点与硬链接来源；TaoVM 不会删除无法证明归属的条目",
    )
}

/// 验证隔离目录归属后调用句柄级清理；保留归属标记到最后，失败时保留
/// 删除日志与隔离目录供重开安全续清，绝不由路径式递归删除接管。
/// 先把受管目录以句柄级完整清单核验并以同一句柄移入隔离区；任何核验失败
/// 都发生在改名之前，源目录保持不变。准备目标只创建真实隔离区并拒绝覆盖。
fn move_verified_to_tombstone(
    data_root: &taovm_infrastructure::DataRoot,
    id: MachineId,
    tombstone: &str,
    source: &Path,
    manifest: &machine_tree::TreeManifest,
) -> Result<PathBuf, ServiceError> {
    let target = machine_removal::prepare_tombstone_destination(data_root, id, tombstone)
        .map_err(ServiceError::from)?;
    machine_tree::move_tree_verified(source, &target, Some(MACHINE_MARKER), manifest).map_err(
        |error| {
            ServiceError::new(
                ServiceErrorCode::MachineDeletionBlocked,
                format!("受管目录未通过句柄清单核验或无法移动：{}", error.message()),
            )
            .with_hint("源目录未被移动；TaoVM 不会在核验失败后按路径改名或继续删除，现场可安全诊断")
        },
    )?;
    Ok(target)
}

/// 回滚时在同一钉住句柄上先核对完整清单再改名回原机器位置；核验失败或
/// 目标已存在都保留删除日志与隔离目录，不把未核验/被替换的目录移入机器位置。
fn restore_tombstone_verified(
    data_root: &taovm_infrastructure::DataRoot,
    id: MachineId,
    tombstone: &str,
    manifest: &machine_tree::TreeManifest,
) -> Result<PathBuf, ServiceError> {
    let source = verify_tombstone_dir(data_root, id, tombstone).map_err(ServiceError::from)?;
    let target =
        machine_removal::prepare_restore_destination(data_root, id).map_err(ServiceError::from)?;
    machine_tree::move_tree_verified(&source, &target, Some(MACHINE_MARKER), manifest).map_err(
        |error| {
            ServiceError::new(
                ServiceErrorCode::MachineDeletionBlocked,
                format!("隔离目录回滚未通过句柄核验，拒绝改名：{}", error.message()),
            )
            .with_hint(
                "删除日志与隔离目录已保留；修复核验不一致、链接或占用后重开工作台会重试，不会把未核验目录移回机器位置",
            )
        },
    )?;
    Ok(target)
}

fn cleanup_verified_tombstone(
    data_root: &taovm_infrastructure::DataRoot,
    id: MachineId,
    tombstone: &str,
    manifest: &machine_tree::TreeManifest,
) -> Result<TreeGuardStats, ServiceError> {
    let directory = verify_tombstone_dir(data_root, id, tombstone).map_err(ServiceError::from)?;
    machine_tree::remove_tree_no_follow_verified(&directory, Some(MACHINE_MARKER), manifest)
        .map_err(|error| {
            ServiceError::new(
                ServiceErrorCode::MachineDeletionBlocked,
                format!("受管目录安全清理被阻断：{}", error.message()),
            )
            .with_hint("删除日志与隔离目录已保留；修复链接/硬链接或占用后重启工作台会自动续清")
        })
}

/// 从删除日志解析核验清单。旧日志或损坏清单不能证明现场仍是原目标，
/// 必须显式阻断而不是重新扫描当前目录后继续删除。
fn journal_manifest(journal: &DeletionJournal) -> Result<machine_tree::TreeManifest, ServiceError> {
    let raw = journal.cleanup_manifest.as_deref().ok_or_else(|| {
        ServiceError::new(
            ServiceErrorCode::MachineDeletionBlocked,
            "删除日志缺少核验时的根身份与条目清单，拒绝继续清理或恢复",
        )
        .with_hint("保留删除日志、隔离目录与数据目录并导出诊断；不要手工补写清单或删除现场")
    })?;
    serde_json::from_str(raw).map_err(|_| {
        ServiceError::new(
            ServiceErrorCode::MachineDeletionBlocked,
            "删除日志中的核验清单损坏，拒绝继续清理或恢复",
        )
        .with_hint("保留删除日志、隔离目录与数据目录并导出诊断；不要手工编辑日志")
    })
}

/// 重开管理器时对持久删除日志做确定性恢复。
///
/// 状态机覆盖三种中断点：写完日志但还没改名（保留机器，仅移除日志）、已改名
/// 但数据库行仍在（把隔离目录改名回原处，机器完整保留）、数据库行已删但清理
/// 未完成（继续删除隔离目录）。任何无法唯一判断或归属失败的现场都阻断启动，
/// 不让普通投影恢复把缺失的机器目录误重建为空壳。
/// 判断目录内是否留有未结算的快照恢复/删除事务。
///
/// 为什么整机删除续清前要检查：正常入口下快照事务会阻断永久删除，但交叉中断
/// 或人工构造的现场仍可能让删除日志与快照日志同时存在；此时不能按整机删除清单
/// 把含未结算快照现场的目录当作待清理树删掉，必须保留并阻塞续清。
///
/// 为什么不能只看到文件就判阻断或放行：成功恢复后会留下校验过的终态日志，永久
/// 删除收尾中断重开时若仅按“文件存在”阻断，整个管理器会永久打不开；反过来只看
/// 文件里的 phase 文本也会把伪造/损坏/属于其它机器的日志当成放行依据。这里要求
/// 调用方先核验目录身份，再通过快照适配层沿无链接路径解析并校验日志；只有归属、
/// schema、相对路径都通过且确为终态的恢复日志才不阻断，删除日志仍一律视为未结算。
fn snapshot_transaction_journal_present(
    dir: &Path,
    machine_id: MachineId,
) -> Result<bool, ServiceError> {
    let restore = crate::snapshot::restore_journal_blocks_cleanup(dir, machine_id).map_err(|error| {
        ServiceError::new(
            ServiceErrorCode::MachineDeletionBlocked,
            format!("整机删除目录内的快照恢复事务日志未通过校验：{}", error.message()),
        )
        .with_hint("保留删除日志、隔离目录/原目录与快照现场并导出诊断；TaoVM 不会仅凭文件存在或未经验证的日志清理")
    })?;
    if restore {
        return Ok(true);
    }
    let delete = crate::snapshot::delete_journal_blocks_cleanup(dir, machine_id).map_err(|error| {
        ServiceError::new(
            ServiceErrorCode::MachineDeletionBlocked,
            format!("整机删除目录内的快照删除事务日志未通过校验：{}", error.message()),
        )
        .with_hint("保留删除日志、隔离目录/原目录与快照现场并导出诊断；TaoVM 不会仅凭文件存在或未经验证的日志清理")
    })?;
    Ok(delete)
}

pub(crate) fn reconcile_pending_deletions(
    store: &SqliteStore,
    machine_locks: &FileOperationLock,
) -> Result<Vec<String>, ServiceError> {
    let data_root = store.data_root();
    let journals =
        machine_removal::read_deletion_journals(data_root).map_err(ServiceError::from)?;
    let mut notices = Vec::new();
    for journal in journals {
        let id = MachineId::parse(&journal.machine_id).map_err(|_| {
            ServiceError::new(ServiceErrorCode::StorageCorrupt, "删除日志中的机器标识无效")
                .with_hint("保留数据目录并导出诊断；不要手工删除日志")
        })?;
        journal.validate(id).map_err(ServiceError::from)?;
        let _guard = match machine_locks.try_acquire(id).map_err(ServiceError::from)? {
            Some(guard) => guard,
            None => {
                return Err(ServiceError::new(
                    ServiceErrorCode::OperationInProgress,
                    "存在未完成的永久删除，但该虚拟机仍被另一个操作占用",
                )
                .with_hint("关闭占用该机器的操作并重开工作台；删除日志与隔离目录已保留"));
            }
        };
        let row = store.load(id).map_err(ServiceError::from)?;
        let original = data_root.machine_dir(id).map_err(ServiceError::from)?;
        let tombstone = machine_removal::tombstone_path(data_root, id, &journal.tombstone)
            .map_err(ServiceError::from)?;
        let original_exists = path_exists_checked(&original)?;
        let tombstone_exists = path_exists_checked(&tombstone)?;
        match (row.as_ref(), original_exists, tombstone_exists) {
            // 日志已写、目录尚未移动：没有任何真实数据变化，移除日志即可。
            (Some(_), true, false) => {
                machine_removal::remove_deletion_journal(data_root, id)
                    .map_err(ServiceError::from)?;
            }
            // 已改名到隔离区但数据库行仍在：此时数据库仍是权威，回滚恢复机器。
            // 回滚前也必须用日志清单确认隔离目录仍是预检时的同一棵树，防止
            // 把换入的真实目录改名回机器位置。
            (Some(machine), false, true) => {
                let manifest = journal_manifest(&journal)?;
                restore_tombstone_verified(data_root, id, &journal.tombstone, &manifest)?;
                machine_removal::remove_deletion_journal(data_root, id)
                    .map_err(ServiceError::from)?;
                notices.push(format!(
                    "「{}」上次的永久删除未完成，已恢复原目录且未删除记录",
                    machine.name().as_str()
                ));
            }
            // 数据库行已删、目录已进隔离区：继续按日志清单清理树，再移除日志。
            (None, false, true) => {
                // 先按删除日志清单与隔离目录身份标记核验权威目录，再读取其内部
                // 快照事务日志；目录身份不成立时不信任其中任何文件。
                let manifest = journal_manifest(&journal)?;
                let verified_dir = verify_tombstone_dir(data_root, id, &journal.tombstone)
                    .map_err(ServiceError::from)?;
                if snapshot_transaction_journal_present(&verified_dir, id)? {
                    return Err(ServiceError::new(
                        ServiceErrorCode::MachineDeletionBlocked,
                        "整机删除隔离目录内存在未结算的快照恢复/删除事务；拒绝清理以保留现场",
                    )
                    .with_hint("保留删除日志、隔离目录与快照现场并导出诊断；先人工核对交叉中断现场，TaoVM 不会删除含未结算快照事务的目录"));
                }
                cleanup_verified_tombstone(data_root, id, &journal.tombstone, &manifest)?;
                machine_removal::remove_deletion_journal(data_root, id)
                    .map_err(ServiceError::from)?;
                notices.push("已继续完成上次未完成的永久删除目录清理".to_owned());
            }
            // 理论上删除顺序不会产生“行已删、原目录还在”，但若崩溃/回滚异常留下
            // 该现场，日志已代表本机确认：重新核对归属与安全树后改名并续清。
            (None, true, false) => {
                // 先核验遗留原目录确属这台受管机器，再在已核验目录上读取快照
                // 事务日志；拒绝把外来目录里伪造的终态日志当作清理放行依据。
                let manifest = journal_manifest(&journal)?;
                let tree = verify_owned_machine_tree(data_root, id).map_err(ServiceError::from)?;
                if snapshot_transaction_journal_present(&tree.canonical_dir, id)? {
                    return Err(ServiceError::new(
                        ServiceErrorCode::MachineDeletionBlocked,
                        "整机删除遗留原目录内存在未结算的快照恢复/删除事务；拒绝移动或清理以保留现场",
                    )
                    .with_hint("保留删除日志、原目录与快照现场并导出诊断；先人工核对交叉中断现场，TaoVM 不会删除含未结算快照事务的目录"));
                }
                // Unix 没有句柄相对移动/清理实现：必须在任何 prepare/move/清理
                // 之前拒绝，绝不允许先把原机器目录移到隔离区再因平台能力失败。
                if !machine_tree::supports_safe_tree_removal() {
                    return Err(ServiceError::new(
                        ServiceErrorCode::MachineDeletionBlocked,
                        "当前平台无法以句柄级身份移动并清理遗留受管目录，拒绝移动原目录",
                    )
                    .with_hint(
                        "原机器目录、删除日志与隔离区均未改动；保留现场并导出诊断，Unix 不提供路径式移动或清理回退",
                    ));
                }
                let tombstone_dir = move_verified_to_tombstone(
                    data_root,
                    id,
                    &journal.tombstone,
                    &tree.canonical_dir,
                    &manifest,
                )?;
                cleanup_verified_tombstone(data_root, id, &journal.tombstone, &manifest)
                    .map_err(|error| {
                        ServiceError::new(
                            ServiceErrorCode::MachineDeletionBlocked,
                            format!(
                                "遗留受管目录已移入隔离区（{}），但清理失败：{}",
                                tombstone_dir.display(),
                                error.message()
                            ),
                        )
                        .with_hint("删除日志与隔离目录已保留供诊断和后续重开续清；TaoVM 不会回退为路径式删除")
                    })?;
                machine_removal::remove_deletion_journal(data_root, id)
                    .map_err(ServiceError::from)?;
                notices.push("已清理上次永久删除遗留的受管目录".to_owned());
            }
            // 清理已完成但日志移除前中断：只移除日志。
            (None, false, false) => {
                machine_removal::remove_deletion_journal(data_root, id)
                    .map_err(ServiceError::from)?;
            }
            (Some(_), false, false) => {
                return Err(ServiceError::new(
                    ServiceErrorCode::MachineDeletionBlocked,
                    "未完成的永久删除同时缺少原目录与隔离目录，无法安全恢复",
                )
                .with_hint("保留删除日志与数据目录并导出诊断；TaoVM 不会重建空壳机器"));
            }
            (Some(_), true, true) | (None, true, true) => {
                return Err(ServiceError::new(
                    ServiceErrorCode::MachineDeletionBlocked,
                    "原机器目录与删除隔离目录同时存在，无法判断哪一个是权威现场",
                )
                .with_hint("保留全部目录与删除日志并导出诊断；不要手工合并"));
            }
        }
    }
    Ok(notices)
}

impl ManagerBackend {
    /// 清除某台机器尚未消费的删除预检令牌。任何删除/移除成功、目标变化或
    /// 失败都会使旧确认失效，必须重新打开确认框。
    fn invalidate_delete_plan(&self, id: MachineId) {
        self.management_plans
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(&id);
    }

    /// 只读检查“停机且没有活动会话/写入/任务”的公共前提。这里覆盖持久状态、
    /// 本进程安装/快照/克隆/Ubuntu/正常运行会话与来宾通道，以及 macOS 恢复
    /// 进程对账；任何一项无法证明都返回具体阻断，不提前放行。
    fn quiet_management_blockers(&self, machine: &Machine) -> Vec<MachineManagementBlocker> {
        let mut blockers = Vec::new();
        let id = machine.id();
        if !machine.state().is_settled() {
            blockers.push(MachineManagementBlocker::new(
                MachineManagementBlockerCode::NotStopped,
                format!("虚拟机当前为「{}」", machine.state().label()),
                "先正常关机；状态待确认时先刷新或恢复状态并证明已停机",
            ));
        }
        if machine.session().is_some() || machine.lease().is_some() {
            blockers.push(MachineManagementBlocker::new(
                MachineManagementBlockerCode::ActiveSession,
                "虚拟机仍有运行会话或控制租约",
                "等待会话结束并确认已关机后再操作",
            ));
        }
        let operations: Vec<String> = machine
            .operations()
            .filter(|operation| !operation.status().is_terminal())
            .map(|operation| {
                format!(
                    "{}（{}）",
                    operation.kind().label(),
                    operation.status().label()
                )
            })
            .collect();
        if !operations.is_empty() {
            blockers.push(MachineManagementBlocker::new(
                MachineManagementBlockerCode::ActiveTask,
                format!("虚拟机还有未结束的任务：{}", operations.join("、")),
                "在顶部任务面板等待任务结束，或先处理中断任务后再操作",
            ));
        }
        if let Some(active) = self.active_install(id) {
            blockers.push(MachineManagementBlocker::new(
                MachineManagementBlockerCode::ActiveWrite,
                format!(
                    "后台安装任务正在运行（{}）",
                    active.progress.snapshot().phase.label()
                ),
                "等待安装任务结束，或先在安装卡片请求取消并确认退出",
            ));
        }
        match self.snapshot_runs.observe(id) {
            Ok(observation) => {
                if let Some(running) = observation.running {
                    blockers.push(MachineManagementBlocker::new(
                        MachineManagementBlockerCode::ActiveWrite,
                        format!(
                            "后台{}任务正在运行（{}）",
                            running.task_kind.label(),
                            running.phase.label()
                        ),
                        "等待任务结束或在快照页取消；复制/克隆完成前不能移除或删除",
                    ));
                }
            }
            Err(error) => blockers.push(MachineManagementBlocker::new(
                MachineManagementBlockerCode::ActiveWrite,
                format!("无法核对快照/克隆运行状态：{}", error.message()),
                "保留现场并重开工作台后再试；TaoVM 不在状态不明时删除",
            )),
        }
        match crate::snapshot::restore_start_blocker(self.store.data_root(), id) {
            Ok(Some(reason)) => blockers.push(MachineManagementBlocker::new(
                MachineManagementBlockerCode::ActiveWrite,
                format!("快照恢复事务尚未结算：{reason}"),
                "重开工作台让恢复事务先安全回退/收敛；未结算前不能移除、永久删除或启动",
            )),
            Ok(None) => {}
            Err(error) => blockers.push(MachineManagementBlocker::new(
                MachineManagementBlockerCode::ActiveWrite,
                format!("无法核对快照恢复现场：{}", error.message()),
                "保留现场并检查机器目录权限/链接；状态不明时不会移除或删除",
            )),
        }
        match crate::snapshot::delete_start_blocker(self.store.data_root(), id) {
            Ok(Some(reason)) => blockers.push(MachineManagementBlocker::new(
                MachineManagementBlockerCode::ActiveWrite,
                format!("快照删除事务尚未结算：{reason}"),
                "重开工作台让删除事务先安全续清/回滚；未结算前不能移除、永久删除或启动",
            )),
            Ok(None) => {}
            Err(error) => blockers.push(MachineManagementBlocker::new(
                MachineManagementBlockerCode::ActiveWrite,
                format!("无法核对快照删除现场：{}", error.message()),
                "保留现场并检查机器目录权限/链接；状态不明时不会移除或删除",
            )),
        }
        match self.snapshots.clone_status(id) {
            Ok(Some(status)) if status.state == taovm_application::SnapshotCloneState::Running => {
                blockers.push(MachineManagementBlocker::new(
                    MachineManagementBlockerCode::ActiveWrite,
                    "这台机器的克隆现场仍标记为正在复制",
                    "等待克隆完成，或重开工作台收敛中断现场后再操作",
                ));
            }
            Ok(_) => {}
            Err(error) => blockers.push(MachineManagementBlocker::new(
                MachineManagementBlockerCode::ActiveWrite,
                format!("无法读取克隆现场：{}", error.message()),
                "保留克隆现场并检查权限/链接；状态不明时不会移除或删除",
            )),
        }
        match self.snapshots.portable_import_status(id) {
            Ok(Some(status))
                if status.state == taovm_application::SnapshotPortableState::Running =>
            {
                blockers.push(MachineManagementBlocker::new(
                    MachineManagementBlockerCode::ActiveWrite,
                    "这台机器的便携导入现场仍标记为正在导入",
                    "等待便携导入完成，或先在快照页取消它；复制完成前不会移除、恢复或删除",
                ));
            }
            Ok(_) => {}
            Err(error) => blockers.push(MachineManagementBlocker::new(
                MachineManagementBlockerCode::ActiveWrite,
                format!("无法读取便携导入现场：{}", error.message()),
                "保留便携导入现场并检查权限/链接；状态不明时不会移除或删除",
            )),
        }
        self.prune_ubuntu_writers();
        if self.is_ubuntu_starting(id) {
            blockers.push(MachineManagementBlocker::new(
                MachineManagementBlockerCode::ActiveWrite,
                "Ubuntu 正在启动，尚未确认进程与系统盘静止",
                "等这次启动确认或失败返回后再移除、恢复或删除；不会打断正在启动的会话",
            ));
        }
        if machine.spec().guest.family == GuestFamily::Linux
            && self.has_any_ubuntu_tools_session(id)
        {
            blockers.push(MachineManagementBlocker::new(
                MachineManagementBlockerCode::ActiveWrite,
                "Ubuntu 受限 Tools 会话仍在运行或收尾",
                "先停止会话并等待退出/收尾回调完成，再移除、恢复或删除",
            ));
        }
        let ubuntu_session_active = self.ubuntu_engine().has_active_session(id.as_uuid());
        let ubuntu_writer = self
            .ubuntu_writers
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .contains(&id)
            || self
                .ubuntu_locks
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .contains_key(&id);
        if ubuntu_session_active || ubuntu_writer {
            blockers.push(MachineManagementBlocker::new(
                MachineManagementBlockerCode::ActiveWrite,
                "Ubuntu 安装/试用会话仍在运行或保留写入登记",
                "先停止 Ubuntu 会话并确认进程退出，再操作列表或删除",
            ));
        }
        if machine.spec().guest.family == GuestFamily::Linux {
            match self.ubuntu_engine().observe(id.as_uuid()) {
                Ok(Some(observation)) => match observation.state {
                    taovm_install::ubuntu::RunState::Starting
                    | taovm_install::ubuntu::RunState::Running
                    | taovm_install::ubuntu::RunState::Paused
                        if !(ubuntu_session_active || ubuntu_writer) =>
                    {
                        blockers.push(MachineManagementBlocker::new(
                            MachineManagementBlockerCode::ActiveWrite,
                            "Ubuntu 会话仍活动或正在启动",
                            "先停止 Ubuntu 会话并确认退出，再操作列表或删除",
                        ));
                    }
                    taovm_install::ubuntu::RunState::Unverified => {
                        blockers.push(MachineManagementBlocker::new(
                            MachineManagementBlockerCode::ActiveWrite,
                            "Ubuntu 会话状态未确认，无法证明已停机",
                            "在 Ubuntu 卡片核对进程或结算会话后再操作；未确认前不会移除、恢复或删除",
                        ));
                    }
                    _ => {}
                },
                Ok(None) => {}
                Err(error) if error.code() == taovm_restore::ErrorCode::StateMissing => {}
                Err(error) => blockers.push(MachineManagementBlocker::new(
                    MachineManagementBlockerCode::ActiveWrite,
                    format!("无法核对 Ubuntu 会话状态：{error}"),
                    "保留现场并检查 Ubuntu 状态记录/权限；状态不明时不会移除或删除",
                )),
            }
        }
        if let Ok(dir) = self.store.data_root().machine_dir(id) {
            match taovm_install::ubuntu::read_session_record(&dir) {
                Ok(Some(record))
                    if record.phase != taovm_install::ubuntu::UbuntuRunPhase::Exited =>
                {
                    blockers.push(MachineManagementBlocker::new(
                        MachineManagementBlockerCode::ActiveWrite,
                        "Ubuntu 运行许可尚未结算为已退出",
                        "打开概览刷新 Ubuntu 状态或停止会话，确认退出后再操作",
                    ));
                }
                Ok(_) => {}
                Err(error) => blockers.push(MachineManagementBlocker::new(
                    MachineManagementBlockerCode::ActiveWrite,
                    format!("无法读取 Ubuntu 运行许可：{error}"),
                    "检查机器目录权限；不要手工删除运行许可",
                )),
            }
        }
        // 正常运行引擎只承载 macOS ARM64；Windows 机器没有正常运行时，不能把
        // P09 布局的“不支持该系统”误报成不确定进程。Linux 由上面的 Ubuntu 许可
        // 检查与活动会话表单独覆盖。
        if machine.spec().guest.family == GuestFamily::Macos {
            if self.runtime_engine.runtime().active_session(id.as_uuid()) {
                blockers.push(MachineManagementBlocker::new(
                    MachineManagementBlockerCode::ActiveSession,
                    "正常运行引擎仍有这台机器的活动会话",
                    "先正常关机并等待引擎确认退出",
                ));
            }
            let handle = self.runtime_engine.runtime().control_handle(id.as_uuid());
            if matches!(
                handle,
                taovm_install::runtime::ControlHandle::Adopted
                    | taovm_install::runtime::ControlHandle::Unconfirmed
            ) {
                blockers.push(MachineManagementBlocker::new(
                    MachineManagementBlockerCode::ActiveSession,
                    "正常运行许可仍可能对应存活进程，或无法证明其已退出",
                    "刷新状态并等待退出，或在系统中关闭该 QEMU 后重新对账；未证明前不会删除",
                ));
            }
        }
        match self.guest.channel_activity_blocker(id) {
            Ok(Some(message)) => blockers.push(MachineManagementBlocker::new(
                MachineManagementBlockerCode::ActiveSession,
                message,
                "在互通页停止通道并等待连接关闭后再操作",
            )),
            Ok(None) => {}
            Err(error) => blockers.push(MachineManagementBlocker::new(
                MachineManagementBlockerCode::ActiveSession,
                format!("无法核对应来宾通道状态：{}", error.message()),
                "修复互通适配器/安全存储后重试；不会在状态不明时删除",
            )),
        }
        if machine.spec().guest.family == GuestFamily::Macos {
            match self.restore_install_status(id) {
                Ok(status) => {
                    if status.active {
                        blockers.push(MachineManagementBlocker::new(
                            MachineManagementBlockerCode::ActiveWrite,
                            "后台安装/恢复任务仍在运行",
                            "等待任务结束或先在安装卡片取消并确认退出",
                        ));
                    } else if status.reconciliation.blocks_launch() {
                        blockers.push(MachineManagementBlocker::new(
                            MachineManagementBlockerCode::ActiveWrite,
                            format!("安装/恢复进程对账未结算：{}", status.reconciliation_detail),
                            "先处理恢复状态卡片中的进程对账；已证明运行的进程必须等待或关闭",
                        ));
                    }
                }
                Err(error) => blockers.push(MachineManagementBlocker::new(
                    MachineManagementBlockerCode::ActiveWrite,
                    format!("无法核对 macOS 安装/恢复现场：{}", error.message()),
                    "检查恢复目录权限与记录完整性后再试；不会在记录不可核对时删除",
                )),
            }
        }
        blockers
    }

    /// 把数据根内外的受保护路径收集起来并检查与目标目录的重叠。
    ///
    /// 受保护对象包括：所有机器（含已移除）的机器目录、镜像绑定路径、共享目录
    /// 配置、目标机器的已确认共享台账、以及存在的镜像库引用。任何一项读取失败
    /// 或记录损坏都按“无法证明归属”阻断；镜像/共享/其它机器路径与目标互相包含
    /// 时阻断，避免删除目录时连带影响外部文件、共享目录或别台机器。
    fn protected_path_blockers(
        &self,
        target: &Machine,
        target_dir: &Path,
    ) -> Vec<MachineManagementBlocker> {
        let mut blockers = Vec::new();
        let mut protected: Vec<(String, PathBuf)> = Vec::new();
        match self.service.list_all_machines_report() {
            Ok(list) => {
                if !list.issues.is_empty() {
                    blockers.push(MachineManagementBlocker::new(
                        MachineManagementBlockerCode::NotManaged,
                        "存在无法解码的虚拟机记录，无法证明外部路径与目标目录互不重叠",
                        "先在诊断中处理损坏记录；TaoVM 不会在归属不明时执行删除",
                    ));
                }
                for machine in &list.machines {
                    let other_name = machine.name().as_str().to_owned();
                    if machine.id() != target.id()
                        && let Ok(dir) = self.store.data_root().machine_dir(machine.id())
                    {
                        protected.push((format!("虚拟机「{other_name}」的目录"), dir));
                    }
                    if let Some(image) = machine.spec().image.as_ref()
                        && !image.path.trim().is_empty()
                    {
                        protected.push((
                            format!("虚拟机「{other_name}」绑定的镜像"),
                            PathBuf::from(image.path.trim()),
                        ));
                    }
                    for share in &machine.spec().shares {
                        if !share.host_path.trim().is_empty() {
                            protected.push((
                                format!("虚拟机「{other_name}」配置的共享目录"),
                                PathBuf::from(share.host_path.trim()),
                            ));
                        }
                    }
                    // 其它机器通过共享页确认的目录可能不在 spec.shares 中；
                    // 必须读取每台机器台账（含需重新确认记录）并纳入保护。
                    match self.shares.recorded_roots(machine.id()) {
                        Ok(roots) => {
                            for root in roots {
                                if !root.trim().is_empty() {
                                    protected.push((
                                        format!("虚拟机「{other_name}」共享台账中的目录"),
                                        PathBuf::from(root),
                                    ));
                                }
                            }
                        }
                        Err(error) => blockers.push(MachineManagementBlocker::new(
                            MachineManagementBlockerCode::ShareLedgerUnverified,
                            format!(
                                "无法读取虚拟机「{other_name}」的共享目录台账：{}",
                                error.message()
                            ),
                            "修复共享目录台账权限/内容后再试；不会在共享归属不明时删除",
                        )),
                    }
                }
            }
            Err(error) => blockers.push(MachineManagementBlocker::new(
                MachineManagementBlockerCode::NotManaged,
                format!("无法读取虚拟机列表核对路径归属：{}", error.message()),
                "修复存储读取后重试；不会在无法证明时删除",
            )),
        }
        let catalog_path = self
            .store
            .data_root()
            .root()
            .join("images")
            .join("catalog.sqlite");
        match fs::symlink_metadata(&catalog_path) {
            Ok(metadata) if is_link_like(&metadata) || !metadata.is_file() => {
                blockers.push(MachineManagementBlocker::new(
                    MachineManagementBlockerCode::ImageCatalogUnverified,
                    "镜像库路径不是普通文件，无法证明外部镜像位置",
                    "检查数据根 images 目录；TaoVM 不会跟随镜像库链接删除",
                ));
            }
            Ok(_) => match self.images.list() {
                Ok(library) => {
                    if !library.issues.is_empty() {
                        blockers.push(MachineManagementBlocker::new(
                            MachineManagementBlockerCode::ImageCatalogUnverified,
                            "镜像库存在无法解码的引用，无法证明外部镜像路径",
                            "先在镜像库页处理损坏行后再试",
                        ));
                    }
                    for image in library.images {
                        if !image.path.trim().is_empty() {
                            protected.push((
                                format!("镜像库引用「{}」", image.display_name),
                                PathBuf::from(image.path.trim()),
                            ));
                        }
                    }
                }
                Err(error) => blockers.push(MachineManagementBlocker::new(
                    MachineManagementBlockerCode::ImageCatalogUnverified,
                    format!("无法读取镜像库：{}", error.message()),
                    "先修复或打开镜像库确认引用位置，再重试删除",
                )),
            },
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => blockers.push(MachineManagementBlocker::new(
                MachineManagementBlockerCode::ImageCatalogUnverified,
                format!("无法检查镜像库路径：{error}"),
                "检查数据根 images 目录权限后再试",
            )),
        }
        for (label, path) in protected {
            let resolved = resolve_for_overlap(&path);
            let target_key = path_key(target_dir);
            let protected_key = path_key(&resolved);
            if path_within_keys(&protected_key, &target_key) {
                blockers.push(MachineManagementBlocker::new(
                    MachineManagementBlockerCode::ProtectedPathOverlap,
                    format!("{label}位于待删除的机器目录内"),
                    "先解除镜像/共享引用并把该文件或共享目录移出机器目录；TaoVM 不会删除外部数据",
                ));
            } else if path_within_keys(&target_key, &protected_key) {
                blockers.push(MachineManagementBlocker::new(
                    MachineManagementBlockerCode::ProtectedPathOverlap,
                    format!("待删除的机器目录位于{label}内"),
                    "该路径被外部共享/机器目录包含，删除会改动外部目录；保留现场并先解除包含关系",
                ));
            }
        }
        blockers
    }

    /// 证明目标目录归属并汇总路径/外部引用阻断。返回已核对的树、核验清单
    /// （根身份与完整条目）及阻断项；清单供预检/确认绑定与删除日志持久化。
    ///
    /// `require_deletable` 为真时，Unix 因没有句柄相对清理实现而显式阻断
    /// 永久删除；无损移除/恢复传 false，仍可只读核对目录与清单。
    fn ownership_and_protected(
        &self,
        machine: &Machine,
        require_deletable: bool,
    ) -> (
        Option<OwnedMachineTree>,
        Option<machine_tree::TreeManifest>,
        Vec<MachineManagementBlocker>,
    ) {
        let id = machine.id();
        let mut blockers = Vec::new();
        if require_deletable && !machine_tree::supports_safe_tree_removal() {
            blockers.push(MachineManagementBlocker::new(
                MachineManagementBlockerCode::UnsafeTreeEntry,
                "当前平台无法以句柄级身份证明目录清理安全，永久删除被拒绝",
                "仅支持具备句柄相对身份绑定的平台；Unix 不提供路径式删除回退，无损移除/恢复仍可用",
            ));
            return (None, None, blockers);
        }
        let expected = match self.store.data_root().machine_dir(id) {
            Ok(path) => path,
            Err(error) => {
                blockers.push(MachineManagementBlocker::new(
                    MachineManagementBlockerCode::PathAliasOrLink,
                    format!("机器目录路径无法证明在数据根内：{}", error.message()),
                    "检查数据根路径；TaoVM 不会删除数据根之外的目录",
                ));
                return (None, None, blockers);
            }
        };
        match fs::symlink_metadata(&expected) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                blockers.push(MachineManagementBlocker::new(
                    MachineManagementBlockerCode::MissingDirectory,
                    "受管机器目录不存在",
                    "保留记录并检查数据根是否被移动/删除；不会凭空创建或删除其它目录",
                ));
                return (None, None, blockers);
            }
            Err(error) => {
                blockers.push(MachineManagementBlocker::new(
                    MachineManagementBlockerCode::PathAliasOrLink,
                    format!("无法读取受管机器目录：{error}"),
                    "检查数据目录权限后再试",
                ));
                return (None, None, blockers);
            }
            Ok(metadata) if is_link_like(&metadata) => {
                blockers.push(MachineManagementBlocker::new(
                    MachineManagementBlockerCode::PathAliasOrLink,
                    "受管机器目录是链接或重解析点，拒绝跟随",
                    "恢复为真实目录后再试；TaoVM 不会删除链接目标",
                ));
                return (None, None, blockers);
            }
            Ok(metadata) if !metadata.is_dir() => {
                blockers.push(MachineManagementBlocker::new(
                    MachineManagementBlockerCode::ForeignDirectory,
                    "受管机器路径存在但不是目录",
                    "保留该文件并检查数据根；TaoVM 不会删除非目录目标",
                ));
                return (None, None, blockers);
            }
            Ok(_) => {}
        }
        match verify_owned_machine_tree(self.store.data_root(), id) {
            Ok(tree) => {
                // 句柄级清单扫描同时证明根身份、条目身份/硬链接与归属标记
                // 内容来自同一棵被钉住的树，避免标记校验与清单捕获之间的替换。
                let (manifest, marker_bytes) = match machine_tree::scan_tree_manifest(
                    &tree.canonical_dir,
                    Some(MACHINE_MARKER),
                ) {
                    Ok(result) => result,
                    Err(error) => {
                        blockers.push(tree_guard_blocker(&error));
                        return (None, None, blockers);
                    }
                };
                let Some(marker_bytes) = marker_bytes else {
                    blockers.push(MachineManagementBlocker::new(
                        MachineManagementBlockerCode::ForeignDirectory,
                        "受管机器目录缺少归属标记",
                        "保留该目录；TaoVM 不会接管或删除没有标记的目录",
                    ));
                    return (None, None, blockers);
                };
                if let Err(error) = machine_removal::verify_marker_bytes(&marker_bytes, id) {
                    let code = match error.code() {
                        taovm_application::StoreErrorCode::ForeignData
                        | taovm_application::StoreErrorCode::IncompatibleFormat => {
                            MachineManagementBlockerCode::ForeignDirectory
                        }
                        _ => MachineManagementBlockerCode::PathAliasOrLink,
                    };
                    blockers.push(MachineManagementBlocker::new(
                        code,
                        format!("无法证明受管目录归属：{}", error.message()),
                        error
                            .hint()
                            .unwrap_or("保留现场并导出诊断；TaoVM 不会删除无法证明归属的目录"),
                    ));
                    return (None, None, blockers);
                }
                let mut path_blockers = self.protected_path_blockers(machine, &tree.canonical_dir);
                blockers.append(&mut path_blockers);
                (Some(tree), Some(manifest), blockers)
            }
            Err(error) => {
                let code = match error.code() {
                    taovm_application::StoreErrorCode::ForeignData
                    | taovm_application::StoreErrorCode::IncompatibleFormat => {
                        MachineManagementBlockerCode::ForeignDirectory
                    }
                    _ if error.message().contains("硬链接") => {
                        MachineManagementBlockerCode::UnsafeTreeEntry
                    }
                    _ => MachineManagementBlockerCode::PathAliasOrLink,
                };
                let hint = error
                    .hint()
                    .unwrap_or("保留现场并导出诊断；TaoVM 不会删除无法证明归属的目录");
                blockers.push(MachineManagementBlocker::new(
                    code,
                    format!("无法证明受管目录归属：{}", error.message()),
                    hint,
                ));
                (None, None, blockers)
            }
        }
    }

    /// 预检永久删除：只读，不写日志、不改数据库、不改目录。生成一次性令牌并
    /// 保存目录指纹；阻塞项非空时仍返回计划（`can_delete=false`）便于界面解释。
    pub fn prepare_machine_deletion(
        &self,
        id: MachineId,
    ) -> Result<MachineDeletionPlan, ServiceError> {
        let machine = self.service.get_machine(id)?;
        let mut blockers = self.quiet_management_blockers(&machine);
        let (tree, manifest, mut path_blockers) = self.ownership_and_protected(&machine, true);
        blockers.append(&mut path_blockers);
        if tree.is_some() && manifest.is_none() {
            blockers.push(MachineManagementBlocker::new(
                MachineManagementBlockerCode::UnsafeTreeEntry,
                "无法取得受管目录的核验清单",
                "保留现场并导出诊断；TaoVM 不会执行无法绑定身份的删除",
            ));
        }
        let directory = match tree.as_ref() {
            Some(tree) => display_path(&tree.canonical_dir),
            None => display_path(
                &self
                    .store
                    .data_root()
                    .machine_dir(id)
                    .map_err(ServiceError::from)?,
            ),
        };
        let (entry_count, file_bytes, fingerprint, canonical_dir) = match tree {
            Some(tree) => (
                tree.entry_count,
                tree.file_bytes,
                Some(tree.fingerprint),
                Some(tree.canonical_dir),
            ),
            None => (0, 0, None, None),
        };
        let plan_token = Uuid::new_v4().to_string();
        let plan = MachineDeletionPlan {
            machine_id: id,
            machine_name: machine.name().as_str().to_owned(),
            expected_revision: machine.revision(),
            removed: machine.is_removed(),
            directory: directory.clone(),
            entry_count,
            file_bytes,
            plan_token: plan_token.clone(),
            can_delete: blockers.is_empty(),
            blockers,
        };
        self.management_plans
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(
                id,
                PendingDeletePlan {
                    expected_revision: machine.revision(),
                    plan_token,
                    fingerprint,
                    canonical_dir,
                    entry_count,
                    file_bytes,
                    manifest,
                },
            );
        Ok(plan)
    }

    /// 执行永久删除。确认校验全部在本机管理器完成：必须带当前预检令牌、
    /// 当前修订、完整目标名称与 `confirmed=true`；随后取得独占修订维护，
    /// 再在协调锁与机器 OS 锁内重新核对所有阻断项，再写日志、改名、删行、清理。
    ///
    /// 为什么必须先拿独占维护：墓碑改名后、数据库行 CAS 删除前，配置/重命名/
    /// 能力刷新若能提交，会推进修订并通过投影重建原机器目录，随后删行 CAS 失败
    /// 而回滚拒绝覆盖已重建目录，留下日志、墓碑与原目录并存导致重开失败。
    /// 维护门必须在协调锁/机器锁和任何服务写入之前取得，持有期间只读记录或
    /// 走存储原语，不能重入普通共享修订写入（否则可能自我等待或直接冲突）。
    pub fn permanently_delete_machine(
        &self,
        request: MachineDeletionRequest,
        cancel: &CancelToken,
    ) -> Result<MachineDeletionReceipt, ServiceError> {
        if !request.confirmed {
            return Err(confirmation_required(
                "永久删除需要本机用户单独确认",
                "在工作台确认框中核对目标、输入完整机器名称并点击删除；MCP/控制通道不能代为确认",
            ));
        }
        let id = request.machine_id;
        let machine = self.service.get_machine(id)?;
        if request.expected_revision != machine.revision() {
            self.invalidate_delete_plan(id);
            return Err(ServiceError::stale_revision(machine.revision())
                .with_hint("目标已变化；重新打开永久删除确认并核对当前目标"));
        }
        if request.confirmation_name != machine.name().as_str() {
            return Err(confirmation_required(
                "确认名称与目标虚拟机不一致",
                "重新打开确认框并输入当前完整的机器名称；名称比较区分字符内容",
            ));
        }
        let pending = self
            .management_plans
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(&id)
            .cloned()
            .ok_or_else(|| {
                confirmation_required(
                    "永久删除确认已过期或尚未预检",
                    "重新打开确认框读取当前目标与阻塞项后再确认",
                )
            })?;
        if pending.plan_token != request.plan_token
            || pending.expected_revision != request.expected_revision
        {
            self.invalidate_delete_plan(id);
            return Err(confirmation_required(
                "永久删除确认令牌已失效",
                "重新打开确认框；旧页面或旧令牌不能重放到新的目标状态",
            ));
        }
        cancel.check()?;
        // 固定锁顺序：独占修订维护 → 协调锁 → 机器 OS 锁（与快照恢复/删除一致）。
        // 维护门在任何服务写入前取得，把墓碑改名到删行提交之间的修订冻结；
        // 持有期间绝不调用会再次进入共享修订门的服务用例。
        let _maintenance = match self.service.begin_maintenance(id) {
            Ok(guard) => guard,
            Err(error) => {
                self.invalidate_delete_plan(id);
                return Err(error);
            }
        };
        let gate = self
            .coordination
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        self.prune_ubuntu_writers();
        cancel.check()?;
        let machine_guard = match self
            .machine_locks
            .try_acquire(id)
            .map_err(ServiceError::from)?
        {
            Some(guard) => guard,
            None => {
                self.invalidate_delete_plan(id);
                return Err(ServiceError::new(
                    ServiceErrorCode::OperationInProgress,
                    "这台机器正被另一个操作或会话占用",
                )
                .retryable(true)
                .with_hint("等待当前操作/会话结束并确认退出后再重新预检删除"));
            }
        };
        let fresh = match self.service.get_machine(id) {
            Ok(machine) => machine,
            Err(error) => {
                drop(machine_guard);
                self.invalidate_delete_plan(id);
                return Err(error);
            }
        };
        if fresh.revision() != request.expected_revision {
            drop(machine_guard);
            self.invalidate_delete_plan(id);
            return Err(ServiceError::stale_revision(fresh.revision())
                .with_hint("目标已变化；重新打开永久删除确认并核对当前目标"));
        }
        let mut blockers = self.quiet_management_blockers(&fresh);
        let (tree, manifest, mut path_blockers) = self.ownership_and_protected(&fresh, true);
        blockers.append(&mut path_blockers);
        if !blockers.is_empty() {
            drop(machine_guard);
            self.invalidate_delete_plan(id);
            return Err(deletion_blocked(&blockers));
        }
        let (Some(tree), Some(manifest)) = (tree, manifest) else {
            drop(machine_guard);
            self.invalidate_delete_plan(id);
            return Err(ServiceError::new(
                ServiceErrorCode::MachineDeletionBlocked,
                "无法证明受管机器目录归属或取得核验清单",
            )
            .with_hint("保留现场并导出诊断；TaoVM 没有删除任何文件"));
        };
        if pending.fingerprint.as_deref() != Some(tree.fingerprint.as_str())
            || pending.canonical_dir.as_deref() != Some(tree.canonical_dir.as_path())
            || pending.entry_count != tree.entry_count
            || pending.file_bytes != tree.file_bytes
            || pending.manifest.as_ref() != Some(&manifest)
        {
            drop(machine_guard);
            self.invalidate_delete_plan(id);
            return Err(ServiceError::new(
                ServiceErrorCode::MachineDeletionBlocked,
                "目标目录在确认后发生变化",
            )
            .with_hint("重新打开永久删除确认并核对当前目标；不会删除与确认时不一致的目录"));
        }
        if let Err(error) = cancel.check() {
            drop(machine_guard);
            self.invalidate_delete_plan(id);
            return Err(error);
        }
        let data_root = self.store.data_root().clone();
        let tombstone = generate_tombstone_name(id);
        let manifest_json = match serde_json::to_string(&manifest) {
            Ok(raw) => raw,
            Err(_) => {
                drop(machine_guard);
                self.invalidate_delete_plan(id);
                return Err(ServiceError::new(
                    ServiceErrorCode::MachineDeletionBlocked,
                    "无法持久化目录核验清单，拒绝永久删除",
                )
                .with_hint("保留现场并导出诊断；TaoVM 没有删除任何文件"));
            }
        };
        let journal = DeletionJournal::new(id, request.expected_revision, tombstone.clone())
            .with_cleanup_manifest(manifest_json);
        if let Err(error) = machine_removal::write_deletion_journal(&data_root, &journal) {
            drop(machine_guard);
            self.invalidate_delete_plan(id);
            return Err(ServiceError::from(error));
        }
        let tombstone_dir = match move_verified_to_tombstone(
            &data_root,
            id,
            &tombstone,
            &tree.canonical_dir,
            &manifest,
        ) {
            Ok(path) => path,
            Err(error) => {
                let _ = machine_removal::remove_deletion_journal(&data_root, id);
                drop(machine_guard);
                self.invalidate_delete_plan(id);
                return Err(error);
            }
        };
        #[cfg(test)]
        run_deletion_after_tombstone_hook();
        // 在删除数据库行之前用同一核验清单对隔离目录做精确复核：改名后换入
        // 真实目录、改动条目或塞入新文件都阻断并回滚改名，不进入不可逆提交。
        if let Err(error) = machine_tree::verify_tree_matches_manifest(
            &tombstone_dir,
            Some(MACHINE_MARKER),
            &manifest,
        ) {
            let rollback = restore_tombstone_verified(&data_root, id, &tombstone, &manifest);
            drop(machine_guard);
            self.invalidate_delete_plan(id);
            let blocker = tree_guard_blocker(&error);
            match rollback {
                Ok(_) => {
                    let _ = machine_removal::remove_deletion_journal(&data_root, id);
                    return Err(ServiceError::new(
                        ServiceErrorCode::MachineDeletionBlocked,
                        blocker.message,
                    )
                    .with_hint(blocker.hint));
                }
                Err(rollback_error) => {
                    // 回滚未完成时保留删除日志、隔离目录与原始失败信息供诊断；
                    // 绝不先移除日志或把未核验目录改名回机器位置。
                    return Err(ServiceError::new(
                        ServiceErrorCode::MachineDeletionBlocked,
                        format!(
                            "目标目录在清理前无法证明安全（{}），且回滚改名失败：{}",
                            blocker.message,
                            rollback_error.message()
                        ),
                    )
                    .with_hint(
                        "删除日志与隔离目录已完整保留供诊断和后续重开恢复；不要手工移动目录或删除删除日志",
                    ));
                }
            }
        }
        if let Err(error) = self
            .store
            .delete_machine_row(id, request.expected_revision, cancel)
        {
            // 目录已改名但数据库行未删：回滚改名，机器保持完整；回滚失败则保留
            // 日志，重开时按日志恢复，绝不继续删除。
            let rollback = restore_tombstone_verified(&data_root, id, &tombstone, &manifest);
            match rollback {
                Ok(_) => {
                    let _ = machine_removal::remove_deletion_journal(&data_root, id);
                    drop(machine_guard);
                    self.invalidate_delete_plan(id);
                    if error.code() == taovm_application::StoreErrorCode::Cancelled {
                        return Err(ServiceError::cancelled());
                    }
                    return Err(ServiceError::from(error));
                }
                Err(rollback_error) => {
                    drop(machine_guard);
                    self.invalidate_delete_plan(id);
                    return Err(ServiceError::new(
                        ServiceErrorCode::MachineDeletionBlocked,
                        format!(
                        "删除记录失败（{}）且目录回滚未完成：{}",
                        error.message(),
                        rollback_error.message()
                    ),
                    )
                    .with_hint(
                        "删除日志与隔离目录已完整保留供诊断和后续重开恢复；不要手工移动目录或删除删除日志",
                    ));
                }
            }
        }
        // 数据库行已删除：释放协调锁，继续持有机器锁清理隔离目录。
        drop(gate);
        let removed_name = fresh.name().as_str().to_owned();
        let cleanup = cleanup_verified_tombstone(&data_root, id, &tombstone, &manifest);
        self.invalidate_delete_plan(id);
        match cleanup {
            Ok(report) => {
                machine_removal::remove_deletion_journal(&data_root, id)
                    .map_err(ServiceError::from)?;
                drop(machine_guard);
                Ok(MachineDeletionReceipt {
                    machine_id: id,
                    machine_name: removed_name,
                    removed_entries: report.entry_count,
                    file_bytes: report.file_bytes,
                })
            }
            Err(error) => {
                drop(machine_guard);
                Err(ServiceError::new(
                    ServiceErrorCode::MachineDeletionBlocked,
                    format!("机器记录已删除，但受管目录清理未完成：{}", error.message()),
                )
                .with_hint(
                    "删除日志与隔离目录已保留；重启工作台会自动继续清理，不要手工移动或删除日志",
                ))
            }
        }
    }

    /// 无损从列表移除。只写移除标记，不移动/删除目录；因此仍需核对停机、
    /// 无活动会话/写入/任务以及目录标记归属，避免隐藏仍在运行的机器。
    pub fn remove_machine_from_list(
        &self,
        id: MachineId,
        expected_revision: u64,
    ) -> Result<Machine, ServiceError> {
        let _gate = self
            .coordination
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        self.prune_ubuntu_writers();
        let _machine_guard = match self
            .machine_locks
            .try_acquire(id)
            .map_err(ServiceError::from)?
        {
            Some(guard) => guard,
            None => {
                return Err(ServiceError::new(
                    ServiceErrorCode::OperationInProgress,
                    "这台机器正被另一个操作或会话占用",
                )
                .retryable(true)
                .with_hint("等待当前操作/会话结束并确认退出后再从列表移除"));
            }
        };
        let machine = self.service.get_machine(id)?;
        if machine.revision() != expected_revision {
            return Err(ServiceError::stale_revision(machine.revision()));
        }
        if machine.is_removed() {
            return Err(ServiceError::new(
                ServiceErrorCode::InvalidState,
                "虚拟机已经在已移除列表中",
            )
            .with_hint("在侧栏的“已移除”分组中恢复或永久删除"));
        }
        let mut blockers = self.quiet_management_blockers(&machine);
        let (_tree, _manifest, mut path_blockers) = self.ownership_and_protected(&machine, false);
        blockers.append(&mut path_blockers);
        if !blockers.is_empty() {
            return Err(removal_blocked(&blockers));
        }
        let updated =
            self.service
                .remove_machine_from_list(id, expected_revision, &CancelToken::new())?;
        self.invalidate_delete_plan(id);
        Ok(updated)
    }

    /// 共享目录确认/重新确认前的受管路径边界：任何共享目录都不得位于受管
    /// 机器目录内或包含机器目录（包括整个 machines/ 目录与已移除机器）。
    /// 无法读取机器列表或记录损坏时拒绝新增确认，避免永久删除时误删共享内容。
    pub(crate) fn ensure_share_path_safe(&self, host_path: &str) -> Result<(), ServiceError> {
        let list = self.service.list_all_machines_report().map_err(|error| {
            ServiceError::new(
                ServiceErrorCode::SharedFolderRejected,
                format!("无法读取虚拟机列表核对共享目录归属：{}", error.message()),
            )
            .with_hint("修复存储读取后再确认共享目录；当前未授权任何新共享")
        })?;
        if !list.issues.is_empty() {
            return Err(ServiceError::new(
                ServiceErrorCode::SharedFolderRejected,
                "存在无法解码的虚拟机记录，无法证明共享目录不与机器目录重叠",
            )
            .with_hint("先在诊断中处理损坏记录，再确认共享目录；TaoVM 不会在归属不明时放行"));
        }
        let share_key = path_key(&resolve_for_overlap(Path::new(host_path.trim())));
        let mut protected: Vec<(String, PathBuf)> = vec![(
            "数据根 machines 目录".to_owned(),
            self.store.data_root().machines_dir().to_path_buf(),
        )];
        for machine in &list.machines {
            if let Ok(dir) = self.store.data_root().machine_dir(machine.id()) {
                protected.push((format!("虚拟机「{}」目录", machine.name().as_str()), dir));
            }
        }
        for (label, path) in protected {
            let machine_key = path_key(&resolve_for_overlap(&path));
            if path_within_keys(&share_key, &machine_key)
                || path_within_keys(&machine_key, &share_key)
            {
                return Err(ServiceError::new(
                    ServiceErrorCode::SharedFolderRejected,
                    format!("共享目录不能位于{label}内或包含该目录"),
                )
                .with_hint(
                    "选择数据根 machines/ 之外的独立目录；TaoVM 不允许共享受管机器数据，避免永久删除影响共享内容",
                ));
            }
        }
        Ok(())
    }

    /// 从已移除列表恢复。只清标记；先确认目录仍属于这台受管机器，避免恢复
    /// 一个目录已被替换为链接/外来目录的记录。
    pub fn restore_machine_to_list(
        &self,
        id: MachineId,
        expected_revision: u64,
    ) -> Result<Machine, ServiceError> {
        let _gate = self
            .coordination
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let machine = self.service.get_machine(id)?;
        if machine.revision() != expected_revision {
            return Err(ServiceError::stale_revision(machine.revision()));
        }
        if !machine.is_removed() {
            return Err(ServiceError::new(
                ServiceErrorCode::InvalidState,
                "虚拟机不在已移除列表中",
            )
            .with_hint("刷新列表后再操作"));
        }
        let mut blockers = self.quiet_management_blockers(&machine);
        let (_tree, _manifest, mut path_blockers) = self.ownership_and_protected(&machine, false);
        blockers.append(&mut path_blockers);
        if !blockers.is_empty() {
            return Err(removal_blocked(&blockers));
        }
        let updated =
            self.service
                .restore_machine_to_list(id, expected_revision, &CancelToken::new())?;
        self.invalidate_delete_plan(id);
        Ok(updated)
    }

    /// 打开所在目录的可注入入口：先核对受管目录，再把规范路径交给调用方。
    /// 生产路径使用平台文件管理器；测试用闭包断言只会传入真实受管目录。
    pub fn open_machine_directory_with<F>(
        &self,
        id: MachineId,
        opener: F,
    ) -> Result<MachineDirectoryOpen, ServiceError>
    where
        F: FnOnce(&Path) -> Result<(), String>,
    {
        let _machine = self.service.get_machine(id)?;
        let path = resolve_owned_machine_dir(self.store.data_root(), id).map_err(|error| {
            ServiceError::new(
                ServiceErrorCode::MachineRemovalBlocked,
                format!("无法打开所在目录：{}", error.message()),
            )
            .with_hint(
                error
                    .hint()
                    .unwrap_or("保留现场并检查数据根；TaoVM 不会打开链接或外来目录"),
            )
        })?;
        opener(&path).map_err(|message| {
            ServiceError::new(
                ServiceErrorCode::MachineRemovalBlocked,
                format!("无法打开所在目录：{message}"),
            )
            .with_hint("在文件管理器中手动打开数据根下的受管目录；未改动任何文件")
        })?;
        Ok(MachineDirectoryOpen {
            machine_id: id,
            directory: display_path(&path),
        })
    }

    /// 打开受管机器所在目录。只传已经验证过的规范路径，不经过 shell 拼接；
    /// 平台启动只打开文件管理器，不修改任何机器文件。
    pub fn open_machine_directory(
        &self,
        id: MachineId,
    ) -> Result<MachineDirectoryOpen, ServiceError> {
        self.open_machine_directory_with(id, open_directory_in_file_manager)
    }
}

/// 平台文件管理器入口。Explorer/open/xdg-open 只接收单个已证明存在的绝对路径；
/// 不等待子进程退出，避免阻塞工作台后台线程。
fn open_directory_in_file_manager(path: &Path) -> Result<(), String> {
    let mut command = if cfg!(target_os = "windows") {
        let mut command = std::process::Command::new("explorer.exe");
        command.arg(path);
        command
    } else if cfg!(target_os = "macos") {
        let mut command = std::process::Command::new("open");
        command.arg(path);
        command
    } else {
        let mut command = std::process::Command::new("xdg-open");
        command.arg(path);
        command
    };
    command
        .spawn()
        .map(|_child| ())
        .map_err(|error| error.to_string())
}

/// 本机确认/令牌缺失统一映射到稳定错误码；错误不会透传任何路径或凭据。
fn confirmation_required(message: &str, hint: &str) -> ServiceError {
    ServiceError::new(
        ServiceErrorCode::MachineDeletionConfirmationRequired,
        message,
    )
    .with_hint(hint)
}

/// 把逐项删除阻断合并为一个稳定错误，同时保留所有处理建议。
fn deletion_blocked(blockers: &[MachineManagementBlocker]) -> ServiceError {
    let first = blockers
        .first()
        .map(|blocker| blocker.message.clone())
        .unwrap_or_else(|| "永久删除被阻断".to_owned());
    let message = if blockers.len() > 1 {
        format!("{first}（另有 {} 项阻断）", blockers.len() - 1)
    } else {
        first
    };
    let hints: BTreeSet<&str> = blockers
        .iter()
        .map(|blocker| blocker.hint.as_str())
        .collect();
    ServiceError::new(ServiceErrorCode::MachineDeletionBlocked, message)
        .with_hint(hints.into_iter().collect::<Vec<_>>().join("；"))
}

/// 把逐项移除阻断合并为一个稳定错误，不修改任何文件或记录。
fn removal_blocked(blockers: &[MachineManagementBlocker]) -> ServiceError {
    let first = blockers
        .first()
        .map(|blocker| blocker.message.clone())
        .unwrap_or_else(|| "当前不能从列表移除".to_owned());
    let message = if blockers.len() > 1 {
        format!("{first}（另有 {} 项阻断）", blockers.len() - 1)
    } else {
        first
    };
    let hints: BTreeSet<&str> = blockers
        .iter()
        .map(|blocker| blocker.hint.as_str())
        .collect();
    ServiceError::new(ServiceErrorCode::MachineRemovalBlocked, message)
        .with_hint(hints.into_iter().collect::<Vec<_>>().join("；"))
}

/// 去掉 Windows 规范路径的 `\\?\` 前缀，仅供本地界面展示/传给文件管理器；
/// 路径比较与归属判断仍使用规范路径本身。
fn display_path(path: &Path) -> String {
    let raw = path.to_string_lossy();
    if let Some(rest) = raw.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{rest}")
    } else if let Some(rest) = raw.strip_prefix(r"\\?\") {
        rest.to_owned()
    } else {
        raw.into_owned()
    }
}

/// 受保护路径可能尚不存在；存在时解析规范路径，否则做绝对化（不跟随不存在的
/// 链接）。这与目标目录的规范路径比较时统一转成路径键。
fn resolve_for_overlap(path: &Path) -> PathBuf {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf())
    };
    fs::canonicalize(&absolute).unwrap_or(absolute)
}

/// 路径比较键：去掉 verbatim 前缀、统一分隔符与首尾空白分隔；Windows 上按
/// 不区分大小写比较。仅用于重叠检测，不用于文件访问。
fn path_key(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let raw = if cfg!(windows) {
        if let Some(rest) = raw.strip_prefix(r"\\?\UNC\") {
            format!(r"\\{rest}")
        } else if let Some(rest) = raw.strip_prefix(r"\\?\") {
            rest.to_owned()
        } else {
            raw.into_owned()
        }
    } else {
        raw.into_owned()
    };
    let mut key = if cfg!(windows) {
        raw.replace('/', r"\").to_ascii_lowercase()
    } else {
        raw
    };
    let separator = if cfg!(windows) { '\\' } else { '/' };
    while key.len() > 1 && key.ends_with(separator) {
        key.pop();
    }
    key
}

/// `child` 是否等于 `ancestor` 或位于其后代；根目录单独处理，避免把 `C:` 与
/// `C:\foo` 错误拼接或把 Unix `/` 裁成空串。
fn path_within_keys(child: &str, ancestor: &str) -> bool {
    if child == ancestor {
        return true;
    }
    if cfg!(windows) {
        if ancestor.len() == 2 && ancestor.ends_with(':') {
            return child.starts_with(ancestor) && child.as_bytes().get(2) == Some(&b'\\');
        }
        let prefix = format!("{ancestor}\\");
        child.starts_with(&prefix)
    } else {
        if ancestor == "/" {
            return child.starts_with('/');
        }
        let prefix = format!("{ancestor}/");
        child.starts_with(&prefix)
    }
}

/// 供 `ManagerBackend` 在打开时构造空计划表；集中一处避免测试/装配字段类型漂移。
pub(crate) fn empty_management_plans() -> std::sync::Mutex<BTreeMap<MachineId, PendingDeletePlan>> {
    std::sync::Mutex::new(BTreeMap::new())
}
