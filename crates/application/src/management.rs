// @author kongweiguang

//! 虚拟机列表管理与永久删除的公共契约。
//!
//! 这些类型只描述事实与阻断原因，不执行文件系统操作；具体路径归属、锁、
//! 日志与清理由 Manager/基础设施实现。把类型放在应用层是为了让 UI 与控制面
//! 共享稳定字段，同时不让视图接触被删除目录、确认令牌之外的底层细节。

use serde::{Deserialize, Serialize};
use taovm_domain::MachineId;

/// 管理动作的稳定阻断类别。调用方按码分支，不要解析中文消息。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MachineManagementBlockerCode {
    /// 记录本身不存在或无法读取。
    NotManaged,
    /// 受管机器目录不存在。
    MissingDirectory,
    /// 目录/标记不属于这台机器（含外来目录或 UUID 不匹配）。
    ForeignDirectory,
    /// 路径是链接/重解析点、经别名指向数据根之外，或目录身份无法证明。
    PathAliasOrLink,
    /// 机器不是已结算的停机状态（运行、暂停、意图态或待确认）。
    NotStopped,
    /// 存在活动会话、控制租约或来宾通道。
    ActiveSession,
    /// 存在未结束的持久化任务。
    ActiveTask,
    /// 存在安装、恢复、快照、克隆或 Ubuntu 写入许可。
    ActiveWrite,
    /// 受保护的外部路径（镜像、共享目录、其他机器）与目标目录重叠。
    ProtectedPathOverlap,
    /// 目录树中存在链接/重解析点或无法安全清理的文件。
    UnsafeTreeEntry,
    /// 镜像库存在但无法核对，因而不能证明未引用/未落入目标目录的路径。
    ImageCatalogUnverified,
    /// 共享目录台账无法读取，不能证明没有共享目录落在目标目录内。
    ShareLedgerUnverified,
    /// 删除需要本机用户对当前目标与当前修订的单独确认。
    ConfirmationRequired,
    /// 确认后目标、修订或目录内容发生变化，必须重新预检。
    TargetChanged,
}

impl MachineManagementBlockerCode {
    /// 稳定协议文本；改名会破坏调用方分支。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotManaged => "not_managed",
            Self::MissingDirectory => "missing_directory",
            Self::ForeignDirectory => "foreign_directory",
            Self::PathAliasOrLink => "path_alias_or_link",
            Self::NotStopped => "not_stopped",
            Self::ActiveSession => "active_session",
            Self::ActiveTask => "active_task",
            Self::ActiveWrite => "active_write",
            Self::ProtectedPathOverlap => "protected_path_overlap",
            Self::UnsafeTreeEntry => "unsafe_tree_entry",
            Self::ImageCatalogUnverified => "image_catalog_unverified",
            Self::ShareLedgerUnverified => "share_ledger_unverified",
            Self::ConfirmationRequired => "confirmation_required",
            Self::TargetChanged => "target_changed",
        }
    }
}

/// 一条阻断：为什么当前不能操作，以及用户下一步可以做什么。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MachineManagementBlocker {
    pub code: MachineManagementBlockerCode,
    pub message: String,
    pub hint: String,
}

impl MachineManagementBlocker {
    /// 统一构造阻断，避免每处拼出缺少下一步的错误。
    pub fn new(
        code: MachineManagementBlockerCode,
        message: impl Into<String>,
        hint: impl Into<String>,
    ) -> Self {
        Self {
            code,
            message: message.into(),
            hint: hint.into(),
        }
    }
}

/// 永久删除前的只读预检结果。
///
/// `plan_token` 绑定一次具体预检；确认时必须原样带回，避免 UI 用旧页面确认
/// 已变化的目标。`blockers` 非空时 `can_delete=false`，界面不得显示可用确认。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MachineDeletionPlan {
    pub machine_id: MachineId,
    pub machine_name: String,
    pub expected_revision: u64,
    pub removed: bool,
    /// 只供本机确认框展示的目录标签；控制通道不调用预检，也不外传该字段。
    pub directory: String,
    pub entry_count: usize,
    pub file_bytes: u64,
    pub plan_token: String,
    pub blockers: Vec<MachineManagementBlocker>,
    pub can_delete: bool,
}

impl MachineDeletionPlan {
    /// 所有阻断合并成一句话，便于错误提示；完整逐条内容仍由 `blockers` 提供。
    pub fn blocker_summary(&self) -> String {
        self.blockers
            .iter()
            .map(|blocker| blocker.message.clone())
            .collect::<Vec<_>>()
            .join("；")
    }
}

/// 本机用户对永久删除目标的显式确认。`confirmed` 必须由确认框在用户输入完整
/// 机器名并点击危险按钮后填写；控制通道与 MCP 不提供构造或转发入口。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MachineDeletionRequest {
    pub machine_id: MachineId,
    pub expected_revision: u64,
    pub plan_token: String,
    pub confirmation_name: String,
    pub confirmed: bool,
}

/// 永久删除回执。数据库记录删除与目录树清理在同一流程内完成；若清理阶段
/// 中断，不返回成功回执而是返回可恢复错误，重开管理器会继续安全清理。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MachineDeletionReceipt {
    pub machine_id: MachineId,
    pub machine_name: String,
    pub removed_entries: usize,
    pub file_bytes: u64,
}

/// 打开所在目录的结果；只返回机器标识与展示路径，不暴露平台进程细节。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MachineDirectoryOpen {
    pub machine_id: MachineId,
    pub directory: String,
}
