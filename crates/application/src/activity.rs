// @author kongweiguang

//! 按机器活动记录的值类型与存储端口。
//!
//! 设计约束：
//! - 活动记录只保存封闭枚举的事件类型与可选稳定结果码（如 `TAOVM_APP_*`），
//!   不接受任意说明文本。路径、命令行、错误原文、剪贴板与凭据因此没有入口
//!   进入 SQLite；界面与日志视图只根据类型生成中文文案。
//! - 旧版 `events` 表里的 `machine_created`、`machine_updated`、
//!   `runtime_registered`、`projection_pending` 仍可读取；未知类型退化为
//!   `Unknown`，不因为一条旧记录让整页读取失败。
//! - 读取与写入都有上限；旧数据的原始 detail 永不出现在返回值里，避免历史
//!   记录中可能夹带的路径或错误原文被带到界面和日志对话框。

use crate::{
    error::ServiceError,
    ports::{StoreError, StoreErrorCode},
};
use serde::{Deserialize, Serialize};
use taovm_domain::{MachineId, Timestamp};

/// 单台机器保留的活动条数上限；超过时在同一事务内裁掉最旧记录。
pub const MAX_ACTIVITY_EVENTS_PER_MACHINE: usize = 100;
/// 整个 `events` 表保留的总条数上限（含旧格式事件与无机器事件）。
pub const MAX_ACTIVITY_EVENTS_TOTAL: usize = 500;
/// 可持久化结果码的最大长度；只允许大写字母、数字、下划线与连字符。
pub const MAX_ACTIVITY_DETAIL_CODE_CHARS: usize = 64;

/// 活动筛选与图标使用的四大类；对应界面的“全部/电源/配置/任务/连接”。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActivityCategory {
    Power,
    Config,
    Task,
    Connection,
}

impl ActivityCategory {
    /// 稳定的界面文案；与筛选按钮共用同一来源。
    pub const fn label(self) -> &'static str {
        match self {
            Self::Power => "电源",
            Self::Config => "配置",
            Self::Task => "任务",
            Self::Connection => "连接",
        }
    }
}

/// 展示层使用的严重程度；不单独持久化，由事件类型唯一推导。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActivitySeverity {
    Info,
    Success,
    Warning,
    Error,
}

/// 封闭的活动事件类型。新增类型必须同时更新持久化字符串映射与文案，
/// 这样旧数据不会被误读成另一种动作。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActivityKind {
    MachineCreated,
    ConfigUpdated,
    ConfigFailed,
    PowerStarted,
    PowerStopped,
    PowerPaused,
    PowerResumed,
    PowerRestarted,
    Takeover,
    PowerFailed,
    InstallStarted,
    InstallFinished,
    InstallFailed,
    InstallCancelled,
    TaskInterrupted,
    TaskCancelled,
    SnapshotStarted,
    SnapshotCreated,
    SnapshotVerified,
    SnapshotCloned,
    SnapshotRestored,
    SnapshotDeleted,
    SnapshotFailed,
    SnapshotCancelled,
    Anomaly,
    RuntimeRegistered,
    ProjectionPending,
    Unknown,
}

impl ActivityKind {
    /// 持久化到 `events.kind` 的唯一字符串；旧版事件名保持不变以兼容旧库。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MachineCreated => "machine_created",
            Self::ConfigUpdated => "machine_updated",
            Self::ConfigFailed => "config_failed",
            Self::PowerStarted => "power_started",
            Self::PowerStopped => "power_stopped",
            Self::PowerPaused => "power_paused",
            Self::PowerResumed => "power_resumed",
            Self::PowerRestarted => "power_restarted",
            Self::Takeover => "takeover",
            Self::PowerFailed => "power_failed",
            Self::InstallStarted => "install_started",
            Self::InstallFinished => "install_finished",
            Self::InstallFailed => "install_failed",
            Self::InstallCancelled => "install_cancelled",
            Self::TaskInterrupted => "task_interrupted",
            Self::TaskCancelled => "task_cancelled",
            Self::SnapshotStarted => "snapshot_started",
            Self::SnapshotCreated => "snapshot_created",
            Self::SnapshotVerified => "snapshot_verified",
            Self::SnapshotCloned => "snapshot_cloned",
            Self::SnapshotRestored => "snapshot_restored",
            Self::SnapshotDeleted => "snapshot_deleted",
            Self::SnapshotFailed => "snapshot_failed",
            Self::SnapshotCancelled => "snapshot_cancelled",
            Self::Anomaly => "anomaly",
            Self::RuntimeRegistered => "runtime_registered",
            Self::ProjectionPending => "projection_pending",
            Self::Unknown => "unknown",
        }
    }

    /// 从持久化字符串恢复；旧版与未知类型都有明确落点，不报错吞掉整页。
    pub fn from_stored(value: &str) -> Self {
        match value {
            "machine_created" => Self::MachineCreated,
            "machine_updated" => Self::ConfigUpdated,
            "config_failed" => Self::ConfigFailed,
            "power_started" => Self::PowerStarted,
            "power_stopped" => Self::PowerStopped,
            "power_paused" => Self::PowerPaused,
            "power_resumed" => Self::PowerResumed,
            "power_restarted" => Self::PowerRestarted,
            "takeover" => Self::Takeover,
            "power_failed" => Self::PowerFailed,
            "install_started" => Self::InstallStarted,
            "install_finished" => Self::InstallFinished,
            "install_failed" => Self::InstallFailed,
            "install_cancelled" => Self::InstallCancelled,
            "task_interrupted" => Self::TaskInterrupted,
            "task_cancelled" => Self::TaskCancelled,
            "snapshot_started" => Self::SnapshotStarted,
            "snapshot_created" => Self::SnapshotCreated,
            "snapshot_verified" => Self::SnapshotVerified,
            "snapshot_cloned" => Self::SnapshotCloned,
            "snapshot_restored" => Self::SnapshotRestored,
            "snapshot_deleted" => Self::SnapshotDeleted,
            "snapshot_failed" => Self::SnapshotFailed,
            "snapshot_cancelled" => Self::SnapshotCancelled,
            "anomaly" => Self::Anomaly,
            "runtime_registered" => Self::RuntimeRegistered,
            "projection_pending" => Self::ProjectionPending,
            _ => Self::Unknown,
        }
    }

    /// 所属筛选分类；“接管”归入连接，“异常”归入机器电源健康。
    pub const fn category(self) -> ActivityCategory {
        match self {
            Self::MachineCreated
            | Self::ConfigUpdated
            | Self::ConfigFailed
            | Self::RuntimeRegistered
            | Self::ProjectionPending => ActivityCategory::Config,
            Self::PowerStarted
            | Self::PowerStopped
            | Self::PowerPaused
            | Self::PowerResumed
            | Self::PowerRestarted
            | Self::PowerFailed
            | Self::Anomaly => ActivityCategory::Power,
            Self::Takeover => ActivityCategory::Connection,
            Self::InstallStarted
            | Self::InstallFinished
            | Self::InstallFailed
            | Self::InstallCancelled
            | Self::TaskInterrupted
            | Self::TaskCancelled
            | Self::SnapshotStarted
            | Self::SnapshotCreated
            | Self::SnapshotVerified
            | Self::SnapshotCloned
            | Self::SnapshotRestored
            | Self::SnapshotDeleted
            | Self::SnapshotFailed
            | Self::SnapshotCancelled => ActivityCategory::Task,
            Self::Unknown => ActivityCategory::Config,
        }
    }

    /// 展示严重程度；失败为错误，取消/中断与旧投影告警使用警告。
    pub const fn severity(self) -> ActivitySeverity {
        match self {
            Self::ConfigFailed
            | Self::PowerFailed
            | Self::InstallFailed
            | Self::SnapshotFailed
            | Self::Anomaly => ActivitySeverity::Error,
            Self::InstallCancelled
            | Self::TaskInterrupted
            | Self::TaskCancelled
            | Self::SnapshotCancelled
            | Self::ProjectionPending => ActivitySeverity::Warning,
            Self::PowerStarted
            | Self::PowerResumed
            | Self::PowerRestarted
            | Self::InstallFinished
            | Self::SnapshotCreated
            | Self::SnapshotVerified
            | Self::SnapshotCloned
            | Self::SnapshotRestored
            | Self::SnapshotDeleted => ActivitySeverity::Success,
            _ => ActivitySeverity::Info,
        }
    }

    /// 中文摘要；界面与日志对话框都从这里生成，不使用数据库里的自由文本。
    pub const fn label(self) -> &'static str {
        match self {
            Self::MachineCreated => "虚拟机已创建",
            Self::ConfigUpdated => "配置已保存",
            Self::ConfigFailed => "配置操作失败",
            Self::PowerStarted => "虚拟机已启动",
            Self::PowerStopped => "虚拟机已停止",
            Self::PowerPaused => "虚拟机已暂停",
            Self::PowerResumed => "虚拟机已继续",
            Self::PowerRestarted => "虚拟机已重启",
            Self::Takeover => "已接管运行会话",
            Self::PowerFailed => "电源操作失败",
            Self::InstallStarted => "安装/试用任务已开始",
            Self::InstallFinished => "安装/试用任务已结束",
            Self::InstallFailed => "安装/试用任务失败",
            Self::InstallCancelled => "安装/试用任务已取消",
            Self::TaskInterrupted => "未完成任务已中断",
            Self::TaskCancelled => "任务已请求取消",
            Self::SnapshotStarted => "快照/克隆任务已开始",
            Self::SnapshotCreated => "快照已创建",
            Self::SnapshotVerified => "快照校验通过",
            Self::SnapshotCloned => "已从快照克隆新机器",
            Self::SnapshotRestored => "已从快照恢复本机",
            Self::SnapshotDeleted => "已删除快照",
            Self::SnapshotFailed => "快照/克隆任务失败",
            Self::SnapshotCancelled => "快照/克隆任务已取消",
            Self::Anomaly => "检测到异常",
            Self::RuntimeRegistered => "运行时已登记",
            Self::ProjectionPending => "派生文件待修复",
            Self::Unknown => "历史记录",
        }
    }
}

/// 只保留稳定结果码；任何像路径、命令或错误原文的文本都在这里被丢弃。
pub fn sanitize_activity_detail_code(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_ACTIVITY_DETAIL_CODE_CHARS {
        return None;
    }
    let allowed = trimmed.bytes().all(|byte| {
        byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_' || byte == b'-'
    });
    allowed.then(|| trimmed.to_owned())
}

/// 待写入的一条活动。字段私有，避免调用方绕过构造函数塞入自由文本。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActivityEvent {
    machine_id: MachineId,
    kind: ActivityKind,
    detail_code: Option<String>,
}

impl ActivityEvent {
    /// 无附加结果码的事件；适用范围最广。
    pub fn new(machine_id: MachineId, kind: ActivityKind) -> Self {
        Self {
            machine_id,
            kind,
            detail_code: None,
        }
    }

    /// 附加经过白名单校验的结果码；不合法时丢弃而不是截断成歧义值。
    pub fn with_detail_code(
        machine_id: MachineId,
        kind: ActivityKind,
        code: impl AsRef<str>,
    ) -> Self {
        Self {
            machine_id,
            kind,
            detail_code: sanitize_activity_detail_code(code.as_ref()),
        }
    }

    /// 失败事件只记录稳定 wire code，不记录 `message`/`hint` 原文。
    pub fn from_error(machine_id: MachineId, kind: ActivityKind, error: &ServiceError) -> Self {
        Self::with_detail_code(machine_id, kind, error.wire_code())
    }

    /// 只读机器标识；用于存储事务的索引列。
    pub fn machine_id(&self) -> MachineId {
        self.machine_id
    }

    /// 只读事件类型。
    pub fn kind(&self) -> ActivityKind {
        self.kind
    }

    /// 只读稳定结果码；没有时为 `None`。
    pub fn detail_code(&self) -> Option<&str> {
        self.detail_code.as_deref()
    }
}

/// 读取出来的一条安全活动；不携带数据库原始 `detail` 文本。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActivityRecord {
    pub id: i64,
    pub at: Timestamp,
    pub machine_id: Option<MachineId>,
    pub kind: ActivityKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail_code: Option<String>,
}

impl ActivityRecord {
    /// 所属筛选分类。
    pub const fn category(&self) -> ActivityCategory {
        self.kind.category()
    }

    /// 展示严重程度。
    pub const fn severity(&self) -> ActivitySeverity {
        self.kind.severity()
    }

    /// 中文摘要。
    pub const fn label(&self) -> &'static str {
        self.kind.label()
    }
}

/// 活动仓储端口：写入是单条、短事务、有界裁剪；读取只返回安全值。
pub trait ActivityLog: Send + Sync {
    /// 追加一条事件并按上限裁剪最旧记录；失败由调用方决定是否忽略。
    fn record_activity(&self, event: &ActivityEvent) -> Result<(), StoreError>;

    /// 按机器读取时间线（新到旧），并限制返回条数。
    fn machine_activity(&self, id: MachineId) -> Result<Vec<ActivityRecord>, StoreError>;
}

/// 读取时统一裁剪上限，避免调用方通过巨大 limit 拖垮界面。
pub fn bounded_activity_limit() -> usize {
    MAX_ACTIVITY_EVENTS_PER_MACHINE
}

/// 校验记录数组长度；仓储实现与测试共用，避免上限只在一边维护。
pub fn ensure_activity_bounds() -> Result<(), StoreError> {
    if MAX_ACTIVITY_EVENTS_PER_MACHINE == 0 || MAX_ACTIVITY_EVENTS_TOTAL == 0 {
        return Err(StoreError::new(
            StoreErrorCode::Internal,
            "活动记录上限必须大于零",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::ServiceErrorCode;

    /// 历史事件名继续可读，未知事件退化为 Unknown 而不是报错。
    #[test]
    fn kind_round_trips_and_legacy_names_are_kept() {
        for kind in [
            ActivityKind::MachineCreated,
            ActivityKind::ConfigUpdated,
            ActivityKind::PowerStarted,
            ActivityKind::PowerStopped,
            ActivityKind::Takeover,
            ActivityKind::InstallStarted,
            ActivityKind::SnapshotCreated,
            ActivityKind::Anomaly,
            ActivityKind::ProjectionPending,
        ] {
            assert_eq!(ActivityKind::from_stored(kind.as_str()), kind);
        }
        assert_eq!(
            ActivityKind::from_stored("machine_created"),
            ActivityKind::MachineCreated
        );
        assert_eq!(
            ActivityKind::from_stored("machine_updated"),
            ActivityKind::ConfigUpdated
        );
        assert_eq!(
            ActivityKind::from_stored("future_kind"),
            ActivityKind::Unknown
        );
    }

    /// 结果码只接受稳定大写码；路径、命令、错误原文与超长文本一律丢弃。
    #[test]
    fn detail_code_rejects_paths_commands_and_raw_errors() {
        assert_eq!(
            sanitize_activity_detail_code("TAOVM_APP_ENGINE_UNAVAILABLE").as_deref(),
            Some("TAOVM_APP_ENGINE_UNAVAILABLE")
        );
        assert_eq!(
            sanitize_activity_detail_code("STATE_CRASHED").as_deref(),
            Some("STATE_CRASHED")
        );
        assert_eq!(sanitize_activity_detail_code(r"C:\Users\me\secret"), None);
        assert_eq!(sanitize_activity_detail_code("/home/me/secret"), None);
        assert_eq!(
            sanitize_activity_detail_code("qemu -drive file=secret"),
            None
        );
        assert_eq!(
            sanitize_activity_detail_code("操作失败：原始错误文本"),
            None
        );
        assert_eq!(sanitize_activity_detail_code("line1\nline2"), None);
        assert_eq!(sanitize_activity_detail_code(&"A".repeat(65)), None);
        assert_eq!(sanitize_activity_detail_code("   "), None);
    }

    /// 构造失败事件时只取稳定 wire code，绝不复制原始 message/hint。
    #[test]
    fn error_event_uses_stable_code_only() {
        let machine = MachineId::new_v4();
        let error = ServiceError::new(
            ServiceErrorCode::EngineUnavailable,
            "秘密原始错误 C:\\secret",
        )
        .with_hint("路径 /home/me/secret");
        let event = ActivityEvent::from_error(machine, ActivityKind::PowerFailed, &error);
        assert_eq!(event.detail_code(), Some("TAOVM_APP_ENGINE_UNAVAILABLE"));
        assert!(!event.detail_code().unwrap().contains("秘密"));
    }

    /// 分类与严重程度必须覆盖所有类型，不能出现未定义的展示分支。
    #[test]
    fn categories_and_severities_cover_all_kinds() {
        assert_eq!(
            ActivityKind::PowerStarted.category(),
            ActivityCategory::Power
        );
        assert_eq!(
            ActivityKind::ConfigUpdated.category(),
            ActivityCategory::Config
        );
        assert_eq!(
            ActivityKind::SnapshotCreated.category(),
            ActivityCategory::Task
        );
        assert_eq!(
            ActivityKind::Takeover.category(),
            ActivityCategory::Connection
        );
        assert_eq!(
            ActivityKind::PowerFailed.severity(),
            ActivitySeverity::Error
        );
        assert_eq!(
            ActivityKind::SnapshotCancelled.severity(),
            ActivitySeverity::Warning
        );
        assert_eq!(
            ActivityKind::InstallStarted.severity(),
            ActivitySeverity::Info
        );
        ensure_activity_bounds().unwrap();
        assert!(bounded_activity_limit() > 0);
    }
}
