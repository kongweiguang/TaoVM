// @author kongweiguang

//! P21b 停机一致性快照：来源验证、创建、列举与校验。
//!
//! 本模块只放**策略与契约**，不碰文件：
//! - 什么算“可以拍快照”的一致性事实（[`QuiescenceFacts`] → [`evaluate_quiescence`]）；
//! - 界面与 CLI/MCP 共用的稳定类型（列表项、进度、校验报告）；
//! - 适配器端口 [`SnapshotWorkspace`]：真正的复制、校验和清单读写由装配层实现；
//! - [`SnapshotService`]：同进程单飞（一台机器同时最多一个快照任务）＋错误分类。
//!
//! 为什么一致性判定放在应用层而不是适配器里：它是一组**业务规则**（机器必须停机、
//! 没有未确认的安装/运行进程、机器锁与恢复目录锁都必须取得）。规则用纯函数表达
//! 就能在没有磁盘、没有进程表的测试里穷举；适配器只负责收集事实（[`QuiescenceFacts`]），
//! 不允许自行决定“大概没问题就继续”。
//!
//! 边界（本阶段刻意不做）：
//! - 不做恢复、覆盖、删除、克隆；本模块不提供任何写回源盘或改写已有快照的入口。
//! - 不删除任何已发布快照；失败/取消只留下可重试的未完成目录，由用户显式重试。
//! - 不把密钥、来宾配对身份、共享目录和活动会话写进快照清单。

use crate::cancel::CancelToken;
use crate::error::{ServiceError, ServiceErrorCode};
use crate::ports::Clock;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};
use taovm_domain::{LifecycleState, MachineId, SnapshotId, Timestamp};

/// 快照清单的 schema 版本；字段含义变化必须递增。
///
/// v2 追加了克隆必需的机器配置、运行时绑定、运行时身份与引导卷目录清单。
/// 旧 v1 清单仍可列举与校验（因此不会让已有快照突然“消失”），但**不能克隆**：
/// v1 没有引导卷内容，无法安全重建一台可启动的新机器。
pub const SNAPSHOT_SCHEMA_VERSION: u32 = 2;
/// 支持克隆所需的最低清单版本。低于它的快照只能查看/校验。
pub const SNAPSHOT_MIN_CLONE_SCHEMA: u32 = 2;
/// 用户可输入的快照名称上限（Unicode 标量）。目录名与清单都受它约束。
pub const SNAPSHOT_LABEL_MAX_CHARS: usize = 60;
/// 便携导出包默认扩展名；单文件包，不带宿主路径或凭据。
pub const SNAPSHOT_PORTABLE_EXTENSION: &str = "taovm-portable";

/// 条目/终态说明文本的上限（Unicode 标量）。
///
/// 为什么需要：这些文本可能来自磁盘上的进度记录（不可信），一个手写的超长字符串
/// 会拖垮界面与前缀脱敏的成本。适配器在构造条目时就截断，结构化类别另走
/// [`SnapshotEntryIssue`]，所以截断不会丢掉可分支的信息。
pub const SNAPSHOT_ISSUE_TEXT_MAX_CHARS: usize = 200;

/// 同一台机器最多保留的快照数量。
///
/// 为什么需要这个上限：本阶段没有删除入口，快照只会增加、不会减少；一个不带上限的
/// “创建”按钮最终会把卷写满，而写满后连安装与运行都会失败。到达上限时明确拒绝，
/// 并由用户自行处理，而不是拷到一半再报空间不足。
pub const MAX_SNAPSHOTS_PER_MACHINE: usize = 16;

/// 全机同时运行的快照任务上限。
///
/// 为什么不是无限并发：每台机器同时只允许一个快照（见 `SnapshotService`），但多台
/// 机器可以同时发起。每份副本都是一次整盘顺序读写，并发超过这个数会让所有任务都
/// 变慢，并让空间门禁的读数互相踩踏。超出时返回可重试的“有一批快照正在跑”。
pub const MAX_CONCURRENT_SNAPSHOT_TASKS: usize = 2;

/// 快照的持久化状态。
///
/// `Creating` 只在写到磁盘后被读到一次的情况下出现：它代表“目录已建立、内容还没
/// 发布”。客户端崩溃后这个状态就是断点证据，不能当成完整快照。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SnapshotState {
    /// 正在复制/校验：磁盘上有未完成内容。
    Creating,
    /// 内容、清单与校验和都已发布。
    Complete,
    /// 上一次尝试失败；未完成内容保留，可显式重试。
    Failed,
    /// 用户取消；未完成内容保留，可显式重试。
    Cancelled,
}

impl SnapshotState {
    /// 稳定的持久化与日志文本；界面文案另走 [`Self::label`]。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Creating => "creating",
            Self::Complete => "complete",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
        }
    }

    /// 界面文案；不参与持久化分支。
    pub const fn label(self) -> &'static str {
        match self {
            Self::Creating => "创建中",
            Self::Complete => "已完成",
            Self::Failed => "创建失败",
            Self::Cancelled => "已取消",
        }
    }

    /// 只有 `Complete` 才能被后续阶段当作可恢复的基线。
    pub const fn is_complete(self) -> bool {
        matches!(self, Self::Complete)
    }

    /// 未完成且内容仍在磁盘上：用户可以显式重试同一个目录。
    pub const fn is_retriable(self) -> bool {
        matches!(self, Self::Failed | Self::Cancelled | Self::Creating)
    }
}

/// 创建进度的阶段。阶段切换由适配器在真正的边界上报，不做时间插值。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SnapshotPhase {
    /// 取得锁、核对来源：还没有写任何快照内容。
    Preparing,
    /// 只读扫一遍来源：算出精确写入量与整份内容摘要，用于在写任何字节之前
    /// 判定空间是否足够（只跳过空间门禁的流式复制会写满卷）。
    Planning,
    /// 复制磁盘与固件变量，同时计算整份内容的 SHA-256。
    Copying,
    /// 重新读取副本并逐字节与清单核对。
    Verifying,
    /// 原子发布清单与终态。
    Publishing,
}

impl SnapshotPhase {
    /// 界面文案；与持久化无关。
    pub const fn label(self) -> &'static str {
        match self {
            Self::Preparing => "核对来源",
            Self::Planning => "估算空间",
            Self::Copying => "复制内容",
            Self::Verifying => "校验副本",
            Self::Publishing => "发布清单",
        }
    }

    /// 稳定文本，用于诊断与 MCP 输出。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Preparing => "preparing",
            Self::Planning => "planning",
            Self::Copying => "copying",
            Self::Verifying => "verifying",
            Self::Publishing => "publishing",
        }
    }
}

/// 一次快照任务的进度。`bytes_total` 为 0 表示还在准备阶段（总量未知）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotProgress {
    pub phase: SnapshotPhase,
    pub bytes_done: u64,
    pub bytes_total: u64,
    /// 真正写到副本上的字节；与 `bytes_done` 的差值就是被保留的稀疏洞。
    pub written_bytes: u64,
}

impl SnapshotProgress {
    /// 只含阶段的初始进度，用于“刚受理”的第一帧。
    pub const fn starting(phase: SnapshotPhase) -> Self {
        Self {
            phase,
            bytes_done: 0,
            bytes_total: 0,
            written_bytes: 0,
        }
    }

    /// 进度比例；总量未知或已超出时按 0..=1 截断，不产生除零。
    pub fn fraction(self) -> f32 {
        if self.bytes_total == 0 {
            return 0.;
        }
        let ratio = self.bytes_done as f64 / self.bytes_total as f64;
        ratio.clamp(0., 1.) as f32
    }
}

/// 后台执行时向界面推送轻量进度；实现必须快速返回，不能做磁盘/哈希/等待。
pub trait SnapshotObserver: Send + Sync {
    fn observe(&self, progress: SnapshotProgress);
}

/// 不渲染进度的调用方（测试/MCP）使用的空实现。
pub struct NoopSnapshotObserver;

impl SnapshotObserver for NoopSnapshotObserver {
    /// 空实现：不保存任何状态，也不产生 I/O。
    fn observe(&self, _progress: SnapshotProgress) {}
}

/// 列表里某个快照目录为什么不能当作完整快照。
///
/// 这类问题必须随列表一起返回，而不是只写日志：重启后用户看到的应该是“损坏/
/// 未完成”而不是“快照消失了”，也不允许默默把它当完整的。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotIssue {
    /// 快照目录名（可能是一个无法解析的标识），用于定位，不做路径拼接。
    pub name: String,
    /// 稳定问题码；界面按码决定是否提供重试。
    pub code: String,
    pub message: String,
}

impl SnapshotIssue {
    /// 构造时校验码不为空，避免出现无法分支的“未知问题”。
    pub fn new(
        name: impl Into<String>,
        code: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            name: name.into(),
            code: code.into(),
            message: message.into(),
        }
    }
}

/// 条目“问题”的**结构化类别**。
///
/// 为什么需要它：`issue` 文本可能来自磁盘上不可信的进度记录（本机用户可手改），
/// 而结构化的类别只能由**已校验的类型事实**推出（状态、阶段、文件检查结果）。
/// 对外输出时先给类别，再给限长且经脱敏的文本，调用方分支不用解析中文。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SnapshotEntryIssue {
    /// 副本文件缺失。
    CopyMissing,
    /// 副本是链接或重解析点。
    CopyLinked,
    /// 副本被（Unix）硬链接共享，不是独立副本。
    CopyShared,
    /// 副本长度与清单不一致。
    CopyLength,
    /// 副本属性读不出来。
    CopyUnreadable,
    /// 引导卷目录缺失。
    BootMissing,
    /// 引导卷目录是链接/重解析点或不是目录。
    BootInvalid,
    /// 未完成条目：上一次尝试已取消。
    AttemptCancelled,
    /// 未完成条目：上一次尝试失败。
    AttemptFailed,
    /// 未完成条目：上一次尝试停在“创建中”（客户端崩溃或进程退出）。
    AttemptCreating,
}

impl SnapshotEntryIssue {
    /// 稳定编码，脚本与界面按它分支，不解析文本。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CopyMissing => "TAOVM_SNAPSHOT_COPY_MISSING",
            Self::CopyLinked => "TAOVM_SNAPSHOT_COPY_LINKED",
            Self::CopyShared => "TAOVM_SNAPSHOT_COPY_SHARED",
            Self::CopyLength => "TAOVM_SNAPSHOT_COPY_LENGTH",
            Self::CopyUnreadable => "TAOVM_SNAPSHOT_COPY_UNREADABLE",
            Self::BootMissing => "TAOVM_SNAPSHOT_BOOT_MISSING",
            Self::BootInvalid => "TAOVM_SNAPSHOT_BOOT_INVALID",
            Self::AttemptCancelled => "TAOVM_SNAPSHOT_ATTEMPT_CANCELLED",
            Self::AttemptFailed => "TAOVM_SNAPSHOT_ATTEMPT_FAILED",
            Self::AttemptCreating => "TAOVM_SNAPSHOT_ATTEMPT_CREATING",
        }
    }

    /// 未完成条目按尝试状态取类别；完整的清单条目不会用到它。
    pub const fn from_attempt_state(state: SnapshotState) -> Self {
        match state {
            SnapshotState::Cancelled => Self::AttemptCancelled,
            SnapshotState::Creating => Self::AttemptCreating,
            SnapshotState::Failed | SnapshotState::Complete => Self::AttemptFailed,
        }
    }
}

/// 一个可展示的快照条目。
///
/// 字段全部来自磁盘上的清单/校验结果，**不是**内存里的期望值：重启后列表读到的
/// 就是重新打开工作台后看到的内容。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotEntry {
    pub id: SnapshotId,
    pub machine_id: MachineId,
    pub label: String,
    pub state: SnapshotState,
    pub attempt: u32,
    pub schema_version: u32,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
    /// 源系统盘的逻辑大小；稀疏洞也算在内。
    pub disk_bytes: u64,
    /// 实际写入副本的字节数；小于 `disk_bytes` 说明保留了稀疏洞。
    pub stored_bytes: u64,
    /// 整份副本内容的 SHA-256（稀疏洞按全零计入），完整快照才有值。
    pub checksum_sha256: Option<String>,
    /// 副本文件名（机器相对），用于诊断，不含绝对路径。
    pub disk_name: Option<String>,
    /// 最近一次显式校验结果；`None` 表示创建后还没再次校验。
    pub verified_at: Option<Timestamp>,
    pub verify_ok: Option<bool>,
    /// 引导卷副本的总字节数；v1 快照没有该内容，为 0。
    #[serde(default)]
    pub boot_volume_bytes: u64,
    /// 是否具备“克隆成新机器”的完整证据：v2 清单、引导卷、运行时绑定，
    /// 且最近一次显式校验通过。只用于界面是否显示克隆入口；适配器在克隆时
    /// 仍会重新核对全部摘要，不把这个布尔值当作安全证明。
    #[serde(default)]
    pub clone_ready: bool,
    /// 不能克隆时的稳定原因（已脱敏、限长）；能克隆时为 `None`。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clone_blocker: Option<String>,
    /// 结构化的问题类别：由已校验的类型事实推出，可直接分支。
    pub issue_kind: Option<SnapshotEntryIssue>,
    /// 未完成/损坏原因；完整且已校验的快照为 `None`。
    ///
    /// 文本可能来自磁盘（不可信），因此适配器会先截断到
    /// [`SNAPSHOT_ISSUE_TEXT_MAX_CHARS`]；控制通道出口还会再脱敏一次。
    pub issue: Option<String>,
    /// 发布已成功、但后续辅助步骤失败时的告警（例如进度记录未能写回、清单未能
    /// 回读校验）。它不影响 `is_usable()`：副本与清单已经提交，重复创建只会多写
    /// 一份。界面与 CLI 提示用户“已创建，建议校验”，而不是把成功报成失败。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

impl SnapshotEntry {
    /// 只有“已完成且没有损坏提示”的条目才对后续阶段可用。
    pub fn is_usable(&self) -> bool {
        self.state.is_complete() && self.issue.is_none()
    }

    /// 界面是否应提供“重试”：未完成的目录可以显式重来，已发布的不可覆盖。
    pub fn can_retry(&self) -> bool {
        self.state.is_retriable()
    }

    /// 是否提供克隆入口。`verify_ok` 必须是显式的 `Some(true)`：创建时的
    /// 自检不等于用户可见的校验记录，克隆要求一份可复核的独立校验。
    pub fn can_clone(&self) -> bool {
        self.clone_ready && self.is_usable() && self.verify_ok == Some(true)
    }

    /// 是否具备就地恢复的结构条件：与克隆相同，必须是 v2、显式校验通过、
    /// 盘/引导卷/固件/NVRAM 齐全且当前没有损坏提示。真正的停机、锁、空间与
    /// 全量内容校验仍由管理器在写任何字节之前重新核对，不能把这个布尔值当作
    /// 安全证明。
    pub fn can_restore(&self) -> bool {
        self.can_clone()
    }
}

/// 一台机器的快照列表与目录问题。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotLibrary {
    pub entries: Vec<SnapshotEntry>,
    /// 无法解析的目录或清单；与 `entries` 分开，避免一条坏目录遮蔽其余快照。
    pub issues: Vec<SnapshotIssue>,
}

impl SnapshotLibrary {
    /// 完成数量只用于界面摘要，不参与任何门禁判定。
    pub fn complete_count(&self) -> usize {
        self.entries
            .iter()
            .filter(|entry| entry.is_usable())
            .count()
    }
}

/// 一致性门禁的事实来源分类。
///
/// 这些枚举来自适配器对磁盘/进程表的只读读取，应用层只做判断。把“证明了什么”
/// 与“据此能不能拍快照”分开，是为了让一个未知事实永远不会被当成好消息。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InstallProcessFact {
    /// 安装记录里没有活动进程。
    Clear,
    /// 记录过安装进程，且已可靠证明退出（PID 不在或启动时间不同）。
    Exited { detail: String },
    /// 记录过的安装进程仍被证明存活，或启动许可已写但没有 ACK。
    Active { detail: String },
    /// 无法证明：进程表不可读、身份字段缺失、记录自相矛盾。
    Unknown { detail: String },
}

impl InstallProcessFact {
    /// 只有“没有活动进程”和“可靠证明已退出”才算安装侧干净。
    pub fn is_quiesced(&self) -> bool {
        matches!(self, Self::Clear | Self::Exited { .. })
    }

    /// 面向用户的说明；界面直接展示，不自行解释枚举。
    pub fn detail(&self) -> Option<&str> {
        match self {
            Self::Clear => None,
            Self::Exited { detail } | Self::Active { detail } | Self::Unknown { detail } => {
                Some(detail)
            }
        }
    }
}

/// 正常运行许可（`run-session.json`）的只读分类。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunPermitFact {
    /// 没有运行许可文件：P10 的启动在写许可之前不会 spawn 进程。
    Absent,
    /// 许可记录的过程已可靠退出。
    Exited { detail: String },
    /// 许可记录的进程仍被证明存活（含“已退出但进程还活着”的矛盾记录）。
    Live { detail: String },
    /// 许可已写但没有进程身份。
    Launching { detail: String },
    /// 许可读不出来（损坏、schema 不符、身份不符）。
    Unreadable { detail: String },
}

impl RunPermitFact {
    /// 只有“从来没有运行许可”和“已可靠证明退出”允许复制系统盘。
    pub fn is_quiesced(&self) -> bool {
        matches!(self, Self::Absent | Self::Exited { .. })
    }

    /// 面向用户的说明。
    pub fn detail(&self) -> Option<&str> {
        match self {
            Self::Absent => None,
            Self::Exited { detail }
            | Self::Live { detail }
            | Self::Launching { detail }
            | Self::Unreadable { detail } => Some(detail),
        }
    }
}

/// 安装状态的只读事实。
///
/// 三态而不是一个 `bool`：“还没装”与“安装记录读不出来”对用户意味着不同的下一步，
/// 也都不允许拍快照，但错误必须能说清是哪一种。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InstallStateFact {
    /// 安装确实到达 `Ready`，系统盘可作为来源。
    Ready,
    /// 从未开始安装：机器目录里没有 `recovery/`。
    NotStarted,
    /// 已开始准备/安装，但尚未到达 `Ready`（含失败/取消/准备中断）。
    Incomplete,
    /// 安装记录已就绪，但系统盘文件缺失（被删除或不在原路径）。
    InstalledDiskMissing,
    /// 每机固件模板 `edk2-vars.fd` 与安装记录里运行时批准副本的摘要不一致。
    FirmwareTemplateMismatch,
    /// 安装记录无法核对；`reason` 是稳定分类，不含底层错误文本或路径。
    Unreadable { reason: InstallUnreadableReason },
}

/// 安装记录无法核对时的稳定分类。
///
/// 为什么不让适配器直接传 `detail`：底层错误会带 `stat`、绝对路径与 `os error`，
/// 直接显示在快照页既不可执行也会泄露宿主目录。分类由适配器判定，文案由应用层
/// 统一给出；原始诊断只留在本地日志/测试里。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InstallUnreadableReason {
    /// 没有权限读取恢复目录或安装记录。
    PermissionDenied,
    /// 记录损坏、schema 不符、链接/非普通文件等。
    Corrupt,
    /// 记录属于另一台机器，或系统盘身份与记录不符。
    IdentityMismatch,
    /// 其他无法归类的读取失败。
    Unknown,
}

impl InstallStateFact {
    /// 只有到达 `Ready` 才算装好了。
    pub const fn is_ready(&self) -> bool {
        matches!(self, Self::Ready)
    }
}

/// recovery 目录排它锁的只读事实。
///
/// 不能用“没拿到锁”一概而论：目录还不存在（从未安装）、被别的会话持有、
/// 权限不够、锁文件缺失/损坏是四种不同的下一步。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryLockFact {
    /// 本次成功取得排它锁。
    Held,
    /// `recovery/` 尚未建立（从未开始安装/准备）。
    Absent,
    /// 另一会话持有排它锁。
    Busy,
    /// 没有权限访问恢复目录或锁文件。
    PermissionDenied,
    /// 锁文件缺失、是链接/非普通文件或其他无法归类的读取失败。
    Unreadable,
}

/// 拍快照前必须同时成立的事实。
///
/// 顺序即优先级：安装 → 机器状态 → 锁 → 安装进程 → 运行许可。所有事实都是
/// 只读得到的，构造它不产生任何写操作。安装未就绪时由 [`evaluate_quiescence`]
/// 直接返回单一安装阻断，不再叠加锁/进程信息（那些此时没有证据意义）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuiescenceFacts {
    /// P04 每机 OS 排它锁是否已取得（跨进程生命周期所有权）。
    pub machine_lock_held: bool,
    /// recovery 目录排它锁的只读事实。
    pub recovery_lock: RecoveryLockFact,
    pub machine_state: LifecycleState,
    /// 安装是否确实到达 `Ready`（含“从未开始/未完成/缺盘/无法核对”）。
    pub install: InstallStateFact,
    pub install_process: InstallProcessFact,
    pub run_permit: RunPermitFact,
}

/// 阻断项的稳定编码。界面按码分支，不解析消息。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SnapshotBlockerCode {
    /// 另一进程/会话持有机器锁。
    MachineBusy,
    /// 安装或运行会话持有 recovery 锁。
    RecoveryBusy,
    /// 机器在运行、暂停或处于意图态。
    MachineActive,
    /// 客户端重启后状态还没被权威观测确认。
    MachineUnconfirmed,
    /// 还没有完成安装（没有可快照的系统盘）。
    NotInstalled,
    /// 安装记录已就绪，但系统盘文件缺失。
    InstallDiskMissing,
    /// 固件模板 `edk2-vars.fd` 与安装记录里运行时批准副本的摘要不一致。
    FirmwareTemplateMismatch,
    /// 安装记录存在但无法核对（权限/损坏/身份不符）。
    InstallUnreadable,
    /// recovery 锁无法取得（权限/缺失/损坏），不是“被占用”。
    RecoveryUnreadable,
    /// 机器操作锁存在但无法取得（权限/IO），不是“被占用”。
    MachineLockUnreadable,
    /// 当前系统家族没有接入停机一致性快照（当前实现只覆盖 macOS）。
    ///
    /// 为什么单独一个编码：Linux 机器并不是“没有安装系统”，把 Ubuntu 的安装链
    /// 描述成 macOS 的 `NotInstalled` 会让界面给出错误下一步。
    UnsupportedFamily,
    /// 安装阶段的进程仍可能占用系统盘。
    InstallProcessActive,
    /// 运行许可无法证明进程已退出。
    RunSessionUnconfirmed,
    /// 快照没有通过显式校验；克隆前必须有一份可复核的通过记录。
    SnapshotNotVerified,
    /// 快照清单是旧版本，缺少克隆所需的引导卷/运行时身份。
    CloneSchemaUnsupported,
    /// 快照内容损坏（清单、副本或引导卷摘要不一致）。
    SnapshotDamaged,
    /// 快照记录的运行时版本当前不可用或与已验证副本不一致。
    RuntimeUnavailable,
    /// 目标机器名称与已有机器冲突（自动命名无法解决时）。
    CloneNameConflict,
    /// 克隆目标卷空间不足。
    CloneSpaceInsufficient,
    /// 克隆请求未带桌面确认。
    CloneConfirmationRequired,
    /// 便携导出/导入请求未带显式确认。
    PortableConfirmationRequired,
    /// 便携包格式、摘要或内部文件清单损坏。
    PortableInvalid,
    /// 便携包或导出目标包含绝对路径、越界路径、链接/重解析点等不可信形态。
    PortablePathUnsafe,
    /// 便携包身份、来源或目标机器身份不一致。
    PortableIdentityMismatch,
    /// 导出目标卷或导入目标卷空间不足。
    PortableSpaceInsufficient,
    /// 就地恢复请求未带本机用户确认。
    RestoreConfirmationRequired,
    /// 快照没有通过显式校验（恢复前必须有一份可复核的通过记录）。
    RestoreNotVerified,
    /// 快照是旧版本或缺少恢复所需的盘/引导卷/固件/NVRAM。
    RestoreSchemaUnsupported,
    /// 快照内容损坏、被链接/硬链接替换或与清单不一致。
    RestoreDamaged,
    /// 恢复前或恢复中目标卷空间不足。
    RestoreSpaceInsufficient,
    /// 删除快照请求未带本机用户确认。
    DeleteConfirmationRequired,
    /// 确认后快照发生变化（状态/尝试/摘要/机器修订不匹配）。
    DeleteChanged,
    /// 快照目录包含链接/重解析点、硬链接或未知条目，拒绝删除。
    DeleteTargetInvalid,
    /// 恢复事务尚未结算；读取/创建/删除/启动都必须等安全回退完成。
    RestoreInProgress,
    /// 删除事务尚未结算；需先按持久日志安全收敛墓碑。
    DeleteInProgress,
    /// 虚拟机已从列表移除；快照页/恢复/删除不可用，需先恢复到列表。
    MachineRemoved,
}

impl SnapshotBlockerCode {
    /// 稳定编码文本，用于诊断、MCP 与界面分支。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MachineBusy => "TAOVM_SNAPSHOT_MACHINE_BUSY",
            Self::RecoveryBusy => "TAOVM_SNAPSHOT_RECOVERY_BUSY",
            Self::MachineActive => "TAOVM_SNAPSHOT_MACHINE_ACTIVE",
            Self::MachineUnconfirmed => "TAOVM_SNAPSHOT_MACHINE_UNCONFIRMED",
            Self::NotInstalled => "TAOVM_SNAPSHOT_NOT_INSTALLED",
            Self::InstallDiskMissing => "TAOVM_SNAPSHOT_INSTALL_DISK_MISSING",
            Self::FirmwareTemplateMismatch => "TAOVM_SNAPSHOT_FIRMWARE_TEMPLATE_MISMATCH",
            Self::InstallUnreadable => "TAOVM_SNAPSHOT_INSTALL_UNREADABLE",
            Self::RecoveryUnreadable => "TAOVM_SNAPSHOT_RECOVERY_UNREADABLE",
            Self::MachineLockUnreadable => "TAOVM_SNAPSHOT_MACHINE_LOCK_UNREADABLE",
            Self::UnsupportedFamily => "TAOVM_SNAPSHOT_UNSUPPORTED_FAMILY",
            Self::InstallProcessActive => "TAOVM_SNAPSHOT_INSTALL_PROCESS_ACTIVE",
            Self::RunSessionUnconfirmed => "TAOVM_SNAPSHOT_RUN_UNCONFIRMED",
            Self::SnapshotNotVerified => "TAOVM_SNAPSHOT_CLONE_NOT_VERIFIED",
            Self::CloneSchemaUnsupported => "TAOVM_SNAPSHOT_CLONE_SCHEMA_UNSUPPORTED",
            Self::SnapshotDamaged => "TAOVM_SNAPSHOT_CLONE_DAMAGED",
            Self::RuntimeUnavailable => "TAOVM_SNAPSHOT_CLONE_RUNTIME_UNAVAILABLE",
            Self::CloneNameConflict => "TAOVM_SNAPSHOT_CLONE_NAME_CONFLICT",
            Self::CloneSpaceInsufficient => "TAOVM_SNAPSHOT_CLONE_SPACE_INSUFFICIENT",
            Self::CloneConfirmationRequired => "TAOVM_SNAPSHOT_CLONE_CONFIRMATION_REQUIRED",
            Self::PortableConfirmationRequired => "TAOVM_SNAPSHOT_PORTABLE_CONFIRMATION_REQUIRED",
            Self::PortableInvalid => "TAOVM_SNAPSHOT_PORTABLE_INVALID",
            Self::PortablePathUnsafe => "TAOVM_SNAPSHOT_PORTABLE_PATH_UNSAFE",
            Self::PortableIdentityMismatch => "TAOVM_SNAPSHOT_PORTABLE_IDENTITY_MISMATCH",
            Self::PortableSpaceInsufficient => "TAOVM_SNAPSHOT_PORTABLE_SPACE_INSUFFICIENT",
            Self::RestoreConfirmationRequired => "TAOVM_SNAPSHOT_RESTORE_CONFIRMATION_REQUIRED",
            Self::RestoreNotVerified => "TAOVM_SNAPSHOT_RESTORE_NOT_VERIFIED",
            Self::RestoreSchemaUnsupported => "TAOVM_SNAPSHOT_RESTORE_SCHEMA_UNSUPPORTED",
            Self::RestoreDamaged => "TAOVM_SNAPSHOT_RESTORE_DAMAGED",
            Self::RestoreSpaceInsufficient => "TAOVM_SNAPSHOT_RESTORE_SPACE_INSUFFICIENT",
            Self::DeleteConfirmationRequired => "TAOVM_SNAPSHOT_DELETE_CONFIRMATION_REQUIRED",
            Self::DeleteChanged => "TAOVM_SNAPSHOT_DELETE_CHANGED",
            Self::DeleteTargetInvalid => "TAOVM_SNAPSHOT_DELETE_TARGET_INVALID",
            Self::RestoreInProgress => "TAOVM_SNAPSHOT_RESTORE_IN_PROGRESS",
            Self::DeleteInProgress => "TAOVM_SNAPSHOT_DELETE_IN_PROGRESS",
            Self::MachineRemoved => "TAOVM_SNAPSHOT_MACHINE_REMOVED",
        }
    }
}

/// 一个阻断项：稳定码 + 具体原因 + 可执行的下一步。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotBlocker {
    pub code: SnapshotBlockerCode,
    pub message: String,
    pub hint: String,
}

impl SnapshotBlocker {
    /// 每个阻断项都必须带下一步；只报“不能做”会让用户无处可去。
    pub fn new(
        code: SnapshotBlockerCode,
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

/// 一次性一致性判定结果。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotReadiness {
    /// 只有 `blockers` 为空才为 true；不存在“带警告也可以创建”的路径。
    pub ready: bool,
    pub blockers: Vec<SnapshotBlocker>,
    /// 已核对通过的证据文本（机器、阶段、锁、进程事实），用于展示与诊断。
    pub evidence: Vec<String>,
}

impl SnapshotReadiness {
    /// 阻断项的合并说明，界面在按钮旁显示第一行。
    pub fn summary(&self) -> Option<&SnapshotBlocker> {
        self.blockers.first()
    }
}

/// 纯函数一致性判定。
///
/// 为什么把规则写成穷举而不是 `if let` 链：每种“不知道”都必须落到一个具名阻断
/// 项，漏掉任何一种就会退化成“大概没问题”。所有事实同时收集，界面能一次看到
/// 全部要处理的问题，而不是改一个再发现下一个。
pub fn evaluate_quiescence(facts: &QuiescenceFacts) -> SnapshotReadiness {
    let mut blockers = Vec::new();
    let mut evidence = Vec::new();

    // 安装未就绪时只返回一个安装阻断：锁/进程在这个阶段没有可证明的对象，
    // 叠加“恢复目录被占用”之类的结论只会误导用户。缺少证据仍然 ready=false。
    if !facts.install.is_ready() {
        let blocker = match &facts.install {
            InstallStateFact::Ready => unreachable!("checked above"),
            InstallStateFact::NotStarted => SnapshotBlocker::new(
                SnapshotBlockerCode::NotInstalled,
                "这台机器还没有安装系统",
                "先完成全新安装，并在关机后回来创建快照",
            ),
            InstallStateFact::Incomplete => SnapshotBlocker::new(
                SnapshotBlockerCode::NotInstalled,
                "这台机器的安装/恢复还没有完成",
                "回到安装页面完成或重试安装；完成并关机后再创建快照",
            ),
            InstallStateFact::InstalledDiskMissing => SnapshotBlocker::new(
                SnapshotBlockerCode::InstallDiskMissing,
                "安装记录已就绪，但系统盘文件缺失",
                "先重新准备或恢复系统盘；TaoVM 不会从缺失的磁盘创建快照",
            ),
            InstallStateFact::FirmwareTemplateMismatch => SnapshotBlocker::new(
                SnapshotBlockerCode::FirmwareTemplateMismatch,
                "固件变量模板与安装记录批准的运行时副本不一致",
                "恢复受信运行时或重新准备恢复目录；不要用被替换的 edk2-vars 模板创建快照",
            ),
            InstallStateFact::Unreadable { reason } => {
                let (message, hint) = match reason {
                    InstallUnreadableReason::PermissionDenied => (
                        "没有权限读取这台机器的安装记录",
                        "检查数据目录的访问权限后刷新；不要删除或重建安装记录",
                    ),
                    InstallUnreadableReason::Corrupt => (
                        "安装记录已损坏，无法核对",
                        "保留现场并回到安装页面重新准备；不要手工编辑状态文件",
                    ),
                    InstallUnreadableReason::IdentityMismatch => (
                        "安装记录不属于这台机器，或系统盘身份与记录不符",
                        "检查是否复制或替换了机器目录；确认来源后重新准备安装",
                    ),
                    InstallUnreadableReason::Unknown => (
                        "无法核对这台机器的安装记录",
                        "先刷新状态；仍然失败时保留现场并重新准备安装",
                    ),
                };
                SnapshotBlocker::new(SnapshotBlockerCode::InstallUnreadable, message, hint)
            }
        };
        return SnapshotReadiness {
            ready: false,
            blockers: vec![blocker],
            evidence: Vec::new(),
        };
    }
    evidence.push("安装已到达就绪，系统盘可用作快照来源".to_owned());

    match facts.machine_state {
        LifecycleState::Stopped | LifecycleState::Crashed => {
            evidence.push(format!("机器状态：{}", facts.machine_state.label()));
        }
        LifecycleState::Unknown => blockers.push(SnapshotBlocker::new(
            SnapshotBlockerCode::MachineUnconfirmed,
            "重开工作台后这台机器的状态还没有被权威观测确认",
            "先在机器页刷新状态，确认进程确实已退出；不确定时不复制系统盘",
        )),
        LifecycleState::Starting
        | LifecycleState::Pausing
        | LifecycleState::Resuming
        | LifecycleState::Stopping => blockers.push(SnapshotBlocker::new(
            SnapshotBlockerCode::MachineActive,
            format!(
                "机器正在执行生命周期操作（{}），此刻无法证明系统盘静止",
                facts.machine_state.label()
            ),
            "等这次操作结算成已关机或异常退出后再创建快照",
        )),
        LifecycleState::Running | LifecycleState::Paused => blockers.push(SnapshotBlocker::new(
            SnapshotBlockerCode::MachineActive,
            format!("机器{}，来宾可能正在写系统盘", facts.machine_state.label()),
            "先正常关机；本阶段只做停机一致性快照，不做运行中快照",
        )),
    }

    if facts.machine_lock_held {
        evidence.push("已取得这台机器的 OS 排它锁".to_owned());
    } else {
        blockers.push(SnapshotBlocker::new(
            SnapshotBlockerCode::MachineBusy,
            "另一进程或本进程的运行会话仍持有这台机器的操作锁",
            "等启动/停止/安装等操作结束后再创建快照；不要在有活动会话时复制系统盘",
        ));
    }
    match facts.recovery_lock {
        RecoveryLockFact::Held => evidence.push("已取得 recovery 目录排它锁".to_owned()),
        RecoveryLockFact::Busy => blockers.push(SnapshotBlocker::new(
            SnapshotBlockerCode::RecoveryBusy,
            "安装/恢复或正常运行会话仍占用这台机器的恢复目录",
            "先正常关机并等待安装任务结束；恢复目录被占用时无法证明系统盘空闲",
        )),
        RecoveryLockFact::PermissionDenied => blockers.push(SnapshotBlocker::new(
            SnapshotBlockerCode::RecoveryUnreadable,
            "没有权限访问这台机器的恢复目录锁",
            "检查数据目录的访问权限后刷新；不要删除或重建锁文件",
        )),
        RecoveryLockFact::Absent | RecoveryLockFact::Unreadable => {
            blockers.push(SnapshotBlocker::new(
                SnapshotBlockerCode::RecoveryUnreadable,
                "恢复目录的锁文件缺失或不可读，无法证明系统盘空闲",
                "保留现场；回到安装/运行页确认任务已结束，不要手工创建锁文件",
            ))
        }
    }

    if facts.install_process.is_quiesced() {
        if let Some(detail) = facts.install_process.detail() {
            evidence.push(format!("安装进程：{detail}"));
        }
    } else {
        blockers.push(SnapshotBlocker::new(
            SnapshotBlockerCode::InstallProcessActive,
            facts
                .install_process
                .detail()
                .unwrap_or("安装记录里的进程仍可能占用系统盘")
                .to_owned(),
            "在系统中确认该 QEMU 已退出后刷新状态；TaoVM 不会按 PID 结束进程",
        ));
    }

    if facts.run_permit.is_quiesced() {
        match facts.run_permit.detail() {
            Some(detail) => evidence.push(format!("运行许可：{detail}")),
            None => evidence.push("没有未结束的运行许可".to_owned()),
        }
    } else {
        blockers.push(SnapshotBlocker::new(
            SnapshotBlockerCode::RunSessionUnconfirmed,
            facts
                .run_permit
                .detail()
                .unwrap_or("运行许可无法证明进程已退出")
                .to_owned(),
            "先关闭该 QEMU，或在机器右键菜单确认后写入退出证据，再创建快照",
        ));
    }

    SnapshotReadiness {
        ready: blockers.is_empty(),
        blockers,
        evidence,
    }
}

/// 创建请求。
///
/// `retry_of` 只指向**未完成**的快照目录：重试复用同一个目录并重新写内容，已发布
/// 的完整快照永远不会被覆盖（本阶段没有任何覆盖入口）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotCreateRequest {
    pub machine_id: MachineId,
    /// 用户输入的名称；`None` 表示由适配器生成默认名称。
    pub label: Option<String>,
    pub retry_of: Option<SnapshotId>,
}

impl SnapshotCreateRequest {
    /// 新快照请求。
    pub fn new(machine_id: MachineId) -> Self {
        Self {
            machine_id,
            label: None,
            retry_of: None,
        }
    }

    /// 带名称的请求；名称在适配器里再做规范化与长度校验。
    pub fn with_label(machine_id: MachineId, label: impl Into<String>) -> Self {
        Self {
            machine_id,
            label: Some(label.into()),
            retry_of: None,
        }
    }

    /// 重试一个未完成快照：目录沿用，内容重写。
    pub fn retry(machine_id: MachineId, id: SnapshotId, label: impl Into<String>) -> Self {
        Self {
            machine_id,
            label: Some(label.into()),
            retry_of: Some(id),
        }
    }
}

/// 显式校验的结果。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotVerifyReport {
    pub machine_id: MachineId,
    pub id: SnapshotId,
    /// 与清单记录的摘要逐字节相符时为 true；任何不一致都必须为 false。
    pub ok: bool,
    pub checked_bytes: u64,
    pub checksum_sha256: Option<String>,
    /// 查看/校验时看到的整份规范清单摘要。
    ///
    /// `None` 表示旧版本记录；克隆必须要求 `Some` 且与当前清单一致。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest_sha256: Option<String>,
    pub verified_at: Timestamp,
    /// 不一致/无法读取的具体项；`ok=true` 时为空。
    pub issues: Vec<String>,
}

/// 一次运行由哪个入口发起。
///
/// 为什么需要区分：工作台发起的复制是用户正在看的操作，控制通道不能隔空取消它；
/// 而“这台机器正在拍快照”这个事实对所有入口都是同一个。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SnapshotOrigin {
    /// 工作台（桌面）前台动作，用户直接看着进度。
    Desktop,
    /// CLI / MCP 受理的后台任务。
    Control,
}

impl SnapshotOrigin {
    /// 稳定的诊断文本；不参与持久化。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Desktop => "desktop",
            Self::Control => "control",
        }
    }
}

/// 一次已结束的运行是成功还是失败。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SnapshotRunState {
    /// 清单已发布，条目可在快照库里查到。
    Succeeded,
    /// 没成功：一致性/空间/数量门禁拒绝，或复制中失败/取消。
    Failed,
}

impl SnapshotRunState {
    /// 稳定的对外文本（控制通道）。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
        }
    }

    /// 界面与人类输出文案。
    pub const fn label(self) -> &'static str {
        match self {
            Self::Succeeded => "已成功",
            Self::Failed => "未成功",
        }
    }
}

/// 最近一次后台快照运行的**终态**事实。
///
/// 为什么需要它：控制入口受理后立即返回，客户端必须能区分“已受理”“正在跑”“最终结果”。
/// 复制阶段的结果同时写在磁盘清单/进度记录里（那是持久事实）；而一致性、空间、数量
/// 门禁的拒绝发生在写任何字节之前——本轮刻意不为被拒绝的尝试创建空快照目录——因此
/// 这类结果只能作为**本进程**事实报告，并在文档里明说它不跨重启。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotRunOutcome {
    /// 与受理时返回的 `task_id` 相同。登记表在开始新一次运行时清掉上一条终态，
    /// 因此 `running` 与 `last_run` 不会同时描述两次不同的运行。
    pub task_id: SnapshotRunId,
    pub machine_id: MachineId,
    pub origin: SnapshotOrigin,
    /// 这次运行是复制快照还是克隆新机器。
    pub task_kind: SnapshotTaskKind,
    /// 克隆成功时的新机器；创建快照时为 `None`。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_machine_id: Option<MachineId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_name: Option<String>,
    pub label: Option<String>,
    pub state: SnapshotRunState,
    /// 成功时是发布出来的快照标识。
    pub snapshot_id: Option<SnapshotId>,
    /// 运行结束时所在的阶段；门禁拒绝时为 `Preparing`。
    pub phase: SnapshotPhase,
    /// 失败时的稳定错误码（`ServiceErrorCode::as_str`）。
    pub code: Option<String>,
    /// 失败时的用户文案与下一步；本地存储的是原始事实，外发时由控制边界再脱敏一次。
    pub message: Option<String>,
    pub hint: Option<String>,
    /// 是否由取消（用户/AI/接管等策略停止）所致。
    pub cancel_requested: bool,
    pub started_at: Timestamp,
    pub finished_at: Timestamp,
}

impl SnapshotRunOutcome {
    /// 成功：条目来自适配器写回的清单，不重新拼一个“期望值”。
    pub fn succeeded(
        task_id: SnapshotRunId,
        entry: &SnapshotEntry,
        origin: SnapshotOrigin,
        started_at: Timestamp,
        finished_at: Timestamp,
    ) -> Self {
        Self {
            task_id,
            machine_id: entry.machine_id,
            origin,
            task_kind: SnapshotTaskKind::Create,
            target_machine_id: None,
            target_name: None,
            label: Some(entry.label.clone()),
            state: SnapshotRunState::Succeeded,
            snapshot_id: Some(entry.id),
            phase: SnapshotPhase::Publishing,
            code: None,
            message: None,
            hint: None,
            cancel_requested: false,
            started_at,
            finished_at,
        }
    }

    /// 克隆成功：终态指向**来源机器**，同时带出目标机器标识与名称。
    pub fn clone_succeeded(
        task_id: SnapshotRunId,
        machine_id: MachineId,
        report: &SnapshotCloneReport,
        origin: SnapshotOrigin,
        started_at: Timestamp,
        finished_at: Timestamp,
    ) -> Self {
        Self {
            task_id,
            machine_id,
            origin,
            task_kind: SnapshotTaskKind::Clone,
            target_machine_id: Some(report.target_machine_id),
            target_name: Some(report.target_name.clone()),
            label: Some(report.target_name.clone()),
            state: SnapshotRunState::Succeeded,
            snapshot_id: Some(report.snapshot_id),
            phase: SnapshotPhase::Publishing,
            code: None,
            message: None,
            hint: None,
            cancel_requested: false,
            started_at,
            finished_at,
        }
    }

    /// 失败或取消：保留稳定码与真实文案，不把取消写成成功。
    #[allow(clippy::too_many_arguments)]
    pub fn failed(
        task_id: SnapshotRunId,
        machine_id: MachineId,
        origin: SnapshotOrigin,
        task_kind: SnapshotTaskKind,
        label: Option<String>,
        phase: SnapshotPhase,
        error: &ServiceError,
        started_at: Timestamp,
        finished_at: Timestamp,
    ) -> Self {
        Self {
            task_id,
            machine_id,
            origin,
            task_kind,
            target_machine_id: None,
            target_name: None,
            label,
            state: SnapshotRunState::Failed,
            snapshot_id: None,
            phase,
            code: Some(error.code().as_str().to_owned()),
            message: Some(error.message().to_owned()),
            hint: error.hint().map(str::to_owned),
            cancel_requested: error.code() == ServiceErrorCode::Cancelled,
            started_at,
            finished_at,
        }
    }

    /// 恢复成功：终态指向来源机器与快照，失败/取消不伪造快照条目。
    pub fn restore_succeeded(
        task_id: SnapshotRunId,
        machine_id: MachineId,
        report: &SnapshotRestoreReport,
        origin: SnapshotOrigin,
        started_at: Timestamp,
        finished_at: Timestamp,
    ) -> Self {
        Self {
            task_id,
            machine_id,
            origin,
            task_kind: SnapshotTaskKind::Restore,
            target_machine_id: None,
            target_name: None,
            label: Some(report.snapshot_label.clone()),
            state: SnapshotRunState::Succeeded,
            snapshot_id: Some(report.snapshot_id),
            phase: SnapshotPhase::Publishing,
            code: None,
            message: None,
            hint: None,
            cancel_requested: false,
            started_at,
            finished_at,
        }
    }

    /// 删除成功：终态保留被删除快照的标识与名称。
    pub fn delete_succeeded(
        task_id: SnapshotRunId,
        report: &SnapshotDeleteReport,
        origin: SnapshotOrigin,
        started_at: Timestamp,
        finished_at: Timestamp,
    ) -> Self {
        Self {
            task_id,
            machine_id: report.machine_id,
            origin,
            task_kind: SnapshotTaskKind::Delete,
            target_machine_id: None,
            target_name: None,
            label: Some(report.label.clone()),
            state: SnapshotRunState::Succeeded,
            snapshot_id: Some(report.snapshot_id),
            phase: SnapshotPhase::Publishing,
            code: None,
            message: None,
            hint: None,
            cancel_requested: false,
            started_at,
            finished_at,
        }
    }

    /// 是否是一次成功运行。
    pub fn is_success(&self) -> bool {
        self.state == SnapshotRunState::Succeeded
    }
}

/// 一次后台运行的标识（**本进程内**单调递增的序号）。
///
/// 为什么需要：受理与完成是两次读取，客户端必须能确认“这条终态就是我提交的那次”。
/// 只靠机器标识不够（同一台机器可以连续跑多次）。它是进程内序号而非全局 ID：
/// 重启后从头开始，文档与接口都按“本进程事实”描述，不假装它能跨重启引用。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SnapshotRunId(u64);

impl SnapshotRunId {
    /// 由登记表的单调计数器构造。
    pub const fn from_counter(value: u64) -> Self {
        Self(value)
    }

    /// 数值形式（CLI 输出与日志用）。
    pub const fn get(self) -> u64 {
        self.0
    }
}

/// 后台任务类型。工作台/控制通道共用同一张登记表，因此必须能区分“复制快照”
/// 与“从快照克隆新机器”；两者的取消与终态形状相同，但成功结果不同。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum SnapshotTaskKind {
    /// 创建/重试一份停机一致性快照。
    #[default]
    Create,
    /// 从已核验快照克隆成新机器。
    Clone,
    /// 把已核验停机快照就地恢复到来源机器（仅工作台确认入口）。
    Restore,
    /// 删除一份本机快照目录（仅工作台确认入口）。
    Delete,
}

impl SnapshotTaskKind {
    /// 稳定文本，用于控制通道与诊断。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Create => "create",
            Self::Clone => "clone",
            Self::Restore => "restore",
            Self::Delete => "delete",
        }
    }

    /// 界面文案。
    pub const fn label(self) -> &'static str {
        match self {
            Self::Create => "创建快照",
            Self::Clone => "克隆虚拟机",
            Self::Restore => "恢复快照",
            Self::Delete => "删除快照",
        }
    }
}

/// 一个后台快照任务的当前事实。
///
/// 为什么单独定义而不是复用进度：CLI/MCP 需要把“请求已受理”与“快照已完成”分开。
/// 复制一张几十 GiB 的系统盘远超一次控制请求的时限，因此受理后立刻返回这个值，
/// 由 `snapshot_list` 后续提供磁盘上的真实状态。这里只写**已发生的事实**：已开始的
/// 任务、当前阶段与已写入字节，不预测完成时间，也不把进度插值成百分比。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotTaskStatus {
    /// 本次运行的标识：`last_run.task_id` 与它相同才说明终态属于这次受理。
    pub task_id: SnapshotRunId,
    pub machine_id: MachineId,
    /// 这次运行是复制快照还是克隆新机器。
    #[serde(default)]
    pub task_kind: SnapshotTaskKind,
    /// 发起入口：工作台还是控制通道。
    pub origin: SnapshotOrigin,
    /// 任务开始时用的名称；`None` 表示由适配器按已有条目数生成默认名称。
    /// 这里不替适配器猜一个名字：猜错会让客户端把一条进度记到错误的名字上。
    pub label: Option<String>,
    pub phase: SnapshotPhase,
    pub bytes_done: u64,
    pub bytes_total: u64,
    pub written_bytes: u64,
    /// 本进程开始复制的时刻；重启后的“未完成”由进度记录回答，不在这里。
    pub started_at: Timestamp,
    /// 已请求取消：执行器会在下一个块边界停下并保留现场。
    pub cancel_requested: bool,
}

impl SnapshotTaskStatus {
    /// 受理第一帧：还没进入适配器，阶段为“核对来源”，字节数为零。
    pub fn accepted(
        task_id: SnapshotRunId,
        machine_id: MachineId,
        origin: SnapshotOrigin,
        label: Option<String>,
        started_at: Timestamp,
    ) -> Self {
        Self::accepted_with_kind(
            task_id,
            machine_id,
            SnapshotTaskKind::Create,
            origin,
            label,
            started_at,
        )
    }

    /// 受理第一帧（带任务类型）；克隆使用该入口。
    pub fn accepted_with_kind(
        task_id: SnapshotRunId,
        machine_id: MachineId,
        task_kind: SnapshotTaskKind,
        origin: SnapshotOrigin,
        label: Option<String>,
        started_at: Timestamp,
    ) -> Self {
        Self {
            task_id,
            machine_id,
            task_kind,
            origin,
            label,
            phase: SnapshotPhase::Preparing,
            bytes_done: 0,
            bytes_total: 0,
            written_bytes: 0,
            started_at,
            cancel_requested: false,
        }
    }

    /// 用新的一帧进度更新当前事实；`cancel_requested` 只由取消入口置位。
    pub fn with_progress(&self, progress: SnapshotProgress) -> Self {
        Self {
            phase: progress.phase,
            bytes_done: progress.bytes_done,
            bytes_total: progress.bytes_total,
            written_bytes: progress.written_bytes,
            ..self.clone()
        }
    }
}

/// 一次**原子读取**得到的后台快照事实：当前运行与最近一次终态。
///
/// 为什么必须成对返回：`running` 与 `last_run` 是同一张运行登记表上的两个字段。
/// 分两次读会在“上一条刚结束、下一条刚受理”的窗口里拼出“第 2 次在跑 +
/// 第 1 次失败”的假状态，而客户端正是靠 `task_id` 对齐受理与终态（见
/// [`SnapshotRunOutcome::task_id`]）。登记表在同一把锁内同时维护两者，因此
/// 适配器只能提供成对读取的入口，调用方不得分别查询再自行拼装。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotObservation {
    /// 这台机器上正在进行的运行；没有时为 `None`。
    pub running: Option<SnapshotTaskStatus>,
    /// 同一瞬间的最近一次终态；本次运行开始后、结束前为 `None`。
    pub last: Option<SnapshotRunOutcome>,
}

/// 一个从已核验快照克隆成新机器的请求。
///
/// 为什么必须带 `confirmed`：克隆会写入一张新的整盘副本并创建一台新虚拟机，
/// 属于有磁盘占用的显式动作。桌面在用户读完来源、目标名称与“不继承授权/凭据/
/// 端口”的说明后传 `true`；CLI/MCP 也必须由调用方显式给出 `confirm=true`。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotCloneRequest {
    /// 快照所属的原机器；适配器只读它的快照目录。
    pub source_machine_id: MachineId,
    pub snapshot_id: SnapshotId,
    /// 新机器名称；`None` 表示按“<原名称> 副本”自动生成并保证唯一。
    pub name: Option<String>,
    /// 用户已确认这次克隆的目标与影响。
    pub confirmed: bool,
}

impl SnapshotCloneRequest {
    /// 构造一个未确认的请求；调用方必须显式调用 [`Self::confirm`]。
    pub fn new(source_machine_id: MachineId, snapshot_id: SnapshotId) -> Self {
        Self {
            source_machine_id,
            snapshot_id,
            name: None,
            confirmed: false,
        }
    }

    /// 指定新机器名称并标记为已确认。名称仍会在适配器里做规范化与唯一性检查。
    pub fn confirmed_as(
        source_machine_id: MachineId,
        snapshot_id: SnapshotId,
        name: Option<String>,
    ) -> Self {
        Self {
            source_machine_id,
            snapshot_id,
            name,
            confirmed: true,
        }
    }
}

/// 克隆前的一次只读判定。字段与快照页的阻断展示共用同一组 [`SnapshotBlocker`]。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotCloneReadiness {
    pub ready: bool,
    pub source_name: String,
    pub snapshot_label: String,
    /// 预计新机器磁盘逻辑大小（含稀疏洞）。
    pub disk_bytes: u64,
    /// 快照内引导卷的实际字节数。
    pub boot_volume_bytes: u64,
    pub blockers: Vec<SnapshotBlocker>,
    /// 已核对通过的证据（运行时版本、校验摘要等），供确认对话框展示。
    pub evidence: Vec<String>,
}

impl SnapshotCloneReadiness {
    /// 第一条阻断；与快照页“只显示一条可执行说明”的规则一致。
    pub fn summary(&self) -> Option<&SnapshotBlocker> {
        self.blockers.first()
    }
}

/// 克隆过程的一次进度帧。
///
/// 复用 [`SnapshotPhase`] 而不是另造阶段：界面与控制通道只需要“正在核对/复制/
/// 校验/发布”，两套阶段会让同一条进度条出现不同的中文。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotCloneProgress {
    pub phase: SnapshotPhase,
    pub bytes_done: u64,
    pub bytes_total: u64,
    /// 已写入新副本的字节；用于说明稀疏洞没有实际占用。
    pub written_bytes: u64,
}

impl SnapshotCloneProgress {
    /// 只含阶段的初始帧。
    pub const fn starting(phase: SnapshotPhase) -> Self {
        Self {
            phase,
            bytes_done: 0,
            bytes_total: 0,
            written_bytes: 0,
        }
    }

    /// 比例；总量未知时为 0，绝不产生除零。
    pub fn fraction(self) -> f32 {
        if self.bytes_total == 0 {
            return 0.;
        }
        (self.bytes_done as f64 / self.bytes_total as f64).clamp(0., 1.) as f32
    }
}

/// 克隆进度观察者；实现必须快速返回，不能做 I/O。
pub trait SnapshotCloneObserver: Send + Sync {
    fn observe(&self, progress: SnapshotCloneProgress);
}

/// 不渲染进度的调用方（测试/控制）使用的空实现。
pub struct NoopSnapshotCloneObserver;

impl SnapshotCloneObserver for NoopSnapshotCloneObserver {
    /// 空实现：不保存状态，也不产生 I/O。
    fn observe(&self, _progress: SnapshotCloneProgress) {}
}

/// 克隆的持久状态。写在**目标机器目录**的 `clone/clone.json`，重启后可读。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SnapshotCloneState {
    /// 已创建目标记录，正在复制/校验。
    Running,
    /// 副本、引导卷、运行时绑定与安装记录都已发布。
    Complete,
    /// 失败；目标机器与已写出的内容保留，供诊断或人工处理。
    Failed,
    /// 用户取消；目标机器与已写出的内容保留。
    Cancelled,
}

impl SnapshotCloneState {
    /// 稳定持久化文本。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Complete => "complete",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
        }
    }

    /// 界面文案。
    pub const fn label(self) -> &'static str {
        match self {
            Self::Running => "克隆中",
            Self::Complete => "克隆完成",
            Self::Failed => "克隆未完成",
            Self::Cancelled => "克隆已取消",
        }
    }

    /// 是否已到终态。
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Complete | Self::Failed | Self::Cancelled)
    }
}

/// 目标机器上的克隆现场。只含身份、状态与摘要，不含宿主路径或凭据。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotCloneStatus {
    pub source_machine_id: MachineId,
    pub snapshot_id: SnapshotId,
    pub snapshot_label: String,
    pub target_machine_id: MachineId,
    pub target_name: String,
    pub state: SnapshotCloneState,
    pub phase: SnapshotPhase,
    pub disk_bytes: u64,
    pub copied_bytes: u64,
    pub disk_sha256: Option<String>,
    pub boot_volume_bytes: u64,
    pub started_at: Timestamp,
    pub updated_at: Timestamp,
    /// 失败/取消原因；成功时为空。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
    /// 发布成功后的提示（例如来宾账户/磁盘数据随磁盘复制，需要来宾内重设）。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// 一次成功克隆的结果。目标机器记录已经存在，调用方应重新读取机器列表。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotCloneReport {
    pub source_machine_id: MachineId,
    pub snapshot_id: SnapshotId,
    pub target_machine_id: MachineId,
    pub target_name: String,
    pub target_revision: u64,
    pub disk_bytes: u64,
    pub copied_bytes: u64,
    pub disk_sha256: String,
    pub boot_volume_bytes: u64,
    pub completed_at: Timestamp,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// 便携导出请求：从一台已核验的停机快照打包成单文件。
///
/// 目标路径与确认都是显式字段：没有后台自动导出，也不允许覆盖已有文件；
/// 原机、原快照与源盘只读，不会被修改。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotPortableExportRequest {
    pub source_machine_id: MachineId,
    pub snapshot_id: SnapshotId,
    /// 用户显式选择的绝对文件路径；目标必须尚不存在。
    pub destination_path: String,
    /// 用户已确认导出范围与不含凭据/宿主路径的边界。
    pub confirmed: bool,
}

impl SnapshotPortableExportRequest {
    /// 构造未确认请求；调用方必须显式确认后才允许写入便携包。
    pub fn new(
        source_machine_id: MachineId,
        snapshot_id: SnapshotId,
        destination_path: impl Into<String>,
    ) -> Self {
        Self {
            source_machine_id,
            snapshot_id,
            destination_path: destination_path.into(),
            confirmed: false,
        }
    }

    /// 构造已确认请求；名称与路径仍会由适配器重新校验。
    pub fn confirmed_as(
        source_machine_id: MachineId,
        snapshot_id: SnapshotId,
        destination_path: impl Into<String>,
    ) -> Self {
        Self {
            confirmed: true,
            ..Self::new(source_machine_id, snapshot_id, destination_path)
        }
    }
}

/// 便携导出的只读预检结果。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotPortableExportReadiness {
    pub ready: bool,
    pub source_name: String,
    pub snapshot_label: String,
    pub disk_bytes: u64,
    pub boot_volume_bytes: u64,
    pub blockers: Vec<SnapshotBlocker>,
    pub evidence: Vec<String>,
}

impl SnapshotPortableExportReadiness {
    /// 第一条阻断；与快照页单条可执行提示一致。
    pub fn summary(&self) -> Option<&SnapshotBlocker> {
        self.blockers.first()
    }
}

/// 一次成功便携导出的结果；不包含宿主绝对路径或来源标识。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotPortableExportReport {
    pub source_machine_id: MachineId,
    pub snapshot_id: SnapshotId,
    pub snapshot_label: String,
    /// 发布后的便携包文件总字节数（含头、清单与内容）。
    pub package_bytes: u64,
    pub disk_bytes: u64,
    pub copied_bytes: u64,
    pub disk_sha256: String,
    pub boot_volume_bytes: u64,
    pub completed_at: Timestamp,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// 便携导入请求：从单文件包创建一台全新 UUID 的机器。
///
/// 必须带显式确认；`name` 为 `None` 时由适配器生成唯一默认名称。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotPortableImportRequest {
    pub package_path: String,
    pub name: Option<String>,
    pub confirmed: bool,
}

impl SnapshotPortableImportRequest {
    /// 构造未确认请求；不会读取并创建目标机器。
    pub fn new(package_path: impl Into<String>) -> Self {
        Self {
            package_path: package_path.into(),
            name: None,
            confirmed: false,
        }
    }

    /// 构造已确认请求；路径、身份、运行时与空间仍会重新预检。
    pub fn confirmed_as(package_path: impl Into<String>, name: Option<String>) -> Self {
        Self {
            package_path: package_path.into(),
            name,
            confirmed: true,
        }
    }
}

/// 便携导入的只读预检结果。
///
/// 包内记录只是声明；运行时必须在当前数据根重新核对，镜像绑定不会从包继承，
/// 而是留给本机镜像库重新选择与校验。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotPortableImportReadiness {
    pub ready: bool,
    pub package_label: String,
    pub disk_bytes: u64,
    pub boot_volume_bytes: u64,
    pub firmware_bytes: u64,
    pub nvram_bytes: u64,
    /// 本机镜像库里没有同内容镜像可自动绑定时为 false，并写入 warning。
    #[serde(default)]
    pub image_reverified: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    pub blockers: Vec<SnapshotBlocker>,
    pub evidence: Vec<String>,
}

impl SnapshotPortableImportReadiness {
    /// 第一条阻断；调用方按码分支，不解析消息。
    pub fn summary(&self) -> Option<&SnapshotBlocker> {
        self.blockers.first()
    }
}

/// 目标机器上的便携导入持久状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SnapshotPortableState {
    Running,
    Complete,
    Failed,
    Cancelled,
}

impl SnapshotPortableState {
    /// 稳定持久化文本。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Complete => "complete",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
        }
    }

    /// 界面文案。
    pub const fn label(self) -> &'static str {
        match self {
            Self::Running => "正在导入",
            Self::Complete => "导入完成",
            Self::Failed => "导入未完成",
            Self::Cancelled => "导入已取消",
        }
    }

    /// 是否已到终态。
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Complete | Self::Failed | Self::Cancelled)
    }
}

/// 目标机器上的便携导入现场；不记录来源绝对路径或原机器标识。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotPortableImportStatus {
    pub package_label: String,
    pub target_machine_id: MachineId,
    pub target_name: String,
    pub state: SnapshotPortableState,
    pub phase: SnapshotPhase,
    pub disk_bytes: u64,
    pub copied_bytes: u64,
    pub disk_sha256: Option<String>,
    pub boot_volume_bytes: u64,
    pub started_at: Timestamp,
    pub updated_at: Timestamp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// 一次成功便携导入的结果。目标机器记录已经存在，调用方应刷新并选中它。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotPortableImportReport {
    pub package_label: String,
    pub target_machine_id: MachineId,
    pub target_name: String,
    pub target_revision: u64,
    pub disk_bytes: u64,
    pub copied_bytes: u64,
    pub disk_sha256: String,
    pub boot_volume_bytes: u64,
    /// 本机重新核对后的运行时显示身份；不会采用包内自报的“已验证”状态。
    pub runtime_identity: String,
    pub image_reverified: bool,
    pub completed_at: Timestamp,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// 一次就地恢复请求。
///
/// 为什么把机/盘/快照/修订全部写进请求而不是只传两个标识：恢复会在停机后覆盖
/// 当前系统盘与启动链。用户确认的是**看到的那一刻**那台机器、那块盘、那份快照；
/// 任何一项在确认后变化（改名/改配置推进修订、盘被替换、快照被重新校验或改写）
/// 都必须让请求失效，而不是把确认套到新的对象上。桌面入口要求 `confirmed=true`；
/// 控制通道不暴露这个动作。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotRestoreRequest {
    pub machine_id: MachineId,
    pub snapshot_id: SnapshotId,
    /// 用户确认时看到的机器修订号（P04 每次修改都会推进）。
    pub expected_machine_revision: u64,
    /// 目标系统盘在快照/当前机器里的文件名（单段安全名）。
    pub expected_disk_name: String,
    /// 目标系统盘承载的逻辑大小；与当前系统盘不一致时拒绝恢复。
    pub expected_disk_bytes: u64,
    /// 快照系统盘的 SHA-256；全量校验必须与它一致。
    pub expected_disk_sha256: String,
    pub expected_snapshot_state: SnapshotState,
    pub expected_snapshot_attempt: u32,
    pub confirmed: bool,
}

impl SnapshotRestoreRequest {
    /// 从界面列表里的快照条目构造“尚未确认”的请求；盘名/摘要缺失时返回
    /// `None`（未完成或损坏条目不能恢复）。调用方必须在用户读完确认对话框后
    /// 调用 [`Self::confirm`]。
    pub fn for_entry(
        machine_id: MachineId,
        expected_machine_revision: u64,
        entry: &SnapshotEntry,
    ) -> Option<Self> {
        Some(Self {
            machine_id,
            snapshot_id: entry.id,
            expected_machine_revision,
            expected_disk_name: entry.disk_name.clone()?,
            expected_disk_bytes: entry.disk_bytes,
            expected_disk_sha256: entry.checksum_sha256.clone()?,
            expected_snapshot_state: entry.state,
            expected_snapshot_attempt: entry.attempt,
            confirmed: false,
        })
    }

    /// 标记为本机用户已在确认对话框中明确确认。
    pub fn confirm(mut self) -> Self {
        self.confirmed = true;
        self
    }
}

/// 就地恢复成功后的报告。路径只给机器目录内的相对路径，不含宿主绝对路径。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotRestoreReport {
    pub machine_id: MachineId,
    pub snapshot_id: SnapshotId,
    pub snapshot_label: String,
    pub restored_bytes: u64,
    pub disk_sha256: String,
    pub boot_volume_bytes: u64,
    /// 旧系统盘/旧启动链的备份目录（相对机器目录）。保留供用户找回，不自动删除。
    pub backup_relative: String,
    pub completed_at: Timestamp,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// 持久恢复事务的阶段。
///
/// 写盘前的阶段（`Staging`/`Staged`）不修改现存盘；`Committing`/`RollingBack`
/// 表示已开始替换或回退，重开管理器时必须先结算才能启动机器。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SnapshotRestoreState {
    /// 正在向事务暂存目录复制并校验快照内容；现存系统盘未改动。
    Staging,
    /// 暂存内容已全部校验，尚未替换现存文件。
    Staged,
    /// 正在替换系统盘/启动卷/固件变量/NVRAM；中途失败或断电必须回退。
    Committing,
    /// 已提交并复核；旧盘备份保留可找回。
    Committed,
    /// 正在把备份移回原路径（失败/取消/重开收敛）。
    RollingBack,
    /// 已安全回退到原系统盘；终态。
    RolledBack,
    /// 写盘前失败/取消；现存系统盘未改动；终态。
    Failed,
}

impl SnapshotRestoreState {
    /// 稳定持久化文本。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Staging => "staging",
            Self::Staged => "staged",
            Self::Committing => "committing",
            Self::Committed => "committed",
            Self::RollingBack => "rolling_back",
            Self::RolledBack => "rolled_back",
            Self::Failed => "failed",
        }
    }

    /// 界面文案。
    pub const fn label(self) -> &'static str {
        match self {
            Self::Staging => "正在准备恢复",
            Self::Staged => "已校验，等待提交",
            Self::Committing => "正在替换系统盘",
            Self::Committed => "恢复完成",
            Self::RollingBack => "正在回退",
            Self::RolledBack => "已安全回退",
            Self::Failed => "恢复未开始",
        }
    }

    /// 终态不需要重开收敛，也不阻止启动。
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Committed | Self::RolledBack | Self::Failed)
    }
}

/// 最近一次快照恢复事务的只读状态；用于重开后展示“恢复完成/已回退”和旧盘位置。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotRestoreStatus {
    pub txid: String,
    pub machine_id: MachineId,
    pub snapshot_id: SnapshotId,
    pub snapshot_label: String,
    pub state: SnapshotRestoreState,
    /// 旧盘备份目录（机器内相对路径）；提交成功后保留。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup_relative: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
    pub updated_at: Timestamp,
}

/// 删除一份快照的请求；同样绑定机器修订与用户看到的那条条目事实。
///
/// 删除会不可逆地回收快照内容（含未完成目录与暂存文件），但它**不**删除恢复事务
/// 留下的旧盘备份，也不碰快照目录之外的任何文件。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotDeleteRequest {
    pub machine_id: MachineId,
    pub snapshot_id: SnapshotId,
    pub expected_machine_revision: u64,
    pub expected_state: SnapshotState,
    pub expected_attempt: u32,
    pub expected_disk_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_checksum_sha256: Option<String>,
    pub confirmed: bool,
}

impl SnapshotDeleteRequest {
    /// 从列表条目构造未确认请求；用户确认后调用 [`Self::confirm`]。
    pub fn for_entry(
        machine_id: MachineId,
        expected_machine_revision: u64,
        entry: &SnapshotEntry,
    ) -> Self {
        Self {
            machine_id,
            snapshot_id: entry.id,
            expected_machine_revision,
            expected_state: entry.state,
            expected_attempt: entry.attempt,
            expected_disk_bytes: entry.disk_bytes,
            expected_checksum_sha256: entry.checksum_sha256.clone(),
            confirmed: false,
        }
    }

    /// 标记为本机用户明确确认。
    pub fn confirm(mut self) -> Self {
        self.confirmed = true;
        self
    }
}

/// 删除成功报告。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotDeleteReport {
    pub machine_id: MachineId,
    pub snapshot_id: SnapshotId,
    pub label: String,
    pub freed_bytes: u64,
    pub deleted_at: Timestamp,
}

/// 生成默认的克隆目标名称；适配器在冲突时追加序号，本函数只给起点。
pub fn default_clone_name(source_name: &str) -> String {
    format!("{} 副本", source_name.trim())
}

/// 生成默认的便携导入目标名称；与克隆名称区分，便于在列表中辨认来源形态。
pub fn default_import_name(source_name: &str) -> String {
    let trimmed = source_name.trim();
    if trimmed.is_empty() {
        "导入的虚拟机".to_owned()
    } else {
        format!("{trimmed} 导入")
    }
}

/// 生成默认快照名称：按已有条目数递增，避免出现空名称或重复的空字符串。
pub fn default_snapshot_label(existing: usize) -> String {
    format!("快照 {}", existing.saturating_add(1))
}

/// 规范化用户输入的名称。
///
/// 约束：去首尾空白、折叠内部控制字符、长度按 Unicode 标量截断。名称只用于展示
/// 与清单，绝不进入路径，因此不禁止 `\ / :` 之类字符；空名称返回 `None`，交由
/// 调用方使用 [`default_snapshot_label`]，不会存成空串。
pub fn normalize_snapshot_label(label: &str) -> Option<String> {
    let cleaned: String = label
        .chars()
        .map(|ch| if ch.is_control() { ' ' } else { ch })
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        return None;
    }
    Some(trimmed.chars().take(SNAPSHOT_LABEL_MAX_CHARS).collect())
}

/// 快照适配器端口。
///
/// 实现必须：只读打开源盘、把内容复制成**与源独立**的新文件（不得使用硬链接或
/// 符号链接）、取得机器锁与 recovery 锁后才写内容、失败时保留现场而不是删除用户
/// 数据。所有方法都在后台线程调用，界面不做磁盘 I/O。
pub trait SnapshotWorkspace: Send + Sync {
    /// 只读一致性检查。实现必须真正尝试取得两把锁来证明空闲，随后立即释放。
    fn readiness(&self, machine_id: MachineId) -> Result<SnapshotReadiness, ServiceError>;
    /// 读取磁盘上的快照列表；损坏目录进入 `issues`，不遮蔽其余条目。
    fn library(&self, machine_id: MachineId) -> Result<SnapshotLibrary, ServiceError>;
    /// 创建快照。取消只在安全断点生效：已写入的未完成内容保留供重试。
    fn create(
        &self,
        request: &SnapshotCreateRequest,
        cancel: &CancelToken,
        observer: &dyn SnapshotObserver,
    ) -> Result<SnapshotEntry, ServiceError>;
    /// 重新读取副本并核对摘要；不修改源盘，也不删除快照。
    fn verify(
        &self,
        machine_id: MachineId,
        id: SnapshotId,
        cancel: &CancelToken,
        observer: &dyn SnapshotObserver,
    ) -> Result<SnapshotVerifyReport, ServiceError>;

    /// 克隆前的只读判定。默认实现明确拒绝：新增适配器不会被误认为已实现克隆。
    fn clone_readiness(
        &self,
        _machine_id: MachineId,
        _id: SnapshotId,
    ) -> Result<SnapshotCloneReadiness, ServiceError> {
        Err(ServiceError::new(
            ServiceErrorCode::SnapshotBlocked,
            "当前实现不支持从快照克隆",
        )
        .with_hint("升级到包含克隆适配器的版本；本操作没有写入任何内容"))
    }

    /// 从已核验快照克隆成一台**新 UUID** 的机器。只读快照，绝不写回源盘。
    ///
    /// 默认实现明确拒绝，避免只实现创建/校验的适配器在新增入口后静默变成
    /// “看起来支持克隆”。
    fn clone_from_snapshot(
        &self,
        _request: &SnapshotCloneRequest,
        _cancel: &CancelToken,
        _observer: &dyn SnapshotCloneObserver,
    ) -> Result<SnapshotCloneReport, ServiceError> {
        Err(ServiceError::new(
            ServiceErrorCode::SnapshotBlocked,
            "当前实现不支持从快照克隆",
        )
        .with_hint("升级到包含克隆适配器的版本；本操作没有创建新机器"))
    }

    /// 读取目标机器上的持久克隆现场；没有克隆记录时返回 `None`。
    fn clone_status(
        &self,
        _target_machine_id: MachineId,
    ) -> Result<Option<SnapshotCloneStatus>, ServiceError> {
        Ok(None)
    }

    /// 便携导出的只读预检；默认实现明确拒绝，避免未实现的适配器显示可用。
    fn portable_export_readiness(
        &self,
        _source_machine_id: MachineId,
        _snapshot_id: SnapshotId,
    ) -> Result<SnapshotPortableExportReadiness, ServiceError> {
        Err(
            ServiceError::new(ServiceErrorCode::SnapshotBlocked, "当前实现不支持便携导出")
                .with_hint("升级到包含便携导出适配器的版本；本操作没有写入任何内容"),
        )
    }

    /// 从已核验快照导出单文件便携包；目标已存在时拒绝覆盖。
    fn portable_export(
        &self,
        _request: &SnapshotPortableExportRequest,
        _cancel: &CancelToken,
        _observer: &dyn SnapshotObserver,
    ) -> Result<SnapshotPortableExportReport, ServiceError> {
        Err(
            ServiceError::new(ServiceErrorCode::SnapshotBlocked, "当前实现不支持便携导出")
                .with_hint("升级到包含便携导出适配器的版本；本操作没有写入任何内容"),
        )
    }

    /// 便携包的只读预检：检查格式、内部路径、运行时、空间与目标名称可行性。
    fn portable_import_readiness(
        &self,
        _package_path: &str,
    ) -> Result<SnapshotPortableImportReadiness, ServiceError> {
        Err(
            ServiceError::new(ServiceErrorCode::SnapshotBlocked, "当前实现不支持便携导入")
                .with_hint("升级到包含便携导入适配器的版本；本操作没有创建任何机器"),
        )
    }

    /// 可取消的便携包只读预检；长运行时全量摘要必须在文件/块边界响应取消。
    fn portable_import_readiness_cancellable(
        &self,
        package_path: &str,
        cancel: &CancelToken,
    ) -> Result<SnapshotPortableImportReadiness, ServiceError> {
        cancel.check()?;
        let readiness = self.portable_import_readiness(package_path)?;
        cancel.check()?;
        Ok(readiness)
    }

    /// 从便携包导入为新 UUID 的机器；保留原机与原包，拒绝覆盖任何目标。
    fn portable_import(
        &self,
        _request: &SnapshotPortableImportRequest,
        _cancel: &CancelToken,
        _observer: &dyn SnapshotObserver,
    ) -> Result<SnapshotPortableImportReport, ServiceError> {
        Err(
            ServiceError::new(ServiceErrorCode::SnapshotBlocked, "当前实现不支持便携导入")
                .with_hint("升级到包含便携导入适配器的版本；本操作没有创建任何机器"),
        )
    }

    /// 目标机器上的持久便携导入现场；没有导入记录时返回 `None`。
    fn portable_import_status(
        &self,
        _target_machine_id: MachineId,
    ) -> Result<Option<SnapshotPortableImportStatus>, ServiceError> {
        Ok(None)
    }

    /// 就地恢复一份已核验停机快照。
    ///
    /// 默认实现明确拒绝，避免未实现恢复的适配器被界面误认为可用。实现必须在
    /// 写任何现存盘之前完成：确认绑定核对、停机与锁门禁、空间预检、快照全量
    /// 校验，并把旧盘与旧启动链保留到可找回的备份位置。
    fn restore(
        &self,
        _request: &SnapshotRestoreRequest,
        _cancel: &CancelToken,
        _observer: &dyn SnapshotObserver,
    ) -> Result<SnapshotRestoreReport, ServiceError> {
        Err(ServiceError::new(
            ServiceErrorCode::SnapshotBlocked,
            "当前实现不支持就地恢复快照",
        )
        .with_hint("升级到包含恢复适配器的版本；本操作没有修改任何磁盘"))
    }

    /// 读取当前机器最近一次快照恢复事务的持久状态；没有时返回 `None`。
    fn restore_status(
        &self,
        _machine_id: MachineId,
    ) -> Result<Option<SnapshotRestoreStatus>, ServiceError> {
        Ok(None)
    }

    /// 删除一份本机快照目录。
    ///
    /// 默认实现明确拒绝；实现必须核对确认绑定、停机与任务排他、拒绝链接/重解析点
    /// 与硬链接，并通过可重开的删除事务回收，不能触碰快照目录之外的任何文件。
    fn delete(
        &self,
        _request: &SnapshotDeleteRequest,
        _cancel: &CancelToken,
        _observer: &dyn SnapshotObserver,
    ) -> Result<SnapshotDeleteReport, ServiceError> {
        Err(
            ServiceError::new(ServiceErrorCode::SnapshotBlocked, "当前实现不支持删除快照")
                .with_hint("升级到包含删除适配器的版本；本操作没有删除任何内容"),
        )
    }
}

/// 一台机器上的快照任务租约。
///
/// 为什么需要：同一台机器同时跑两个快照任务会互相争抢磁盘与空间，而“只做创建”
/// 阶段没有任何合并语义。跨进程互斥由机器锁与 recovery 锁保证，这里只收敛同一
/// 进程内的重复点击与并发窗口。
#[derive(Debug)]
struct SnapshotLease {
    active: Arc<Mutex<BTreeSet<MachineId>>>,
    machine_id: MachineId,
}

impl SnapshotLease {
    /// 尝试登记；已登记时返回 `OperationInProgress`，不排队也不等待。
    ///
    /// 先判同机单飞，再判全机并发上限：同机重复点击是“等一下”，超过并发上限是
    /// “别的机器也在拍快照”，两者应该给用户不同的下一步。
    fn acquire(
        active: &Arc<Mutex<BTreeSet<MachineId>>>,
        machine_id: MachineId,
    ) -> Result<Self, ServiceError> {
        let mut set = active
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if set.contains(&machine_id) {
            return Err(ServiceError::new(
                ServiceErrorCode::OperationInProgress,
                "这台机器已有一个快照任务在进行",
            )
            .retryable(true)
            .with_hint("等待当前快照结束，或先取消它；同一台机器不会并行复制系统盘"));
        }
        if set.len() >= MAX_CONCURRENT_SNAPSHOT_TASKS {
            return Err(ServiceError::new(
                ServiceErrorCode::OperationInProgress,
                format!("已有 {MAX_CONCURRENT_SNAPSHOT_TASKS} 个快照任务在同时复制磁盘"),
            )
            .retryable(true)
            .with_hint("等其中一台结束后再创建；同时复制多张系统盘会让所有任务都变慢"));
        }
        set.insert(machine_id);
        Ok(Self {
            active: active.clone(),
            machine_id,
        })
    }
}

impl Drop for SnapshotLease {
    /// 任何退出路径（成功、失败、取消、panic 展开）都必须释放租约，否则这台机器
    /// 之后的快照会被自己的旧登记挡住。
    fn drop(&mut self) {
        let mut set = self
            .active
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        set.remove(&self.machine_id);
    }
}

/// 快照用例服务。
///
/// 只做三件事：同进程单飞、把适配器失败原样带码返回、给列表/校验结果补上时间戳。
/// 一致性规则在 [`evaluate_quiescence`]，落盘与校验在适配器，因此 CLI/MCP 复用同一
/// 逻辑时不会各自实现一套门禁。
pub struct SnapshotService {
    workspace: Arc<dyn SnapshotWorkspace>,
    clock: Arc<dyn Clock>,
    active: Arc<Mutex<BTreeSet<MachineId>>>,
}

impl std::fmt::Debug for SnapshotService {
    /// 不打印适配器内部状态，只报告是否有任务在进行。
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let active = self.active.lock().map(|set| set.len()).unwrap_or_default();
        formatter
            .debug_struct("SnapshotService")
            .field("active_tasks", &active)
            .finish()
    }
}

impl SnapshotService {
    /// 绑定一个适配器与时钟。构造不做 I/O，也不会创建快照目录。
    pub fn new(workspace: Arc<dyn SnapshotWorkspace>, clock: Arc<dyn Clock>) -> Self {
        Self {
            workspace,
            clock,
            active: Arc::new(Mutex::new(BTreeSet::new())),
        }
    }

    /// 只读一致性检查；不登记任务租约，因此用户只是打开页面时不会挡住启动。
    pub fn readiness(&self, machine_id: MachineId) -> Result<SnapshotReadiness, ServiceError> {
        self.workspace.readiness(machine_id)
    }

    /// 列表；`clock` 不参与，快照时间来自磁盘清单。
    pub fn library(&self, machine_id: MachineId) -> Result<SnapshotLibrary, ServiceError> {
        self.workspace.library(machine_id)
    }

    /// 创建快照。返回的条目来自适配器写回的清单，不是本地拼出来的期望值。
    pub fn create(
        &self,
        request: &SnapshotCreateRequest,
        cancel: &CancelToken,
        observer: &dyn SnapshotObserver,
    ) -> Result<SnapshotEntry, ServiceError> {
        // 取消先于登记检查：用户已撤销的请求不应该占用租约。
        cancel.check()?;
        let _lease = SnapshotLease::acquire(&self.active, request.machine_id)?;
        let mut entry = self.workspace.create(request, cancel, observer)?;
        // 适配器返回的时间来自清单；这里只在缺失时用时钟兜底，绝不覆盖已写回的值。
        if entry.updated_at.millis() == 0 {
            entry.updated_at = self.clock.now();
        }
        Ok(entry)
    }

    /// 显式校验一个快照。
    pub fn verify(
        &self,
        machine_id: MachineId,
        id: SnapshotId,
        cancel: &CancelToken,
        observer: &dyn SnapshotObserver,
    ) -> Result<SnapshotVerifyReport, ServiceError> {
        cancel.check()?;
        let _lease = SnapshotLease::acquire(&self.active, machine_id)?;
        self.workspace.verify(machine_id, id, cancel, observer)
    }

    /// 克隆前的只读判定；不登记租约，因此只打开确认对话框不会挡住其它操作。
    pub fn clone_readiness(
        &self,
        machine_id: MachineId,
        id: SnapshotId,
    ) -> Result<SnapshotCloneReadiness, ServiceError> {
        self.workspace.clone_readiness(machine_id, id)
    }

    /// 从已核验快照克隆成新机器。
    ///
    /// 租约按**来源机器**登记：同一台机器同时只能有一个快照/克隆任务，避免两路
    /// 同时读同一份快照并争抢目标卷空间。真正的跨进程互斥仍由目标机器的 OS 锁
    /// 与快照只读打开保证。
    pub fn clone_from_snapshot(
        &self,
        request: &SnapshotCloneRequest,
        cancel: &CancelToken,
        observer: &dyn SnapshotCloneObserver,
    ) -> Result<SnapshotCloneReport, ServiceError> {
        cancel.check()?;
        if !request.confirmed {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                "克隆需要用户确认目标与磁盘影响",
            )
            .with_hint("在工作台确认对话框中确认，或在 CLI/MCP 显式传 confirm=true"));
        }
        let _lease = SnapshotLease::acquire(&self.active, request.source_machine_id)?;
        self.workspace
            .clone_from_snapshot(request, cancel, observer)
    }

    /// 目标机器上的持久克隆现场；没有时返回 `None`。
    pub fn clone_status(
        &self,
        target_machine_id: MachineId,
    ) -> Result<Option<SnapshotCloneStatus>, ServiceError> {
        self.workspace.clone_status(target_machine_id)
    }

    /// 便携导出的只读预检；不登记租约，不写任何文件。
    pub fn portable_export_readiness(
        &self,
        source_machine_id: MachineId,
        snapshot_id: SnapshotId,
    ) -> Result<SnapshotPortableExportReadiness, ServiceError> {
        self.workspace
            .portable_export_readiness(source_machine_id, snapshot_id)
    }

    /// 导出已核验快照为单文件便携包。租约按来源机器登记，避免与同机快照任务并行。
    pub fn portable_export(
        &self,
        request: &SnapshotPortableExportRequest,
        cancel: &CancelToken,
        observer: &dyn SnapshotObserver,
    ) -> Result<SnapshotPortableExportReport, ServiceError> {
        cancel.check()?;
        if !request.confirmed {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                "便携导出需要用户确认目标与包含范围",
            )
            .with_hint("在工作台确认对话框中确认；原机与原快照不会被修改"));
        }
        let _lease = SnapshotLease::acquire(&self.active, request.source_machine_id)?;
        self.workspace.portable_export(request, cancel, observer)
    }

    /// 便携包的只读预检；不创建目标机器、不写任何文件。
    pub fn portable_import_readiness(
        &self,
        package_path: &str,
    ) -> Result<SnapshotPortableImportReadiness, ServiceError> {
        self.workspace.portable_import_readiness(package_path)
    }

    /// 可取消的便携包只读预检；用于长时间运行时摘要核验。
    pub fn portable_import_readiness_cancellable(
        &self,
        package_path: &str,
        cancel: &CancelToken,
    ) -> Result<SnapshotPortableImportReadiness, ServiceError> {
        cancel.check()?;
        self.workspace
            .portable_import_readiness_cancellable(package_path, cancel)
    }

    /// 从便携包导入新机器；目标为新建 UUID，失败/取消保留现场且不覆盖旧机器。
    pub fn portable_import(
        &self,
        request: &SnapshotPortableImportRequest,
        cancel: &CancelToken,
        observer: &dyn SnapshotObserver,
    ) -> Result<SnapshotPortableImportReport, ServiceError> {
        cancel.check()?;
        if !request.confirmed {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                "便携导入需要用户确认目标与磁盘影响",
            )
            .with_hint("在工作台确认对话框中确认；不会覆盖任何已有机器或文件"));
        }
        self.workspace.portable_import(request, cancel, observer)
    }

    /// 目标机器上的便携导入现场；重开后据此显示失败/取消现场。
    pub fn portable_import_status(
        &self,
        target_machine_id: MachineId,
    ) -> Result<Option<SnapshotPortableImportStatus>, ServiceError> {
        self.workspace.portable_import_status(target_machine_id)
    }

    /// 就地恢复快照。与创建/校验共用同一台机器的单飞租约。
    pub fn restore(
        &self,
        request: &SnapshotRestoreRequest,
        cancel: &CancelToken,
        observer: &dyn SnapshotObserver,
    ) -> Result<SnapshotRestoreReport, ServiceError> {
        cancel.check()?;
        if !request.confirmed {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                "恢复快照需要本机用户明确确认目标机器、系统盘与快照",
            )
            .with_hint(
                "在快照页确认对话框中确认；确认只对当时看到的那台机器/那块盘/那份快照有效",
            ));
        }
        let _lease = SnapshotLease::acquire(&self.active, request.machine_id)?;
        self.workspace.restore(request, cancel, observer)
    }

    /// 最近一次恢复事务状态；没有时返回 `None`。
    pub fn restore_status(
        &self,
        machine_id: MachineId,
    ) -> Result<Option<SnapshotRestoreStatus>, ServiceError> {
        self.workspace.restore_status(machine_id)
    }

    /// 删除一份快照。与创建/恢复共用同一台机器的单飞租约。
    pub fn delete(
        &self,
        request: &SnapshotDeleteRequest,
        cancel: &CancelToken,
        observer: &dyn SnapshotObserver,
    ) -> Result<SnapshotDeleteReport, ServiceError> {
        cancel.check()?;
        if !request.confirmed {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                "删除快照需要本机用户明确确认机器、修订与要删除的快照",
            )
            .with_hint("在快照页确认对话框中确认；确认只对当时看到的那条快照有效"));
        }
        let _lease = SnapshotLease::acquire(&self.active, request.machine_id)?;
        self.workspace.delete(request, cancel, observer)
    }

    /// 是否已有任务在这台机器上运行；界面用它禁用重复入口。
    pub fn is_busy(&self, machine_id: MachineId) -> bool {
        self.active
            .lock()
            .map(|set| set.contains(&machine_id))
            .unwrap_or(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc::{Sender, channel};
    use std::thread;
    use std::time::Duration;

    /// 所有事实都干净时的基准，各测试只改一条。
    fn clean() -> QuiescenceFacts {
        QuiescenceFacts {
            machine_lock_held: true,
            recovery_lock: RecoveryLockFact::Held,
            machine_state: LifecycleState::Stopped,
            install: InstallStateFact::Ready,
            install_process: InstallProcessFact::Exited {
                detail: "安装进程已退出".to_owned(),
            },
            run_permit: RunPermitFact::Exited {
                detail: "运行许可已记录退出".to_owned(),
            },
        }
    }

    /// 干净事实必须放行，并且证据里写明实际核对过的锁与进程事实。
    #[test]
    fn clean_facts_are_ready_with_evidence() {
        let readiness = evaluate_quiescence(&clean());
        assert!(readiness.ready, "{:?}", readiness.blockers);
        assert!(readiness.blockers.is_empty());
        assert!(
            readiness
                .evidence
                .iter()
                .any(|line| line.contains("排它锁"))
        );
    }

    /// 每一种“不确定”都必须落成具名阻断码；这是本阶段最核心的门禁。
    #[test]
    fn every_unproven_fact_blocks_with_its_own_code() {
        let cases: Vec<(QuiescenceFacts, SnapshotBlockerCode)> = vec![
            (
                QuiescenceFacts {
                    machine_lock_held: false,
                    ..clean()
                },
                SnapshotBlockerCode::MachineBusy,
            ),
            (
                QuiescenceFacts {
                    recovery_lock: RecoveryLockFact::Busy,
                    ..clean()
                },
                SnapshotBlockerCode::RecoveryBusy,
            ),
            (
                QuiescenceFacts {
                    machine_state: LifecycleState::Running,
                    ..clean()
                },
                SnapshotBlockerCode::MachineActive,
            ),
            (
                QuiescenceFacts {
                    machine_state: LifecycleState::Paused,
                    ..clean()
                },
                SnapshotBlockerCode::MachineActive,
            ),
            (
                QuiescenceFacts {
                    machine_state: LifecycleState::Stopping,
                    ..clean()
                },
                SnapshotBlockerCode::MachineActive,
            ),
            (
                QuiescenceFacts {
                    machine_state: LifecycleState::Unknown,
                    ..clean()
                },
                SnapshotBlockerCode::MachineUnconfirmed,
            ),
            (
                QuiescenceFacts {
                    install: InstallStateFact::Incomplete,
                    ..clean()
                },
                SnapshotBlockerCode::NotInstalled,
            ),
            (
                QuiescenceFacts {
                    install: InstallStateFact::NotStarted,
                    ..clean()
                },
                SnapshotBlockerCode::NotInstalled,
            ),
            (
                QuiescenceFacts {
                    install: InstallStateFact::InstalledDiskMissing,
                    ..clean()
                },
                SnapshotBlockerCode::InstallDiskMissing,
            ),
            (
                QuiescenceFacts {
                    install: InstallStateFact::Unreadable {
                        reason: InstallUnreadableReason::Corrupt,
                    },
                    ..clean()
                },
                SnapshotBlockerCode::InstallUnreadable,
            ),
            (
                QuiescenceFacts {
                    install: InstallStateFact::Unreadable {
                        reason: InstallUnreadableReason::PermissionDenied,
                    },
                    ..clean()
                },
                SnapshotBlockerCode::InstallUnreadable,
            ),
            (
                QuiescenceFacts {
                    recovery_lock: RecoveryLockFact::PermissionDenied,
                    ..clean()
                },
                SnapshotBlockerCode::RecoveryUnreadable,
            ),
            (
                QuiescenceFacts {
                    recovery_lock: RecoveryLockFact::Absent,
                    ..clean()
                },
                SnapshotBlockerCode::RecoveryUnreadable,
            ),
            (
                QuiescenceFacts {
                    recovery_lock: RecoveryLockFact::Unreadable,
                    ..clean()
                },
                SnapshotBlockerCode::RecoveryUnreadable,
            ),
            (
                QuiescenceFacts {
                    install_process: InstallProcessFact::Active {
                        detail: "pid 42 仍在运行".to_owned(),
                    },
                    ..clean()
                },
                SnapshotBlockerCode::InstallProcessActive,
            ),
            (
                QuiescenceFacts {
                    install_process: InstallProcessFact::Unknown {
                        detail: "进程表不可读".to_owned(),
                    },
                    ..clean()
                },
                SnapshotBlockerCode::InstallProcessActive,
            ),
            (
                QuiescenceFacts {
                    run_permit: RunPermitFact::Live {
                        detail: "pid 7 仍存活".to_owned(),
                    },
                    ..clean()
                },
                SnapshotBlockerCode::RunSessionUnconfirmed,
            ),
            (
                QuiescenceFacts {
                    run_permit: RunPermitFact::Launching {
                        detail: "许可已写但没有 ACK".to_owned(),
                    },
                    ..clean()
                },
                SnapshotBlockerCode::RunSessionUnconfirmed,
            ),
            (
                QuiescenceFacts {
                    run_permit: RunPermitFact::Unreadable {
                        detail: "运行许可损坏".to_owned(),
                    },
                    ..clean()
                },
                SnapshotBlockerCode::RunSessionUnconfirmed,
            ),
        ];
        for (facts, expected) in cases {
            let readiness = evaluate_quiescence(&facts);
            assert!(!readiness.ready, "{expected:?} 意外放行");
            assert!(
                readiness.blockers.iter().any(|item| item.code == expected),
                "{expected:?} 未出现在 {:?}",
                readiness.blockers
            );
        }
    }

    /// 从未安装的机器只得到一个简洁、可执行的阻断，不叠加锁结论、不泄露底层错误。
    ///
    /// 这是私测截图复现的根因：旧实现把“recovery 目录不存在”当成“锁被占用”，
    /// 又把 P09 的 `stat <绝对路径> ... os error 2` 原样拼进阻断项，页面同时
    /// 出现两个创建按钮。
    #[test]
    fn uninstalled_machine_has_one_actionable_blocker_without_raw_errors() {
        let readiness = evaluate_quiescence(&QuiescenceFacts {
            install: InstallStateFact::NotStarted,
            recovery_lock: RecoveryLockFact::Absent,
            // 即使机器在运行，也不应叠加“正在运行”与锁结论：先安装是唯一可做的事。
            machine_state: LifecycleState::Running,
            ..clean()
        });
        assert!(!readiness.ready, "缺少证据绝不能放行");
        assert_eq!(readiness.blockers.len(), 1, "{:?}", readiness.blockers);
        let blocker = &readiness.blockers[0];
        assert_eq!(blocker.code, SnapshotBlockerCode::NotInstalled);
        assert!(blocker.hint.contains("安装"), "{}", blocker.hint);
        assert!(blocker.hint.contains("关机"), "{}", blocker.hint);
        let text = format!("{} {}", blocker.message, blocker.hint);
        assert!(!text.contains("recovery"), "{text}");
        assert!(!text.contains("os error"), "{text}");
        assert!(!text.contains("stat"), "{text}");
        assert!(!text.contains("C:\\"), "{text}");
        assert!(
            !readiness.evidence.iter().any(|line| line.contains("锁")),
            "未安装时不应报告锁证据"
        );
    }

    /// 已安装但系统盘缺失是独立可分支的事实，不混同于“未安装”或“记录损坏”。
    #[test]
    fn installed_machine_without_disk_has_its_own_blocker() {
        let readiness = evaluate_quiescence(&QuiescenceFacts {
            install: InstallStateFact::InstalledDiskMissing,
            ..clean()
        });
        assert!(!readiness.ready);
        assert_eq!(readiness.blockers.len(), 1);
        let blocker = &readiness.blockers[0];
        assert_eq!(blocker.code, SnapshotBlockerCode::InstallDiskMissing);
        assert!(blocker.message.contains("系统盘"), "{}", blocker.message);
        assert!(
            blocker.hint.contains("准备") || blocker.hint.contains("恢复"),
            "{}",
            blocker.hint
        );
    }

    /// 异常退出也算“已停机”：来宾崩溃后系统盘同样静止。
    #[test]
    fn crashed_machine_is_still_quiesced() {
        let readiness = evaluate_quiescence(&QuiescenceFacts {
            machine_state: LifecycleState::Crashed,
            ..clean()
        });
        assert!(readiness.ready, "{:?}", readiness.blockers);
    }

    /// 没有运行许可文件是最常见的正常情况，不能当成未知。
    #[test]
    fn absent_run_permit_is_quiesced() {
        let readiness = evaluate_quiescence(&QuiescenceFacts {
            run_permit: RunPermitFact::Absent,
            ..clean()
        });
        assert!(readiness.ready, "{:?}", readiness.blockers);
        assert!(
            readiness
                .evidence
                .iter()
                .any(|line| line.contains("没有未结束的运行许可"))
        );
    }

    /// 名称规范化：去空白、去控制字符、截断长度、空名称交给默认值。
    #[test]
    fn labels_are_normalized_without_becoming_paths() {
        assert_eq!(
            normalize_snapshot_label("  备份 A  ").as_deref(),
            Some("备份 A")
        );
        assert_eq!(normalize_snapshot_label("\t\n "), None);
        assert_eq!(normalize_snapshot_label("a\u{7}b").as_deref(), Some("a b"));
        let long = "长".repeat(SNAPSHOT_LABEL_MAX_CHARS + 10);
        assert_eq!(
            normalize_snapshot_label(&long).unwrap().chars().count(),
            SNAPSHOT_LABEL_MAX_CHARS
        );
        assert_eq!(default_snapshot_label(0), "快照 1");
        assert_eq!(default_snapshot_label(4), "快照 5");
    }

    /// 克隆入口只对“显式校验通过 + 具备完整证据”的条目开放。
    #[test]
    fn clone_entry_requires_explicit_verification_and_full_evidence() {
        let mut entry = SnapshotEntry {
            id: SnapshotId::new_v4(),
            machine_id: MachineId::new_v4(),
            label: "基线".to_owned(),
            state: SnapshotState::Complete,
            attempt: 1,
            schema_version: SNAPSHOT_SCHEMA_VERSION,
            created_at: Timestamp::from_millis(1),
            updated_at: Timestamp::from_millis(2),
            disk_bytes: 1,
            stored_bytes: 1,
            checksum_sha256: Some("a".repeat(64)),
            disk_name: Some("system.raw".to_owned()),
            verified_at: Some(Timestamp::from_millis(3)),
            verify_ok: Some(true),
            boot_volume_bytes: 1024,
            clone_ready: true,
            clone_blocker: None,
            issue_kind: None,
            issue: None,
            warnings: Vec::new(),
        };
        assert!(entry.can_clone());
        entry.verify_ok = None;
        assert!(!entry.can_clone(), "没有显式校验记录不能克隆");
        entry.verify_ok = Some(false);
        assert!(!entry.can_clone(), "校验失败不能克隆");
        entry.verify_ok = Some(true);
        entry.clone_ready = false;
        assert!(!entry.can_clone(), "缺少引导卷/运行时证据不能克隆");
        assert_eq!(default_clone_name("macOS 开发"), "macOS 开发 副本");
    }

    /// 旧版本条目仍可列举/校验，但不会提供克隆入口。
    #[test]
    fn old_schema_entry_is_not_cloneable() {
        let entry = SnapshotEntry {
            id: SnapshotId::new_v4(),
            machine_id: MachineId::new_v4(),
            label: "旧".to_owned(),
            state: SnapshotState::Complete,
            attempt: 1,
            schema_version: 1,
            created_at: Timestamp::from_millis(1),
            updated_at: Timestamp::from_millis(2),
            disk_bytes: 1,
            stored_bytes: 1,
            checksum_sha256: Some("a".repeat(64)),
            disk_name: Some("system.raw".to_owned()),
            verified_at: Some(Timestamp::from_millis(3)),
            verify_ok: Some(true),
            boot_volume_bytes: 0,
            clone_ready: false,
            clone_blocker: Some("旧版本".to_owned()),
            issue_kind: None,
            issue: None,
            warnings: Vec::new(),
        };
        assert!(entry.is_usable());
        assert!(!entry.can_clone());
    }

    /// 状态与进度的稳定文本必须与持久化字符串一致，避免重启后误读。
    #[test]
    fn states_round_trip_through_serde() {
        for state in [
            SnapshotState::Creating,
            SnapshotState::Complete,
            SnapshotState::Failed,
            SnapshotState::Cancelled,
        ] {
            let json = serde_json::to_string(&state).unwrap();
            assert_eq!(json, format!("\"{}\"", state.as_str()));
            let back: SnapshotState = serde_json::from_str(&json).unwrap();
            assert_eq!(back, state);
        }
        let progress = SnapshotProgress::starting(SnapshotPhase::Copying);
        assert_eq!(progress.fraction(), 0.);
    }

    /// 终态只把真实结果写成结果：成功带清单标识，失败带稳定码，取消不写成成功。
    #[test]
    fn run_outcome_distinguishes_success_failure_and_cancel() {
        let machine = MachineId::new_v4();
        let entry = SnapshotEntry {
            id: SnapshotId::new_v4(),
            machine_id: machine,
            label: "基线".to_owned(),
            state: SnapshotState::Complete,
            attempt: 1,
            schema_version: SNAPSHOT_SCHEMA_VERSION,
            created_at: Timestamp::from_millis(1),
            updated_at: Timestamp::from_millis(2),
            disk_bytes: 1,
            stored_bytes: 1,
            checksum_sha256: None,
            disk_name: None,
            verified_at: None,
            verify_ok: None,
            boot_volume_bytes: 0,
            clone_ready: false,
            clone_blocker: Some("未完成".to_owned()),
            issue_kind: None,
            issue: None,
            warnings: Vec::new(),
        };
        let success = SnapshotRunOutcome::succeeded(
            SnapshotRunId::from_counter(7),
            &entry,
            SnapshotOrigin::Control,
            Timestamp::from_millis(1),
            Timestamp::from_millis(3),
        );
        assert!(success.is_success());
        assert_eq!(success.state, SnapshotRunState::Succeeded);
        assert_eq!(success.snapshot_id, Some(entry.id));
        assert_eq!(success.task_id, SnapshotRunId::from_counter(7));
        assert!(!success.cancel_requested);

        let blocked = ServiceError::new(ServiceErrorCode::SnapshotBlocked, "这台机器正在运行");
        let failed = SnapshotRunOutcome::failed(
            SnapshotRunId::from_counter(8),
            machine,
            SnapshotOrigin::Control,
            SnapshotTaskKind::Create,
            None,
            SnapshotPhase::Preparing,
            &blocked,
            Timestamp::from_millis(4),
            Timestamp::from_millis(5),
        );
        assert!(!failed.is_success());
        assert_eq!(failed.code.as_deref(), Some("TAOVM_APP_SNAPSHOT_BLOCKED"));
        assert!(!failed.cancel_requested, "门禁拒绝不是取消");

        let cancelled = SnapshotRunOutcome::failed(
            SnapshotRunId::from_counter(9),
            machine,
            SnapshotOrigin::Control,
            SnapshotTaskKind::Create,
            None,
            SnapshotPhase::Copying,
            &ServiceError::cancelled(),
            Timestamp::from_millis(6),
            Timestamp::from_millis(7),
        );
        assert!(cancelled.cancel_requested);
        assert_eq!(cancelled.phase, SnapshotPhase::Copying);
        assert_ne!(
            cancelled.task_id, failed.task_id,
            "每次运行的标识必须不同，客户端靠它对齐终态"
        );
    }

    /// 假适配器：只在测试里控制创建何时开始/结束，用来证明单飞。
    struct BlockingWorkspace {
        entered: Mutex<Option<Sender<()>>>,
        release: Mutex<Option<std::sync::mpsc::Receiver<()>>>,
    }

    impl SnapshotWorkspace for BlockingWorkspace {
        fn readiness(&self, _machine_id: MachineId) -> Result<SnapshotReadiness, ServiceError> {
            Ok(SnapshotReadiness::default())
        }

        fn library(&self, _machine_id: MachineId) -> Result<SnapshotLibrary, ServiceError> {
            Ok(SnapshotLibrary::default())
        }

        fn create(
            &self,
            request: &SnapshotCreateRequest,
            _cancel: &CancelToken,
            _observer: &dyn SnapshotObserver,
        ) -> Result<SnapshotEntry, ServiceError> {
            if let Some(sender) = self
                .entered
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .take()
            {
                let _ = sender.send(());
            }
            if let Some(receiver) = self
                .release
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .take()
            {
                let _ = receiver.recv_timeout(Duration::from_secs(5));
            }
            Ok(SnapshotEntry {
                id: SnapshotId::new_v4(),
                machine_id: request.machine_id,
                label: "假快照".to_owned(),
                state: SnapshotState::Complete,
                attempt: 1,
                schema_version: SNAPSHOT_SCHEMA_VERSION,
                created_at: Timestamp::from_millis(1),
                updated_at: Timestamp::from_millis(2),
                disk_bytes: 1,
                stored_bytes: 1,
                checksum_sha256: None,
                disk_name: None,
                verified_at: None,
                verify_ok: None,
                boot_volume_bytes: 0,
                clone_ready: false,
                clone_blocker: Some("未完成".to_owned()),
                issue_kind: None,
                issue: None,
                warnings: Vec::new(),
            })
        }

        fn verify(
            &self,
            machine_id: MachineId,
            id: SnapshotId,
            _cancel: &CancelToken,
            _observer: &dyn SnapshotObserver,
        ) -> Result<SnapshotVerifyReport, ServiceError> {
            Ok(SnapshotVerifyReport {
                machine_id,
                id,
                ok: true,
                checked_bytes: 1,
                checksum_sha256: None,
                manifest_sha256: None,
                verified_at: Timestamp::from_millis(3),
                issues: Vec::new(),
            })
        }
    }

    /// 固定时钟，避免测试依赖真实时间。
    struct FixedClock;

    impl Clock for FixedClock {
        fn now(&self) -> Timestamp {
            Timestamp::from_millis(10)
        }
    }

    /// 同一台机器的第二次创建必须立刻被拒绝，而不是排队等待第一个完成。
    #[test]
    fn concurrent_create_on_one_machine_is_rejected() {
        let (entered_tx, entered_rx) = channel();
        let (release_tx, release_rx) = channel();
        let workspace = Arc::new(BlockingWorkspace {
            entered: Mutex::new(Some(entered_tx)),
            release: Mutex::new(Some(release_rx)),
        });
        let service = Arc::new(SnapshotService::new(
            workspace,
            Arc::new(FixedClock) as Arc<dyn Clock>,
        ));
        let machine = MachineId::new_v4();
        let first = {
            let service = service.clone();
            thread::spawn(move || {
                service.create(
                    &SnapshotCreateRequest::new(machine),
                    &CancelToken::new(),
                    &NoopSnapshotObserver,
                )
            })
        };
        entered_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("第一次创建没有进入适配器");
        let second = service.create(
            &SnapshotCreateRequest::new(machine),
            &CancelToken::new(),
            &NoopSnapshotObserver,
        );
        let error = second.expect_err("第二次创建必须被拒绝");
        assert_eq!(error.code(), ServiceErrorCode::OperationInProgress);
        assert!(service.is_busy(machine));
        release_tx.send(()).unwrap();
        assert!(first.join().unwrap().is_ok());
        assert!(!service.is_busy(machine), "租约没有释放");
    }

    /// 不同机器互不阻塞：单飞是每机粒度，不是全局串行。
    #[test]
    fn leases_are_per_machine() {
        let active = Arc::new(Mutex::new(BTreeSet::new()));
        let first = SnapshotLease::acquire(&active, MachineId::new_v4()).unwrap();
        let second = SnapshotLease::acquire(&active, MachineId::new_v4());
        assert!(second.is_ok());
        drop(first);
    }

    /// 全机并发上限：超过 `MAX_CONCURRENT_SNAPSHOT_TASKS` 的新任务必须被拒，并且
    /// 只拒绝新任务——已登记的两个不受影响，释放一个后可以再进。
    #[test]
    fn concurrent_tasks_are_capped_across_machines() {
        let active = Arc::new(Mutex::new(BTreeSet::new()));
        let mut held = Vec::new();
        for _ in 0..MAX_CONCURRENT_SNAPSHOT_TASKS {
            held.push(SnapshotLease::acquire(&active, MachineId::new_v4()).unwrap());
        }
        let rejected = SnapshotLease::acquire(&active, MachineId::new_v4())
            .expect_err("超过并发上限时必须拒绝");
        assert_eq!(rejected.code(), ServiceErrorCode::OperationInProgress);
        assert!(rejected.is_retryable());
        held.pop();
        assert!(SnapshotLease::acquire(&active, MachineId::new_v4()).is_ok());
    }

    /// 任务状态的第一帧只声明“已受理”：阶段是核对来源、字节数为零，不伪造进度。
    #[test]
    fn accepted_task_status_starts_at_zero() {
        let machine = MachineId::new_v4();
        let status = SnapshotTaskStatus::accepted(
            SnapshotRunId::from_counter(3),
            machine,
            SnapshotOrigin::Desktop,
            Some("基线".to_owned()),
            Timestamp::from_millis(7),
        );
        assert_eq!(status.task_id, SnapshotRunId::from_counter(3));
        assert_eq!(status.label.as_deref(), Some("基线"));
        assert_eq!(status.origin, SnapshotOrigin::Desktop);
        assert_eq!(status.phase, SnapshotPhase::Preparing);
        assert_eq!(status.bytes_done, 0);
        assert_eq!(status.bytes_total, 0);
        assert!(!status.cancel_requested);
        let next = status.with_progress(SnapshotProgress {
            phase: SnapshotPhase::Copying,
            bytes_done: 4,
            bytes_total: 8,
            written_bytes: 4,
        });
        assert_eq!(next.phase, SnapshotPhase::Copying);
        assert_eq!(next.bytes_total, 8);
        assert_eq!(next.started_at, status.started_at, "进度不得改写开始时刻");
    }

    /// 已取消的请求不应占用租约。
    #[test]
    fn cancelled_request_does_not_take_a_lease() {
        let service = SnapshotService::new(
            Arc::new(BlockingWorkspace {
                entered: Mutex::new(None),
                release: Mutex::new(None),
            }),
            Arc::new(FixedClock) as Arc<dyn Clock>,
        );
        let machine = MachineId::new_v4();
        let cancel = CancelToken::new();
        cancel.cancel();
        let error = service
            .create(
                &SnapshotCreateRequest::new(machine),
                &cancel,
                &NoopSnapshotObserver,
            )
            .expect_err("已取消的请求必须失败");
        assert_eq!(error.code(), ServiceErrorCode::Cancelled);
        assert!(!service.is_busy(machine));
    }

    /// 恢复/删除请求必须显式确认，且从条目构造时绑定机器/盘/快照/修订等字段。
    ///
    /// 未确认请求在服务层就被拒绝，不占用单飞租约、也不调用适配器；确认后的请求
    /// 保留调用方看到的那组值，后续任何变化由管理器重新核对。
    #[test]
    fn restore_and_delete_require_confirmation_and_bind_entry_fields() {
        let machine = MachineId::new_v4();
        let entry = SnapshotEntry {
            id: SnapshotId::new_v4(),
            machine_id: machine,
            label: "基线".to_owned(),
            state: SnapshotState::Complete,
            attempt: 2,
            schema_version: SNAPSHOT_SCHEMA_VERSION,
            created_at: Timestamp::from_millis(1),
            updated_at: Timestamp::from_millis(2),
            disk_bytes: 4096,
            stored_bytes: 2048,
            checksum_sha256: Some("a".repeat(64)),
            disk_name: Some("system.raw".to_owned()),
            verified_at: Some(Timestamp::from_millis(3)),
            verify_ok: Some(true),
            boot_volume_bytes: 512,
            clone_ready: true,
            clone_blocker: None,
            issue_kind: None,
            issue: None,
            warnings: Vec::new(),
        };
        assert!(entry.can_restore());
        let restore =
            SnapshotRestoreRequest::for_entry(machine, 7, &entry).expect("restore request");
        assert!(!restore.confirmed);
        assert_eq!(restore.expected_machine_revision, 7);
        assert_eq!(restore.expected_disk_name, "system.raw");
        assert_eq!(restore.expected_disk_bytes, 4096);
        assert_eq!(restore.expected_snapshot_attempt, 2);
        let confirmed = restore.clone().confirm();
        assert!(confirmed.confirmed);

        let delete = SnapshotDeleteRequest::for_entry(machine, 7, &entry);
        assert!(!delete.confirmed);
        assert_eq!(delete.expected_checksum_sha256, entry.checksum_sha256);
        assert_eq!(delete.expected_state, SnapshotState::Complete);
        let confirmed_delete = delete.clone().confirm();
        assert!(confirmed_delete.confirmed);

        struct RejectWorkspace;
        impl SnapshotWorkspace for RejectWorkspace {
            fn readiness(&self, _: MachineId) -> Result<SnapshotReadiness, ServiceError> {
                Ok(SnapshotReadiness::default())
            }
            fn library(&self, _: MachineId) -> Result<SnapshotLibrary, ServiceError> {
                Ok(SnapshotLibrary::default())
            }
            fn create(
                &self,
                _: &SnapshotCreateRequest,
                _: &CancelToken,
                _: &dyn SnapshotObserver,
            ) -> Result<SnapshotEntry, ServiceError> {
                Err(ServiceError::new(
                    ServiceErrorCode::SnapshotFailed,
                    "不应调用",
                ))
            }
            fn verify(
                &self,
                _: MachineId,
                _: SnapshotId,
                _: &CancelToken,
                _: &dyn SnapshotObserver,
            ) -> Result<SnapshotVerifyReport, ServiceError> {
                Err(ServiceError::new(
                    ServiceErrorCode::SnapshotFailed,
                    "不应调用",
                ))
            }
        }
        let service = SnapshotService::new(
            Arc::new(RejectWorkspace),
            Arc::new(FixedClock) as Arc<dyn Clock>,
        );
        let cancel = CancelToken::new();
        let error = service
            .restore(&restore, &cancel, &NoopSnapshotObserver)
            .expect_err("未确认恢复必须被拒绝");
        let error_confirmed_default = service
            .restore(&confirmed, &cancel, &NoopSnapshotObserver)
            .expect_err("默认拒绝的适配器也不能把未实现的恢复包装成成功");
        assert_eq!(
            error_confirmed_default.code(),
            ServiceErrorCode::SnapshotBlocked
        );
        assert_eq!(error.code(), ServiceErrorCode::SnapshotBlocked);
        assert!(!service.is_busy(machine));
        let delete_unconfirmed = SnapshotDeleteRequest::for_entry(machine, 7, &entry);
        let error = service
            .delete(&delete_unconfirmed, &cancel, &NoopSnapshotObserver)
            .expect_err("未确认删除必须被拒绝");
        assert_eq!(error.code(), ServiceErrorCode::SnapshotBlocked);
        assert!(!service.is_busy(machine));
    }
}
