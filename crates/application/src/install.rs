// @author kongweiguang

//! 全新安装执行契约：显式单次授权、后台介质制作/分阶段恢复、重开对账与停止。
//!
//! 这些类型只描述“调用方需要提供什么事实、能观察到什么”。真实的 IPSW 哈希、
//! 受信运行时副本、介质回执、QEMU 句柄与 P09 写入都由 `taovm-manager` 在后台
//! 执行器完成；UI 不接触文件、进程或状态机。
//!
//! 约束：
//! - 授权没有默认值，也不能从旧状态继承；每次开始/重试都必须由用户在当前
//!   界面重新确认三项介质条款与同一恢复模式。
//! - `installed` 不在这份契约里：只有 P09 状态机收到真实桌面/登录证据后才会
//!   到达 Ready，应用层不能自行推断“安装成功”。

use crate::restore::{RestoreAcceleratorPolicy, RestoreMode, RestorePreparationState};
use serde::{Deserialize, Serialize};
use taovm_domain::MachineId;

/// 用户对媒体制作/联网签名/来源可信的三项明确确认。
///
/// 字段刻意保持私有并且没有 `Default`：不能在界面之外构造一份“全 false 的
/// 半授权”，也不能用 `..Default::default()` 绕过确认。只有 UI 把三个开关的真实
/// 状态传入 [`Self::new`] 后，调用层才可能继续。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstallConsent {
    apple_terms_confirmed: bool,
    network_signing_confirmed: bool,
    trusted_source_confirmed: bool,
}

impl InstallConsent {
    /// 记录三项用户确认；构造本身不判断对错，后续 `all_confirmed` 决定能否执行。
    pub const fn new(
        apple_terms_confirmed: bool,
        network_signing_confirmed: bool,
        trusted_source_confirmed: bool,
    ) -> Self {
        Self {
            apple_terms_confirmed,
            network_signing_confirmed,
            trusted_source_confirmed,
        }
    }

    /// 三项必须同时成立；任一项未确认就不能进入介质制作或联网签名。
    pub const fn all_confirmed(self) -> bool {
        self.apple_terms_confirmed
            && self.network_signing_confirmed
            && self.trusted_source_confirmed
    }

    /// 供界面逐项显示；顺序固定，避免不同页面出现不同措辞顺序。
    pub const fn items(self) -> [(bool, &'static str); 3] {
        [
            (self.apple_terms_confirmed, "我已自行确认 Apple 授权与条款"),
            (
                self.network_signing_confirmed,
                "允许本次联网使用 Apple 签名服务",
            ),
            (
                self.trusted_source_confirmed,
                "我确认所选 IPSW 与运行环境来源可信",
            ),
        ]
    }
}

/// 一次安装启动请求。
///
/// `retry` 不是布尔值：它必须带上界面展示过的机器、模式、准备修订、阶段和具体
/// 尝试号。旧页面或另一个实例推进状态后，管理器会因字段不匹配拒绝，不能把过期
/// 确认重放成新的破坏性写入。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreInstallRequest {
    pub machine_id: MachineId,
    pub mode: RestoreMode,
    pub consent: InstallConsent,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry: Option<RestoreRetryConfirmation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub post_install: Option<RestorePostInstallTarget>,
}

impl RestoreInstallRequest {
    /// 构造请求；授权与重试确认是否仍有效由后端再次校验，UI 不能只靠禁用按钮。
    pub fn new(
        machine_id: MachineId,
        mode: RestoreMode,
        consent: InstallConsent,
        retry: Option<RestoreRetryConfirmation>,
    ) -> Self {
        Self {
            machine_id,
            mode,
            consent,
            retry,
            post_install: None,
        }
    }

    /// 显式启动已恢复系统，绑定看到的阶段和修订。此请求没有制作介质或恢复授权。
    pub fn continue_post_install(
        machine_id: MachineId,
        mode: RestoreMode,
        target: RestorePostInstallTarget,
        retry: Option<RestoreRetryConfirmation>,
    ) -> Self {
        Self {
            machine_id,
            mode,
            consent: InstallConsent::new(false, false, false),
            retry,
            post_install: Some(target),
        }
    }
}

/// 已恢复系统的显式启动目标。后端在同一锁内重新核对阶段和记录修订。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestorePostInstallTarget {
    pub phase: RestoreInstallPhase,
    pub preparation_revision: u64,
}

/// 用户对一次同阶段重试的确认。所有字段都必须与界面当时展示的值一致。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreRetryConfirmation {
    pub machine_id: MachineId,
    pub mode: RestoreMode,
    pub preparation_revision: u64,
    pub phase: RestoreInstallPhase,
    pub next_attempt: u32,
}

/// 安装执行阶段。界面只根据这些阶段显示进度，不解析底层日志。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RestoreInstallPhase {
    VerifyingIpsw,
    CheckingRuntime,
    BuildingMedia,
    Restore,
    FirstBoot,
    SetupAssistant,
}

impl RestoreInstallPhase {
    /// 稳定的中文阶段文案；与 P09 阶段名区分，避免把“介质已制作”写成“已安装”。
    pub const fn label(self) -> &'static str {
        match self {
            Self::VerifyingIpsw => "正在重新核对 IPSW",
            Self::CheckingRuntime => "正在复核受信运行环境",
            Self::BuildingMedia => "正在后台制作安装介质",
            Self::Restore => "正在恢复系统",
            Self::FirstBoot => "正在首次启动",
            Self::SetupAssistant => "设置助理运行中",
        }
    }

    /// 该阶段是否已经启动真实 QEMU。介质制作阶段不启动虚拟机。
    pub const fn runs_vm(self) -> bool {
        matches!(self, Self::Restore | Self::FirstBoot | Self::SetupAssistant)
    }

    /// 只有恢复/首次启动/设置助理可能涉及系统盘写入，取消必须等待按句柄停止。
    pub const fn writes_system_disk(self) -> bool {
        self.runs_vm()
    }

    /// 已安装系统的启动阶段，启动计划不得挂载安装盘。
    pub const fn is_post_install(self) -> bool {
        matches!(self, Self::FirstBoot | Self::SetupAssistant)
    }
}

/// 一次进度观察。`processed/total` 只在真实读取字节时使用；串口进度用
/// `percent`/`step`，二者不混用。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreInstallProgress {
    pub phase: RestoreInstallPhase,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub percent: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub processed_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step: Option<String>,
    pub detail: String,
}

impl RestoreInstallProgress {
    /// 构造阶段进度；detail 只放短句，不写绝对路径或串口全文。
    pub fn new(phase: RestoreInstallPhase, detail: impl Into<String>) -> Self {
        Self {
            phase,
            percent: None,
            processed_bytes: None,
            total_bytes: None,
            step: None,
            detail: detail.into(),
        }
    }

    /// 字节进度；`total == 0` 视为未知，避免界面显示 0%。
    pub fn with_bytes(mut self, processed: u64, total: Option<u64>) -> Self {
        self.processed_bytes = Some(processed);
        self.total_bytes = total.filter(|value| *value > 0);
        self
    }

    /// 串口百分比与步骤；percent 由 P09 串口解析给出，不自行估算。负值表示
    /// 尚无可靠百分比，必须保留为 None，不能 clamp 成假 0%；只有真实 0..=100
    /// 数值才显示，超过 100 才截到 100。空步骤不保留。
    pub fn with_serial(mut self, percent: i32, step: Option<String>) -> Self {
        self.percent = (percent >= 0).then(|| percent.min(100) as u8);
        self.step = step.filter(|step| !step.trim().is_empty());
        self
    }

    /// 把上游串口步骤标识映射为简短中文；遇到尚未收录的新步骤返回 None，
    /// 调用方必须回退到阶段文字/通用说明，而不是崩溃、猜进度或显示原始日志。
    pub fn serial_step_label(step: &str) -> Option<&'static str> {
        let normalized = step
            .trim()
            .to_ascii_lowercase()
            .split_whitespace()
            .collect::<Vec<_>>()
            .join("_");
        if normalized.is_empty() {
            return None;
        }
        if normalized.starts_with("prepare_for_system_image") {
            Some("正在准备系统镜像写入")
        } else if normalized.starts_with("init_gigalocker") {
            Some("正在初始化系统盘加密卷")
        } else if normalized.starts_with("init_permanent_update_volume") {
            Some("正在初始化永久更新卷")
        } else if normalized.starts_with("format_")
            || normalized.starts_with("clean_")
            || normalized.starts_with("clear_")
            || normalized.starts_with("create_filesystem_partitions")
            || normalized.starts_with("mount_system_partition")
            || normalized.starts_with("unmount_unconditionally")
            || normalized.starts_with("fsck_filesystems")
            || normalized.starts_with("preload_keys_for_fsck")
            || normalized.starts_with("reload_filesystem_partitions")
            || normalized.starts_with("find_volumes_after_format")
            || normalized.starts_with("mount_filesystem")
        {
            Some("正在分区并格式化虚拟系统盘")
        } else if normalized.starts_with("fdr_recover") {
            Some("正在通过 FDR 恢复设备固件")
        } else if normalized.starts_with("restore_system_image") {
            Some("正在写入 macOS 系统镜像")
        } else if normalized.starts_with("load_sep_os") {
            Some("正在加载 SEP 安全系统")
        } else if normalized.starts_with("read_persistent_files")
            || normalized.starts_with("write_persistent_files")
        {
            Some("正在处理系统持久文件")
        } else if normalized.starts_with("create_protected_filesystems")
            || normalized.starts_with("create_production_")
            || normalized.starts_with("create_volume_group")
            || normalized.starts_with("reserve_overprov_space")
            || normalized.starts_with("install_regulatory_images")
            || normalized.starts_with("read_new_os_build_version")
            || normalized.starts_with("install_splat")
            || normalized.starts_with("generate_boot_policies")
            || normalized.starts_with("preserve_source_boot_objects")
            || normalized.starts_with("generate_default_local_policy")
            || normalized.starts_with("populate_")
            || normalized.starts_with("bless_")
            || normalized.starts_with("install_kernel_cache")
            || normalized.starts_with("write_ticket")
            || normalized.starts_with("attest_restore")
            || normalized.starts_with("set_nvram_variables")
            || normalized.starts_with("persistent_boot_args")
            || normalized.starts_with("set_boot_command")
            || normalized.starts_with("recovery_os_")
            || normalized.starts_with("mount_recovery_")
        {
            Some("正在生成启动策略与恢复分区")
        } else if normalized.starts_with("seal_")
            || normalized.starts_with("create_system_snapshot")
            || normalized.starts_with("set_bootable")
            || normalized.starts_with("set_autoboot_delay")
            || normalized.starts_with("unmount_filesystems")
            || normalized.starts_with("cleanup_")
        {
            Some("正在密封系统卷并创建系统快照")
        } else if normalized.starts_with("bundle_repair_restarting") {
            Some("图形组件已就绪，正在重启进入设置助理")
        } else if normalized.starts_with("bundle_repair") {
            Some("正在准备图形驱动目录")
        } else {
            None
        }
    }

    /// 当前步骤对应的中文活动说明；未知步骤安全回退到现有 detail 或阶段文案。
    pub fn activity_label(&self) -> String {
        if let Some(label) = self.step_label() {
            return label.to_owned();
        }
        let detail = self.detail.trim();
        if detail.is_empty() {
            self.phase.label().to_owned()
        } else {
            detail.to_owned()
        }
    }

    /// 当前原始步骤的已知中文标签；未知步骤返回 None，供界面安全回退。
    pub fn step_label(&self) -> Option<&'static str> {
        self.step.as_deref().and_then(Self::serial_step_label)
    }
}

/// 后台执行时向界面推送轻量进度；实现必须快速返回，不能做磁盘/哈希/等待。
pub trait RestoreInstallObserver: Send + Sync {
    fn observe(&self, progress: RestoreInstallProgress);
}

/// 不渲染进度的调用方（CLI/测试）使用的空实现。
pub struct NoopRestoreInstallObserver;

impl RestoreInstallObserver for NoopRestoreInstallObserver {
    fn observe(&self, _progress: RestoreInstallProgress) {}
}

/// 重试提议。`next_attempt` 来自持久化状态而不是界面计数器；`preparation_revision`
/// 绑定准备身份。用户确认后后端仍会逐项核对，旧页面不能重复擦写。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreRetryOffer {
    pub phase: RestoreInstallPhase,
    pub next_attempt: u32,
    pub preparation_revision: u64,
}

impl RestoreRetryOffer {
    /// 根据执行阶段描述后果。安装后启动会正常写系统盘，但不会重新恢复系统。
    pub fn confirm_label(self) -> String {
        let action = match self.phase {
            RestoreInstallPhase::Restore => "重试恢复（可能再次擦写系统盘）",
            RestoreInstallPhase::FirstBoot => "重试首次启动",
            RestoreInstallPhase::SetupAssistant => "重试设置助理",
            _ => "重试当前阶段",
        };
        format!("{action} · 第 {} 次", self.next_attempt)
    }

    /// 把界面展示的提议转成一次性确认；管理器会与最新状态逐项比较。
    pub fn confirmation(
        self,
        machine_id: MachineId,
        mode: RestoreMode,
    ) -> RestoreRetryConfirmation {
        RestoreRetryConfirmation {
            machine_id,
            mode,
            preparation_revision: self.preparation_revision,
            phase: self.phase,
            next_attempt: self.next_attempt,
        }
    }
}

/// 无法证明的启动许可。只有 `can_abandon` 为真且用户确认系统中没有该运行时的
/// QEMU 后，管理器才会写回退出；它不会生成新的启动许可，也不会删除介质。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestorePendingLaunch {
    pub permit_id: String,
    pub phase: RestoreInstallPhase,
    pub reason: String,
    pub can_abandon: bool,
}

/// 放弃未确认启动的请求。绑定机器、模式、准备修订与具体 permit，旧页面不能
/// 用来放弃后来的一次启动。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreLaunchAbandonRequest {
    pub machine_id: MachineId,
    pub mode: RestoreMode,
    pub preparation_revision: u64,
    pub permit_id: String,
    pub confirmed: bool,
}

/// 重开时对持久化进程状态的只读分类。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RestoreReconciliationKind {
    Idle,
    Launching,
    OrphanRunning,
    ProcessGone,
    Unknown,
}

impl RestoreReconciliationKind {
    /// 只有已结算的状态才允许新启动；孤立进程必须由用户/系统处理。
    pub const fn may_launch(self) -> bool {
        matches!(self, Self::Idle | Self::ProcessGone)
    }

    /// 稳定中文标签；不使用“成功/已安装”描述进程事实。
    pub const fn label(self) -> &'static str {
        match self {
            Self::Idle => "无待对账进程",
            Self::Launching => "启动许可未确认",
            Self::OrphanRunning => "检测到仍在运行的进程",
            Self::ProcessGone => "原进程已退出",
            Self::Unknown => "进程身份无法确认",
        }
    }

    /// 是否需要用户先处理，界面据此禁用启动按钮并显示原因。
    pub const fn blocks_launch(self) -> bool {
        !self.may_launch()
    }
}

/// 恢复目录/进程/媒体的单一状态。界面只显示这一份恢复状态，不再另建摘要卡。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreInstallStatus {
    pub machine_id: MachineId,
    pub recovery_exists: bool,
    pub mode: Option<RestoreMode>,
    /// 持久化的加速器兼容策略；重开回读和服务/验收门禁直接核对此字段，
    /// 不再只依赖可被截断/省略的自由文本 notes。
    #[serde(default)]
    pub accelerator_policy: RestoreAcceleratorPolicy,
    pub stage: Option<String>,
    pub stage_label: String,
    /// 从状态机下一步投影出的可启动阶段。进程空闲不能单独提供启动动作。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_phase: Option<RestoreInstallPhase>,
    /// 已确认恢复完成后的阶段，终态失败也保留该证据供导航及显示。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub post_install_phase: Option<RestoreInstallPhase>,
    /// 已退出且无启动故障的安装后会话可使用原系统盘继续。
    #[serde(default)]
    pub post_install_interrupted: bool,
    pub next_action: String,
    pub installation_label: String,
    pub media_ready: bool,
    pub media_label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media_receipt_sha256: Option<String>,
    pub digest_verified: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_sha256: Option<String>,
    pub preparation_state: RestorePreparationState,
    #[serde(default)]
    pub changes: Vec<String>,
    /// 当前持久化安装记录修订号；重试/放弃启动确认必须与它一致。
    #[serde(default)]
    pub preparation_revision: Option<u64>,
    pub reconciliation: RestoreReconciliationKind,
    pub reconciliation_detail: String,
    pub may_launch: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry: Option<RestoreRetryOffer>,
    /// 启动许可未确认或旧状态无法证明 PID 归属时的安全处理入口。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_launch: Option<RestorePendingLaunch>,
    /// 本进程内是否有后台安装任务持有恢复锁。
    pub active: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub progress: Option<RestoreInstallProgress>,
    pub notes: Vec<String>,
}

impl RestoreInstallStatus {
    /// 没有恢复目录时的稳定状态；恢复动作仍可执行预检与准备。
    pub fn absent(machine_id: MachineId) -> Self {
        Self {
            machine_id,
            recovery_exists: false,
            mode: None,
            accelerator_policy: RestoreAcceleratorPolicy::Whpx,
            stage: None,
            stage_label: "尚未准备".to_owned(),
            start_phase: None,
            post_install_phase: None,
            post_install_interrupted: false,
            next_action: "选择恢复模式并完成预检与准备".to_owned(),
            installation_label: "未安装".to_owned(),
            media_ready: false,
            media_label: "未制作".to_owned(),
            media_receipt_sha256: None,
            digest_verified: false,
            image_sha256: None,
            preparation_state: RestorePreparationState::Current,
            changes: Vec::new(),
            preparation_revision: None,
            reconciliation: RestoreReconciliationKind::Idle,
            reconciliation_detail: "尚无恢复目录".to_owned(),
            may_launch: false,
            retry: None,
            pending_launch: None,
            active: false,
            progress: None,
            notes: Vec::new(),
        }
    }

    /// 当前系统家族尚未接入安装执行时的稳定状态。
    ///
    /// 它既不是“未安装”（会误导为可以安装），也不是错误。UI 应据此显示
    /// “尚未接入”并保留镜像编辑入口，不能调用 macOS 恢复或 Apple 授权流程。
    ///
    /// P20c 起 Linux x86_64 有独立的安装链（Ubuntu），因此这个值只用于完全没有
    /// 安装执行入口的系统家族；管理器不会把“已接入但入口不同”描述成它。
    #[allow(dead_code)]
    pub fn not_connected(machine_id: MachineId, family_label: &str) -> Self {
        let mut status = Self::absent(machine_id);
        status.stage_label = "尚未接入".to_owned();
        status.next_action =
            format!("当前版本只支持识别、校验与绑定 {family_label} 安装镜像；安装执行尚未接入");
        status.installation_label = "未接入".to_owned();
        status.media_label = "不适用".to_owned();
        status.reconciliation_detail = "不适用（安装尚未接入）".to_owned();
        status.notes = vec!["不会调用 macOS 恢复、EFI 或 Apple 授权流程".to_owned()];
        status
    }

    /// 只在状态机提供普通启动动作且当前准备、进程门禁均满足时展示提交入口。
    pub fn start_allowed(&self) -> bool {
        self.launch_gate_open() && self.start_phase.is_some() && self.retry.is_none()
    }

    /// 提议和进程门禁都有效时才可点击重试，后端会再次核对当前事实。
    pub fn retry_allowed(&self) -> bool {
        self.launch_gate_open() && self.retry.is_some()
    }

    /// 普通启动与重试共用准备和独占进程门禁。
    fn launch_gate_open(&self) -> bool {
        self.recovery_exists
            && !self.active
            && self.mode.is_some()
            && self.preparation_state == RestorePreparationState::Current
            && self.may_launch
            && self.reconciliation.may_launch()
            && self.pending_launch.is_none()
    }

    /// 恢复模式文案；没有记录时不猜测。
    pub fn mode_label(&self) -> &'static str {
        match self.mode {
            Some(mode) => mode.label(),
            None => "未记录",
        }
    }
}

/// 单阶段执行摘要；不含串口全文、凭据或完整 argv。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestorePhaseSummary {
    pub phase: RestoreInstallPhase,
    pub attempt: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    pub serial_bytes: u64,
    pub cleaned_up: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop_reason: Option<String>,
}

/// 一次后台安装调用的结果。`stage=ready` 仍要由用户实际验收桌面；此处只
/// 转述状态机结论。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreInstallResult {
    pub machine_id: MachineId,
    pub stage: String,
    pub stage_label: String,
    pub next_action: String,
    pub installation_label: String,
    pub media_built: bool,
    pub retry_required: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry: Option<RestoreRetryOffer>,
    pub cancelled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fault: Option<String>,
    #[serde(default)]
    pub phases: Vec<RestorePhaseSummary>,
    pub notes: Vec<String>,
}

impl RestoreInstallResult {
    /// 本次调用是否到达状态机的 Ready；不代表第二轮真实验收。
    pub fn reached_ready(&self) -> bool {
        self.stage == "ready"
    }
}

/// 把预检状态转换成安装状态卡片的严重程度；界面用文字 + 颜色双重表达。
#[cfg(test)]
mod tests {
    use super::*;

    /// 三项确认缺一不可；半授权不能进入执行。
    #[test]
    fn consent_requires_all_three_items() {
        let none = InstallConsent::new(false, false, false);
        assert!(!none.all_confirmed());
        assert_eq!(none.items().len(), 3);
        let partial = InstallConsent::new(true, true, false);
        assert!(!partial.all_confirmed());
        let full = InstallConsent::new(true, true, true);
        assert!(full.all_confirmed());
    }

    /// 没有恢复目录、未对账或存在重试提议时都不能开始。
    #[test]
    fn start_requires_recovery_reconciliation_and_no_retry() {
        let id = MachineId::new_v4();
        let mut status = RestoreInstallStatus::absent(id);
        assert!(!status.start_allowed());
        status.recovery_exists = true;
        status.may_launch = true;
        status.mode = Some(RestoreMode::Development);
        status.start_phase = Some(RestoreInstallPhase::Restore);
        assert!(status.start_allowed());
        status.active = true;
        assert!(!status.start_allowed());
        status.active = false;
        status.preparation_state = RestorePreparationState::Changed;
        assert!(!status.start_allowed());
        status.preparation_state = RestorePreparationState::Current;
        status.retry = Some(RestoreRetryOffer {
            phase: RestoreInstallPhase::Restore,
            next_attempt: 2,
            preparation_revision: 7,
        });
        assert!(!status.start_allowed());
    }

    /// 重试文案必须包含尝试号与风险，不能用模糊的“重试”。
    #[test]
    fn retry_offer_names_attempt_and_risk() {
        let offer = RestoreRetryOffer {
            phase: RestoreInstallPhase::Restore,
            next_attempt: 3,
            preparation_revision: 9,
        };
        let label = offer.confirm_label();
        assert!(label.contains('3'));
        assert!(label.contains("擦写系统盘"));
        let confirmation = offer.confirmation(MachineId::new_v4(), RestoreMode::Standard);
        assert_eq!(confirmation.preparation_revision, 9);
        assert_eq!(confirmation.next_attempt, 3);
        assert_eq!(confirmation.phase, RestoreInstallPhase::Restore);
    }

    /// 安装后使用现有盘，首次启动和设置助理的重试都不应显示恢复擦写警告。
    #[test]
    fn post_install_retry_does_not_claim_restore_overwrite() {
        for phase in [
            RestoreInstallPhase::FirstBoot,
            RestoreInstallPhase::SetupAssistant,
        ] {
            let offer = RestoreRetryOffer {
                phase,
                next_attempt: 3,
                preparation_revision: 11,
            };
            let label = offer.confirm_label();
            assert!(label.contains('3'));
            assert!(!label.contains("擦写系统盘"), "{label}");
        }
    }

    /// 进程已结算不等于有安装动作，终态不得显示一个可提交的首装入口。
    #[test]
    fn settled_terminal_state_is_not_startable() {
        for stage in ["failed", "blocked", "ready"] {
            let mut status = RestoreInstallStatus::absent(MachineId::new_v4());
            status.recovery_exists = true;
            status.stage = Some(stage.to_owned());
            status.mode = Some(RestoreMode::Development);
            status.may_launch = true;
            assert!(!status.start_allowed(), "{stage}");
        }
    }

    /// 进程事实标签不能被误读成安装成功。
    #[test]
    fn reconciliation_labels_do_not_claim_success() {
        for kind in [
            RestoreReconciliationKind::Idle,
            RestoreReconciliationKind::Launching,
            RestoreReconciliationKind::OrphanRunning,
            RestoreReconciliationKind::ProcessGone,
            RestoreReconciliationKind::Unknown,
        ] {
            assert!(!kind.label().contains("已安装"));
            assert!(!kind.label().contains("成功"));
        }
        assert!(RestoreReconciliationKind::Idle.may_launch());
        assert!(!RestoreReconciliationKind::OrphanRunning.may_launch());
        assert!(RestoreReconciliationKind::Launching.blocks_launch());
    }

    /// 介质阶段不启动虚拟机；只有恢复/首次启动/设置助理涉及系统盘。
    #[test]
    fn phases_distinguish_media_from_vm() {
        assert!(!RestoreInstallPhase::BuildingMedia.runs_vm());
        assert!(!RestoreInstallPhase::BuildingMedia.writes_system_disk());
        assert!(RestoreInstallPhase::Restore.runs_vm());
        assert!(RestoreInstallPhase::SetupAssistant.writes_system_disk());
    }

    /// 负百分比必须保持未知而不是 clamp 成 0%；真实 0% 仍保留。
    #[test]
    fn serial_progress_negative_percent_is_unknown_not_zero() {
        let unknown = RestoreInstallProgress::new(RestoreInstallPhase::Restore, "正在恢复系统")
            .with_serial(-1, Some("format_media".to_owned()));
        assert_eq!(unknown.percent, None);
        assert_eq!(unknown.step.as_deref(), Some("format_media"));
        let zero = RestoreInstallProgress::new(RestoreInstallPhase::Restore, "正在恢复系统")
            .with_serial(0, Some("format_media".to_owned()));
        assert_eq!(zero.percent, Some(0));
        let capped = RestoreInstallProgress::new(RestoreInstallPhase::Restore, "正在恢复系统")
            .with_serial(150, None);
        assert_eq!(capped.percent, Some(100));
        assert_eq!(capped.step, None);
    }

    /// 实际 TCG 步骤必须映射为中文活动，未知步骤安全回退到阶段文案。
    #[test]
    fn tcg_steps_map_to_chinese_and_unknown_falls_back() {
        for (step, expected) in [
            ("prepare_for_system_image", "系统镜像"),
            ("init_gigalocker", "加密卷"),
            ("init_permanent_update_volume", "更新卷"),
            ("format_media", "格式化"),
            ("fdr_recover", "FDR"),
        ] {
            let label = RestoreInstallProgress::serial_step_label(step).expect(step);
            assert!(label.contains(expected), "{step} => {label}");
        }
        assert_eq!(
            RestoreInstallProgress::serial_step_label("format media"),
            Some("正在分区并格式化虚拟系统盘")
        );
        assert_eq!(
            RestoreInstallProgress::serial_step_label("future_unknown_step"),
            None
        );
        let known = RestoreInstallProgress::new(RestoreInstallPhase::Restore, "正在恢复系统")
            .with_serial(-1, Some("prepare_for_system_image".to_owned()));
        assert_eq!(known.activity_label(), "正在准备系统镜像写入");
        let unknown = RestoreInstallProgress::new(RestoreInstallPhase::Restore, "正在恢复系统")
            .with_serial(-1, Some("future_unknown_step".to_owned()));
        assert_eq!(unknown.activity_label(), "正在恢复系统");
    }
}
