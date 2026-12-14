// @author kongweiguang
//!
//! Ubuntu x64 安装/试用的应用层契约。
//!
//! 为什么需要一层专门的视图：P09 的 `RestoreInstallStatus` 描述的是 macOS 恢复
//! 状态机（prepared/media_ready/restoring/first_boot/ready），把它复用到 Ubuntu
//! 会强迫界面显示根本不存在的阶段。这里只暴露三件用户能感知的事实：
//!
//! 1. 现在能做什么（只读试用 / 安装到新系统盘 / 从系统盘启动）；
//! 2. 正在发生什么（会话编号、运行/暂停、控制台是否可用）；
//! 3. 上一次发生了什么（上次是哪种启动、退出原因）。
//!
//! 安装是否完成**不在**这里：产品无法从镜像、串口或退出码证明 Ubuntu 装好了，
//! 只能由用户在安装器中确认，然后手动选择“从系统盘启动”。因此本模块没有任何
//! `installed` 字段，避免界面把“运行过安装器”渲染成“已安装”。

use crate::CancelToken;
use serde::{Deserialize, Serialize};
use taovm_domain::MachineId;

/// 系统盘容量的应用层上下界。与执行适配器的常量必须一致；管理器有回归测试
/// 断言两者相等，避免一边改了范围而界面仍接受旧值。
pub const MIN_UBUNTU_DISK_GIB: u32 = 8;
pub const MAX_UBUNTU_DISK_GIB: u32 = 4096;

/// 启动方式。三个值对应三个不同的用户动作，不互相替代。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UbuntuMode {
    /// 只读试用：不挂任何磁盘、无网络，只用来看安装器界面。
    Trial,
    /// 安装：只读介质 + 这台机器新建的独立系统盘。
    Install,
    /// 从系统盘启动：由用户手动选择，产品不会自动切换。
    Continue,
}

impl UbuntuMode {
    /// 界面按钮与状态文本使用的动作名称。
    pub const fn action_label(self) -> &'static str {
        match self {
            Self::Trial => "只读试用",
            Self::Install => "安装到新系统盘",
            Self::Continue => "从系统盘启动",
        }
    }

    /// 稳定的持久化与日志文本；未知值不会被接受。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Trial => "trial",
            Self::Install => "install",
            Self::Continue => "continue",
        }
    }
}

/// 本机 Ubuntu 显式选择并通过完整校验的 Tools 只读 ISO 视图。
///
/// 这些字段只来自真实读取/计算的校验结果，界面据此让用户核对 ISO 摘要、清单摘要、
/// 版本与未签名状态；它不是发布者签名证明，也不表示已挂载/已执行/已授权。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UbuntuToolsMediaView {
    pub file_name: String,
    pub size_bytes: u64,
    pub iso_sha256: String,
    pub manifest_schema: u32,
    pub manifest_sha256: String,
    pub version: String,
    pub signature_status: String,
    pub signature_reason: String,
    /// 固定为 true（只有 unsigned/no-signing-certificate 才允许保存）；单独给出
    /// 让界面无须猜测签名状态字符串的语义。
    pub unsigned: bool,
    /// 固定未签名/完整性说明；由后端从共享校验库常量填充。
    pub note: String,
}

/// 一次会话的只读观测。`session` 是引擎分配的编号，所有控制命令必须带它。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UbuntuSessionView {
    pub session: u64,
    pub mode: UbuntuMode,
    pub running: bool,
    pub paused: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    /// 控制台会话编号；0 表示尚未绑定（界面显示原因，不给假画面）。
    pub console_session: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// 用户当前可以做什么，以及为什么不能做。
///
/// 字段是“事实 + 派生布尔”，不是把判断交给界面：能力必须由后端在复核完镜像、
/// 运行时与磁盘后给出，否则界面会在证据不足时放行一个注定失败的启动。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UbuntuInstallStatus {
    pub machine_id: MachineId,
    /// 当前宿主/系统家族是否支持这条执行路径。
    pub supported: bool,
    /// 不支持或暂不可执行时的原因；支持且无阻断时为 None。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocker: Option<String>,
    /// 运行环境（受信 QEMU + EDK2）是否已绑定并复核通过。
    pub runtime_ready: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime_evidence: Option<String>,
    /// 已绑定镜像的展示信息。`image_verified` 只表示“内容与绑定一致”，
    /// 不表示官方来源。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_version: Option<String>,
    pub image_verified: bool,
    /// 已创建的系统盘容量文本；None 表示这台机器还没有系统盘。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub system_disk: Option<String>,
    /// 已创建的系统盘容量（GiB），用于重试时沿用原容量。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub system_disk_gib: Option<u32>,
    /// 这块盘被证明从未交付给安装器（上次在 spawn 意图写入前失败）。
    /// 为真时安装入口是无损重试；为假且有盘时安装必须拒绝，不覆盖。
    #[serde(default)]
    pub system_disk_unused: bool,
    /// 系统盘存在，但内容无法证明（已写 spawn 意图但未记录 PID，或盘来历不明）。
    /// 此时不提供安装重试，也不会把它当作空白盘。
    #[serde(default)]
    pub system_disk_content_unknown: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<UbuntuSessionView>,
    /// 这台机器显式选择的 Tools 只读 ISO（如有）。只在 Continue 且有效配置同时
    /// 启用 Tools 与受限通道时才会挂载；状态页展示它不代表自动执行或授权。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tools_media: Option<UbuntuToolsMediaView>,
    /// 选择记录损坏或文件明显缺失/变化时的提示；不影响试用、安装和断网 Continue。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tools_media_blocker: Option<String>,
    /// 当前是否允许选择/更换 Tools 只读 ISO（支持且没有启动/活动会话时）。
    #[serde(default)]
    pub can_select_tools_media: bool,
    /// 当前是否允许移除 Tools 只读介质选择（有选择且可修改时）。
    #[serde(default)]
    pub can_clear_tools_media: bool,
    /// 上一次运行的方式与结果；只描述已发生的退出事实。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_mode: Option<UbuntuMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_outcome: Option<String>,
    /// 上一次运行可能仍在进行（重开后只能观察）。
    pub needs_reconciliation: bool,
    pub can_trial: bool,
    pub can_install: bool,
    pub can_continue: bool,
    pub can_stop: bool,
    pub can_pause: bool,
    pub can_resume: bool,
    /// “标记结束”入口只在后端判定会成功时提供；否则显示 `abandon_blocker`。
    #[serde(default)]
    pub can_abandon: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub abandon_blocker: Option<String>,
    /// 安装入口被拒绝时说明原因（例如已有系统盘，不会被覆盖）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub install_blocker: Option<String>,
}

impl UbuntuInstallStatus {
    /// 未接入该执行路径时的诚实答复：所有动作为 false，并给出原因。
    pub fn unavailable(machine_id: MachineId, reason: impl Into<String>) -> Self {
        Self {
            machine_id,
            supported: false,
            blocker: Some(reason.into()),
            runtime_ready: false,
            runtime_evidence: None,
            image_name: None,
            image_version: None,
            image_verified: false,
            system_disk: None,
            system_disk_gib: None,
            system_disk_unused: false,
            system_disk_content_unknown: false,
            session: None,
            tools_media: None,
            tools_media_blocker: None,
            can_select_tools_media: false,
            can_clear_tools_media: false,
            last_mode: None,
            last_outcome: None,
            needs_reconciliation: false,
            can_trial: false,
            can_install: false,
            can_continue: false,
            can_stop: false,
            can_pause: false,
            can_resume: false,
            can_abandon: false,
            abandon_blocker: None,
            install_blocker: None,
        }
    }

    /// 是否有可执行动作。界面据此决定是否显示按钮组。
    pub fn has_actions(&self) -> bool {
        self.can_trial || self.can_install || self.can_continue
    }

    /// 当前会话是否正在运行。
    pub fn is_running(&self) -> bool {
        self.session.as_ref().is_some_and(|view| view.running)
    }
}

/// 启动请求。`disk_gib` 只在安装时使用；其它模式忽略。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UbuntuStartRequest {
    pub machine_id: MachineId,
    pub mode: UbuntuMode,
    /// 预期的机器修订号；防止对已变化的配置启动。
    pub expected_revision: u64,
    #[serde(default)]
    pub disk_gib: u32,
}

impl UbuntuStartRequest {
    /// 安装请求必须给出范围内的容量；其它模式不要求。
    pub fn validate(&self) -> Result<(), String> {
        if self.mode != UbuntuMode::Install {
            return Ok(());
        }
        if !(MIN_UBUNTU_DISK_GIB..=MAX_UBUNTU_DISK_GIB).contains(&self.disk_gib) {
            return Err(format!(
                "系统盘容量必须在 {MIN_UBUNTU_DISK_GIB} 至 {MAX_UBUNTU_DISK_GIB} GB 之间"
            ));
        }
        Ok(())
    }
}

/// Ubuntu 执行网关。管理器实现它；界面、CLI 与 MCP 只依赖这些值。
///
/// 所有方法都必须是“读证据 → 执行 → 返回可复核事实”，不得把状态更新交给界面。
pub trait UbuntuInstallGateway: Send + Sync {
    /// 读取当前状态（只读；不创建进程、不创建磁盘）。
    fn ubuntu_status(&self, id: MachineId) -> Result<UbuntuInstallStatus, crate::ServiceError>;

    /// 启动一次试用/安装/从系统盘启动。取消令牌用于停止前的长哈希阶段。
    fn ubuntu_start(
        &self,
        request: UbuntuStartRequest,
        cancel: &CancelToken,
    ) -> Result<UbuntuInstallStatus, crate::ServiceError>;

    /// 校验用户显式选择的 Tools 只读 ISO 并按本机保存选择；失败或取消不替换旧选择。
    ///
    /// 只接受经自有 Linux 打包工具生成、通过当前 schema 完整校验的 `.iso`；不执行
    /// 介质内容、不挂载、不生成配对授权。
    fn select_ubuntu_tools_media(
        &self,
        id: MachineId,
        iso_path: String,
    ) -> Result<UbuntuInstallStatus, crate::ServiceError> {
        let _ = (id, iso_path);
        Err(crate::ServiceError::new(
            crate::ServiceErrorCode::InvalidRequest,
            "当前构建未接入 Ubuntu Tools 只读介质选择",
        ))
    }

    /// 移除本机 Tools 只读介质选择；只删除选择记录，不删除用户 ISO 或活动会话的进程。
    fn clear_ubuntu_tools_media(
        &self,
        id: MachineId,
    ) -> Result<UbuntuInstallStatus, crate::ServiceError> {
        let _ = id;
        Err(crate::ServiceError::new(
            crate::ServiceErrorCode::InvalidRequest,
            "当前构建未接入 Ubuntu Tools 只读介质选择",
        ))
    }

    /// 停止当前会话并等待退出事实。
    fn ubuntu_stop(
        &self,
        id: MachineId,
        session: u64,
    ) -> Result<UbuntuInstallStatus, crate::ServiceError>;

    /// 暂停当前会话（同一 QMP 通道）。
    fn ubuntu_pause(
        &self,
        id: MachineId,
        session: u64,
    ) -> Result<UbuntuInstallStatus, crate::ServiceError>;

    /// 继续当前会话。
    fn ubuntu_resume(
        &self,
        id: MachineId,
        session: u64,
    ) -> Result<UbuntuInstallStatus, crate::ServiceError>;

    /// 用户确认进程已不在后放弃无法证明的许可。
    fn ubuntu_abandon(
        &self,
        id: MachineId,
        session: u64,
        confirmed: bool,
    ) -> Result<UbuntuInstallStatus, crate::ServiceError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 不可用时新字段必须给出保守默认值，不能默认允许选择或声称已选介质。
    #[test]
    fn unavailable_status_has_no_tools_media_permissions() {
        let status = UbuntuInstallStatus::unavailable(MachineId::new_v4(), "未接入");
        assert!(status.tools_media.is_none());
        assert!(status.tools_media_blocker.is_none());
        assert!(!status.can_select_tools_media);
        assert!(!status.can_clear_tools_media);
    }

    /// 安装容量必须在范围内；其它模式不受容量字段影响。
    #[test]
    fn install_requires_a_disk_size() {
        let mut request = UbuntuStartRequest {
            machine_id: MachineId::new_v4(),
            mode: UbuntuMode::Install,
            expected_revision: 1,
            disk_gib: 0,
        };
        assert!(request.validate().is_err());
        request.disk_gib = MIN_UBUNTU_DISK_GIB;
        assert!(request.validate().is_ok());
        request.disk_gib = MAX_UBUNTU_DISK_GIB + 1;
        assert!(request.validate().is_err());

        request.mode = UbuntuMode::Trial;
        request.disk_gib = 0;
        assert!(request.validate().is_ok());
    }

    /// 不可用时所有动作必须为 false，并有可展示原因。
    #[test]
    fn unavailable_status_offers_no_actions() {
        let status = UbuntuInstallStatus::unavailable(MachineId::new_v4(), "未接入");
        assert!(!status.supported);
        assert!(!status.has_actions());
        assert!(!status.is_running());
        assert!(status.blocker.is_some());
    }
}
