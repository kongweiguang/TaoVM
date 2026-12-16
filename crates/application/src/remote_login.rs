// @author kongweiguang

//! macOS 远程登录的结构化规则与固定命令描述。
//!
//! 这些类型只描述“做什么”和“如何解释固定命令的输出”，不做网络、文件或进程
//! 操作。真正的命令提交仍走已配对的 Tools 执行面，复用同一套会话、归属、
//! 审计、撤销与用户接管；TaoVM 不派生宿主进程，也不索取或记录管理员密码。
//!
//! 设计约束：
//! - 固定命令的程序与参数只来自 [`RemoteLoginCommand`]，调用方不能传入任意
//!   地址或参数；探测只访问来宾回环 `127.0.0.1:22`，宿主侧验证只使用连接记录
//!   中已确认属于目标虚拟机的端点。
//! - “请求已受理”“服务正在运行”“SSH 已连接”是三个独立事实，分别由
//!   `accepted`、`service_running` 与 `ssh_connected` 表达，不能互相代替。
//! - 系统确需管理员授权时只给出一条最小用户操作，明确由用户本人在来宾中完成，
//!   绝不把密码带回配置、日志或工具结果。

use serde::{Deserialize, Serialize};
use taovm_domain::GuestFamily;

use crate::connection::SshProbeOutcome;
use crate::error::{ServiceError, ServiceErrorCode};
use crate::guest::{GuestExecMode, GuestExecRequest, GuestExecTerminal};

/// 每条固定命令的提交都要与控制授权变化线性化；等待执行结果不得持有策略锁。
pub trait RemoteLoginAdmission {
    /// 仅在活授权和用户接管状态允许时执行一次短提交；调用方在锁外等待结果。
    fn submit(
        &self,
        action: &mut dyn FnMut() -> Result<GuestExecTerminal, ServiceError>,
    ) -> Result<GuestExecTerminal, ServiceError>;
}

/// 来宾 Tools 的 `exec.allowed_programs` 为远程登录结构化操作需要包含的固定
/// 程序名。通用 `guest_exec` 仅允许其中的只读 `sw_vers`；其余程序只能由
/// 固定命令枚举调用，并在 macOS Tools 侧再次约束参数。
pub const REMOTE_LOGIN_REQUIRED_PROGRAMS: [&str; 4] = ["sw_vers", "nc", "systemsetup", "launchctl"];

/// 远程登录服务期望的持久性。临时开启只对本次启动有效；持久开启会写入系统
/// 远程登录设置。状态查询无法确认时保持 `unknown`，不猜成持久。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RemoteLoginPersistence {
    Temporary,
    Persistent,
}

impl RemoteLoginPersistence {
    /// 解析控制面/CLI 的稳定取值；未知值拒绝，不默认成持久。
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "temporary" => Some(Self::Temporary),
            "persistent" => Some(Self::Persistent),
            _ => None,
        }
    }

    /// 状态视图里的稳定文本。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Temporary => "temporary",
            Self::Persistent => "persistent",
        }
    }

    /// 开启本持久性对应的固定命令。
    pub const fn enable_command(self) -> RemoteLoginCommand {
        match self {
            Self::Temporary => RemoteLoginCommand::EnableTemporary,
            Self::Persistent => RemoteLoginCommand::EnablePersistent,
        }
    }

    /// 关闭本持久性对应的固定命令。
    pub const fn disable_command(self) -> RemoteLoginCommand {
        match self {
            Self::Temporary => RemoteLoginCommand::DisableTemporary,
            Self::Persistent => RemoteLoginCommand::DisablePersistent,
        }
    }

    /// 需要用户本人在来宾终端执行一次的命令（只用于指导，TaoVM 不调用 sudo）。
    pub const fn user_authorization_command(self, enable: bool) -> &'static str {
        match (self, enable) {
            (Self::Persistent, true) => "sudo systemsetup -setremotelogin on",
            (Self::Persistent, false) => "sudo systemsetup -setremotelogin off",
            (Self::Temporary, true) => {
                "sudo launchctl bootstrap system /System/Library/LaunchDaemons/ssh.plist"
            }
            (Self::Temporary, false) => {
                "sudo launchctl bootout system /System/Library/LaunchDaemons/ssh.plist"
            }
        }
    }
}

/// 只允许宿主内部构造的 macOS 远程登录固定命令。
///
/// 参数全部是常量，不接受调用方输入；`ProbePort` 固定探测来宾回环 22 端口，
/// 不提供任意主机/端口探测能力。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoteLoginCommand {
    /// 读取 macOS 产品名称、版本与构建号（`sw_vers`）。
    MacosVersion,
    /// 读取来宾回环 22 端口的 SSH 首行；拒绝连接和其他错误分别处理。
    ProbePort,
    /// 读取系统远程登录开关（`systemsetup -getremotelogin`）；普通用户可能被
    /// macOS 拒绝，此时状态仍可由回环探测得出，持久性保持未知。
    ProbePersistence,
    /// 持久开启（`systemsetup -setremotelogin on`）。
    EnablePersistent,
    /// 临时开启（`launchctl bootstrap system .../ssh.plist`）。
    EnableTemporary,
    /// 持久关闭（`systemsetup -setremotelogin off`）。
    DisablePersistent,
    /// 临时关闭（`launchctl bootout system .../ssh.plist`）。
    DisableTemporary,
}

impl RemoteLoginCommand {
    /// 固定程序名（裸名，由来宾执行器只在受信系统目录解析）。
    pub const fn program(self) -> &'static str {
        match self {
            Self::MacosVersion => "sw_vers",
            Self::ProbePort => "nc",
            Self::ProbePersistence | Self::EnablePersistent | Self::DisablePersistent => {
                "systemsetup"
            }
            Self::EnableTemporary | Self::DisableTemporary => "launchctl",
        }
    }

    /// 固定参数列表；调用方没有入口修改它。
    pub const fn args(self) -> &'static [&'static str] {
        match self {
            Self::MacosVersion => &[],
            Self::ProbePort => &["-v", "-w", "1", "127.0.0.1", "22"],
            Self::ProbePersistence => &["-getremotelogin"],
            Self::EnablePersistent => &["-setremotelogin", "on"],
            Self::DisablePersistent => &["-f", "-setremotelogin", "off"],
            Self::EnableTemporary => &[
                "bootstrap",
                "system",
                "/System/Library/LaunchDaemons/ssh.plist",
            ],
            Self::DisableTemporary => &[
                "bootout",
                "system",
                "/System/Library/LaunchDaemons/ssh.plist",
            ],
        }
    }

    /// 审计标签；不含任何用户内容。
    pub const fn label(self) -> &'static str {
        match self {
            Self::MacosVersion => "remote_login:macos_version",
            Self::ProbePort => "remote_login:probe_port",
            Self::ProbePersistence => "remote_login:probe_persistence",
            Self::EnablePersistent => "remote_login:enable_persistent",
            Self::EnableTemporary => "remote_login:enable_temporary",
            Self::DisablePersistent => "remote_login:disable_persistent",
            Self::DisableTemporary => "remote_login:disable_temporary",
        }
    }

    /// 单条固定命令的本地超时上限（毫秒）。探测与修改都有界，避免慢来宾
    /// 长期占住控制请求或阻塞策略变更。
    pub const fn timeout_ms(self) -> u64 {
        match self {
            Self::MacosVersion | Self::ProbePort | Self::ProbePersistence => 2_000,
            Self::EnablePersistent
            | Self::EnableTemporary
            | Self::DisablePersistent
            | Self::DisableTemporary => 5_000,
        }
    }

    /// 换算成应用层结构化命令请求；固定一次性模式、固定标签与有界输出。
    pub fn request(self) -> GuestExecRequest {
        GuestExecRequest {
            request_id: None,
            program: self.program().to_owned(),
            args: self.args().iter().map(|arg| (*arg).to_owned()).collect(),
            cwd: None,
            env: Vec::new(),
            timeout_ms: Some(self.timeout_ms()),
            max_output_bytes: Some(16 * 1024),
            label: Some(self.label().to_owned()),
            mode: GuestExecMode::OneShot,
        }
    }
}

/// 结构化响应中的 macOS 与 Tools 能力摘要。
///
/// `supported` 只表示来宾系统为 macOS；`guest_exec_connected` 与
/// `guest_files_connected` 来自同一只读互通状态，不把命令面误报成文件面。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteLoginCapabilities {
    pub family: String,
    pub supported: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_version: Option<String>,
    pub guest_exec_connected: bool,
    pub guest_files_connected: bool,
    pub required_guest_programs: Vec<String>,
}

impl RemoteLoginCapabilities {
    /// 由来宾家族与两个平面状态构造能力摘要；只有 macOS 标记为支持。
    pub fn from_family(
        family: GuestFamily,
        guest_exec_connected: bool,
        guest_files_connected: bool,
    ) -> Self {
        let family_code = match family {
            GuestFamily::Macos => "macos",
            GuestFamily::Windows => "windows",
            GuestFamily::Linux => "linux",
        };
        Self {
            family: family_code.to_owned(),
            supported: family == GuestFamily::Macos,
            product_name: None,
            product_version: None,
            build_version: None,
            guest_exec_connected: family == GuestFamily::Macos && guest_exec_connected,
            guest_files_connected: family == GuestFamily::Macos && guest_files_connected,
            required_guest_programs: REMOTE_LOGIN_REQUIRED_PROGRAMS
                .iter()
                .map(|program| (*program).to_owned())
                .collect(),
        }
    }
}

/// 解析后的 macOS 版本事实。缺失字段保持 `None`，不从输出里猜。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MacosVersionInfo {
    pub product_name: Option<String>,
    pub product_version: Option<String>,
    pub build_version: Option<String>,
}

/// 解析 `sw_vers` 的 `Key:\tValue` 行；只保留三个稳定字段并截断长度。
pub fn parse_macos_version(stdout: &str) -> MacosVersionInfo {
    let mut info = MacosVersionInfo::default();
    for line in stdout.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let value = sanitize_scalar(value);
        if value.is_empty() {
            continue;
        }
        match key.trim() {
            "ProductName" => info.product_name = Some(value),
            "ProductVersion" => info.product_version = Some(value),
            "BuildVersion" => info.build_version = Some(value),
            _ => {}
        }
    }
    info
}

/// 解析 `systemsetup -getremotelogin` 的 On/Off 文本；无法判断返回 `None`。
pub fn parse_remote_login_switch(stdout: &str) -> Option<bool> {
    for line in stdout.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        if key.trim().eq_ignore_ascii_case("remote login") {
            let value = value.trim();
            if value.eq_ignore_ascii_case("on") {
                return Some(true);
            }
            if value.eq_ignore_ascii_case("off") {
                return Some(false);
            }
        }
    }
    None
}

/// 合并标准输出与错误输出，判断是否属于 macOS 权限不足（需要本机授权）。
///
/// 只匹配固定命令可能返回的授权拒绝文本；密码从不出现在命令参数或输出中。
pub fn is_permission_denied_output(stdout: &str, stderr: &str) -> bool {
    let combined = format!("{stdout}\n{stderr}").to_ascii_lowercase();
    const PATTERNS: [&str; 9] = [
        "you need administrator access",
        "must be run as root",
        "operation not permitted",
        "permission denied",
        "not authorized",
        "authorization required",
        "requires admin",
        "requires root",
        "root privileges",
    ];
    PATTERNS.iter().any(|pattern| combined.contains(pattern))
}

/// 将命令输出压成有界、单行的诊断文本；不保留控制字符或长段原文。
pub fn sanitize_command_detail(stdout: &str, stderr: &str) -> String {
    let combined = format!("{stderr}\n{stdout}");
    let mut out = String::new();
    for word in combined.split_whitespace() {
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(word);
        if out.chars().count() >= 200 {
            break;
        }
    }
    let mut bounded: String = out.chars().take(200).collect();
    if out.chars().count() > 200 {
        bounded.push('…');
    }
    bounded
}

/// 标量字段净化：去首尾空白、拒绝控制字符并限制为 64 字符。
fn sanitize_scalar(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.chars().any(char::is_control) {
        return String::new();
    }
    trimmed.chars().take(64).collect()
}

/// 识别“来宾 Tools 允许列表缺少固定程序”的拒绝。宿主必须在两步之间区分
/// 能力缺失与设备故障，给用户明确配置指引，而不是把它伪装成系统未授权。
pub fn is_missing_program_error(error: &ServiceError) -> bool {
    error.code() == ServiceErrorCode::InvalidRequest
        && (error.message().contains("exec_program_not_allowed")
            || error.message().contains("exec_runner_not_allowed")
            || error.message().contains("exec_capability_missing"))
}

/// 识别执行面处于用户接管阻断；只读状态可以据此返回结构化阻断而不是报错。
pub fn is_taken_over_error(error: &ServiceError) -> bool {
    error.code() == ServiceErrorCode::InvalidRequest
        && error.message().contains("exec_user_takeover")
}

/// 需要用户授权的单条最小操作。绝不包含向 TaoVM 提交密码的入口。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteLoginGuidanceStep {
    pub action: String,
    pub title: String,
    pub detail: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    pub requires_user_authorization: bool,
}

/// 系统确需管理员授权时返回的唯一操作步骤。
///
/// 为什么只有一条：重复给出临时命令、GUI 路径和手动编辑多个开关会让用户
/// 反复尝试；这里按请求的持久性只给一条最少操作，并明确密码由系统向用户
/// 本人询问，不经过 TaoVM、MCP 或日志。
pub fn authorization_guidance(
    persistence: RemoteLoginPersistence,
    enable: bool,
) -> Vec<RemoteLoginGuidanceStep> {
    let (title, detail) = match (persistence, enable) {
        (RemoteLoginPersistence::Persistent, true) => (
            "在 macOS 来宾中授权开启远程登录",
            "普通用户无法修改系统远程登录开关。请在来宾终端由你本人执行下面这条命令一次；macOS 会向系统询问管理员授权。不要把密码发给 TaoVM、MCP 客户端或写进任何配置/日志。完成后重新调用同一工具确认。",
        ),
        (RemoteLoginPersistence::Persistent, false) => (
            "在 macOS 来宾中授权关闭远程登录",
            "普通用户无法修改系统远程登录开关。请在来宾终端由你本人执行下面这条命令一次；macOS 会向系统询问管理员授权。不要把密码发给 TaoVM、MCP 客户端或写进任何配置/日志。完成后重新调用同一工具确认。",
        ),
        (RemoteLoginPersistence::Temporary, true) => (
            "在 macOS 来宾中授权临时开启 SSH",
            "临时开启只对本次启动有效，仍需要管理员授权。请在来宾终端由你本人执行下面这条命令一次；不要把密码发给 TaoVM、MCP 客户端或写进任何配置/日志。",
        ),
        (RemoteLoginPersistence::Temporary, false) => (
            "在 macOS 来宾中授权临时关闭 SSH",
            "临时关闭仍需管理员授权。请在来宾终端由你本人执行下面这条命令一次；不要把密码发给 TaoVM、MCP 客户端或写进任何配置/日志。",
        ),
    };
    vec![RemoteLoginGuidanceStep {
        action: "run_once_in_guest_terminal".to_owned(),
        title: title.to_owned(),
        detail: detail.to_owned(),
        command: Some(persistence.user_authorization_command(enable).to_owned()),
        requires_user_authorization: true,
    }]
}

/// 来宾 Tools 配置缺少固定命令时的最小配置指引（只列程序名，不含秘密）。
pub fn missing_program_guidance() -> Vec<RemoteLoginGuidanceStep> {
    vec![RemoteLoginGuidanceStep {
        action: "update_guest_tools_config".to_owned(),
        title: "在来宾 Tools 的 exec 允许列表中加入远程登录所需程序".to_owned(),
        detail: format!(
            "只添加固定结构化操作使用的程序名：{}；不要启用 shell 解释器，也不需要写入任何密码。修改后重新连接已配对 Tools。",
            REMOTE_LOGIN_REQUIRED_PROGRAMS.join("、")
        ),
        command: None,
        requires_user_authorization: false,
    }]
}

/// 宿主侧验证结果中的 SSH 探测摘要；与 `service_running` 分开表达。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteLoginSshProbe {
    pub outcome: String,
    pub detail: String,
    pub ssh_answered: bool,
}

impl RemoteLoginSshProbe {
    /// 从连接区域复用同一套 SSH 首行分类，不把端口通或其它协议当作 SSH。
    pub fn from_outcome(outcome: &SshProbeOutcome) -> Self {
        let kind = match outcome {
            SshProbeOutcome::SshService { .. } => "ssh_service",
            SshProbeOutcome::NotSsh { .. } => "not_ssh",
            SshProbeOutcome::Refused => "refused",
            SshProbeOutcome::TimedOut => "timed_out",
            SshProbeOutcome::Unreachable { .. } => "unreachable",
            SshProbeOutcome::Cancelled => "cancelled",
        };
        Self {
            outcome: kind.to_owned(),
            detail: outcome.detail(),
            ssh_answered: outcome.is_ssh_service(),
        }
    }
}

/// 四个远程登录结构化操作的统一应答。
///
/// `accepted` 只表示请求已受理；`service_running=true` 表示来宾回环得到 SSH
/// 首行，回环拒绝不排除其他监听，因而不能报告 `false`。宿主首行探测只在
/// `ssh_probe.ssh_answered` 中表示 SSH 服务应答，
/// 不能证明认证或登录，故 `ssh_connected` 保持 `None` 而非猜成未连接。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteLoginView {
    pub accepted: bool,
    pub completed: bool,
    /// `None` 表示提交后状态不足以证明是否发生变更，不能视为未变。
    pub changed: Option<bool>,
    pub outcome: String,
    pub service_running: Option<bool>,
    pub persistence: String,
    pub ssh_connected: Option<bool>,
    pub capabilities: RemoteLoginCapabilities,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_probe: Option<RemoteLoginSshProbe>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    pub guidance: Vec<RemoteLoginGuidanceStep>,
    pub next: String,
}

impl RemoteLoginView {
    /// 命令已入队后遇到取消、撤销、接管或复测失败时，不能推断它没有改变系统。
    pub fn outcome_unknown(capabilities: RemoteLoginCapabilities, reason: &str) -> Self {
        Self {
            accepted: true,
            completed: false,
            changed: None,
            outcome: "outcome_unknown".to_owned(),
            service_running: None,
            persistence: "unknown".to_owned(),
            ssh_connected: None,
            capabilities,
            ssh_probe: None,
            reason_code: Some("remote_login_outcome_unknown".to_owned()),
            detail: Some(reason.to_owned()),
            guidance: Vec::new(),
            next: "固定命令可能已经生效；恢复授权后先查询状态，再决定是否重试".to_owned(),
        }
    }
    /// 非 macOS 来宾的统一拒绝视图；不声称任何服务或连接事实。
    pub fn unsupported(capabilities: RemoteLoginCapabilities) -> Self {
        Self {
            accepted: true,
            completed: true,
            changed: Some(false),
            outcome: "unsupported".to_owned(),
            service_running: None,
            persistence: "unknown".to_owned(),
            ssh_connected: None,
            capabilities,
            ssh_probe: None,
            reason_code: Some("unsupported_guest_family".to_owned()),
            detail: Some("远程登录结构化操作首条链路仅支持 macOS 来宾".to_owned()),
            guidance: Vec::new(),
            next: "在 macOS ARM64 来宾上使用 remote_login_status/enable/verify/disable".to_owned(),
        }
    }

    /// 来宾 Tools 未配置固定命令时的统一视图。
    pub fn capability_missing(capabilities: RemoteLoginCapabilities) -> Self {
        Self {
            accepted: false,
            completed: true,
            changed: Some(false),
            outcome: "capability_missing".to_owned(),
            service_running: None,
            persistence: "unknown".to_owned(),
            ssh_connected: None,
            capabilities,
            ssh_probe: None,
            reason_code: Some("guest_tools_remote_login_program_missing".to_owned()),
            detail: Some("来宾 Tools 没有允许远程登录固定操作所需的程序".to_owned()),
            guidance: missing_program_guidance(),
            next: "按 guidance 更新来宾 Tools 配置并重新连接已配对 Tools 后再试".to_owned(),
        }
    }

    /// 来宾执行面被用户接管阻断时的只读状态视图。
    pub fn blocked_by_takeover(capabilities: RemoteLoginCapabilities) -> Self {
        Self {
            accepted: false,
            completed: true,
            changed: Some(false),
            outcome: "blocked".to_owned(),
            service_running: None,
            persistence: "unknown".to_owned(),
            ssh_connected: None,
            capabilities,
            ssh_probe: None,
            reason_code: Some("exec_user_takeover".to_owned()),
            detail: Some("用户已接管控制，来宾执行面暂停接受新命令".to_owned()),
            guidance: Vec::new(),
            next: "等待本机用户在管理器中恢复控制后再查询或操作远程登录".to_owned(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 固定命令必须只有常量参数，特别是探测命令只能指向来宾回环 22 端口，
    /// 不存在任意主机/端口字段。
    #[test]
    fn fixed_commands_are_closed_and_loopback_only() {
        assert_eq!(RemoteLoginCommand::ProbePort.program(), "nc");
        assert_eq!(
            RemoteLoginCommand::ProbePort.args(),
            &["-v", "-w", "1", "127.0.0.1", "22"]
        );
        assert_eq!(
            RemoteLoginCommand::EnablePersistent.request().args,
            vec!["-setremotelogin", "on"]
        );
        assert_eq!(
            RemoteLoginCommand::DisablePersistent.request().args,
            vec!["-f", "-setremotelogin", "off"]
        );
        for command in [
            RemoteLoginCommand::MacosVersion,
            RemoteLoginCommand::ProbePort,
            RemoteLoginCommand::ProbePersistence,
            RemoteLoginCommand::EnablePersistent,
            RemoteLoginCommand::EnableTemporary,
            RemoteLoginCommand::DisablePersistent,
            RemoteLoginCommand::DisableTemporary,
        ] {
            let request = command.request();
            assert_eq!(request.mode, GuestExecMode::OneShot);
            assert!(request.cwd.is_none());
            assert!(request.env.is_empty());
            assert!(!request.program.is_empty());
            assert!(REMOTE_LOGIN_REQUIRED_PROGRAMS.contains(&command.program()));
        }
    }

    /// `sw_vers` 与开关输出只解析稳定字段；乱序/额外行不会造成误判。
    #[test]
    fn parses_macos_version_and_remote_login_switch() {
        let version = parse_macos_version(
            "ProductName:\tmacOS\nProductVersion:\t14.5\nBuildVersion:\t23F79\n",
        );
        assert_eq!(version.product_name.as_deref(), Some("macOS"));
        assert_eq!(version.product_version.as_deref(), Some("14.5"));
        assert_eq!(version.build_version.as_deref(), Some("23F79"));
        assert_eq!(parse_remote_login_switch("Remote Login: On\n"), Some(true));
        assert_eq!(
            parse_remote_login_switch("Remote Login: Off\n"),
            Some(false)
        );
        assert_eq!(parse_remote_login_switch("unexpected\n"), None);
    }

    /// 权限不足只匹配授权拒绝文本；普通命令失败不能被伪装成需要授权。
    #[test]
    fn permission_denied_classification_is_narrow() {
        assert!(is_permission_denied_output(
            "",
            "You need administrator access to run this tool... exiting.\n"
        ));
        assert!(is_permission_denied_output(
            "",
            "launchctl: Operation not permitted\n"
        ));
        assert!(!is_permission_denied_output("", "unknown option"));
        assert!(!is_permission_denied_output("Remote Login: Off", ""));
    }

    /// 指导只给一条最小用户操作，明确用户自行授权且不索取密码；请求与
    /// 服务运行、SSH 连接必须保持独立字段。
    #[test]
    fn guidance_is_minimal_and_never_claims_connection() {
        for persistence in [
            RemoteLoginPersistence::Persistent,
            RemoteLoginPersistence::Temporary,
        ] {
            for enable in [true, false] {
                let guidance = authorization_guidance(persistence, enable);
                assert_eq!(guidance.len(), 1);
                let step = &guidance[0];
                assert!(step.requires_user_authorization);
                assert!(
                    step.command
                        .as_deref()
                        .unwrap_or_default()
                        .starts_with("sudo ")
                );
                assert!(step.detail.contains("不要把密码发给 TaoVM"));
                assert_eq!(step.action, "run_once_in_guest_terminal");
            }
        }
        let capabilities = RemoteLoginCapabilities::from_family(GuestFamily::Macos, true, false);
        let view = RemoteLoginView::unsupported(capabilities);
        assert_eq!(view.changed, Some(false));
        assert_eq!(view.service_running, None);
        assert_eq!(view.ssh_connected, None);
        assert_eq!(view.outcome, "unsupported");
    }
}
