// @author kongweiguang

//! P14b 连接区域：SSH 地址来源、主机指纹、服务检测、会话内验证与 Kerminal 链接。
//!
//! 设计原因与约束：
//! - 计划 §5.6 要求地址来源明确、区分临时与持久、指纹核对与登录验证。
//!   ARM 运行时的 NAT 只有 SLIRP，上游没有 `hostfwd`（技术验证清单 H2），
//!   因此这里**不把 22 端口当作已可用**：NAT 只接受显式的宿主回环端口；
//!   只有引擎报告了与该端口一致的回环转发，才可能把来源视为已确认。
//! - 连接是否可用必须绑定「这台机器 + 这份连接配置 + 本次运行会话」：
//!   服务应答、指纹匹配、登录成功是三个独立事实，全部只存在于进程会话内，
//!   重启即失效；任何配置变化都会清空。旧检测结果绝不跨重启复用。
//! - TaoVM 不做 SSH 握手，因此不能自动比对主机密钥。指纹匹配只能由用户在
//!   自己的客户端看到主机密钥后确认；登录成功同样只记录用户确认。
//! - 只允许用户为本人来宾填写的单个地址：不做网段扫描、不自动尝试用户名或
//!   密码、不提供跳过校验的引导。`std::net` 在 application 层被架构门禁禁止，
//!   真实套接字检测由 [`SshServiceProbe`] 适配器完成。
//! - 主机指纹只能由用户从来宾终端抄录后录入；首次录入必须显式确认，已固定的
//!   指纹变化必须再次分别确认「已对照」与「更换」，二者不能合并成一次点击。
//! - 生成的命令按 PowerShell 7 单引号规则引用：`$`、反引号、括号都成为字面量；
//!   只用于复制，不在任何地方执行，也不把用户输入拼成可执行片段。

use crate::cancel::CancelToken;
use crate::error::{ServiceError, ServiceErrorCode};
use crate::ports::{Clock, SshRecordStore, SshServiceProbe};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use taovm_domain::{GuestFamily, MachineId, NetworkMode, Timestamp};

/// 来宾 SSH 的标准端口。只在「来宾局域网地址」来源下作为填写提示，
/// 不代表 NAT 回环转发已经存在。
pub const SSH_STANDARD_PORT: u16 = 22;
/// NAT 回环转发唯一允许的宿主地址。绑定其它地址属于安全缺陷（技术验证清单 H2）。
pub const SSH_LOOPBACK_HOST: &str = "127.0.0.1";
/// 持久化格式版本。2 起不再持久化会话事实（检测结果、指纹匹配、登录确认），
/// 旧文件的这些字段在读取时被忽略，下一次保存自动写成当前版本。
pub const SSH_RECORD_SCHEMA: u32 = 2;
/// 仍可读取的旧格式版本；它只缺会话字段，不影响配置与指纹。
const SSH_RECORD_SCHEMA_MIN: u32 = 1;
/// Kerminal 公开的外部启动 URL 前缀（只读参考其 parser，不复制其实现）。
pub const KERMINAL_SSH_URL: &str = "kerminal://ssh";
/// 用户名上限与系统工具一致，避免过长输入进入命令行与链接。
pub const MAX_SSH_USERNAME: usize = 64;
/// 私钥路径上限；只保存路径，不读取密钥内容，也不接触系统密钥库。
pub const MAX_IDENTITY_PATH: usize = 260;
/// 指纹文本上限；SHA256 指纹本身 50 个字符左右，留出粘贴整行的余量。
pub const MAX_FINGERPRINT_INPUT: usize = 256;
/// 会话代次。每个服务实例取一个单调值，使事实显式绑定到本次运行；
/// 同一进程内的不同实例（含测试夹具）也不会共享验证事实。
static SESSION_SEQUENCE: AtomicU64 = AtomicU64::new(1);

/// 地址来源。它决定「这个地址是谁提供的」，而不是猜测网络是否可达。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SshAddressSource {
    /// NAT 下由引擎创建并回报的宿主回环端口转发。TaoVM 只接受回环地址。
    NatLoopbackForward,
    /// 来宾自身在桥接/仅主机网络里的地址，由用户填写并显式确认。
    GuestAddress,
}

impl SshAddressSource {
    /// 界面顺序；两端的持久化文本不受顺序影响。
    pub const ALL: [Self; 2] = [Self::NatLoopbackForward, Self::GuestAddress];

    /// 稳定的界面展示文本，不用于持久化或分支判断。
    pub const fn label(self) -> &'static str {
        match self {
            Self::NatLoopbackForward => "NAT 回环转发",
            Self::GuestAddress => "来宾局域网地址",
        }
    }

    /// 持久化与诊断用的稳定文本。
    const fn code(self) -> &'static str {
        match self {
            Self::NatLoopbackForward => "nat_loopback_forward",
            Self::GuestAddress => "guest_address",
        }
    }
}

/// 服务持久性由用户在来宾侧声明。TaoVM 无法从宿主确认系统服务是否随系统启动，
/// 所以「未知」是默认值，且不得被解释为持久。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SshServicePersistence {
    #[default]
    Unspecified,
    Temporary,
    Persistent,
}

impl SshServicePersistence {
    /// 界面顺序与文案；三个值都可由用户显式选择。
    pub const ALL: [Self; 3] = [Self::Unspecified, Self::Temporary, Self::Persistent];

    /// 稳定的界面展示文本，不用于持久化或分支判断。
    pub const fn label(self) -> &'static str {
        match self {
            Self::Unspecified => "未声明",
            Self::Temporary => "临时（重启后失效）",
            Self::Persistent => "持久（重启后仍生效）",
        }
    }

    /// 持久化与摘要用的稳定文本。
    const fn code(self) -> &'static str {
        match self {
            Self::Unspecified => "unspecified",
            Self::Temporary => "temporary",
            Self::Persistent => "persistent",
        }
    }
}

/// 连接区域的整体状态。
///
/// `Ready` 要求：地址来源已确认、主机指纹已固定、本次会话内服务由 SSH 应答，
/// 且本次会话内指纹匹配已由用户确认。登录成功是独立事实，不混入该状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SshStatus {
    Disabled,
    UnsupportedNetwork,
    NeedsAddress,
    NeedsUsername,
    /// 地址语法有效，但来源没有得到确认（NAT 无引擎报告，或用户未确认来宾地址）。
    AddressUnverified,
    NeedsHostKey,
    /// 指纹已固定，但本次会话还没有确认客户端看到的主机密钥与之一致。
    NeedsFingerprintMatch,
    NotChecked,
    Unreachable,
    NotSsh,
    Ready,
}

impl SshStatus {
    /// 稳定的界面标签，不用于持久化或分支判断。
    pub const fn label(self) -> &'static str {
        match self {
            Self::Disabled => "已关闭",
            Self::UnsupportedNetwork => "网络不支持",
            Self::NeedsAddress => "地址未配置",
            Self::NeedsUsername => "用户未填写",
            Self::AddressUnverified => "来源未确认",
            Self::NeedsHostKey => "待核对指纹",
            Self::NeedsFingerprintMatch => "待确认指纹匹配",
            Self::NotChecked => "待检测",
            Self::Unreachable => "未连通",
            Self::NotSsh => "非 SSH 服务",
            Self::Ready => "已就绪",
        }
    }

    /// 只有完成地址来源、服务应答与指纹匹配的状态才允许使用「已就绪」。
    pub const fn is_ready(self) -> bool {
        matches!(self, Self::Ready)
    }
}

/// 用户显式确认的动作。地址、指纹匹配、登录分别确认，不能互相替代。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SshConfirmation {
    /// 确认填写的来宾地址属于这台虚拟机。仅对来宾地址来源有效。
    Address,
    /// 确认本次连接中客户端显示的主机密钥与已固定指纹一致。
    FingerprintMatch,
    /// 确认已在客户端登录成功。
    Login,
    /// 清除登录确认。
    ClearLogin,
}

impl SshConfirmation {
    /// 会话事实写入后对应的用户提示。
    pub const fn success_message(self) -> &'static str {
        match self {
            Self::Address => "已确认该地址属于这台来宾",
            Self::FingerprintMatch => "已确认本次连接的主机密钥与记录一致",
            Self::Login => "已记录你的登录确认（TaoVM 未执行登录）",
            Self::ClearLogin => "已清除登录确认",
        }
    }
}

/// 检测结果。`Cancelled` 只出现在本次调用中，永不保存。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SshProbeOutcome {
    /// 对端首行是 `SSH-2.0-`/`SSH-1.99-` 标识。`banner` 已按可打印字符净化。
    SshService {
        banner: String,
    },
    /// 端口有应答但不是 SSH 协议；`preview` 只保留少量可打印字符。
    NotSsh {
        preview: String,
    },
    Refused,
    TimedOut,
    /// 其它网络错误；适配器只放入错误类别文本，不放系统错误全文。
    Unreachable {
        detail: String,
    },
    /// 用户在检测中途取消。调用方必须返回取消错误，不能当作失败保存。
    Cancelled,
}

impl SshProbeOutcome {
    /// 是否可与「已就绪」共存；只有 SSH 标识应答算通过。
    pub fn is_ssh_service(&self) -> bool {
        matches!(self, Self::SshService { .. })
    }

    /// 一段可直接显示的结论；不包含用户输入或凭据。
    pub fn detail(&self) -> String {
        match self {
            Self::SshService { banner } => format!("SSH 服务已应答：{banner}"),
            Self::NotSsh { preview } => format!("端口有响应，但首行不是 SSH 标识：{preview}"),
            Self::Refused => "连接被拒绝：该回环端口没有程序监听".to_owned(),
            Self::TimedOut => "连接或读取超时：目标没有在限定时间内应答".to_owned(),
            Self::Unreachable { detail } => format!("无法连接：{detail}"),
            Self::Cancelled => "检测已取消".to_owned(),
        }
    }
}

/// 一次检测的会话记录。时间与耗时让界面能说明「多久之前、用了多久」；
/// 该记录不落盘，重启后视图不再显示。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshProbeRecord {
    pub at: Timestamp,
    pub elapsed_ms: u64,
    pub outcome: SshProbeOutcome,
}

/// 固定的主机指纹。只有用户明确确认后才写入，变化必须再次分别确认。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshHostKey {
    pub fingerprint: String,
    pub confirmed_at: Timestamp,
}

/// 已校验的连接地址。`host` 在 NAT 来源下恒为回环地址。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshEndpoint {
    pub source: SshAddressSource,
    pub host: String,
    pub port: u16,
}

impl SshEndpoint {
    /// 适配器与命令共用的 `host:port` 文本；地址已校验，不含用户任意文本。
    pub fn socket(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }

    /// 界面展示的访问范围说明；不能把回环转发写成局域网可访问。
    pub fn scope(&self) -> &'static str {
        match self.source {
            SshAddressSource::NatLoopbackForward => "仅本机回环（127.0.0.1）",
            SshAddressSource::GuestAddress => "来宾所在网络；TaoVM 未扫描网段",
        }
    }
}

/// 引擎报告的 NAT 回环转发。
///
/// 设计原因：同一个回环端口可能属于宿主上的其它来宾、上一次启动或另一个
/// 转发，单看 `host:port` 无法证明它属于当前机器与当前这次启动。因此报告必须
/// 携带机器标识与已验证的运行代次；任何一项对不上都不能作为「来源已确认」。
///
/// 谁能进入这个类型：只有**受控会话确认**（报告状态 `Confirmed`：本进程持有该会话
/// 的 QMP 通道、端口被占用、QEMU 自报该规则）的转发才能进上下文。失去控制通道后的
/// `Observed`（仅启动证据 + 进程身份 + 端口占用）**不得**转化为此类型——它只能
/// 在转发区块里展示事实与缺失条件，连接状态留在「来源未确认」并给出原因。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshReportedForward {
    pub machine_id: MachineId,
    /// 产生该转发的启动代次；0 不是合法代次。
    pub launch_generation: u64,
    pub host: String,
    pub port: u16,
}

impl SshReportedForward {
    /// 构造回环转发。端口或启动代次为 0 时返回 None，避免把无效上下文当成已确认。
    pub fn loopback(machine_id: MachineId, launch_generation: u64, port: u16) -> Option<Self> {
        (port != 0 && launch_generation != 0).then(|| Self {
            machine_id,
            launch_generation,
            host: SSH_LOOPBACK_HOST.to_owned(),
            port,
        })
    }

    /// 报告必须同时满足：同一台机器、当前已验证的启动代次、回环地址与端口一致。
    /// 缺一不可；调用方传入 `None` 启动代次时一律不成立。
    pub fn matches(
        &self,
        machine_id: MachineId,
        launch_generation: Option<u64>,
        endpoint: &SshEndpoint,
    ) -> bool {
        self.machine_id == machine_id
            && self.launch_generation != 0
            && launch_generation == Some(self.launch_generation)
            && self.host == SSH_LOOPBACK_HOST
            && endpoint.source == SshAddressSource::NatLoopbackForward
            && endpoint.host == SSH_LOOPBACK_HOST
            && self.port == endpoint.port
    }
}

/// 持久化的连接配置。只保存配置与已固定指纹；会话内的检测、匹配和登录
/// 确认不落盘，任何配置变化或进程重启都会使其失效。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshRecord {
    pub schema: u32,
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<SshEndpoint>,
    #[serde(default)]
    pub username: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity_file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_key: Option<SshHostKey>,
    #[serde(default)]
    pub persistence: SshServicePersistence,
}

impl Default for SshRecord {
    /// 默认关闭是产品决定：普通用户不因为创建虚拟机而暴露远程登录。
    fn default() -> Self {
        Self {
            schema: SSH_RECORD_SCHEMA,
            enabled: false,
            endpoint: None,
            username: String::new(),
            identity_file: None,
            host_key: None,
            persistence: SshServicePersistence::default(),
        }
    }
}

impl SshRecord {
    /// 读取时校验格式版本：旧版本只有配置与指纹，缺少会话字段，可以安全读取；
    /// 更高版本由调用方转为 `IncompatibleFormat`，绝不按旧结构猜测字段含义。
    pub fn schema_supported(&self) -> bool {
        (SSH_RECORD_SCHEMA_MIN..=SSH_RECORD_SCHEMA).contains(&self.schema)
    }
}

/// 一次进程运行内的验证事实。它们不落盘，重启即失效。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct SessionFacts {
    digest: String,
    probe: Option<SshProbeRecord>,
    address_confirmed_at: Option<Timestamp>,
    fingerprint_matched_at: Option<Timestamp>,
    login_confirmed_at: Option<Timestamp>,
}

/// 界面提交的原始文本。端口与指纹以字符串传输，校验只发生在一处。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectionDraft {
    pub enabled: bool,
    pub source: SshAddressSource,
    /// 仅 `GuestAddress` 来源使用；NAT 下由校验强制为回环地址。
    pub host: String,
    pub port: String,
    pub username: String,
    pub identity_file: String,
    /// 粘贴的指纹或 `ssh-keygen -lf` 整行；空表示保持已固定值。
    pub host_key: String,
    /// 用户已对照来宾输出核对。首次固定指纹时必须为 true。
    pub host_key_confirmed: bool,
    /// 用户明确同意替换已记录的不同指纹。必须先完成「已对照」确认。
    pub replace_host_key: bool,
    pub persistence: SshServicePersistence,
}

impl Default for ConnectionDraft {
    /// 与记录默认值一致：关闭、NAT 来源、不预填端口（不假设 22 可用）。
    fn default() -> Self {
        Self {
            enabled: false,
            source: SshAddressSource::NatLoopbackForward,
            host: String::new(),
            port: String::new(),
            username: String::new(),
            identity_file: String::new(),
            host_key: String::new(),
            host_key_confirmed: false,
            replace_host_key: false,
            persistence: SshServicePersistence::default(),
        }
    }
}

/// 校验所需的产品上下文：来宾系统决定开启步骤，网络模式决定地址来源是否成立，
/// 引擎报告决定 NAT 回环转发的来源是否已确认。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshConnectionContext {
    pub family: GuestFamily,
    pub network: NetworkMode,
    /// 当前机器**已验证**的启动代次。无会话、未验证或未知时为 `None`，
    /// 此时任何 NAT 转发报告都不能把来源判为已确认。
    pub launch_generation: Option<u64>,
    /// 引擎报告的本机回环转发（可能多条，例如 SSH 与其它服务同时转发）。
    ///
    /// 为什么是列表而不是单个：一台机器可以配置多条转发，连接区域要按端口
    /// 选择对应那条；只要能匹配到一条属于本机本代次的报告，来源就算确认。
    /// 未确认的报告（计划/ACK/监听消失）不得进入这里。
    pub reported_forwards: Vec<SshReportedForward>,
}

impl SshConnectionContext {
    /// 未提供启动代次与引擎报告时构造上下文；NAT 来源会因此停在「来源未确认」。
    pub fn new(family: GuestFamily, network: NetworkMode) -> Self {
        Self {
            family,
            network,
            launch_generation: None,
            reported_forwards: Vec::new(),
        }
    }

    /// 附加当前已验证的启动代次。代次为 0 视为未知，统一归一化为 `None`。
    pub fn with_launch_generation(mut self, launch_generation: Option<u64>) -> Self {
        self.launch_generation = launch_generation.filter(|generation| *generation != 0);
        self
    }

    /// 附加一条引擎报告的转发。报告自身带机器与代次，只看端口无法确认归属。
    pub fn with_reported_forward(mut self, forward: Option<SshReportedForward>) -> Self {
        self.reported_forwards = forward.into_iter().collect();
        self
    }

    /// 附加全部已确认的引擎转发报告；未确认的条目不能传进来。
    pub fn with_reported_forwards(
        mut self,
        forwards: impl IntoIterator<Item = SshReportedForward>,
    ) -> Self {
        self.reported_forwards = forwards.into_iter().collect();
        self
    }
}

/// 地址来源与该机器网络模式是否相容。返回 `Err` 时界面显示原因，不静默改写。
pub fn source_supported(source: SshAddressSource, network: &NetworkMode) -> Result<(), String> {
    match (source, network) {
        (_, NetworkMode::Disconnected) => {
            Err("虚拟机网络为「断开」，来宾无法被连接；先在配置中选择 NAT 或桥接".to_owned())
        }
        (SshAddressSource::NatLoopbackForward, NetworkMode::Nat) => Ok(()),
        (SshAddressSource::NatLoopbackForward, NetworkMode::Bridged { .. }) => {
            Err("桥接模式没有宿主回环转发；请改用「来宾局域网地址」".to_owned())
        }
        (SshAddressSource::NatLoopbackForward, NetworkMode::HostOnly) => {
            Err("仅主机网络没有 NAT 回环转发；请改用「来宾局域网地址」".to_owned())
        }
        (SshAddressSource::GuestAddress, NetworkMode::Nat) => {
            Err("NAT（SLIRP）下来宾没有可入站的局域网地址；请改用「NAT 回环转发」".to_owned())
        }
        (SshAddressSource::GuestAddress, NetworkMode::Bridged { .. } | NetworkMode::HostOnly) => {
            Ok(())
        }
    }
}

/// 用户名白名单。拒绝空格、`@`、`:`、引号与控制字符，避免命令与链接出现歧义；
/// 以 `-` 开头会被 SSH 当成选项，因此一并拒绝。
pub fn parse_username(value: &str) -> Result<String, String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err("请填写来宾用户".to_owned());
    }
    if trimmed.chars().count() > MAX_SSH_USERNAME {
        return Err(format!("用户名不能超过 {MAX_SSH_USERNAME} 个字符"));
    }
    if trimmed.starts_with('-') {
        return Err("用户名不能以「-」开头（会被 SSH 当成选项）".to_owned());
    }
    if !trimmed
        .chars()
        .all(|character| character.is_ascii_alphanumeric() || matches!(character, '.' | '_' | '-'))
    {
        return Err("用户名只能包含字母、数字、点、下划线和连字符".to_owned());
    }
    Ok(trimmed.to_owned())
}

/// 端口必须显式给出且非 0。空字符串代表「未配置」，由调用方决定是否允许。
pub fn parse_port(value: &str) -> Result<u16, String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err("请填写端口".to_owned());
    }
    let port = trimmed
        .parse::<u16>()
        .map_err(|_| "端口必须是 1-65535 之间的整数".to_owned())?;
    if port == 0 {
        return Err("端口必须是 1-65535 之间的整数".to_owned());
    }
    Ok(port)
}

/// 来宾地址只接受 IPv4 字面量。域名会引入 DNS 查询，IPv6 还没有真机验收，
/// 两者都在这里明确拒绝。回环（127/8）、未指定（0/8）与广播地址属于宿主
/// 或无效目标，不能冒充来宾地址，否则会把本机 sshd 当成来宾。
pub fn parse_guest_host(value: &str) -> Result<String, String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err("请填写来宾地址".to_owned());
    }
    let parts: Vec<&str> = trimmed.split('.').collect();
    if parts.len() != 4 {
        return Err("来宾地址必须是 IPv4 字面量，例如 192.168.1.32".to_owned());
    }
    let mut octets = [0u8; 4];
    for (index, part) in parts.iter().enumerate() {
        let valid = (1..=3).contains(&part.len())
            && part.chars().all(|character| character.is_ascii_digit())
            && !(part.len() > 1 && part.starts_with('0'));
        let Ok(value) = part.parse::<u16>() else {
            return Err("来宾地址必须是 IPv4 字面量，例如 192.168.1.32".to_owned());
        };
        if !valid || value > 255 {
            return Err("来宾地址必须是 IPv4 字面量，例如 192.168.1.32".to_owned());
        }
        octets[index] = value as u8;
    }
    match octets {
        [0, ..] => Err("来宾地址不能是未指定地址（0.0.0.0/8）".to_owned()),
        [127, ..] => {
            Err("来宾地址不能是宿主回环地址（127.0.0.0/8）；回环转发请用 NAT 来源".to_owned())
        }
        [255, 255, 255, 255] => Err("来宾地址不能是广播地址".to_owned()),
        _ => Ok(trimmed.to_owned()),
    }
}

/// 私钥路径只保存绝对路径，不读取内容、不接触密钥库。控制字符会让复制出的
/// 命令跨行，必须拒绝；`$`、反引号、引号在 PowerShell 单引号内是字面量，
/// 由 [`ps_single_quote`] 统一处理，不在输入阶段猜测引用方式。
pub fn parse_identity_file(value: &str) -> Result<Option<String>, String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.chars().count() > MAX_IDENTITY_PATH {
        return Err(format!("私钥路径不能超过 {MAX_IDENTITY_PATH} 个字符"));
    }
    if trimmed.chars().any(char::is_control) {
        return Err("私钥路径不能包含控制字符或换行".to_owned());
    }
    let absolute = trimmed.starts_with('/')
        || (trimmed.len() >= 3
            && trimmed.as_bytes()[1] == b':'
            && trimmed.as_bytes()[2] == b'\\'
            && trimmed.as_bytes()[0].is_ascii_alphabetic());
    if !absolute {
        return Err("请填写私钥的绝对路径".to_owned());
    }
    Ok(Some(trimmed.to_owned()))
}

/// 规范化主机指纹。接受 `SHA256:...`，也接受 `ssh-keygen -lf` 的整行输出；
/// 只保留 SHA256 形式，MD5 或裸 Base64 会被拒绝并要求按提示重新抄录。
pub fn parse_host_key_fingerprint(value: &str) -> Result<String, String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err("请粘贴来宾主机的 SHA256 指纹".to_owned());
    }
    if trimmed.chars().count() > MAX_FINGERPRINT_INPUT {
        return Err("指纹文本过长".to_owned());
    }
    if trimmed.chars().any(char::is_control) {
        return Err("指纹不能包含控制字符".to_owned());
    }
    let token = trimmed
        .split_whitespace()
        .find(|part| part.starts_with("SHA256:"))
        .ok_or_else(|| "只接受 SHA256 指纹（以 SHA256: 开头）".to_owned())?;
    let body = &token["SHA256:".len()..];
    let body = body.strip_suffix('=').unwrap_or(body);
    if body.len() != 43 {
        return Err("SHA256 指纹长度不正确；请在来宾执行 ssh-keygen -lf 后复制".to_owned());
    }
    if !body
        .chars()
        .all(|character| character.is_ascii_alphanumeric() || matches!(character, '+' | '/'))
    {
        return Err("SHA256 指纹包含无效字符".to_owned());
    }
    Ok(format!("SHA256:{body}"))
}

/// PowerShell 7 单引号引用：内部单引号翻倍，其余字符（`$`、反引号、括号、
/// 分号、管道）都成为字面量。生成的命令只用于复制，不执行。
pub fn ps_single_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "''"))
}

/// 只对端首行做净化：保留可打印 ASCII，压缩空白，限制长度。对端是外来输入，
/// 不能让控制序列进入日志或界面。
pub fn sanitize_peer_text(raw: &str, limit: usize) -> String {
    let mut out = String::new();
    for character in raw.chars() {
        if out.chars().count() >= limit {
            break;
        }
        if character.is_ascii_graphic() {
            out.push(character);
        } else if character.is_whitespace() && !out.ends_with(' ') {
            out.push(' ');
        }
    }
    out.trim().to_owned()
}

/// 连接命令只用于复制，目标 shell 是 PowerShell 7。用户名与地址已白名单校验，
/// 端口已解析，私钥路径使用单引号引用，因此不存在命令或选项注入。
pub fn build_ssh_command(
    endpoint: &SshEndpoint,
    username: &str,
    identity_file: Option<&str>,
) -> String {
    let mut command = format!("ssh -p {} ", endpoint.port);
    if let Some(key) = identity_file {
        command.push_str("-i ");
        command.push_str(&ps_single_quote(key));
        command.push(' ');
    }
    command.push_str(username);
    command.push('@');
    command.push_str(&endpoint.host);
    command
}

/// 官方 Kerminal 外部链接。只带 host/port/user，绝不携带密码或未知参数；
/// 参数值按 RFC 3986 未保留字符集百分号编码，供系统默认处理程序打开。
pub fn build_kerminal_link(endpoint: &SshEndpoint, username: &str) -> String {
    format!(
        "{KERMINAL_SSH_URL}?host={}&port={}&user={}",
        percent_encode(&endpoint.host),
        endpoint.port,
        percent_encode(username)
    )
}

/// 最小百分号编码：只放行未保留字符，其余按 UTF-8 字节转义。
fn percent_encode(value: &str) -> String {
    let mut encoded = String::new();
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            encoded.push(byte as char);
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
        }
    }
    encoded
}

/// 一条可在来宾内部手动执行的开启步骤。命令是库内常量，不拼接用户输入；
/// TaoVM 不会代用户执行或粘贴。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshGuideStep {
    pub persistence: Option<SshServicePersistence>,
    pub title: String,
    pub detail: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
}

/// 按来宾系统给出标准开启步骤与指纹查询命令。只有通用事实，不承诺 TaoVM 能
/// 代替用户完成；「临时」与「持久」分开列，符合计划 §5.6 与 §9.3 的要求。
pub fn guide_steps(family: GuestFamily) -> Vec<SshGuideStep> {
    let step = |persistence: Option<SshServicePersistence>,
                title: &str,
                detail: &str,
                command: &str| SshGuideStep {
        persistence,
        title: title.to_owned(),
        detail: detail.to_owned(),
        command: Some(command.to_owned()),
    };
    match family {
        GuestFamily::Macos => vec![
            step(
                Some(SshServicePersistence::Temporary),
                "临时开启（重启后失效）",
                "在来宾终端以管理员权限执行；只对本次启动有效",
                "sudo launchctl bootstrap system /System/Library/LaunchDaemons/ssh.plist",
            ),
            step(
                Some(SshServicePersistence::Persistent),
                "持久开启（重启后仍生效）",
                "在来宾终端以管理员权限执行；会写入系统远程登录设置",
                "sudo systemsetup -setremotelogin on",
            ),
            step(
                None,
                "读取主机指纹",
                "在来宾终端执行后，把 SHA256: 开头的那一段抄回来核对",
                "ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub",
            ),
        ],
        GuestFamily::Linux => vec![
            step(
                Some(SshServicePersistence::Temporary),
                "临时开启（重启后失效）",
                "在来宾终端以管理员权限执行；systemd 未启用时重启后需要重新执行",
                "sudo systemctl start ssh",
            ),
            step(
                Some(SshServicePersistence::Persistent),
                "持久开启（重启后仍生效）",
                "在来宾终端以管理员权限执行；同时启用开机自启",
                "sudo systemctl enable --now ssh",
            ),
            step(
                None,
                "读取主机指纹",
                "在来宾终端执行后，把 SHA256: 开头的那一段抄回来核对",
                "ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub",
            ),
        ],
        GuestFamily::Windows => vec![
            step(
                Some(SshServicePersistence::Temporary),
                "临时开启（重启后失效）",
                "在来宾的 PowerShell（管理员）中执行；只对本次启动有效",
                "Start-Service sshd",
            ),
            step(
                Some(SshServicePersistence::Persistent),
                "持久开启（重启后仍生效）",
                "在来宾的 PowerShell（管理员）中执行；需要已安装 OpenSSH Server 可选功能",
                "Set-Service -Name sshd -StartupType Automatic",
            ),
            step(
                None,
                "读取主机指纹",
                "在来宾的 PowerShell 中执行后，把 SHA256: 开头的那一段抄回来核对",
                "ssh-keygen -lf C:\\ProgramData\\ssh\\ssh_host_ed25519_key.pub",
            ),
        ],
    }
}

/// 校验清单的一项。`state` 用有限枚举，避免界面自行推断。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SshChecklistState {
    Done,
    Pending,
    Warning,
}

impl SshChecklistState {
    /// 稳定的界面文本，不用于持久化或分支判断。
    pub const fn label(self) -> &'static str {
        match self {
            Self::Done => "已完成",
            Self::Pending => "待处理",
            Self::Warning => "需处理",
        }
    }
}

/// 校验清单的固定标识，供界面与后续 MCP 复用。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SshChecklistId {
    Service,
    HostKey,
    FingerprintMatch,
    Login,
    Persistence,
}

/// 一项校验清单，附带原因而不是只有勾选状态。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshChecklistItem {
    pub id: SshChecklistId,
    pub label: String,
    pub state: SshChecklistState,
    pub detail: String,
}

/// 连接地址的展示值。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshAddressView {
    pub source: SshAddressSource,
    pub host: String,
    pub port: u16,
    pub scope: String,
}

/// 最近一次检测的展示值（仅本次运行）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshProbeView {
    pub at: Timestamp,
    pub elapsed_ms: u64,
    pub outcome: String,
    pub detail: String,
    pub ssh_answered: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub banner: Option<String>,
}

/// 整体状态与下一步。`ready` 与 `SshStatus::is_ready` 必须一致。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshStatusView {
    pub code: SshStatus,
    pub label: String,
    pub detail: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_step: Option<String>,
    pub ready: bool,
}

/// 连接区域的完整只读快照。界面只渲染它，不再自行判断可用性。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshConnectionView {
    pub machine_id: MachineId,
    /// 本进程会话标识；所有验证事实只在该会话内有效。
    pub session: u64,
    pub family: GuestFamily,
    pub network: NetworkMode,
    pub enabled: bool,
    pub address: Option<SshAddressView>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address_problem: Option<String>,
    /// 地址来源是否已确认（引擎报告匹配，或用户确认来宾地址）。
    pub address_verified: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address_confirmed_at: Option<Timestamp>,
    pub username: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity_file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_key: Option<SshHostKey>,
    /// 本次会话内指纹匹配由用户确认的时间。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint_matched_at: Option<Timestamp>,
    pub persistence: SshServicePersistence,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_probe: Option<SshProbeView>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub login_confirmed_at: Option<Timestamp>,
    pub status: SshStatusView,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kerminal_link: Option<String>,
    pub checklist: Vec<SshChecklistItem>,
    pub guide: Vec<SshGuideStep>,
    pub notes: Vec<String>,
}

/// 连接区域的用例入口。它只依赖端口：存储、检测与时钟都由装配层注入，
/// 因此 application 不接触文件、套接字或系统密钥库。
///
/// 服务应答、指纹匹配和登录确认只保存在本实例的内存里；构造新实例等同新的
/// 进程会话，旧事实全部不可见。事实按「机器 + 会话摘要」隔离，摘要包含连接
/// 配置、网络上下文、引擎报告与本次运行代次，任一变化立即失效。
pub struct SshConnectionService {
    store: Arc<dyn SshRecordStore>,
    probe: Arc<dyn SshServiceProbe>,
    clock: Arc<dyn Clock>,
    /// 会话标识，只用于展示和诊断；事实本身保存在进程内存中。
    session: u64,
    facts: Mutex<HashMap<MachineId, SessionFacts>>,
}

impl SshConnectionService {
    /// 构造时保留端口引用并生成会话标识；调用方保证三者指向同一数据根。
    pub fn new(
        store: Arc<dyn SshRecordStore>,
        probe: Arc<dyn SshServiceProbe>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        let session = SESSION_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        Self {
            store,
            probe,
            clock,
            session,
            facts: Mutex::new(HashMap::new()),
        }
    }

    /// 读取一台机器的连接记录并换算成只读快照。不写文件、不访问网络；
    /// 会话事实缺失时视图自然回到「待确认/待检测」。
    pub fn load(
        &self,
        machine_id: MachineId,
        context: &SshConnectionContext,
    ) -> Result<SshConnectionView, ServiceError> {
        let record = self.load_record(machine_id)?;
        Ok(self.view(machine_id, context, &record))
    }

    /// 保存表单。指纹变化是唯一的破坏性动作：没有两个独立确认就拒绝，
    /// 已保存的指纹保持不变。关闭功能不会清空地址、用户或指纹。
    pub fn save(
        &self,
        machine_id: MachineId,
        context: &SshConnectionContext,
        draft: &ConnectionDraft,
    ) -> Result<SshConnectionView, ServiceError> {
        let existing = self.load_record(machine_id)?;
        let record = self.apply_draft(&existing, draft)?;
        self.store
            .save(machine_id, &record)
            .map_err(ServiceError::from)?;
        self.sync_digest(machine_id, &record_digest(&record, context, self.session));
        Ok(self.view(machine_id, context, &record))
    }

    /// 保存表单后检测一次。检测只建立 TCP 连接并读取首行，不发送任何字节，
    /// 因此不可能触发认证或密码尝试。
    ///
    /// 网络模式与地址来源不相容、地址缺失、功能关闭或用户为空时只保存配置，
    /// 不建立连接。取消时不写入检测事实；本次运行内的旧检测事实保持可见，
    /// 因为配置未变时它仍描述同一个目标。
    pub fn probe(
        &self,
        machine_id: MachineId,
        context: &SshConnectionContext,
        draft: &ConnectionDraft,
        cancel: &CancelToken,
    ) -> Result<SshConnectionView, ServiceError> {
        let existing = self.load_record(machine_id)?;
        let record = self.apply_draft(&existing, draft)?;
        self.store
            .save(machine_id, &record)
            .map_err(ServiceError::from)?;
        let digest = record_digest(&record, context, self.session);
        self.sync_digest(machine_id, &digest);
        let probe_target = self.probe_target(context, &record);
        let Some(endpoint) = probe_target else {
            return Ok(self.view(machine_id, context, &record));
        };
        if cancel.is_cancelled() {
            return Err(probe_cancelled());
        }
        let started = self.clock.now();
        let outcome = self.probe.probe(&endpoint, cancel);
        if matches!(outcome, SshProbeOutcome::Cancelled) || cancel.is_cancelled() {
            return Err(probe_cancelled());
        }
        let elapsed_ms = self
            .clock
            .now()
            .millis()
            .saturating_sub(started.millis())
            .max(0) as u64;
        let probe_record = SshProbeRecord {
            at: self.clock.now(),
            elapsed_ms,
            outcome,
        };
        // 并发保存可能改变配置摘要；此时结果属于旧目标，直接丢弃。
        let _ = self.apply_fact(machine_id, &digest, |facts| {
            facts.probe = Some(probe_record)
        });
        Ok(self.view(machine_id, context, &record))
    }

    /// 记录或清除用户确认。地址、指纹匹配与登录分别确认：
    /// - 地址：仅来宾地址来源可由用户确认；NAT 只能由引擎报告确认。
    /// - 指纹匹配：必须先固定指纹；它表示用户在客户端核实了主机密钥。
    /// - 登录：必须先确认指纹匹配，避免在未核对的主机上声称登录成功。
    pub fn confirm(
        &self,
        machine_id: MachineId,
        context: &SshConnectionContext,
        draft: &ConnectionDraft,
        confirmation: SshConfirmation,
    ) -> Result<SshConnectionView, ServiceError> {
        let existing = self.load_record(machine_id)?;
        let record = self.apply_draft(&existing, draft)?;
        let digest = record_digest(&record, context, self.session);
        let facts = self.facts_for(machine_id, &digest);
        match confirmation {
            SshConfirmation::Address => {
                let Some(endpoint) = record.endpoint.as_ref() else {
                    return Err(reject("先填写并保存来宾地址，再确认来源"));
                };
                if endpoint.source != SshAddressSource::GuestAddress {
                    return Err(reject(
                        "回环转发的归属只能由引擎报告确认；TaoVM 不接受用户代替引擎确认",
                    ));
                }
                if source_supported(endpoint.source, &context.network).is_err() {
                    return Err(reject("当前网络模式不支持该地址来源，无法确认归属"));
                }
            }
            SshConfirmation::FingerprintMatch => {
                if record.host_key.is_none() {
                    return Err(reject("先固定主机指纹，再确认本次连接的指纹匹配"));
                }
            }
            SshConfirmation::Login => {
                if record.host_key.is_none() {
                    return Err(reject("先固定主机指纹，再记录登录成功"));
                }
                if facts.fingerprint_matched_at.is_none() {
                    return Err(reject(
                        "先在客户端核对主机密钥并确认指纹匹配，再记录登录成功",
                    ));
                }
            }
            SshConfirmation::ClearLogin => {}
        }
        self.store
            .save(machine_id, &record)
            .map_err(ServiceError::from)?;
        self.sync_digest(machine_id, &digest);
        let now = self.clock.now();
        let applied = self.apply_fact(machine_id, &digest, |facts| match confirmation {
            SshConfirmation::Address => facts.address_confirmed_at = Some(now),
            SshConfirmation::FingerprintMatch => facts.fingerprint_matched_at = Some(now),
            SshConfirmation::Login => facts.login_confirmed_at = Some(now),
            SshConfirmation::ClearLogin => facts.login_confirmed_at = None,
        });
        if !applied {
            // 另一个保存改变了配置；当前确认没有落到任何目标上，明确报告。
            return Err(reject("连接配置刚刚发生变化，请重新核对后再确认"));
        }
        Ok(self.view(machine_id, context, &record))
    }

    /// 读取记录；缺失按空记录处理，损坏或版本不符由存储适配器报告。
    fn load_record(&self, machine_id: MachineId) -> Result<SshRecord, ServiceError> {
        let stored = self.store.load(machine_id).map_err(ServiceError::from)?;
        Ok(stored.unwrap_or_default())
    }

    /// 把表单合并到记录。所有校验集中在这里，避免界面与适配器各写一套。
    fn apply_draft(
        &self,
        existing: &SshRecord,
        draft: &ConnectionDraft,
    ) -> Result<SshRecord, ServiceError> {
        let endpoint = self.endpoint_from(draft)?;
        let username = if draft.username.trim().is_empty() {
            String::new()
        } else {
            parse_username(&draft.username).map_err(reject)?
        };
        let identity_file = parse_identity_file(&draft.identity_file).map_err(reject)?;
        let host_key = merge_host_key(existing, draft, self.clock.now())?;
        Ok(SshRecord {
            schema: SSH_RECORD_SCHEMA,
            enabled: draft.enabled,
            endpoint,
            username,
            identity_file,
            host_key,
            persistence: draft.persistence,
        })
    }

    /// 按来源校验地址。空输入表示「尚未配置」，不报错；只填一半视为输入错误。
    fn endpoint_from(&self, draft: &ConnectionDraft) -> Result<Option<SshEndpoint>, ServiceError> {
        let host_text = draft.host.trim();
        let port_text = draft.port.trim();
        match draft.source {
            SshAddressSource::NatLoopbackForward => {
                if port_text.is_empty() {
                    return Ok(None);
                }
                let port = parse_port(port_text).map_err(reject)?;
                Ok(Some(SshEndpoint {
                    source: SshAddressSource::NatLoopbackForward,
                    host: SSH_LOOPBACK_HOST.to_owned(),
                    port,
                }))
            }
            SshAddressSource::GuestAddress => {
                if host_text.is_empty() && port_text.is_empty() {
                    return Ok(None);
                }
                if host_text.is_empty() {
                    return Err(reject("请填写来宾地址"));
                }
                if port_text.is_empty() {
                    return Err(reject("请填写端口（默认 22，可按实际修改）"));
                }
                let host = parse_guest_host(host_text).map_err(reject)?;
                let port = parse_port(port_text).map_err(reject)?;
                Ok(Some(SshEndpoint {
                    source: SshAddressSource::GuestAddress,
                    host,
                    port,
                }))
            }
        }
    }

    /// 本次检测是否允许建立连接：功能开启、地址可用、用户合法、网络模式相容。
    fn probe_target(
        &self,
        context: &SshConnectionContext,
        record: &SshRecord,
    ) -> Option<SshEndpoint> {
        if !record.enabled {
            return None;
        }
        let endpoint = record.endpoint.as_ref()?;
        if source_supported(endpoint.source, &context.network).is_err() {
            return None;
        }
        if parse_username(&record.username).is_err() {
            return None;
        }
        Some(endpoint.clone())
    }

    /// 会话事实：配置摘要一致时才返回；否则返回空事实，等待重新验证。
    fn facts_for(&self, machine_id: MachineId, digest: &str) -> SessionFacts {
        let guard = self
            .facts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard
            .get(&machine_id)
            .filter(|facts| facts.digest == digest)
            .cloned()
            .unwrap_or_else(|| SessionFacts {
                digest: digest.to_owned(),
                ..SessionFacts::default()
            })
    }

    /// 配置变化时清空该机器的会话事实；配置相同则保留本次运行的验证结果。
    fn sync_digest(&self, machine_id: MachineId, digest: &str) {
        let mut guard = self
            .facts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let entry = guard.entry(machine_id).or_insert_with(|| SessionFacts {
            digest: digest.to_owned(),
            ..SessionFacts::default()
        });
        if entry.digest != digest {
            *entry = SessionFacts {
                digest: digest.to_owned(),
                ..SessionFacts::default()
            };
        }
    }

    /// 仅当配置摘要仍一致时写入事实。返回 false 表示结果已属于旧目标，必须丢弃。
    fn apply_fact(
        &self,
        machine_id: MachineId,
        digest: &str,
        update: impl FnOnce(&mut SessionFacts),
    ) -> bool {
        let mut guard = self
            .facts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(entry) = guard.get_mut(&machine_id) else {
            return false;
        };
        if entry.digest != digest {
            return false;
        }
        update(entry);
        true
    }

    /// 由记录换算快照。状态顺序固定：关闭 → 地址 → 网络 → 用户 → 来源 →
    /// 指纹 → 指纹匹配 → 检测；登录是独立清单项，不混入就绪判断。
    ///
    /// 记录可能被手工编辑：地址与指纹先通过白名单校验再生成命令与链接，
    /// 校验失败时只展示问题，不拼接任何未校验文本。
    fn view(
        &self,
        machine_id: MachineId,
        context: &SshConnectionContext,
        record: &SshRecord,
    ) -> SshConnectionView {
        let digest = record_digest(record, context, self.session);
        // 网络上下文、引擎报告或会话变化会改变摘要；这里立即清空旧事实，
        // 避免切回原网络后旧的指纹匹配/登录/探测结论复活。
        self.sync_digest(machine_id, &digest);
        let facts = self.facts_for(machine_id, &digest);
        let source = draft_source(record);
        let stored_invalid =
            record.endpoint.is_some() && !stored_endpoint_valid(record.endpoint.as_ref());
        let mut sanitized = record.clone();
        if stored_invalid {
            sanitized.endpoint = None;
        }
        let pinned_invalid = sanitized
            .host_key
            .as_ref()
            .is_some_and(|pinned| parse_host_key_fingerprint(&pinned.fingerprint).is_err());
        if pinned_invalid {
            sanitized.host_key = None;
        }
        let mut address_problem = source_supported(source, &context.network).err();
        if stored_invalid {
            address_problem = Some("已保存的连接地址无效；请重新填写地址与端口".to_owned());
        }
        let address = sanitized.endpoint.as_ref().map(|endpoint| SshAddressView {
            source: endpoint.source,
            host: endpoint.host.clone(),
            port: endpoint.port,
            scope: endpoint.scope().to_owned(),
        });
        let address_verified = sanitized
            .endpoint
            .as_ref()
            .is_some_and(|endpoint| address_verified(machine_id, endpoint, context, &facts));
        let username = parse_username(&sanitized.username).ok();
        // 只在功能开启时暴露命令与链接：关闭状态不应该给出可执行入口。
        let command = if sanitized.enabled {
            sanitized.endpoint.as_ref().and_then(|endpoint| {
                username.as_ref().map(|username| {
                    build_ssh_command(endpoint, username, sanitized.identity_file.as_deref())
                })
            })
        } else {
            None
        };
        let kerminal_link = if sanitized.enabled {
            sanitized
                .endpoint
                .as_ref()
                .zip(username.as_ref())
                .map(|(endpoint, username)| build_kerminal_link(endpoint, username))
        } else {
            None
        };
        let last_probe = facts.probe.as_ref().map(probe_view);
        let status = status_view(
            machine_id,
            context,
            &sanitized,
            &facts,
            address_problem.as_deref(),
            address_verified,
        );
        let checklist = checklist(&sanitized, &facts);
        let mut notes = notes(context, &sanitized);
        if pinned_invalid {
            notes.push("已保存的主机指纹格式无效，已被忽略；请重新从来宾输出抄录并核对".to_owned());
        }
        SshConnectionView {
            machine_id,
            session: self.session,
            family: context.family,
            network: context.network.clone(),
            enabled: sanitized.enabled,
            address,
            address_problem,
            address_verified,
            address_confirmed_at: facts.address_confirmed_at,
            username: sanitized.username.clone(),
            identity_file: sanitized.identity_file.clone(),
            host_key: sanitized.host_key.clone(),
            fingerprint_matched_at: facts.fingerprint_matched_at,
            persistence: sanitized.persistence,
            last_probe,
            login_confirmed_at: facts.login_confirmed_at,
            status,
            command,
            kerminal_link,
            checklist,
            guide: guide_steps(context.family),
            notes,
        }
    }
}

/// 地址来源是否已确认：NAT 必须有属于这台机器、本次已验证启动代次的报告；
/// 来宾地址必须有用户确认。缺少任何一项都不成立。
fn address_verified(
    machine_id: MachineId,
    endpoint: &SshEndpoint,
    context: &SshConnectionContext,
    facts: &SessionFacts,
) -> bool {
    match endpoint.source {
        SshAddressSource::NatLoopbackForward => context
            .reported_forwards
            .iter()
            .any(|forward| forward.matches(machine_id, context.launch_generation, endpoint)),
        SshAddressSource::GuestAddress => facts.address_confirmed_at.is_some(),
    }
}

/// 持久化地址的白名单：NAT 必须是回环，来宾地址必须是 IPv4 且不是回环/未指定，
/// 端口非 0。手工编辑的记录也必须过这一关。
fn stored_endpoint_valid(endpoint: Option<&SshEndpoint>) -> bool {
    let Some(endpoint) = endpoint else {
        return false;
    };
    if endpoint.port == 0 {
        return false;
    }
    match endpoint.source {
        SshAddressSource::NatLoopbackForward => endpoint.host == SSH_LOOPBACK_HOST,
        SshAddressSource::GuestAddress => parse_guest_host(&endpoint.host).is_ok(),
    }
}

/// 会话摘要：连接配置、网络上下文、引擎转发报告和本次运行代次任一变化，
/// 会话内的检测、地址确认、指纹匹配与登录确认立即失效。
///
/// 网络模式（含桥接网卡名）与报告必须参与摘要：否则切换到 bridged/host-only
/// 再切回原网络时，旧事实会按旧摘要重新命中，形成「复活」。关闭/开启也会改变
/// 摘要，避免「关闭再开启后沿用旧检测」。
fn record_digest(record: &SshRecord, context: &SshConnectionContext, session: u64) -> String {
    let endpoint = match &record.endpoint {
        Some(endpoint) => format!(
            "{}|{}|{}",
            endpoint.source.code(),
            endpoint.host,
            endpoint.port
        ),
        None => "-".to_owned(),
    };
    let reported = if context.reported_forwards.is_empty() {
        "-".to_owned()
    } else {
        let mut parts: Vec<String> = context
            .reported_forwards
            .iter()
            .map(|forward| {
                format!(
                    "{}|{}|{}:{}",
                    forward.machine_id.canonical(),
                    forward.launch_generation,
                    forward.host,
                    forward.port
                )
            })
            .collect();
        parts.sort();
        parts.join(",")
    };
    let launch = context
        .launch_generation
        .map(|generation| generation.to_string())
        .unwrap_or_else(|| "-".to_owned());
    format!(
        "session={};schema={};enabled={};endpoint={};user={};key={};pin={};persistence={};network={};launch={};report={}",
        session,
        SSH_RECORD_SCHEMA,
        record.enabled,
        endpoint,
        record.username,
        record.identity_file.as_deref().unwrap_or("-"),
        record
            .host_key
            .as_ref()
            .map(|pinned| pinned.fingerprint.as_str())
            .unwrap_or("-"),
        record.persistence.code(),
        network_code(&context.network),
        launch,
        reported,
    )
}

/// 网络上下文参与会话摘要。桥接网卡名也计入：换网卡后来宾地址与可达性都变了。
fn network_code(network: &NetworkMode) -> String {
    match network {
        NetworkMode::Nat => "nat".to_owned(),
        NetworkMode::Bridged { interface } => format!("bridged:{interface}"),
        NetworkMode::HostOnly => "host_only".to_owned(),
        NetworkMode::Disconnected => "disconnected".to_owned(),
    }
}

/// 记录里没有「来源」以外的字段能决定地址来源；地址缺失时沿用表单默认来源，
/// 以便网络不相容提示仍然成立。
fn draft_source(record: &SshRecord) -> SshAddressSource {
    record
        .endpoint
        .as_ref()
        .map(|endpoint| endpoint.source)
        .unwrap_or(SshAddressSource::NatLoopbackForward)
}

/// 把原始输入错误转成稳定服务错误。所有拒绝都是同一码，消息说明具体字段。
fn reject(message: impl Into<String>) -> ServiceError {
    ServiceError::new(ServiceErrorCode::SshRequestRejected, message)
        .with_hint("按提示修正后重新保存；TaoVM 不会自动改写你填写的地址或指纹")
}

/// 检测取消的专用错误：表单已落盘，但检测结果没有写入，不能沿用
/// 「未写入任何更改」的通用取消提示。
fn probe_cancelled() -> ServiceError {
    ServiceError::new(ServiceErrorCode::Cancelled, "检测已取消")
        .with_hint("连接设置已保存；本次检测结果未写入，可重新检测")
}

/// 合并主机指纹。首次固定需要用户确认；替换已固定值需要「已对照」与
/// 「同意替换」两个独立确认，缺一不可。
fn merge_host_key(
    existing: &SshRecord,
    draft: &ConnectionDraft,
    now: Timestamp,
) -> Result<Option<SshHostKey>, ServiceError> {
    let text = draft.host_key.trim();
    if text.is_empty() {
        return Ok(existing.host_key.clone());
    }
    let fingerprint = parse_host_key_fingerprint(text).map_err(reject)?;
    match &existing.host_key {
        Some(pinned) if pinned.fingerprint == fingerprint => Ok(Some(pinned.clone())),
        Some(pinned) => {
            if !draft.host_key_confirmed {
                return Err(reject("新指纹还没有核对；先对照来宾终端的输出确认")
                    .with_hint(format!("当前已固定的是 {}", pinned.fingerprint)));
            }
            if !draft.replace_host_key {
                return Err(reject("主机指纹与已记录的不一致，已拒绝覆盖"));
            }
            Ok(Some(SshHostKey {
                fingerprint,
                confirmed_at: now,
            }))
        }
        None => {
            if !draft.host_key_confirmed {
                return Err(reject("首次固定主机指纹前，需要你对照来宾输出确认"));
            }
            Ok(Some(SshHostKey {
                fingerprint,
                confirmed_at: now,
            }))
        }
    }
}

/// 检测记录转展示值。记录可能被手工编辑，对端文本再净化一次；
/// 固定文案保持中文，只有对端提供的片段受限制。
fn probe_view(record: &SshProbeRecord) -> SshProbeView {
    let (banner, detail) = match &record.outcome {
        SshProbeOutcome::SshService { banner } => {
            let banner = sanitize_peer_text(banner, 96);
            (Some(banner.clone()), format!("SSH 服务已应答：{banner}"))
        }
        SshProbeOutcome::NotSsh { preview } => {
            let preview = sanitize_peer_text(preview, 60);
            (None, format!("端口有响应，但首行不是 SSH 标识：{preview}"))
        }
        other => (None, other.detail()),
    };
    SshProbeView {
        at: record.at,
        elapsed_ms: record.elapsed_ms,
        outcome: probe_outcome_code(&record.outcome).to_owned(),
        detail,
        ssh_answered: record.outcome.is_ssh_service(),
        banner,
    }
}

/// 检测结果的稳定文本码，供界面样式与后续 MCP 分支使用。
fn probe_outcome_code(outcome: &SshProbeOutcome) -> &'static str {
    match outcome {
        SshProbeOutcome::SshService { .. } => "ssh_service",
        SshProbeOutcome::NotSsh { .. } => "not_ssh",
        SshProbeOutcome::Refused => "refused",
        SshProbeOutcome::TimedOut => "timed_out",
        SshProbeOutcome::Unreachable { .. } => "unreachable",
        SshProbeOutcome::Cancelled => "cancelled",
    }
}

/// 状态换算。这里刻意不把「端口通」当成「SSH 可用」，也不把「已固定指纹」
/// 当成「指纹匹配」或「登录成功」。只有来源、服务应答与指纹匹配同时成立，
/// 且全部属于本次会话的同一份配置，才返回「已就绪」。
fn status_view(
    machine_id: MachineId,
    context: &SshConnectionContext,
    record: &SshRecord,
    facts: &SessionFacts,
    address_problem: Option<&str>,
    address_verified: bool,
) -> SshStatusView {
    let make = |code: SshStatus, detail: String, next_step: Option<&str>| SshStatusView {
        code,
        label: code.label().to_owned(),
        detail,
        next_step: next_step.map(str::to_owned),
        ready: code.is_ready(),
    };
    if !record.enabled {
        return make(
            SshStatus::Disabled,
            "远程登录默认关闭；关闭状态下 TaoVM 不检测端口，也不访问网络".to_owned(),
            Some("需要时开启，再填写地址与来宾用户"),
        );
    }
    let Some(endpoint) = &record.endpoint else {
        let detail = address_problem
            .map(str::to_owned)
            .unwrap_or_else(|| "还没有可用的连接地址".to_owned());
        return make(
            SshStatus::NeedsAddress,
            detail,
            Some(match draft_source(record) {
                SshAddressSource::NatLoopbackForward => {
                    "NAT 上游未提供端口转发；只有引擎回报了回环转发后才填写宿主端口，TaoVM 不默认 22 可用"
                }
                SshAddressSource::GuestAddress => "填写来宾在桥接/仅主机网络中的 IPv4 地址与端口",
            }),
        );
    };
    if let Some(problem) = address_problem {
        return make(
            SshStatus::UnsupportedNetwork,
            problem.to_owned(),
            Some("按当前网络模式选择可用的地址来源"),
        );
    }
    if parse_username(&record.username).is_err() {
        return make(
            SshStatus::NeedsUsername,
            "还没有填写合法的来宾用户".to_owned(),
            Some("填写来宾内部存在的用户名，例如 developer"),
        );
    }
    if !address_verified {
        return match endpoint.source {
            SshAddressSource::NatLoopbackForward => {
                let detail = match (
                    context.launch_generation,
                    context.reported_forwards.is_empty(),
                ) {
                    (None, _) => format!(
                        "没有已验证的受控运行会话，不能确认 127.0.0.1:{} 是这台来宾的回环监听（未核验机器/代次/监听归属）",
                        endpoint.port
                    ),
                    (Some(_), false)
                        if context
                            .reported_forwards
                            .iter()
                            .all(|forward| forward.machine_id != machine_id) =>
                    {
                        "引擎报告的回环转发属于其它虚拟机，已忽略".to_owned()
                    }
                    (Some(generation), false)
                        if context
                            .reported_forwards
                            .iter()
                            .all(|forward| forward.launch_generation != generation) =>
                    {
                        format!("引擎报告的转发不属于本次已验证启动代次 {generation}")
                    }
                    _ => format!(
                        "未得到受控会话确认：机器、代次、回环监听归属与目标端口 127.0.0.1:{} 中至少一项未核验；「已观察到监听」不能当成「已确认」（本机端口应答也不能证明它属于来宾）",
                        endpoint.port
                    ),
                };
                make(
                    SshStatus::AddressUnverified,
                    detail,
                    Some(
                        "需要本进程受控会话确认该转发（端口占用 + QEMU 自报）；若已失去控制通道，重启该虚拟机恢复受控会话后再检测；TaoVM 不会把“已观察到”或用户声明的端口当成已确认来源",
                    ),
                )
            }
            SshAddressSource::GuestAddress => make(
                SshStatus::AddressUnverified,
                format!(
                    "{} 是你填写的来宾地址，但还没有确认它属于这台虚拟机",
                    endpoint.socket()
                ),
                Some("确认该地址属于这台来宾后再检测"),
            ),
        };
    }
    if record.host_key.is_none() {
        return make(
            SshStatus::NeedsHostKey,
            format!("连接地址 {} 已填写，但主机指纹尚未核对", endpoint.socket()),
            Some("在来宾终端读取指纹，抄回并勾选「已对照来宾输出」后保存"),
        );
    }
    if facts.fingerprint_matched_at.is_none() {
        return make(
            SshStatus::NeedsFingerprintMatch,
            "主机指纹已固定，但本次运行还没有确认客户端看到的主机密钥与之一致".to_owned(),
            Some("在你的 SSH 客户端连接时核对指纹，然后在本页确认匹配"),
        );
    }
    match facts.probe.as_ref() {
        Some(probe) if probe.outcome.is_ssh_service() => make(
            SshStatus::Ready,
            format!(
                "{}：本次运行内服务已应答，且指纹匹配已由你确认",
                endpoint.socket()
            ),
            None,
        ),
        Some(probe) if matches!(probe.outcome, SshProbeOutcome::NotSsh { .. }) => make(
            SshStatus::NotSsh,
            probe.outcome.detail(),
            Some("确认该端口是 SSH；检查是否把其它服务端口填成了 SSH"),
        ),
        Some(probe) => make(
            SshStatus::Unreachable,
            probe.outcome.detail(),
            Some("确认虚拟机已启动、来宾已开启 SSH，并且回环转发/地址仍然有效，然后重新检测"),
        ),
        None => make(
            SshStatus::NotChecked,
            "地址、用户、指纹与指纹匹配都已就绪；本次运行尚未检测当前端口".to_owned(),
            Some("点击「保存并检测」确认来宾 SSH 是否应答"),
        ),
    }
}

/// 五项固定清单：服务应答、已固定指纹、指纹匹配、登录、持久性。
/// 指纹匹配与登录都只记录用户确认，未确认时保持「待处理」。
fn checklist(record: &SshRecord, facts: &SessionFacts) -> Vec<SshChecklistItem> {
    let service = match facts.probe.as_ref() {
        Some(probe) if probe.outcome.is_ssh_service() => SshChecklistItem {
            id: SshChecklistId::Service,
            label: "SSH 服务应答".to_owned(),
            state: SshChecklistState::Done,
            detail: probe.outcome.detail(),
        },
        Some(probe) => SshChecklistItem {
            id: SshChecklistId::Service,
            label: "SSH 服务应答".to_owned(),
            state: SshChecklistState::Warning,
            detail: probe.outcome.detail(),
        },
        None => SshChecklistItem {
            id: SshChecklistId::Service,
            label: "SSH 服务应答".to_owned(),
            state: SshChecklistState::Pending,
            detail: "本次运行尚未检测；TaoVM 不假设 22 端口已开启".to_owned(),
        },
    };
    let host_key = match &record.host_key {
        Some(key) => SshChecklistItem {
            id: SshChecklistId::HostKey,
            label: "已固定指纹".to_owned(),
            state: SshChecklistState::Done,
            detail: format!("已记录 {}", key.fingerprint),
        },
        None => SshChecklistItem {
            id: SshChecklistId::HostKey,
            label: "已固定指纹".to_owned(),
            state: SshChecklistState::Pending,
            detail: "需要你从来宾终端抄录并核对；TaoVM 不会自动信任".to_owned(),
        },
    };
    let fingerprint_match = match facts.fingerprint_matched_at {
        Some(_) => SshChecklistItem {
            id: SshChecklistId::FingerprintMatch,
            label: "指纹匹配".to_owned(),
            state: SshChecklistState::Done,
            detail: "已由你确认：本次连接的主机密钥与记录一致".to_owned(),
        },
        None => SshChecklistItem {
            id: SshChecklistId::FingerprintMatch,
            label: "指纹匹配".to_owned(),
            state: SshChecklistState::Pending,
            detail: "TaoVM 不执行 SSH 握手，无法自动比对；请在你的客户端核对后确认".to_owned(),
        },
    };
    let login = match facts.login_confirmed_at {
        Some(at) => SshChecklistItem {
            id: SshChecklistId::Login,
            label: "登录验证".to_owned(),
            state: SshChecklistState::Done,
            detail: format!("已由你确认（Unix 毫秒 {at}）；TaoVM 未执行登录"),
        },
        None => SshChecklistItem {
            id: SshChecklistId::Login,
            label: "登录验证".to_owned(),
            state: SshChecklistState::Pending,
            detail: "在你的 SSH 客户端中登录成功后手动确认；TaoVM 不收集密码".to_owned(),
        },
    };
    let persistence = match record.persistence {
        SshServicePersistence::Unspecified => SshChecklistItem {
            id: SshChecklistId::Persistence,
            label: "服务持久性".to_owned(),
            state: SshChecklistState::Pending,
            detail: "还没有声明来宾服务是临时还是持久".to_owned(),
        },
        declared => SshChecklistItem {
            id: SshChecklistId::Persistence,
            label: "服务持久性".to_owned(),
            state: SshChecklistState::Done,
            detail: format!(
                "按你的声明：{}；TaoVM 无法从宿主确认该设置",
                declared.label()
            ),
        },
    };
    vec![service, host_key, fingerprint_match, login, persistence]
}

/// 固定说明。它们是产品边界，不随表单内容变化，也不含用户输入。
fn notes(context: &SshConnectionContext, record: &SshRecord) -> Vec<String> {
    let mut notes = vec![
        "TaoVM 只连接你为这台虚拟机填写的单个地址，不扫描网段，也不尝试用户名或密码。".to_owned(),
        "连接命令与 Kerminal 链接只用于复制和打开，TaoVM 不会自动执行或粘贴开启命令。".to_owned(),
        "登录在系统 SSH 客户端中完成；TaoVM 不收集密码，也不把密码写进命令、链接或日志。"
            .to_owned(),
        "服务应答、指纹匹配和登录确认只在本进程运行内有效；重启或修改配置后需要重新确认。"
            .to_owned(),
        "切换网络模式、更换桥接网卡或引擎转发报告变化时会清空本会话验证；切回原网络也不会恢复旧结论。"
            .to_owned(),
        "TaoVM 不执行 SSH 握手，无法自动比对主机密钥；指纹匹配必须由你在客户端核对后确认。"
            .to_owned(),
    ];
    if matches!(context.network, NetworkMode::Nat) {
        notes.push(
            "NAT 回环转发由引擎创建并回报；报告必须绑定这台机器与本次已验证启动代次，同端口跨机器或跨启动都不算同一转发。"
                .to_owned(),
        );
    }
    if record.host_key.is_some() {
        notes.push("固定指纹只代表你记录过该值，不代表本次连接已经匹配。".to_owned());
    }
    notes
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ports::{StoreError, StoreErrorCode};
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// 43 个 Base64 字符是 SHA256 指纹去掉前缀与填充后的固定长度。
    const FINGERPRINT: &str = "SHA256:0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefg";
    /// 用于「指纹变化」分支的第二个合法指纹。
    const OTHER_FINGERPRINT: &str = "SHA256:ZYXWVUTSRQPONMLKJIHGFEDCBA9876543210zyxwvut";
    /// 测试使用的已验证启动代次；0 视为未知，因此用非零值。
    const LAUNCH: u64 = 7;

    /// 构造带引擎报告的 NAT 上下文：报告绑定机器与启动代次。
    fn nat_report_context(machine: MachineId, generation: u64, port: u16) -> SshConnectionContext {
        SshConnectionContext::new(GuestFamily::Macos, NetworkMode::Nat)
            .with_launch_generation(Some(generation))
            .with_reported_forward(SshReportedForward::loopback(machine, generation, port))
    }

    /// 内存记录存储。测试只验证合并与校验逻辑，不写真实文件。
    #[derive(Default)]
    struct MemoryStore {
        records: Mutex<HashMap<MachineId, SshRecord>>,
        saves: AtomicUsize,
    }

    impl SshRecordStore for MemoryStore {
        fn load(&self, machine: MachineId) -> Result<Option<SshRecord>, StoreError> {
            Ok(self.records.lock().unwrap().get(&machine).cloned())
        }

        fn save(&self, machine: MachineId, record: &SshRecord) -> Result<(), StoreError> {
            self.saves.fetch_add(1, Ordering::SeqCst);
            self.records.lock().unwrap().insert(machine, record.clone());
            Ok(())
        }
    }

    /// 固定步进时钟：每次读取前进 10 ms，使耗时与会话标识断言不依赖墙钟。
    struct StepClock(Mutex<i64>);

    impl Clock for StepClock {
        fn now(&self) -> Timestamp {
            let mut value = self.0.lock().unwrap();
            *value += 10;
            Timestamp::from_millis(*value)
        }
    }

    /// 可编程探测器。它绝不建立真实连接，避免测试触碰宿主网络。
    struct FakeProbe {
        outcomes: Mutex<Vec<SshProbeOutcome>>,
        seen: Mutex<Vec<SshEndpoint>>,
        calls: AtomicUsize,
    }

    impl FakeProbe {
        fn with(outcomes: Vec<SshProbeOutcome>) -> Self {
            Self {
                outcomes: Mutex::new(outcomes),
                seen: Mutex::new(Vec::new()),
                calls: AtomicUsize::new(0),
            }
        }
    }

    impl SshServiceProbe for FakeProbe {
        fn probe(&self, endpoint: &SshEndpoint, cancel: &CancelToken) -> SshProbeOutcome {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.seen.lock().unwrap().push(endpoint.clone());
            if cancel.is_cancelled() {
                return SshProbeOutcome::Cancelled;
            }
            self.outcomes
                .lock()
                .unwrap()
                .pop()
                .unwrap_or(SshProbeOutcome::Refused)
        }
    }

    struct Fixture {
        service: SshConnectionService,
        store: Arc<MemoryStore>,
        probe: Arc<FakeProbe>,
        machine: MachineId,
        context: SshConnectionContext,
    }

    impl Fixture {
        /// 先用固定机器与上下文构造夹具；需要把机器标识写入引擎报告时使用
        /// [`Fixture::with_context`]。
        fn new(context: SshConnectionContext, outcomes: Vec<SshProbeOutcome>) -> Self {
            Self::build(MachineId::new_v4(), context, outcomes)
        }

        /// 先分配机器标识，再由闭包构造上下文；引擎报告必须携带同一机器标识。
        fn with_context(
            build_context: impl FnOnce(MachineId) -> SshConnectionContext,
            outcomes: Vec<SshProbeOutcome>,
        ) -> Self {
            let machine = MachineId::new_v4();
            let context = build_context(machine);
            Self::build(machine, context, outcomes)
        }

        fn build(
            machine: MachineId,
            context: SshConnectionContext,
            outcomes: Vec<SshProbeOutcome>,
        ) -> Self {
            let store = Arc::new(MemoryStore::default());
            let probe = Arc::new(FakeProbe::with(outcomes));
            let service = SshConnectionService::new(
                store.clone(),
                probe.clone(),
                Arc::new(StepClock(Mutex::new(0))),
            );
            Self {
                service,
                store,
                probe,
                machine,
                context,
            }
        }

        /// NAT 上下文，但不附带引擎转发报告：默认路径只能停在「来源未确认」。
        fn nat_without_report() -> Self {
            Self::new(
                SshConnectionContext::new(GuestFamily::Macos, NetworkMode::Nat),
                Vec::new(),
            )
        }

        /// NAT 上下文，附带与配置一致的引擎回环转发报告。
        fn nat_with_report(port: u16) -> Self {
            Self::with_context(
                |machine| nat_report_context(machine, LAUNCH, port),
                Vec::new(),
            )
        }

        fn bridged() -> Self {
            Self::new(
                SshConnectionContext::new(
                    GuestFamily::Macos,
                    NetworkMode::bridged("Ethernet").unwrap(),
                ),
                Vec::new(),
            )
        }

        fn load(&self) -> SshConnectionView {
            self.service.load(self.machine, &self.context).unwrap()
        }

        fn save(&self, draft: &ConnectionDraft) -> Result<SshConnectionView, ServiceError> {
            self.service.save(self.machine, &self.context, draft)
        }

        fn probe(
            &self,
            draft: &ConnectionDraft,
            cancel: &CancelToken,
        ) -> Result<SshConnectionView, ServiceError> {
            self.service
                .probe(self.machine, &self.context, draft, cancel)
        }

        fn confirm(
            &self,
            draft: &ConnectionDraft,
            confirmation: SshConfirmation,
        ) -> Result<SshConnectionView, ServiceError> {
            self.service
                .confirm(self.machine, &self.context, draft, confirmation)
        }
    }

    /// 完整的 NAT 表单：地址、用户与已确认指纹都已填写。
    fn ready_draft() -> ConnectionDraft {
        ConnectionDraft {
            enabled: true,
            source: SshAddressSource::NatLoopbackForward,
            host: String::new(),
            port: "2222".to_owned(),
            username: "developer".to_owned(),
            identity_file: String::new(),
            host_key: FINGERPRINT.to_owned(),
            host_key_confirmed: true,
            replace_host_key: false,
            persistence: SshServicePersistence::Persistent,
        }
    }

    /// 桥接来宾地址表单。
    fn guest_draft(host: &str, port: &str) -> ConnectionDraft {
        ConnectionDraft {
            enabled: true,
            source: SshAddressSource::GuestAddress,
            host: host.to_owned(),
            port: port.to_owned(),
            username: "developer".to_owned(),
            identity_file: String::new(),
            host_key: FINGERPRINT.to_owned(),
            host_key_confirmed: true,
            replace_host_key: false,
            persistence: SshServicePersistence::Persistent,
        }
    }

    #[test]
    /// 首次使用必须完全关闭，且读取快照不会碰网络。
    fn default_is_disabled_and_never_probes() {
        let fixture = Fixture::nat_without_report();
        let view = fixture.load();
        assert!(!view.enabled);
        assert_eq!(view.status.code, SshStatus::Disabled);
        assert!(!view.status.ready);
        assert!(view.command.is_none());
        assert!(view.kerminal_link.is_none());
        assert!(view.session > 0);
        assert_eq!(fixture.probe.calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    /// NAT 没有引擎转发报告时，即使本机端口应答也不能就绪。
    fn nat_without_a_report_is_never_ready_even_when_the_port_answers() {
        let fixture = Fixture::new(
            SshConnectionContext::new(GuestFamily::Macos, NetworkMode::Nat),
            vec![SshProbeOutcome::SshService {
                banner: "SSH-2.0-HostFixture".to_owned(),
            }],
        );
        let view = fixture.probe(&ready_draft(), &CancelToken::new()).unwrap();
        assert!(!view.address_verified);
        assert_eq!(view.status.code, SshStatus::AddressUnverified);
        assert!(!view.status.ready);
        assert!(view.last_probe.is_some());
        assert_eq!(fixture.probe.calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    /// NAT 来源只有在「引擎报告匹配 + 指纹匹配确认 + 本会话服务应答」后才就绪。
    fn nat_with_matching_report_reaches_ready_after_fingerprint_match() {
        let fixture = Fixture::with_context(
            |machine| nat_report_context(machine, LAUNCH, 2222),
            vec![SshProbeOutcome::SshService {
                banner: "SSH-2.0-OpenSSH_9.8".to_owned(),
            }],
        );
        let saved = fixture.save(&ready_draft()).unwrap();
        assert!(saved.address_verified);
        assert_eq!(saved.status.code, SshStatus::NeedsFingerprintMatch);

        let matched = fixture
            .confirm(&ready_draft(), SshConfirmation::FingerprintMatch)
            .unwrap();
        assert!(matched.fingerprint_matched_at.is_some());
        assert_eq!(matched.status.code, SshStatus::NotChecked);

        let ready = fixture.probe(&ready_draft(), &CancelToken::new()).unwrap();
        assert_eq!(ready.status.code, SshStatus::Ready);
        assert!(ready.status.ready);
        assert!(ready.last_probe.as_ref().unwrap().ssh_answered);
        assert_eq!(
            fixture.probe.seen.lock().unwrap()[0].socket(),
            "127.0.0.1:2222"
        );
    }

    #[test]
    /// 引擎报告的端口与配置不一致时，来源仍未确认。
    fn nat_report_for_another_port_does_not_verify() {
        let fixture = Fixture::with_context(
            |machine| nat_report_context(machine, LAUNCH, 2223),
            Vec::new(),
        );
        let view = fixture.save(&ready_draft()).unwrap();
        assert!(!view.address_verified);
        assert_eq!(view.status.code, SshStatus::AddressUnverified);
    }

    #[test]
    /// 来宾地址必须由用户确认归属，并按顺序完成指纹匹配后再检测。
    fn bridged_guest_address_requires_confirmation_then_match() {
        let fixture = Fixture::new(
            SshConnectionContext::new(
                GuestFamily::Macos,
                NetworkMode::bridged("Ethernet").unwrap(),
            ),
            vec![SshProbeOutcome::SshService {
                banner: "SSH-2.0-GuestFixture".to_owned(),
            }],
        );
        let draft = guest_draft("192.168.1.32", "22");
        let saved = fixture.save(&draft).unwrap();
        assert_eq!(saved.status.code, SshStatus::AddressUnverified);

        let confirmed = fixture.confirm(&draft, SshConfirmation::Address).unwrap();
        assert!(confirmed.address_verified);
        assert!(confirmed.address_confirmed_at.is_some());
        assert_eq!(confirmed.status.code, SshStatus::NeedsFingerprintMatch);

        fixture
            .confirm(&draft, SshConfirmation::FingerprintMatch)
            .unwrap();
        let ready = fixture.probe(&draft, &CancelToken::new()).unwrap();
        assert_eq!(ready.status.code, SshStatus::Ready);
    }

    #[test]
    /// 来宾地址不能是宿主回环、未指定或广播地址，保存阶段即拒绝。
    fn guest_loopback_or_unspecified_is_rejected() {
        for host in ["127.0.0.1", "127.1.2.3", "0.0.0.0", "255.255.255.255"] {
            assert!(parse_guest_host(host).is_err(), "{host} must be rejected");
        }
        assert!(parse_guest_host("192.168.1.32").is_ok());

        let fixture = Fixture::bridged();
        let draft = guest_draft("127.0.0.1", "22");
        let error = fixture.save(&draft).unwrap_err();
        assert_eq!(error.code(), ServiceErrorCode::SshRequestRejected);
        assert_eq!(fixture.store.saves.load(Ordering::SeqCst), 0);
    }

    #[test]
    /// NAT 回环转发只能由引擎报告确认，用户不能代替引擎确认归属。
    fn confirm_address_rejects_nat() {
        let fixture = Fixture::nat_with_report(2222);
        fixture.save(&ready_draft()).unwrap();
        let error = fixture
            .confirm(&ready_draft(), SshConfirmation::Address)
            .unwrap_err();
        assert_eq!(error.code(), ServiceErrorCode::SshRequestRejected);
        assert!(error.message().contains("引擎报告"));
    }

    #[test]
    /// 网络模式与来源不相容时，检测不得建立任何连接。
    fn unsupported_network_never_probes() {
        let fixture = Fixture::bridged();
        let view = fixture.probe(&ready_draft(), &CancelToken::new()).unwrap();
        assert_eq!(view.status.code, SshStatus::UnsupportedNetwork);
        assert_eq!(fixture.probe.calls.load(Ordering::SeqCst), 0);

        let disconnected = Fixture::new(
            SshConnectionContext::new(GuestFamily::Linux, NetworkMode::Disconnected),
            Vec::new(),
        );
        let view = disconnected
            .probe(&guest_draft("192.168.1.32", "22"), &CancelToken::new())
            .unwrap();
        assert_eq!(view.status.code, SshStatus::UnsupportedNetwork);
        assert_eq!(disconnected.probe.calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    /// 替换已固定指纹必须分别确认「已对照」与「同意替换」。
    fn fingerprint_replacement_needs_two_separate_confirmations() {
        let fixture = Fixture::nat_with_report(2222);
        fixture.save(&ready_draft()).unwrap();

        let mut confirmed_only = ready_draft();
        confirmed_only.host_key = OTHER_FINGERPRINT.to_owned();
        confirmed_only.host_key_confirmed = true;
        confirmed_only.replace_host_key = false;
        assert_eq!(
            fixture.save(&confirmed_only).unwrap_err().code(),
            ServiceErrorCode::SshRequestRejected
        );
        assert_eq!(fixture.load().host_key.unwrap().fingerprint, FINGERPRINT);

        let mut replace_only = confirmed_only.clone();
        replace_only.host_key_confirmed = false;
        replace_only.replace_host_key = true;
        assert_eq!(
            fixture.save(&replace_only).unwrap_err().code(),
            ServiceErrorCode::SshRequestRejected
        );

        let mut both = confirmed_only.clone();
        both.replace_host_key = true;
        let view = fixture.save(&both).unwrap();
        assert_eq!(view.host_key.unwrap().fingerprint, OTHER_FINGERPRINT);
    }

    #[test]
    /// 登录必须建立在本次会话的指纹匹配之上，并能被显式清除。
    fn login_requires_fingerprint_match() {
        let fixture = Fixture::nat_with_report(2222);
        fixture.save(&ready_draft()).unwrap();
        let error = fixture
            .confirm(&ready_draft(), SshConfirmation::Login)
            .unwrap_err();
        assert_eq!(error.code(), ServiceErrorCode::SshRequestRejected);
        assert!(error.message().contains("指纹匹配"));

        fixture
            .confirm(&ready_draft(), SshConfirmation::FingerprintMatch)
            .unwrap();
        let logged = fixture
            .confirm(&ready_draft(), SshConfirmation::Login)
            .unwrap();
        assert!(logged.login_confirmed_at.is_some());
        let cleared = fixture
            .confirm(&ready_draft(), SshConfirmation::ClearLogin)
            .unwrap();
        assert!(cleared.login_confirmed_at.is_none());
    }

    #[test]
    /// 任何配置变化都会清空本次会话的检测、匹配与登录事实。
    fn config_change_clears_session_facts() {
        let fixture = Fixture::with_context(
            |machine| nat_report_context(machine, LAUNCH, 2222),
            vec![SshProbeOutcome::SshService {
                banner: "SSH-2.0-Test".to_owned(),
            }],
        );
        fixture.save(&ready_draft()).unwrap();
        fixture
            .confirm(&ready_draft(), SshConfirmation::FingerprintMatch)
            .unwrap();
        fixture.probe(&ready_draft(), &CancelToken::new()).unwrap();
        fixture
            .confirm(&ready_draft(), SshConfirmation::Login)
            .unwrap();

        let mut changed = ready_draft();
        changed.port = "2223".to_owned();
        let view = fixture.save(&changed).unwrap();
        assert!(view.last_probe.is_none());
        assert!(view.fingerprint_matched_at.is_none());
        assert!(view.login_confirmed_at.is_none());
        assert_eq!(view.status.code, SshStatus::AddressUnverified);
    }

    #[test]
    /// 会话事实不落盘：新建服务实例等同于重启，旧验证全部不可见。
    fn restart_clears_session_facts() {
        let fixture = Fixture::with_context(
            |machine| nat_report_context(machine, LAUNCH, 2222),
            vec![SshProbeOutcome::SshService {
                banner: "SSH-2.0-Test".to_owned(),
            }],
        );
        fixture.save(&ready_draft()).unwrap();
        fixture
            .confirm(&ready_draft(), SshConfirmation::FingerprintMatch)
            .unwrap();
        fixture.probe(&ready_draft(), &CancelToken::new()).unwrap();
        fixture
            .confirm(&ready_draft(), SshConfirmation::Login)
            .unwrap();

        let restarted = SshConnectionService::new(
            fixture.store.clone(),
            fixture.probe.clone(),
            Arc::new(StepClock(Mutex::new(100))),
        );
        let view = restarted.load(fixture.machine, &fixture.context).unwrap();
        assert!(view.last_probe.is_none());
        assert!(view.fingerprint_matched_at.is_none());
        assert!(view.login_confirmed_at.is_none());
        assert_eq!(view.status.code, SshStatus::NeedsFingerprintMatch);
        assert!(!view.status.ready);
        // 配置与已固定指纹仍然保留。
        assert!(view.host_key.is_some());
        assert!(view.address_verified);
    }

    #[test]
    /// 关闭再开启也会清空会话验证，不能沿用关闭前的「已就绪」。
    fn disable_clears_session_facts() {
        let fixture = Fixture::with_context(
            |machine| nat_report_context(machine, LAUNCH, 2222),
            vec![SshProbeOutcome::SshService {
                banner: "SSH-2.0-Test".to_owned(),
            }],
        );
        fixture.save(&ready_draft()).unwrap();
        fixture
            .confirm(&ready_draft(), SshConfirmation::FingerprintMatch)
            .unwrap();
        fixture.probe(&ready_draft(), &CancelToken::new()).unwrap();

        let mut disabled = ready_draft();
        disabled.enabled = false;
        fixture.save(&disabled).unwrap();
        let view = fixture.save(&ready_draft()).unwrap();
        assert!(view.last_probe.is_none());
        assert!(view.fingerprint_matched_at.is_none());
        assert_eq!(view.status.code, SshStatus::NeedsFingerprintMatch);
    }

    #[test]
    /// 已取消的检测不得写入任何结果；表单本身已保存，提示也必须说明这一点。
    fn cancelled_probe_does_not_write_and_reports_saved() {
        let fixture = Fixture::nat_with_report(2222);
        let cancel = CancelToken::new();
        cancel.cancel();
        let error = fixture.probe(&ready_draft(), &cancel).unwrap_err();
        assert_eq!(error.code(), ServiceErrorCode::Cancelled);
        assert!(
            error
                .hint()
                .is_some_and(|hint| hint.contains("连接设置已保存"))
        );
        let view = fixture.load();
        assert!(view.last_probe.is_none());
        assert_eq!(view.status.code, SshStatus::NeedsFingerprintMatch);
        assert_eq!(fixture.probe.calls.load(Ordering::SeqCst), 0);
        assert!(
            fixture
                .store
                .records
                .lock()
                .unwrap()
                .contains_key(&fixture.machine)
        );
    }

    #[test]
    /// NAT 端口为空时只声明「地址未配置」，不默认 22，也不探测。
    fn missing_endpoint_never_assumes_port() {
        let fixture = Fixture::nat_without_report();
        let draft = ConnectionDraft {
            enabled: true,
            host_key: FINGERPRINT.to_owned(),
            host_key_confirmed: true,
            ..ConnectionDraft::default()
        };
        let view = fixture.save(&draft).unwrap();
        assert_eq!(view.status.code, SshStatus::NeedsAddress);
        assert!(view.address.is_none());
        assert!(view.command.is_none());
        assert!(
            view.notes
                .iter()
                .any(|note| note.contains("同端口跨机器或跨启动都不算同一转发"))
        );
    }

    #[test]
    /// 关闭状态不暴露命令与链接，即使记录里仍保留了地址与用户。
    fn disabled_connection_exposes_no_command_or_link() {
        let fixture = Fixture::nat_with_report(2222);
        let mut draft = ready_draft();
        draft.enabled = false;
        let view = fixture.save(&draft).unwrap();
        assert!(view.command.is_none());
        assert!(view.kerminal_link.is_none());
        assert!(view.address.is_some());
        assert!(view.host_key.is_some());
    }

    #[test]
    /// 输入校验拒绝会破坏命令或链接的字符；不靠后续拼接兜底。
    fn validators_reject_unsafe_input() {
        assert!(parse_username("developer").is_ok());
        assert!(parse_username("dev.eloper_1-x").is_ok());
        assert!(parse_username("-oProxyCommand=calc").is_err());
        assert!(parse_username("dev user").is_err());
        assert!(parse_username("dev@host").is_err());
        assert!(parse_username("dev\nuser").is_err());
        assert!(parse_username(&"a".repeat(MAX_SSH_USERNAME + 1)).is_err());

        assert_eq!(parse_port("22").unwrap(), 22);
        assert!(parse_port("0").is_err());
        assert!(parse_port("65536").is_err());
        assert!(parse_port("ssh").is_err());

        assert_eq!(parse_guest_host("192.168.1.32").unwrap(), "192.168.1.32");
        assert!(parse_guest_host("localhost").is_err());
        assert!(parse_guest_host("10.0.0.256").is_err());
        assert!(parse_guest_host("10.0.0").is_err());
        assert!(parse_guest_host("010.0.0.1").is_err());
        assert!(parse_guest_host("::1").is_err());

        assert!(parse_identity_file("").unwrap().is_none());
        assert!(parse_identity_file("C:\\keys\\id_ed25519").is_ok());
        assert!(parse_identity_file("/home/dev/.ssh/id_ed25519").is_ok());
        assert!(parse_identity_file("id_ed25519").is_err());
        assert!(parse_identity_file("C:\\keys\\id\nshell").is_err());
        // $()、反引号与单引号由 PowerShell 单引号引用处理，输入阶段不再拒绝。
        assert!(parse_identity_file("C:\\keys\\$(calc)\\id").is_ok());
        assert!(parse_identity_file("C:\\keys\\a'b").is_ok());

        assert_eq!(
            parse_host_key_fingerprint(FINGERPRINT).unwrap(),
            FINGERPRINT
        );
        let ssh_keygen_line =
            "256 SHA256:0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefg dev@mac (ED25519)";
        assert_eq!(
            parse_host_key_fingerprint(ssh_keygen_line).unwrap(),
            FINGERPRINT
        );
        assert!(parse_host_key_fingerprint("MD5:aa:bb:cc").is_err());
        assert!(parse_host_key_fingerprint("SHA256:short").is_err());
        assert!(parse_host_key_fingerprint("sha256:lowercase").is_err());
    }

    #[test]
    /// 复制的命令按 PowerShell 7 单引号规则引用，`$()` 与反引号不会执行。
    fn ssh_command_uses_powershell_single_quote() {
        let endpoint = SshEndpoint {
            source: SshAddressSource::NatLoopbackForward,
            host: SSH_LOOPBACK_HOST.to_owned(),
            port: 2222,
        };
        assert_eq!(
            build_ssh_command(&endpoint, "developer", Some("C:\\keys\\id_ed25519")),
            "ssh -p 2222 -i 'C:\\keys\\id_ed25519' developer@127.0.0.1"
        );
        assert_eq!(
            build_ssh_command(&endpoint, "developer", Some("C:\\keys\\$(calc)\\id")),
            "ssh -p 2222 -i 'C:\\keys\\$(calc)\\id' developer@127.0.0.1"
        );
        assert_eq!(
            build_ssh_command(&endpoint, "developer", Some("C:\\keys\\a'b")),
            "ssh -p 2222 -i 'C:\\keys\\a''b' developer@127.0.0.1"
        );
        assert_eq!(ps_single_quote("a`b;c"), "'a`b;c'");
    }

    #[test]
    /// 对端首行是外来输入：只保留可打印字符并限长。
    fn peer_text_is_sanitized() {
        assert_eq!(
            sanitize_peer_text("SSH-2.0-Test\u{1b}[31m\r\n", 32),
            "SSH-2.0-Test[31m"
        );
        assert_eq!(sanitize_peer_text("a  b", 32), "a b");
        assert_eq!(sanitize_peer_text("abcdef", 3), "abc");
    }

    #[test]
    /// 开启步骤必须同时给出临时与持久命令，且不含任何用户输入。
    fn guide_has_temporary_and_persistent_steps_without_user_data() {
        for family in [GuestFamily::Macos, GuestFamily::Windows, GuestFamily::Linux] {
            let steps = guide_steps(family);
            assert!(steps.iter().any(|step| {
                step.persistence == Some(SshServicePersistence::Temporary) && step.command.is_some()
            }));
            assert!(steps.iter().any(|step| {
                step.persistence == Some(SshServicePersistence::Persistent)
                    && step.command.is_some()
            }));
            assert!(steps.iter().any(|step| {
                step.command
                    .as_deref()
                    .is_some_and(|c| c.contains("ssh-keygen -lf"))
            }));
            assert!(
                steps
                    .iter()
                    .filter_map(|step| step.command.as_deref())
                    .all(|command| !command.contains("developer"))
            );
        }
    }

    #[test]
    /// 记录序列化只含配置与指纹，不含检测、匹配或登录事实。
    fn records_round_trip_without_session_facts() {
        let fixture = Fixture::nat_with_report(2222);
        fixture.save(&ready_draft()).unwrap();
        fixture
            .confirm(&ready_draft(), SshConfirmation::FingerprintMatch)
            .unwrap();
        let record = fixture.store.records.lock().unwrap()[&fixture.machine].clone();
        let json = serde_json::to_string(&record).unwrap();
        assert!(!json.contains("last_probe"));
        assert!(!json.contains("login_confirmed_at"));
        let decoded: SshRecord = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, record);
        assert!(decoded.schema_supported());
        let mut future = decoded;
        future.schema = SSH_RECORD_SCHEMA + 1;
        assert!(!future.schema_supported());
    }

    #[test]
    /// 存储失败必须成为稳定服务错误，而不是被当成保存成功。
    fn store_failure_is_reported_not_swallowed() {
        struct CorruptStore;
        impl SshRecordStore for CorruptStore {
            fn load(&self, _: MachineId) -> Result<Option<SshRecord>, StoreError> {
                Err(StoreError::new(StoreErrorCode::Corrupt, "记录损坏"))
            }
            fn save(&self, _: MachineId, _: &SshRecord) -> Result<(), StoreError> {
                Ok(())
            }
        }
        struct UnwritableStore;
        impl SshRecordStore for UnwritableStore {
            fn load(&self, _: MachineId) -> Result<Option<SshRecord>, StoreError> {
                Ok(None)
            }
            fn save(&self, _: MachineId, _: &SshRecord) -> Result<(), StoreError> {
                Err(StoreError::new(StoreErrorCode::Io, "写入失败"))
            }
        }
        let clock = Arc::new(StepClock(Mutex::new(0)));
        let context = SshConnectionContext::new(GuestFamily::Linux, NetworkMode::Nat);
        let corrupt = SshConnectionService::new(
            Arc::new(CorruptStore),
            Arc::new(FakeProbe::with(Vec::new())),
            clock.clone(),
        );
        let error = corrupt.load(MachineId::new_v4(), &context).unwrap_err();
        assert_eq!(error.code(), ServiceErrorCode::StorageCorrupt);

        let unwritable = SshConnectionService::new(
            Arc::new(UnwritableStore),
            Arc::new(FakeProbe::with(Vec::new())),
            clock,
        );
        let error = unwritable
            .save(MachineId::new_v4(), &context, &ready_draft())
            .unwrap_err();
        assert_eq!(error.code(), ServiceErrorCode::Storage);
    }

    #[test]
    /// 手工编辑过的记录不能绕过地址白名单：无效主机不会变成可复制的命令。
    fn edited_record_with_invalid_host_cannot_generate_a_command() {
        let fixture = Fixture::nat_with_report(2222);
        fixture.save(&ready_draft()).unwrap();
        let mut record = fixture.store.records.lock().unwrap()[&fixture.machine].clone();
        record.endpoint = Some(SshEndpoint {
            source: SshAddressSource::NatLoopbackForward,
            host: "evil;calc".to_owned(),
            port: 2222,
        });
        fixture
            .store
            .records
            .lock()
            .unwrap()
            .insert(fixture.machine, record);
        let view = fixture.load();
        assert!(view.command.is_none());
        assert!(view.kerminal_link.is_none());
        assert!(
            view.address_problem
                .as_deref()
                .is_some_and(|problem| problem.contains("已保存的连接地址无效"))
        );
        assert_eq!(view.status.code, SshStatus::NeedsAddress);
    }

    #[test]
    /// 手工编辑的无效指纹不能算作已固定，也不能进入展示字段。
    fn stored_invalid_fingerprint_is_ignored() {
        let fixture = Fixture::nat_with_report(2222);
        fixture.save(&ready_draft()).unwrap();
        let mut record = fixture.store.records.lock().unwrap()[&fixture.machine].clone();
        record.host_key = Some(SshHostKey {
            fingerprint: "MD5:aa:bb\u{1b}".to_owned(),
            confirmed_at: Timestamp::from_millis(1),
        });
        fixture
            .store
            .records
            .lock()
            .unwrap()
            .insert(fixture.machine, record);
        let view = fixture.load();
        assert!(view.host_key.is_none());
        assert_eq!(view.status.code, SshStatus::NeedsHostKey);
        assert!(
            view.notes
                .iter()
                .any(|note| note.contains("已保存的主机指纹格式无效"))
        );
    }

    #[test]
    /// 检测结果里的对端文本在展示前再次净化。
    fn probe_peer_text_is_sanitized() {
        let fixture = Fixture::with_context(
            |machine| nat_report_context(machine, LAUNCH, 2222),
            vec![SshProbeOutcome::NotSsh {
                preview: "HTTP\u{1b}[31m".to_owned(),
            }],
        );
        fixture.save(&ready_draft()).unwrap();
        fixture
            .confirm(&ready_draft(), SshConfirmation::FingerprintMatch)
            .unwrap();
        let view = fixture.probe(&ready_draft(), &CancelToken::new()).unwrap();
        let probe = view.last_probe.unwrap();
        assert!(!probe.detail.contains('\u{1b}'));
        assert_eq!(view.status.code, SshStatus::NotSsh);
    }

    /// 先在 NAT + 引擎报告下完成全套验证，供网络/报告切换用例复用。
    fn verified_nat_fixture() -> Fixture {
        let fixture = Fixture::with_context(
            |machine| nat_report_context(machine, LAUNCH, 2222),
            vec![SshProbeOutcome::SshService {
                banner: "SSH-2.0-Test".to_owned(),
            }],
        );
        fixture.save(&ready_draft()).unwrap();
        fixture
            .confirm(&ready_draft(), SshConfirmation::FingerprintMatch)
            .unwrap();
        fixture.probe(&ready_draft(), &CancelToken::new()).unwrap();
        fixture
            .confirm(&ready_draft(), SshConfirmation::Login)
            .unwrap();
        let ready = fixture.load();
        assert_eq!(ready.status.code, SshStatus::Ready);
        assert!(ready.last_probe.is_some());
        assert!(ready.login_confirmed_at.is_some());
        fixture
    }

    #[test]
    /// 切换到桥接（甚至再切回 NAT）都不得恢复旧的检测/匹配/登录事实，
    /// 已保存的配置与指纹仍然保留并提示重新验证。
    fn network_switch_clears_facts_and_does_not_revive() {
        let fixture = verified_nat_fixture();
        let bridged = SshConnectionContext::new(
            GuestFamily::Macos,
            NetworkMode::bridged("Ethernet").unwrap(),
        );
        let switched = fixture.service.load(fixture.machine, &bridged).unwrap();
        assert_eq!(switched.status.code, SshStatus::UnsupportedNetwork);
        assert!(switched.last_probe.is_none());
        assert!(switched.fingerprint_matched_at.is_none());
        assert!(switched.login_confirmed_at.is_none());

        // 切回原网络：配置和指纹仍在，但事实不得复活。
        let back = fixture.load();
        assert!(back.host_key.is_some());
        assert!(back.address.is_some());
        assert!(back.address_verified);
        assert!(back.last_probe.is_none());
        assert!(back.fingerprint_matched_at.is_none());
        assert!(back.login_confirmed_at.is_none());
        assert_eq!(back.status.code, SshStatus::NeedsFingerprintMatch);
        assert!(!back.status.ready);
    }

    #[test]
    /// 引擎报告变化（端口不同、再切回）同样使事实失效且不能复活。
    fn reported_forward_change_invalidates_and_does_not_revive() {
        let fixture = verified_nat_fixture();
        let other_report = SshConnectionContext::new(GuestFamily::Macos, NetworkMode::Nat)
            .with_launch_generation(Some(LAUNCH))
            .with_reported_forward(SshReportedForward::loopback(fixture.machine, LAUNCH, 2223));
        let changed = fixture
            .service
            .load(fixture.machine, &other_report)
            .unwrap();
        assert_eq!(changed.status.code, SshStatus::AddressUnverified);
        assert!(!changed.address_verified);
        assert!(changed.last_probe.is_none());
        assert!(changed.fingerprint_matched_at.is_none());

        let back = fixture.load();
        assert!(back.address_verified);
        assert!(back.last_probe.is_none());
        assert!(back.fingerprint_matched_at.is_none());
        assert_eq!(back.status.code, SshStatus::NeedsFingerprintMatch);
    }

    #[test]
    /// 报告属于其它机器时不能确认来源：同端口也不行。
    fn nat_report_for_another_machine_does_not_verify() {
        let other_machine = MachineId::new_v4();
        let fixture = Fixture::with_context(
            |_| {
                SshConnectionContext::new(GuestFamily::Macos, NetworkMode::Nat)
                    .with_launch_generation(Some(LAUNCH))
                    .with_reported_forward(SshReportedForward::loopback(
                        other_machine,
                        LAUNCH,
                        2222,
                    ))
            },
            Vec::new(),
        );
        let view = fixture.save(&ready_draft()).unwrap();
        assert!(!view.address_verified);
        assert_eq!(view.status.code, SshStatus::AddressUnverified);
        assert!(view.status.detail.contains("其它虚拟机"));
    }

    #[test]
    /// 报告属于其它启动代次时不能确认来源：同端口也不行。
    fn nat_report_for_another_launch_does_not_verify() {
        let fixture = Fixture::with_context(
            |machine| {
                SshConnectionContext::new(GuestFamily::Macos, NetworkMode::Nat)
                    .with_launch_generation(Some(LAUNCH + 1))
                    .with_reported_forward(SshReportedForward::loopback(machine, LAUNCH, 2222))
            },
            Vec::new(),
        );
        let view = fixture.save(&ready_draft()).unwrap();
        assert!(!view.address_verified);
        assert_eq!(view.status.code, SshStatus::AddressUnverified);
        assert!(view.status.detail.contains("启动代次"));
    }

    #[test]
    /// 没有已验证的当前启动代次时，即使有报告也不能确认来源。
    fn nat_report_without_current_launch_context_stays_unverified() {
        let fixture = Fixture::with_context(
            |machine| {
                SshConnectionContext::new(GuestFamily::Macos, NetworkMode::Nat)
                    .with_reported_forward(SshReportedForward::loopback(machine, LAUNCH, 2222))
            },
            Vec::new(),
        );
        let view = fixture.save(&ready_draft()).unwrap();
        assert!(!view.address_verified);
        assert_eq!(view.status.code, SshStatus::AddressUnverified);
        assert!(view.status.detail.contains("没有已验证的受控运行会话"));
    }

    #[test]
    /// 同一端口跨启动不可重放：新代次需要重新检测与确认，切回旧代次也不会复活。
    fn same_port_across_launches_does_not_replay() {
        let fixture = Fixture::with_context(
            |machine| nat_report_context(machine, LAUNCH, 2222),
            vec![SshProbeOutcome::SshService {
                banner: "SSH-2.0-Test".to_owned(),
            }],
        );
        fixture.save(&ready_draft()).unwrap();
        fixture
            .confirm(&ready_draft(), SshConfirmation::FingerprintMatch)
            .unwrap();
        fixture.probe(&ready_draft(), &CancelToken::new()).unwrap();
        fixture
            .confirm(&ready_draft(), SshConfirmation::Login)
            .unwrap();
        assert_eq!(fixture.load().status.code, SshStatus::Ready);

        // 下一次启动：同一端口、新代次。来源可确认，但旧验证事实必须清空。
        let next_launch = SshConnectionContext::new(GuestFamily::Macos, NetworkMode::Nat)
            .with_launch_generation(Some(LAUNCH + 1))
            .with_reported_forward(SshReportedForward::loopback(
                fixture.machine,
                LAUNCH + 1,
                2222,
            ));
        let next = fixture.service.load(fixture.machine, &next_launch).unwrap();
        assert!(next.address_verified);
        assert!(next.last_probe.is_none());
        assert!(next.fingerprint_matched_at.is_none());
        assert!(next.login_confirmed_at.is_none());
        assert_eq!(next.status.code, SshStatus::NeedsFingerprintMatch);

        // 切回旧代次的上下文也不能恢复旧结论。
        let back = fixture.load();
        assert!(back.address_verified);
        assert!(back.last_probe.is_none());
        assert!(back.fingerprint_matched_at.is_none());
        assert!(back.login_confirmed_at.is_none());
        assert_eq!(back.status.code, SshStatus::NeedsFingerprintMatch);
    }

    #[test]
    /// 转发报告消失时立即回到来源未确认；重新出现也不恢复旧验证。
    fn report_disappearance_invalidates_and_does_not_revive() {
        let fixture = verified_nat_fixture();
        let without_report = SshConnectionContext::new(GuestFamily::Macos, NetworkMode::Nat)
            .with_launch_generation(Some(LAUNCH));
        let gone = fixture
            .service
            .load(fixture.machine, &without_report)
            .unwrap();
        assert!(!gone.address_verified);
        assert_eq!(gone.status.code, SshStatus::AddressUnverified);
        assert!(gone.last_probe.is_none());

        let back = fixture.load();
        assert!(back.address_verified);
        assert!(back.last_probe.is_none());
        assert!(back.fingerprint_matched_at.is_none());
        assert_eq!(back.status.code, SshStatus::NeedsFingerprintMatch);
    }

    #[test]
    /// 桥接网卡变化也算网络上下文变化：来宾地址确认不得跨网卡复用。
    fn bridged_interface_change_invalidates_guest_confirmation() {
        let fixture = Fixture::bridged();
        let draft = guest_draft("192.168.1.32", "22");
        fixture.save(&draft).unwrap();
        fixture.confirm(&draft, SshConfirmation::Address).unwrap();
        fixture
            .confirm(&draft, SshConfirmation::FingerprintMatch)
            .unwrap();
        assert_eq!(fixture.load().status.code, SshStatus::NotChecked);

        let other_interface =
            SshConnectionContext::new(GuestFamily::Macos, NetworkMode::bridged("Wi-Fi").unwrap());
        let switched = fixture
            .service
            .load(fixture.machine, &other_interface)
            .unwrap();
        assert!(!switched.address_verified);
        assert_eq!(switched.status.code, SshStatus::AddressUnverified);
        assert!(switched.fingerprint_matched_at.is_none());

        // 切回原网卡：地址确认仍需重新做，不能沿用。
        let back = fixture.load();
        assert!(!back.address_verified);
        assert!(back.address_confirmed_at.is_none());
        assert!(back.fingerprint_matched_at.is_none());
    }

    #[test]
    /// 会话代次进入摘要：同一进程内的两个实例不共享验证事实。
    fn session_generation_is_part_of_the_binding() {
        let fixture = verified_nat_fixture();
        let restarted = SshConnectionService::new(
            fixture.store.clone(),
            fixture.probe.clone(),
            Arc::new(StepClock(Mutex::new(200))),
        );
        let view = restarted.load(fixture.machine, &fixture.context).unwrap();
        assert_ne!(view.session, fixture.load().session);
        assert!(view.last_probe.is_none());
        assert!(view.fingerprint_matched_at.is_none());
        assert!(view.login_confirmed_at.is_none());
    }
}
