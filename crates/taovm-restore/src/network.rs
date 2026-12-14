// @author kongweiguang

//! 仅环回 NAT 端口转发的启动计划、QEMU slirp 参数语法与监听报告解析。
//!
//! 为什么这一层同时负责“生成”和“严格比对”：本次启动的 argv 里有一段来自第三方
//! `stambha-engine boot-plan`，最终还要交给 QEMU。如果只生成不比对，引擎改写或手改
//! 配置就能把 `0.0.0.0` 监听偷偷带进真实启动；如果只比对不生成，就无法证明期待值来自
//! 用户的显式配置。因此这里把规则做成一个可双向核对的最小语法：生成 → 解析 → 与计划
//! 比相等，任何一边出现额外、缺失或被改写的规则都变成启动前的硬失败。
//!
//! 已核实的运行时事实（本机 preview.3 副本，只读静态核对，不启动任何程序）：
//! - 清单 `qemu_version` 为 `QEMU emulator version 11.1.90 [reims-win32-native-aio]`；
//! - `qemu/bin/libslirp-0.dll` 在清单里被登记并参与完整性校验（user 网络后端存在）；
//! - `qemu-system-x86_64.exe` 内含 `-netdev user` 的 `[,hostfwd=rule]` 帮助文本、
//!   HMP `hostfwd_add/remove` 命令名，以及 `slirp_add_hostfwd` 相关引用。
//!
//! 这证明“后端能接受 hostfwd 参数”，不证明“本次启动真的建立了监听”。真实
//! 可达性必须由一次真实虚拟机的端点验证，本阶段没有做，因此能力状态只能
//! 报告为“已生成并校验，待真实启动验证”，不能报告为可用。

use crate::command::LaunchPhase;
use crate::error::{Error, ErrorCode, Result};
use serde::{Deserialize, Serialize};
use std::fmt;

/// QEMU user 网络的固定 netdev 标识。整条链路上的校验器都以它为准。
pub const STELA_NET_ID: &str = "stela-net";
/// 转发宿主侧唯一允许的绑定地址。用户配置里没有地址字段，这里也不接受别的值。
pub const LOOPBACK_HOST: &str = "127.0.0.1";
/// 每条虚拟机的转发条目上限，与领域层 `MachineSpec::MAX_PORT_FORWARDS` 保持一致。
pub const MAX_FORWARDS: usize = 16;
/// 能力证据：说明“参数存在”这一事实的来源，避免把静态核对说成实机验证。
pub const FORWARD_EVIDENCE: &str = "预览运行时 QEMU 11.1.90 [reims-win32-native-aio] 含 -netdev user 的 hostfwd 选项与 libslirp 依赖；仅证明后端接受该参数，未验证真实端口可达";

/// 网络附着方式。字段形状与 P04 `machine.json` 的 `spec.network` 完全一致，
/// 因为这里读取的就是那份投影；刻意不新增第三种表示。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum Attachment {
    Nat,
    Bridged { interface: String },
    HostOnly,
    Disconnected,
}

impl Attachment {
    /// 稳定短名，用于诊断与证据；不是界面文案。
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Nat => "nat",
            Self::Bridged { .. } => "bridged",
            Self::HostOnly => "host_only",
            Self::Disconnected => "disconnected",
        }
    }

    /// 只有 NAT 有经过核对的环回转发路径；其它模式必须显式拒绝。
    pub const fn supports_loopback_forwarding(&self) -> bool {
        matches!(self, Self::Nat)
    }

    /// 面向用户的模式说明。桥接带上网卡名，避免“桥接”两个字掩盖真实差异。
    pub fn describe(&self) -> String {
        match self {
            Self::Nat => "NAT".to_owned(),
            Self::Bridged { interface } => format!("桥接（{interface}）"),
            Self::HostOnly => "仅主机".to_owned(),
            Self::Disconnected => "断开".to_owned(),
        }
    }

    /// 校验从投影读入的值；空网卡名的桥接不是合法配置。
    pub fn validate(&self) -> Result<()> {
        match self {
            Self::Bridged { interface } => {
                let trimmed = interface.trim();
                if trimmed.is_empty() || trimmed.chars().count() > 128 {
                    return Err(Error::new(
                        ErrorCode::P04ProjectionInvalid,
                        "P04 projection has a bridged network without a usable interface name",
                    )
                    .with_remediation(
                        "select a concrete host interface in the machine configuration before installing",
                    ));
                }
                if trimmed.chars().any(char::is_control) {
                    return Err(Error::new(
                        ErrorCode::P04ProjectionInvalid,
                        "P04 projection bridged interface contains control characters",
                    )
                    .with_remediation("re-select the interface in the machine configuration"));
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }
}

impl fmt::Display for Attachment {
    /// 统一以稳定文本输出，日志与证据依赖该形式。
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// 一条“宿主回环端口 → 来宾端口”的 TCP 转发。
///
/// 与领域层 `PortForward` 的取值规则相同，但这里是启动计划的输入：两者都在各自的
/// 层里拒绝 0 端口，任何一层都不能被绕过。字段私有，反序列化走同一个校验器。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub struct LoopbackForward {
    host_port: u16,
    guest_port: u16,
}

/// 反序列化复用构造校验，手改的 `machine.json` 不能塞进 0 或越界端口。
impl<'de> Deserialize<'de> for LoopbackForward {
    /// 与构造器保持同一套规则，避免“读入比写入宽松”。
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Raw {
            host_port: u16,
            guest_port: u16,
        }
        let raw = Raw::deserialize(deserializer)?;
        Self::new(raw.host_port, raw.guest_port).map_err(serde::de::Error::custom)
    }
}

impl LoopbackForward {
    /// 构造一条转发规则。
    ///
    /// 拒绝 0 端口：QEMU 会把宿主端口 0 解释为“由系统选择一个空闲端口”，真实端点
    /// 只能在启动后从后端查出，而本阶段不允许不可预测的端点。
    pub fn new(host_port: u16, guest_port: u16) -> Result<Self> {
        if host_port == 0 {
            return Err(Error::new(
                ErrorCode::InvalidInput,
                "loopback forward host port must be between 1 and 65535",
            )
            .with_remediation(
                "choose a fixed host port; the backend does not allocate random forwarding ports",
            ));
        }
        if guest_port == 0 {
            return Err(Error::new(
                ErrorCode::InvalidInput,
                "loopback forward guest port must be between 1 and 65535",
            )
            .with_remediation("enter the port the guest service actually listens on"));
        }
        Ok(Self {
            host_port,
            guest_port,
        })
    }

    /// 宿主侧端口。
    pub const fn host_port(self) -> u16 {
        self.host_port
    }

    /// 来宾侧端口。
    pub const fn guest_port(self) -> u16 {
        self.guest_port
    }

    /// QEMU slirp 规则文本。宿主地址写死回环，杜绝省略地址或通配地址。
    pub fn qemu_rule(self) -> String {
        format!(
            "tcp:{}:{}-:{}",
            LOOPBACK_HOST, self.host_port, self.guest_port
        )
    }
}

/// 本次启动的网络计划：附着方式 + 用户显式配置的转发列表。
///
/// 计划只描述“打算怎么接网络”，不证明端口真的在监听。任何报告都必须区分这两件事。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkPlan {
    attachment: Attachment,
    forwards: Vec<LoopbackForward>,
}

impl NetworkPlan {
    /// 构造计划并做完整校验：顺序稳定化、去重、上限、NAT 门禁。
    ///
    /// 排序是刻意为之：同一个配置必须永远生成同一条 argv，否则启动指纹与
    /// 重开对账会因为无关的顺序差异而不同。
    pub fn new(attachment: Attachment, mut forwards: Vec<LoopbackForward>) -> Result<Self> {
        attachment.validate()?;
        if forwards.len() > MAX_FORWARDS {
            return Err(Error::new(
                ErrorCode::InvalidInput,
                format!("at most {MAX_FORWARDS} loopback forward rules are supported"),
            )
            .with_remediation("remove forwarding rules that are not needed"));
        }
        if !forwards.is_empty() && !attachment.supports_loopback_forwarding() {
            return Err(Error::new(
                ErrorCode::Unsupported,
                format!(
                    "loopback port forwarding is only implemented for NAT, but the machine uses {}",
                    attachment.describe()
                ),
            )
            .with_remediation("把网络模式改为 NAT；桥接/仅主机/断开的转发入口在后续阶段实现"));
        }
        forwards.sort_unstable();
        // 用集合检查重复：按 (宿主, 来宾) 排序后，重复的来宾端口不一定相邻，
        // 相邻比较会漏掉 [2200→22, 2201→5900, 2202→22] 这类配置。
        let mut host_ports = std::collections::BTreeSet::new();
        let mut guest_ports = std::collections::BTreeSet::new();
        for forward in &forwards {
            if !host_ports.insert(forward.host_port) {
                return Err(Error::new(
                    ErrorCode::InvalidInput,
                    format!("host port {} is forwarded twice", forward.host_port),
                )
                .with_remediation("give each forwarding rule a different host port"));
            }
            if !guest_ports.insert(forward.guest_port) {
                return Err(Error::new(
                    ErrorCode::InvalidInput,
                    format!("guest port {} is targeted twice", forward.guest_port),
                )
                .with_remediation("map each guest port through exactly one host port"));
            }
        }
        Ok(Self {
            attachment,
            forwards,
        })
    }

    /// 默认计划：NAT、无转发。默认没有任何转发，SSH 不会被隐式开启。
    pub fn nat() -> Self {
        Self {
            attachment: Attachment::Nat,
            forwards: Vec::new(),
        }
    }

    /// 当前附着方式。
    pub const fn attachment(&self) -> &Attachment {
        &self.attachment
    }

    /// 用户配置的转发列表（按宿主端口排序）。
    pub fn forwards(&self) -> &[LoopbackForward] {
        &self.forwards
    }

    /// 本次阶段是否建立转发。
    ///
    /// 安装器阶段刻意不建立：来宾还没有可登录的系统，占用宿主端口只会制造冲突，
    /// 且安装介质不需要入站连接。已安装系统（首次启动/设置助理/正常运行都走这一档）
    /// 才按用户配置追加 hostfwd。
    pub const fn forwards_in_phase(phase: LaunchPhase) -> bool {
        matches!(phase, LaunchPhase::FirstBoot | LaunchPhase::SetupAssistant)
    }

    /// 生成本次启动的 `-netdev` 值。
    ///
    /// 非 NAT 一律失败：调用方不能把它降级成 NAT，否则就是把桥接误标成 NAT。
    pub fn netdev_value(&self, phase: LaunchPhase) -> Result<String> {
        if !self.attachment.supports_loopback_forwarding() {
            return Err(Error::new(
                ErrorCode::Unsupported,
                format!(
                    "the Stambha adapter can only generate NAT networking, not {}",
                    self.attachment.describe()
                ),
            )
            .with_remediation("把网络模式改为 NAT；其它模式在后续阶段实现后再提供启动入口"));
        }
        let mut value = format!("user,id={STELA_NET_ID}");
        if Self::forwards_in_phase(phase) {
            for forward in &self.forwards {
                value.push_str(",hostfwd=");
                value.push_str(&forward.qemu_rule());
            }
        }
        Ok(value)
    }

    /// 核对 boot-plan 给出的 `-netdev` 值与本计划完全一致。
    ///
    /// 先解析再比对，而不是直接比较字符串：解析能给出“哪里不对”的具体原因
    /// （通配地址、UDP、显式来宾地址、端口范围），字符串比较只能给出“不同”。
    pub fn expect_netdev_value(&self, phase: LaunchPhase, value: &str) -> Result<()> {
        let expected = self.netdev_value(phase)?;
        let actual = parse_netdev(value)?;
        let expected_parsed = parse_netdev(&expected)?;
        if actual == expected_parsed {
            return Ok(());
        }
        Err(Error::new(
            ErrorCode::InvalidInput,
            format!("boot-plan -netdev {value:?} does not match the reviewed plan {expected:?}"),
        )
        .with_remediation(
            "rebuild the plan from the machine configuration; do not pass runtime networking through",
        ))
    }

    /// 核对 boot-plan 给出的 `-netdev` 值不超出本阶段计划。
    ///
    /// 为什么允许子集而不要求相等：参考实现的 `boot-plan` 根本不输出 `-netdev`，
    /// 那一段由客户端（也就是本适配器）追加。因此引擎侧的值只是“它自己想要什么”，
    /// 我们只允许它是计划内规则的子集：
    /// - 少几条 → 正常，重建时按计划补齐；
    /// - 出现 0.0.0.0/UDP/显式来宾地址 → 语法层直接拒绝；
    /// - 出现计划外规则 → 拒绝，因为那会多开一条用户没审阅过的监听。
    pub fn allow_netdev_value(&self, phase: LaunchPhase, value: &str) -> Result<()> {
        let reviewed = parse_netdev(&self.netdev_value(phase)?)?;
        for rule in parse_netdev(value)? {
            if !reviewed.contains(&rule) {
                return Err(Error::new(
                    ErrorCode::InvalidInput,
                    format!(
                        "boot-plan adds an unreviewed hostfwd rule host:{} guest:{}",
                        rule.host_port(),
                        rule.guest_port()
                    ),
                )
                .with_remediation(
                    "add the forwarding rule to the machine configuration and start again; the adapter will not open an unreviewed listener",
                ));
            }
        }
        Ok(())
    }

    /// 本次启动的转发能力描述。三种状态都必须能被界面区分，不能把“计划已生成”
    /// 说成“已经可用”。
    pub fn capability(&self, phase: LaunchPhase) -> ForwardCapability {
        if !self.attachment.supports_loopback_forwarding() {
            return ForwardCapability::Unsupported {
                reason: format!(
                    "当前引擎只实现 NAT 环回转发，机器配置为{}",
                    self.attachment.describe()
                ),
                remedy: Some("把网络模式改为 NAT，再启动虚拟机".to_owned()),
            };
        }
        if self.forwards.is_empty() {
            return ForwardCapability::NotRequested;
        }
        if !Self::forwards_in_phase(phase) {
            return ForwardCapability::Unsupported {
                reason: "安装器阶段不建立端口转发；已配置的转发会在已安装系统启动时生效".to_owned(),
                remedy: None,
            };
        }
        ForwardCapability::Planned {
            rules: self
                .forwards
                .iter()
                .map(|forward| forward.qemu_rule())
                .collect(),
            evidence: FORWARD_EVIDENCE.to_owned(),
        }
    }
}

impl Default for NetworkPlan {
    /// 默认即“NAT、无转发”；与 `NetworkPlan::nat()` 保持同一含义。
    fn default() -> Self {
        Self::nat()
    }
}

/// 环回转发能力状态。`Planned` 只表示参数已生成并通过核对，**不**表示端口已在监听。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum ForwardCapability {
    /// 用户没有要求转发。
    NotRequested,
    /// 本次启动已生成这些规则；真实监听与可达性仍需真实虚拟机验证。
    Planned {
        rules: Vec<String>,
        evidence: String,
    },
    /// 当前模式或阶段不支持；必须给出原因，不能静默降级。
    Unsupported {
        reason: String,
        remedy: Option<String>,
    },
}

/// 宿主回环端口探测结果。`Undetermined` 不得被当成“空闲”。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PortAvailability {
    /// 端口当前可以绑定。只是探测瞬间的事实，不是启动时的保证。
    Free,
    /// 端口已被占用；`detail` 是系统给出的原因，不含凭据。
    InUse { detail: String },
    /// 无法判断；按失败处理，避免把未知当成可用。
    Undetermined { detail: String },
}

/// 端口探测契约。
///
/// 为什么是契约而不是直接绑定：计划层（本 crate）只做纯数据与参数核对，
/// 打开套接字属于执行层的副作用。单测用假实现验证“冲突 → 明确拒绝”，
/// 生产实现放在 `taovm-install`，测试环境不会真的绑定任何端口。
pub trait LoopbackPortProbe: std::fmt::Debug + Send + Sync {
    /// 探测一个宿主回环端口当前是否可绑定。
    fn probe(&self, host_port: u16) -> PortAvailability;
}

/// 启动前核对所有需要转发的宿主端口。
///
/// 只探测本阶段真正会建立转发的端口：安装器阶段不转发，就不应该因为端口被占用
/// 而拒绝安装。返回被检查的端口列表，供日志与证据使用。
pub fn ensure_forward_ports_free(
    plan: &NetworkPlan,
    phase: LaunchPhase,
    probe: &dyn LoopbackPortProbe,
) -> Result<Vec<u16>> {
    if !plan.attachment.supports_loopback_forwarding() {
        return Err(Error::new(
            ErrorCode::Unsupported,
            format!(
                "cannot verify loopback ports for {} networking",
                plan.attachment.describe()
            ),
        )
        .with_remediation("把网络模式改为 NAT；其它模式没有经过核对的端口转发实现"));
    }
    if !NetworkPlan::forwards_in_phase(phase) {
        return Ok(Vec::new());
    }
    let mut checked = Vec::with_capacity(plan.forwards.len());
    for forward in &plan.forwards {
        let port = forward.host_port();
        match probe.probe(port) {
            PortAvailability::Free => checked.push(port),
            PortAvailability::InUse { detail } => {
                return Err(Error::new(
                    ErrorCode::PortUnavailable,
                    format!("宿主回环端口 {port} 已被占用：{detail}"),
                )
                .with_remediation(format!(
                    "关闭占用该端口的程序，或在机器配置里为来宾端口 {} 换一个宿主端口",
                    forward.guest_port()
                )));
            }
            PortAvailability::Undetermined { detail } => {
                return Err(Error::new(
                    ErrorCode::PortUnavailable,
                    format!("无法确认宿主回环端口 {port} 是否被占用：{detail}"),
                )
                .with_remediation(
                    "确认系统允许绑定回环端口后重试；不会在端口状态未知时启动虚拟机",
                ));
            }
        }
    }
    Ok(checked)
}

/// QEMU 自己报告的宿主转发行（来自 HMP `info usernet`）。
///
/// 只保留能被本模块核对的三列：宿主地址、宿主端口、来宾端口。宿主地址是必须的：
/// `0.0.0.0` 与其它地址都不算环回转发，即便端口对得上。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlirpHostForward {
    pub host: String,
    pub host_port: u16,
    pub guest_port: u16,
}

/// 解析 `info usernet` 的文本输出。
///
/// 为什么解析文本而不是相信 argv：argv 与 ACK 都只说明“我们要求了什么”，
/// 只有运行中的 QEMU 自己的报告才能说明“它建立了什么监听”。因此这里把
/// QEMU 的运行时报告当成外来输入严格解析：
/// - 只接受带 `HOST_FORWARD` 标记的行；
/// - 列顺序按 QEMU 的 `Protocol[State] FD Source Port Dest Port RecvQ SendQ`；
/// - 任何一行解析失败都整体返回错误（`Err`），不跳过、不猜——跳过坏行会把
///   “读不懂”变成“没有转发”，从而可能把失效的监听报成可用。
pub fn parse_slirp_usernet(output: &str) -> std::result::Result<Vec<SlirpHostForward>, String> {
    let mut forwards = Vec::new();
    for line in output.lines() {
        let line = line.trim();
        if !line.contains("HOST_FORWARD") {
            continue;
        }
        let columns: Vec<&str> = line.split_whitespace().collect();
        // protocol, fd, source address, source port, dest address, dest port, recvq, sendq
        if columns.len() < 6 {
            return Err(format!("slirp host forward line is too short: {line:?}"));
        }
        if !columns[0].starts_with("TCP") {
            return Err(format!(
                "slirp host forward is not TCP: {:?}; only loopback TCP forwarding is reviewed",
                columns[0]
            ));
        }
        let host = columns[2].to_owned();
        let host_port = columns[3]
            .parse::<u16>()
            .map_err(|_| format!("slirp host port is not numeric: {:?}", columns[3]))?;
        let guest_port = columns[5]
            .parse::<u16>()
            .map_err(|_| format!("slirp guest port is not numeric: {:?}", columns[5]))?;
        if host_port == 0 || guest_port == 0 {
            return Err("slirp reported a host forward with port 0".to_owned());
        }
        forwards.push(SlirpHostForward {
            host,
            host_port,
            guest_port,
        });
    }
    Ok(forwards)
}

/// 用 QEMU 自己的报告核对本次启动记录的规则。
///
/// 返回 `Ok(true)` 表示每一条规则都被 QEMU 报告为绑定在 127.0.0.1 上的 TCP 转发；
/// `Ok(false)` 表示报告里缺规则（监听可能已消失）；`Err` 表示报告无法解析。
pub fn slirp_confirms_rules(
    output: &str,
    rules: &[LoopbackForward],
) -> std::result::Result<bool, String> {
    let reported = parse_slirp_usernet(output)?;
    Ok(rules.iter().all(|rule| {
        reported.iter().any(|line| {
            line.host == LOOPBACK_HOST
                && line.host_port == rule.host_port()
                && line.guest_port == rule.guest_port()
        })
    }))
}

/// 解析一个 `-netdev` 值，返回其中的转发规则。
///
/// 只接受 `user,id=stela-net[,hostfwd=tcp:127.0.0.1:<宿主>-:<来宾>]...`。
/// 任何其他网络后端、其他 id、通配/非回环地址、UDP、显式来宾地址、端口区间都拒绝：
/// 这些都是“看起来能用、实际把端口暴露到别处”的入口。
fn parse_netdev(value: &str) -> Result<Vec<LoopbackForward>> {
    let mut parts = value.split(',');
    let backend = parts.next().unwrap_or_default();
    if backend != "user" {
        return Err(netdev_error(format!(
            "-netdev must use the user backend, got {backend:?}"
        )));
    }
    let mut id_seen = false;
    let mut forwards = Vec::new();
    for part in parts {
        if let Some(id) = part.strip_prefix("id=") {
            if id != STELA_NET_ID {
                return Err(netdev_error(format!(
                    "-netdev id must be {STELA_NET_ID:?}, got {id:?}"
                )));
            }
            if id_seen {
                return Err(netdev_error("-netdev declares its id twice"));
            }
            id_seen = true;
            continue;
        }
        let Some(rule) = part.strip_prefix("hostfwd=") else {
            return Err(netdev_error(format!(
                "unsupported -netdev option {part:?}; only id and hostfwd are reviewed"
            )));
        };
        forwards.push(parse_hostfwd(rule)?);
    }
    if !id_seen {
        return Err(netdev_error(format!(
            "-netdev is missing id={STELA_NET_ID}"
        )));
    }
    if forwards.len() > MAX_FORWARDS {
        return Err(netdev_error(format!(
            "-netdev declares more than {MAX_FORWARDS} hostfwd rules"
        )));
    }
    let mut sorted = forwards.clone();
    sorted.sort_unstable();
    // 同 `NetworkPlan::new`：重复项不一定相邻，用集合判断。
    let mut host_ports = std::collections::BTreeSet::new();
    let mut guest_ports = std::collections::BTreeSet::new();
    for forward in &sorted {
        if !host_ports.insert(forward.host_port) || !guest_ports.insert(forward.guest_port) {
            return Err(netdev_error(
                "-netdev repeats a host or guest port across hostfwd rules",
            ));
        }
    }
    Ok(sorted)
}

/// 解析单条 `hostfwd` 规则：`tcp:127.0.0.1:<host>-:<guest>`。
fn parse_hostfwd(rule: &str) -> Result<LoopbackForward> {
    let Some((protocol, rest)) = rule.split_once(':') else {
        return Err(netdev_error(format!(
            "hostfwd rule {rule:?} has no protocol prefix"
        )));
    };
    if protocol != "tcp" {
        return Err(netdev_error(format!(
            "hostfwd rule {rule:?} must be tcp; only loopback TCP forwarding is reviewed"
        )));
    }
    let Some((host_part, guest_part)) = rest.rsplit_once('-') else {
        return Err(netdev_error(format!(
            "hostfwd rule {rule:?} is missing the '-' separating host and guest ports"
        )));
    };
    let Some((host, host_port)) = host_part.rsplit_once(':') else {
        return Err(netdev_error(format!(
            "hostfwd rule {rule:?} is missing the host port"
        )));
    };
    if host.is_empty() {
        return Err(netdev_error(format!(
            "hostfwd rule {rule:?} omits the host address, which makes QEMU listen on all interfaces"
        )));
    }
    if host != LOOPBACK_HOST {
        return Err(netdev_error(format!(
            "hostfwd rule {rule:?} must bind {LOOPBACK_HOST}, got {host:?}; 0.0.0.0 and other addresses are not allowed"
        )));
    }
    if host_port.contains(['-', '.']) {
        return Err(netdev_error(format!(
            "hostfwd rule {rule:?} uses a port range; only a single fixed host port is reviewed"
        )));
    }
    let host_port = parse_port(host_port, rule)?;
    let Some(guest_port) = guest_part.strip_prefix(':') else {
        return Err(netdev_error(format!(
            "hostfwd rule {rule:?} must target the guest slirp address with an empty guest host part"
        )));
    };
    if guest_port.is_empty() {
        return Err(netdev_error(format!(
            "hostfwd rule {rule:?} is missing the guest port"
        )));
    }
    if guest_port.contains(['-', '.']) {
        return Err(netdev_error(format!(
            "hostfwd rule {rule:?} uses a guest port range or an explicit guest address; only one guest port is reviewed"
        )));
    }
    let guest_port = parse_port(guest_port, rule)?;
    LoopbackForward::new(host_port, guest_port)
}

/// 解析十进制端口；拒绝 0、非数字与越界值。
fn parse_port(text: &str, rule: &str) -> Result<u16> {
    let port = text.parse::<u16>().map_err(|_| {
        netdev_error(format!(
            "hostfwd rule {rule:?} has a non-numeric or out-of-range port {text:?}"
        ))
    })?;
    if port == 0 {
        return Err(netdev_error(format!(
            "hostfwd rule {rule:?} uses port 0; the endpoint would be unpredictable"
        )));
    }
    Ok(port)
}

/// 统一的 netdev 语法错误：带可执行的修复方向。
fn netdev_error(message: impl Into<String>) -> Error {
    Error::new(ErrorCode::InvalidInput, message).with_remediation(
        "只允许 user,id=stela-net 与 127.0.0.1 上的 TCP hostfwd；不要透传运行时的网络参数",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 计划构造必须稳定排序并拒绝重复端口。
    #[test]
    fn plan_sorts_rules_and_rejects_duplicates() {
        let plan = NetworkPlan::new(
            Attachment::Nat,
            vec![
                LoopbackForward::new(2_222, 22).unwrap(),
                LoopbackForward::new(2_200, 5_900).unwrap(),
            ],
        )
        .expect("plan");
        assert_eq!(
            plan.forwards()
                .iter()
                .map(|f| f.host_port())
                .collect::<Vec<_>>(),
            vec![2_200, 2_222]
        );
        assert!(
            NetworkPlan::new(
                Attachment::Nat,
                vec![
                    LoopbackForward::new(2_200, 22).unwrap(),
                    LoopbackForward::new(2_200, 5_900).unwrap()
                ]
            )
            .is_err()
        );
        // 重复的来宾端口在排序后不一定相邻，必须照样被拒绝。
        assert!(
            NetworkPlan::new(
                Attachment::Nat,
                vec![
                    LoopbackForward::new(2_200, 22).unwrap(),
                    LoopbackForward::new(2_201, 5_900).unwrap(),
                    LoopbackForward::new(2_202, 22).unwrap()
                ]
            )
            .is_err()
        );
    }

    /// 默认配置不产生任何转发：netdev 必须是历史值，绝不隐式开启 SSH。
    #[test]
    fn default_plan_has_no_forwarding_in_any_phase() {
        let plan = NetworkPlan::nat();
        for phase in [
            LaunchPhase::Restore,
            LaunchPhase::FirstBoot,
            LaunchPhase::SetupAssistant,
        ] {
            assert_eq!(plan.netdev_value(phase).unwrap(), "user,id=stela-net");
            assert_eq!(plan.capability(phase), ForwardCapability::NotRequested);
        }
    }

    /// 已安装系统启动时转发按固定顺序进入 argv；安装器阶段刻意不带。
    #[test]
    fn forwarding_is_emitted_for_installed_boots_only() {
        let plan = NetworkPlan::new(
            Attachment::Nat,
            vec![
                LoopbackForward::new(2_222, 22).unwrap(),
                LoopbackForward::new(2_200, 5_900).unwrap(),
            ],
        )
        .unwrap();
        assert_eq!(
            plan.netdev_value(LaunchPhase::Restore).unwrap(),
            "user,id=stela-net"
        );
        let booted = plan.netdev_value(LaunchPhase::FirstBoot).unwrap();
        assert_eq!(
            booted,
            "user,id=stela-net,hostfwd=tcp:127.0.0.1:2200-:5900,hostfwd=tcp:127.0.0.1:2222-:22"
        );
        assert_eq!(
            plan.netdev_value(LaunchPhase::SetupAssistant).unwrap(),
            booted
        );
        match plan.capability(LaunchPhase::FirstBoot) {
            ForwardCapability::Planned { rules, evidence } => {
                assert_eq!(rules.len(), 2);
                assert!(evidence.contains("11.1.90"));
            }
            other => panic!("unexpected capability {other:?}"),
        }
    }

    /// 非 NAT 计划在生成参数前就失败，而不是降级成 NAT。
    #[test]
    fn non_nat_attachment_is_refused_with_a_reason() {
        let bridged = NetworkPlan::new(
            Attachment::Bridged {
                interface: "以太网".to_owned(),
            },
            Vec::new(),
        )
        .expect("plan without forwards");
        let error = bridged
            .netdev_value(LaunchPhase::FirstBoot)
            .expect_err("bridged cannot build netdev");
        assert_eq!(error.code(), ErrorCode::Unsupported);
        assert!(error.diagnostic.message.contains("桥接"));
        assert!(error.diagnostic.remediation.is_some());

        // 带转发的桥接在构造阶段就失败：不能先接受再静默忽略。
        let error = NetworkPlan::new(
            Attachment::Bridged {
                interface: "以太网".to_owned(),
            },
            vec![LoopbackForward::new(2_200, 22).unwrap()],
        )
        .expect_err("bridged cannot forward");
        assert_eq!(error.code(), ErrorCode::Unsupported);
        match bridged.capability(LaunchPhase::FirstBoot) {
            ForwardCapability::Unsupported { reason, remedy } => {
                assert!(reason.contains("桥接"));
                assert!(remedy.is_some());
            }
            other => panic!("unexpected capability {other:?}"),
        }
    }

    /// 引擎侧的值允许是计划的子集，但不允许空规则以外的额外监听。
    #[test]
    fn engine_netdev_may_be_a_subset_but_never_adds_listeners() {
        let plan = NetworkPlan::new(
            Attachment::Nat,
            vec![
                LoopbackForward::new(2_200, 22).unwrap(),
                LoopbackForward::new(2_222, 5_900).unwrap(),
            ],
        )
        .unwrap();
        // 参考实现根本不输出 -netdev；输出基础段也正常。
        plan.allow_netdev_value(LaunchPhase::FirstBoot, "user,id=stela-net")
            .expect("base netdev is a subset");
        plan.allow_netdev_value(
            LaunchPhase::FirstBoot,
            "user,id=stela-net,hostfwd=tcp:127.0.0.1:2222-:5900",
        )
        .expect("reviewed rule is a subset");
        let error = plan
            .allow_netdev_value(
                LaunchPhase::FirstBoot,
                "user,id=stela-net,hostfwd=tcp:127.0.0.1:9999-:9999",
            )
            .expect_err("unreviewed rule");
        assert_eq!(error.code(), ErrorCode::InvalidInput);
        assert!(error.diagnostic.message.contains("9999"));
        // 安装器阶段计划里没有任何规则，因此带规则的引擎值也不被允许。
        assert!(
            plan.allow_netdev_value(
                LaunchPhase::Restore,
                "user,id=stela-net,hostfwd=tcp:127.0.0.1:2200-:22"
            )
            .is_err()
        );
    }

    /// 期望值比对抓得住通配地址、UDP、显式来宾地址与额外规则。
    #[test]
    fn expectation_rejects_anything_but_the_reviewed_rule() {
        let plan = NetworkPlan::new(
            Attachment::Nat,
            vec![LoopbackForward::new(2_200, 22).unwrap()],
        )
        .unwrap();
        for value in [
            "user,id=stela-net,hostfwd=tcp::2200-:22",
            "user,id=stela-net,hostfwd=tcp:0.0.0.0:2200-:22",
            "user,id=stela-net,hostfwd=tcp:localhost:2200-:22",
            "user,id=stela-net,hostfwd=udp:127.0.0.1:2200-:22",
            "user,id=stela-net,hostfwd=tcp:127.0.0.1:2200-10.0.2.15:22",
            "user,id=stela-net,hostfwd=tcp:127.0.0.1:2200-2300-:22",
            "user,id=stela-net,hostfwd=tcp:127.0.0.1:2200-:22,hostfwd=tcp:127.0.0.1:2222-:80",
            "user,id=stela-net",
            "user,id=other,hostfwd=tcp:127.0.0.1:2200-:22",
            "user,id=stela-net,ipv6=on,hostfwd=tcp:127.0.0.1:2200-:22",
        ] {
            let error = plan
                .expect_netdev_value(LaunchPhase::FirstBoot, value)
                .unwrap_err();
            assert_eq!(error.code(), ErrorCode::InvalidInput, "{value}");
        }
        plan.expect_netdev_value(
            LaunchPhase::FirstBoot,
            "user,id=stela-net,hostfwd=tcp:127.0.0.1:2200-:22",
        )
        .expect("reviewed rule");
        // 安装器阶段期望值没有转发，带转发的值同样会被拒绝。
        assert!(
            plan.expect_netdev_value(
                LaunchPhase::Restore,
                "user,id=stela-net,hostfwd=tcp:127.0.0.1:2200-:22"
            )
            .is_err()
        );
    }

    /// 端口冲突与“无法判断”都必须失败并给出明确原因；安装器阶段不探测。
    #[test]
    fn port_conflicts_are_reported_with_a_reason() {
        #[derive(Debug)]
        struct Always(Option<PortAvailability>);
        impl LoopbackPortProbe for Always {
            /// 固定返回预设状态，避免测试打开任何套接字。
            fn probe(&self, _host_port: u16) -> PortAvailability {
                self.0.clone().unwrap_or(PortAvailability::Free)
            }
        }
        let plan = NetworkPlan::new(
            Attachment::Nat,
            vec![LoopbackForward::new(2_200, 22).unwrap()],
        )
        .unwrap();
        assert_eq!(
            ensure_forward_ports_free(&plan, LaunchPhase::FirstBoot, &Always(None)).unwrap(),
            vec![2_200]
        );
        assert_eq!(
            ensure_forward_ports_free(&plan, LaunchPhase::Restore, &Always(None)).unwrap(),
            Vec::<u16>::new()
        );
        let busy = Always(Some(PortAvailability::InUse {
            detail: "另一个进程正在监听".to_owned(),
        }));
        let error = ensure_forward_ports_free(&plan, LaunchPhase::FirstBoot, &busy).unwrap_err();
        assert_eq!(error.code(), ErrorCode::PortUnavailable);
        assert!(error.diagnostic.message.contains("2200"));
        assert!(error.diagnostic.remediation.is_some());

        let unknown = Always(Some(PortAvailability::Undetermined {
            detail: "系统拒绝绑定".to_owned(),
        }));
        let error = ensure_forward_ports_free(&plan, LaunchPhase::FirstBoot, &unknown).unwrap_err();
        assert_eq!(error.code(), ErrorCode::PortUnavailable);
    }

    /// 投影里未知的网络模式不能被读成 NAT；桥接必须带网卡名。
    #[test]
    fn attachment_parsing_is_strict() {
        let nat: Attachment = serde_json::from_str(r#"{"mode":"nat"}"#).unwrap();
        assert!(nat.supports_loopback_forwarding());
        let bridged: Attachment =
            serde_json::from_str(r#"{"mode":"bridged","interface":"Ethernet"}"#).unwrap();
        assert!(!bridged.supports_loopback_forwarding());
        assert!(
            serde_json::from_str::<Attachment>(r#"{"mode":"bridged","interface":""}"#)
                .unwrap()
                .validate()
                .is_err()
        );
        assert!(serde_json::from_str::<Attachment>(r#"{"mode":"magic"}"#).is_err());
        assert!(serde_json::from_str::<Attachment>("\"nat\"").is_err());
    }

    /// QEMU 的运行时报告是外来输入：只认 127.0.0.1 的 TCP 行，坏行整体失败，
    /// 缺规则返回 false（调用方必须当成“监听已消失”，不能当成“计划已确认”）。
    #[test]
    fn slirp_report_is_parsed_strictly() {
        let output = "VLAN 0 (stela-net):\n  Protocol[State]  FD  Source Addr  Port  Dest Addr  Port RecvQ SendQ\n  TCP[HOST_FORWARD]  12  127.0.0.1  2200  0.0.0.0  22  0  0\n  TCP[HOST_FORWARD]  13  127.0.0.1  2222  0.0.0.0  5900  0  0\n";
        let rules = vec![
            LoopbackForward::new(2_200, 22).unwrap(),
            LoopbackForward::new(2_222, 5_900).unwrap(),
        ];
        assert_eq!(slirp_confirms_rules(output, &rules), Ok(true));

        // 少一条规则：监听可能已消失。
        assert_eq!(
            slirp_confirms_rules(
                output,
                &[
                    LoopbackForward::new(2_200, 22).unwrap(),
                    LoopbackForward::new(2_300, 22).unwrap()
                ]
            ),
            Ok(false)
        );

        // 监听在 0.0.0.0：不算环回转发，哪怕端口对得上。
        let exposed = "  TCP[HOST_FORWARD]  12  0.0.0.0  2200  0.0.0.0  22  0  0\n";
        assert_eq!(
            slirp_confirms_rules(exposed, &[LoopbackForward::new(2_200, 22).unwrap()]),
            Ok(false)
        );

        // 读不懂的报告必须整体失败，不能跳过坏行后说“没有转发”。
        assert!(parse_slirp_usernet("  TCP[HOST_FORWARD] 12 127.0.0.1\n").is_err());
        assert!(
            parse_slirp_usernet("  UDP[HOST_FORWARD] 12 127.0.0.1 2200 0.0.0.0 22 0 0\n").is_err()
        );
        // 没有 hostfwd 的输出是合法的“没有转发”。
        assert_eq!(
            parse_slirp_usernet("VLAN 0 (stela-net):\n").unwrap(),
            Vec::new()
        );
    }

    /// 主控验收证据里的**确切文本**回归（`forward-whpx-04.json`）。
    ///
    /// 真实输出与合成假设有三处不同：头是 `Hub -1`、FD 是十六进制 `4c8`、
    /// 目的地址是来宾地址 `10.0.2.15` 而不是 `0.0.0.0`。解析必须按列取值，
    /// 不能依赖“目的地址是通配地址”或“FD 是十进制”。
    #[test]
    fn the_recorded_whpx_evidence_parses_exactly() {
        const RECORDED: &str = "Hub -1 (stela-net):\r\n  Protocol[State]    FD  Source Address  Port   Dest. Address  Port RecvQ SendQ\r\n  TCP[HOST_FORWARD] 4c8       127.0.0.1 57979       10.0.2.15    22     0     0\r\n";
        let parsed = parse_slirp_usernet(RECORDED).expect("recorded text must parse");
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].host, LOOPBACK_HOST);
        assert_eq!(parsed[0].host_port, 57_979);
        assert_eq!(parsed[0].guest_port, 22);

        let rule = LoopbackForward::new(57_979, 22).expect("rule");
        assert_eq!(slirp_confirms_rules(RECORDED, &[rule]), Ok(true));
        // 端口/来宾端口任一不符都不能确认。
        assert_eq!(
            slirp_confirms_rules(RECORDED, &[LoopbackForward::new(57_979, 5_900).unwrap()]),
            Ok(false)
        );
        assert_eq!(
            slirp_confirms_rules(RECORDED, &[LoopbackForward::new(57_980, 22).unwrap()]),
            Ok(false)
        );
        // 同一规则被报成监听在通配地址：不是环回转发，不得确认。
        let exposed = RECORDED.replace("127.0.0.1 57979", "0.0.0.0 57979");
        assert_eq!(slirp_confirms_rules(&exposed, &[rule]), Ok(false));
    }
}
