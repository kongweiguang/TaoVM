// @author kongweiguang

//! Machine configuration: name, spec, change classification and pending changes.
//!
//! The plan requires every setting to declare when it takes effect. That is not
//! a UI hint: it decides whether a change is written immediately, deferred to
//! the next successful start, refused until shutdown, or refused forever. The
//! classification lives next to the field so a new setting cannot be added
//! without answering the question.

use crate::{
    error::{DomainError, DomainResult, ErrorCode},
    guest::{GuestProfile, HostPlatform, SupportLevel},
    image::ImageBinding,
    runtime::FirmwareSelection,
};
use serde::{Deserialize, Deserializer, Serialize};
use std::fmt;

/// Human-facing machine name. Uniqueness is enforced by the application and the
/// store; this type only guarantees a displayable, canonical value.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct MachineName(String);

/// Deserialization reuses the same parser as user input. A hand-edited payload or
/// an older file cannot smuggle an empty/control-character name past the domain.
impl<'de> Deserialize<'de> for MachineName {
    /// Parse through the same validator as user input so stored data cannot
    /// bypass name rules. Stored names must already be trimmed: normalizing on
    /// read would silently change a persisted record.
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        let parsed = Self::parse(&raw).map_err(serde::de::Error::custom)?;
        if parsed.as_str() != raw {
            return Err(serde::de::Error::custom(
                "存储的虚拟机名称必须已去除首尾空白",
            ));
        }
        Ok(parsed)
    }
}

impl MachineName {
    pub const MAX_CHARS: usize = 64;

    /// 严格解析输入；失败时返回可展示的结构化错误。
    pub fn parse(raw: &str) -> DomainResult<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(
                DomainError::new(ErrorCode::InvalidName, "虚拟机名称不能为空")
                    .with_hint("输入 1 至 64 个可见字符"),
            );
        }
        if trimmed.chars().count() > Self::MAX_CHARS {
            return Err(DomainError::new(
                ErrorCode::InvalidName,
                format!("虚拟机名称最多 {} 个字符", Self::MAX_CHARS),
            ));
        }
        if trimmed.chars().any(char::is_control) {
            return Err(DomainError::new(
                ErrorCode::InvalidName,
                "虚拟机名称不能包含控制字符",
            ));
        }
        Ok(Self(trimmed.to_owned()))
    }

    /// 稳定的持久化与日志文本；未知值不会被接受。
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Uniqueness key: case-insensitive, whitespace-collapsed. Two names that
    /// render almost identically would make list operations ambiguous.
    pub fn key(&self) -> String {
        let mut key = String::with_capacity(self.0.len());
        let mut pending_space = false;
        for character in self.0.chars().flat_map(char::to_lowercase) {
            if character.is_whitespace() {
                pending_space = !key.is_empty();
                continue;
            }
            if pending_space {
                key.push(' ');
                pending_space = false;
            }
            key.push(character);
        }
        key
    }
}

impl fmt::Display for MachineName {
    /// 统一以稳定文本输出，日志、错误与界面依赖该形式，不随内部结构变化。
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// Network attachment. Bridged always names a concrete interface: a bridge with
/// no adapter is a configuration error, not a "choose later" state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum NetworkMode {
    Nat,
    Bridged { interface: String },
    HostOnly,
    Disconnected,
}

impl NetworkMode {
    /// 桥接必须携带具体网卡，空网卡不是“稍后选择”状态。
    pub fn bridged(interface: impl Into<String>) -> DomainResult<Self> {
        let interface = interface.into();
        let trimmed = interface.trim();
        if trimmed.is_empty() || trimmed.chars().count() > 128 {
            return Err(
                DomainError::new(ErrorCode::InvalidNetwork, "桥接网络必须选择具体网卡")
                    .with_hint("先在宿主网络列表中选一块可用网卡"),
            );
        }
        if trimmed.chars().any(char::is_control) {
            return Err(DomainError::new(
                ErrorCode::InvalidNetwork,
                "网卡名称不能包含控制字符",
            ));
        }
        Ok(Self::Bridged {
            interface: trimmed.to_owned(),
        })
    }

    /// 集中校验不变量；失败不得产生部分写入或部分状态迁移。
    pub fn validate(&self) -> DomainResult<()> {
        match self {
            Self::Bridged { interface } => {
                if interface.trim().is_empty() || interface.chars().count() > 128 {
                    return Err(DomainError::new(
                        ErrorCode::InvalidNetwork,
                        "桥接网络必须选择具体网卡",
                    ));
                }
                if interface.chars().any(char::is_control) {
                    return Err(DomainError::new(
                        ErrorCode::InvalidNetwork,
                        "网卡名称不能包含控制字符",
                    ));
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }

    /// 稳定的界面展示文本，不用于持久化或分支判断。
    pub fn label(&self) -> &'static str {
        match self {
            Self::Nat => "NAT",
            Self::Bridged { .. } => "桥接",
            Self::HostOnly => "仅主机",
            Self::Disconnected => "断开",
        }
    }

    /// 只有 NAT 有经过核对的环回转发路径（QEMU user 网络 + hostfwd）。
    ///
    /// 桥接/仅主机/断开的转发入口在后续阶段实现，不能在这里返回 true：那会让
    /// 配置保存通过、启动时才失败，或者更糟——按 NAT 建网却告诉用户“桥接”。
    pub const fn supports_loopback_forwarding(&self) -> bool {
        matches!(self, Self::Nat)
    }
}

impl fmt::Display for NetworkMode {
    /// 统一以稳定文本输出，日志、错误与界面依赖该形式，不随内部结构变化。
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.label())
    }
}

/// 环回端口转发的固定宿主地址。
///
/// 不是可配置项：当前后端只生成 QEMU user 网络的环回转发，宿主侧固定绑定
/// 127.0.0.1。把地址做成字段会让人以为可以填 0.0.0.0，而那会把来宾端口暴露到
/// 整个局域网——正是本阶段明确不允许的监听面。
///
/// 运行时层（`taovm-restore::network`）有一份同值的常量，因为该层不依赖领域层；
/// 两处都由独立测试钉住，任何一方被改成别的地址都会在启动计划核对时失败。
pub const LOOPBACK_FORWARD_HOST: &str = "127.0.0.1";

/// 一台虚拟机上的一条“宿主回环端口 → 来宾端口”TCP 转发。
///
/// 为什么没有协议字段：QEMU 的 `hostfwd` 也能做 UDP，但当前只核对并报告 TCP；
/// 增加协议字段会让“能保存但没验证”的组合进入启动计划。
///
/// 字段私有：构造与反序列化走同一个校验器，手改记录不能塞进 0 端口。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub struct PortForward {
    host_port: u16,
    guest_port: u16,
}

/// 反序列化复用构造校验：0 端口不能通过手改 JSON 进入领域。
impl<'de> Deserialize<'de> for PortForward {
    /// 与 `MachineName` 一样走同一套校验器，避免“存储数据比用户输入宽松”。
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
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

impl PortForward {
    /// 构造一条环回 TCP 转发。
    ///
    /// 拒绝 0：QEMU 会把宿主端口 0 解释为“由系统选一个空闲端口”，真实端点只能
    /// 事后从后端查出。转发端点必须是用户能写进 SSH 命令的值，所以这里拒绝
    /// 不可预测的端口，而不是启动后再猜。
    pub fn new(host_port: u16, guest_port: u16) -> DomainResult<Self> {
        if host_port == 0 {
            return Err(
                DomainError::new(ErrorCode::InvalidNetwork, "宿主端口不能为 0")
                    .with_hint("填写 1 至 65535 之间的固定端口；端口转发不会使用系统随机端口"),
            );
        }
        if guest_port == 0 {
            return Err(
                DomainError::new(ErrorCode::InvalidNetwork, "来宾端口不能为 0")
                    .with_hint("填写来宾系统实际监听的端口，例如 SSH 的 22"),
            );
        }
        Ok(Self {
            host_port,
            guest_port,
        })
    }

    /// 宿主侧端口；只读，修改必须重新构造。
    pub const fn host_port(self) -> u16 {
        self.host_port
    }

    /// 来宾侧端口；只读，修改必须重新构造。
    pub const fn guest_port(self) -> u16 {
        self.guest_port
    }

    /// QEMU slirp 规则文本，供计划核对与证据输出使用。
    ///
    /// 宿主地址写死回环：`tcp::2200-:22` 这种省略地址的写法在 QEMU 里表示监听
    /// 所有接口，必须从源头避免。
    pub fn qemu_rule(self) -> String {
        format!(
            "tcp:{}:{}-:{}",
            LOOPBACK_FORWARD_HOST, self.host_port, self.guest_port
        )
    }
}

/// Clipboard direction. Image and file transfer are separate future settings,
/// so this enum only covers text, matching the plan's default.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClipboardPolicy {
    Disabled,
    HostToGuest,
    GuestToHost,
    Bidirectional,
}

impl ClipboardPolicy {
    /// 稳定的界面展示文本，不用于持久化或分支判断。
    pub const fn label(self) -> &'static str {
        match self {
            Self::Disabled => "关闭",
            Self::HostToGuest => "仅传入虚拟机",
            Self::GuestToHost => "仅传出虚拟机",
            Self::Bidirectional => "双向",
        }
    }
}

/// Display sizing. `Auto` is the reviewed default; a fixed size must be sane.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum DisplayMode {
    Auto,
    Fixed { width: u32, height: u32 },
}

impl DisplayMode {
    /// 固定分辨率有上下界，越界配置在保存前拒绝。
    pub fn fixed(width: u32, height: u32) -> DomainResult<Self> {
        if !(320..=8192).contains(&width) || !(240..=8192).contains(&height) {
            return Err(DomainError::new(
                ErrorCode::InvalidResource,
                format!("显示分辨率 {width}×{height} 超出范围"),
            )
            .with_hint("宽度 320 至 8192，高度 240 至 8192"));
        }
        Ok(Self::Fixed { width, height })
    }

    /// 集中校验不变量；失败不得产生部分写入或部分状态迁移。
    pub fn validate(self) -> DomainResult<()> {
        match self {
            Self::Auto => Ok(()),
            Self::Fixed { width, height } => Self::fixed(width, height).map(|_| ()),
        }
    }
}

/// 未开启的图片开关在序列化时省略，保持旧记录与旧客户端的字节兼容。
fn is_false(value: &bool) -> bool {
    !*value
}

/// One host folder exposed to the guest. The host path is validated only for
/// shape here; existence, links and traversal are checked by the storage/share
/// adapter at mount time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharedFolder {
    pub guest_name: String,
    pub host_path: String,
    pub read_only: bool,
}

impl SharedFolder {
    /// 构造时完成必要校验或显式默认值，避免非法或未决状态进入后续流程。
    pub fn new(
        guest_name: impl Into<String>,
        host_path: impl Into<String>,
        read_only: bool,
    ) -> DomainResult<Self> {
        let guest_name = guest_name.into();
        let host_path = host_path.into();
        if guest_name.trim().is_empty() || guest_name.chars().count() > 64 {
            return Err(DomainError::new(
                ErrorCode::InvalidShare,
                "共享名称必须为 1 至 64 个字符",
            ));
        }
        if guest_name.contains(['/', '\\', ':']) || guest_name.chars().any(char::is_control) {
            return Err(DomainError::new(
                ErrorCode::InvalidShare,
                format!("共享名称 `{guest_name}` 不能包含路径分隔符或控制字符"),
            ));
        }
        if host_path.trim().is_empty() || host_path.chars().count() > 1024 {
            return Err(DomainError::new(
                ErrorCode::InvalidShare,
                "共享目录路径不能为空，且不超过 1024 个字符",
            ));
        }
        if host_path.chars().any(char::is_control) {
            return Err(DomainError::new(
                ErrorCode::InvalidShare,
                "共享目录路径不能包含控制字符",
            ));
        }
        Ok(Self {
            guest_name,
            host_path,
            read_only,
        })
    }
}

/// Complete desired configuration (`MachineSpec` in the plan).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MachineSpec {
    pub name: MachineName,
    pub description: String,
    pub guest: GuestProfile,
    pub cpu_count: u16,
    pub memory_mib: u64,
    pub disk_gib: u64,
    pub network: NetworkMode,
    /// 用户显式配置的环回 TCP 转发；默认为空，不隐式开启 SSH 或任何端口。
    ///
    /// `skip_serializing_if` 让未配置的机器与原记录逐字节一致；`default` 让 P04
    /// 旧记录仍能读入，不因为新增字段破坏既有持久化。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub port_forwards: Vec<PortForward>,
    pub clipboard: ClipboardPolicy,
    /// 图片剪贴板独立开关；默认关闭，旧记录缺省为 false。
    ///
    /// 为什么单独字段而不是扩 ClipboardPolicy：方向是文本与图片共享的用户可见策略，
    /// 图片是否同步是二进制内容的独立授权；旧客户端/旧记录必须保持关闭，
    /// 不能因为升级就默认开始传输截图。
    #[serde(default, skip_serializing_if = "is_false")]
    pub clipboard_images: bool,
    pub display: DisplayMode,
    pub shares: Vec<SharedFolder>,
    pub guest_tools: bool,
    /// 仅 Ubuntu x86_64 Continue 使用的固定受限 guestfwd 通道显式启用位。
    ///
    /// 旧记录没有该字段，反序列化为 `false`：即使旧向导默认保存了
    /// `guest_tools=true`，也不会在升级后静默变成带网络的 Continue。新机器由
    /// 用户在向导或配置页主动开启；实际接线还要求 `guest_tools=true`。
    #[serde(default, skip_serializing_if = "is_false")]
    pub ubuntu_tools_network: bool,
    pub firmware: FirmwareSelection,
    /// Install medium chosen at creation. Optional because a machine may be saved
    /// without an image; P04 records predate the field and deserialize as `None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<ImageBinding>,
}

impl MachineSpec {
    pub const MIN_CPU: u16 = 1;
    pub const MAX_CPU: u16 = 64;
    pub const MIN_MEMORY_MIB: u64 = 512;
    pub const MAX_MEMORY_MIB: u64 = 1_048_576;
    pub const MEMORY_STEP_MIB: u64 = 256;
    pub const MIN_DISK_GIB: u64 = 8;
    pub const MAX_DISK_GIB: u64 = 16_384;
    /// Reference evidence: below 12 GiB the macOS guest cannot complete setup.
    /// This is a hard refusal, not an advisory.
    pub const MACOS_MIN_MEMORY_MIB: u64 = 12_288;
    pub const MAX_SHARES: usize = 32;
    /// 转发条目上限。每条规则都要进入 argv 与启动证据，条目过多既难核对，
    /// 也会让命令与证据文本变得不可读。
    pub const MAX_PORT_FORWARDS: usize = 16;

    /// 新机器的 Tools 默认开关。
    ///
    /// Ubuntu x64 的 Continue 会把固定 guestfwd 作为 Tools 网络入口，这属于
    /// 显式授权的网络能力，因此新建时默认关闭，必须由用户在向导或配置里主动
    /// 打开；其它系统沿用原有“推荐启用”的默认值，不改变既有行为。
    pub const fn default_guest_tools(guest: GuestProfile) -> bool {
        !matches!(
            (guest.family, guest.arch),
            (
                crate::guest::GuestFamily::Linux,
                crate::guest::GuestArch::X86_64
            )
        )
    }

    /// Recommended defaults from the plan: do not exhaust the host. macOS needs
    /// an explicit memory choice because the default is below its minimum.
    pub fn new(name: MachineName, guest: GuestProfile) -> Self {
        Self {
            name,
            description: String::new(),
            guest,
            cpu_count: 4,
            memory_mib: 8_192,
            disk_gib: 64,
            // Ubuntu x64 的 QEMU 路径固定 `-nic none`：Linux x86_64 默认断开，
            // 其它系统（含未接入安装链的 Linux ARM64）保持原有 NAT 默认。默认值
            // 必须与后端家族能力一致，否则建机第一步就会被自己的能力门禁拒绝。
            network: if guest.family == crate::guest::GuestFamily::Linux
                && guest.arch == crate::guest::GuestArch::X86_64
            {
                NetworkMode::Disconnected
            } else {
                NetworkMode::Nat
            },
            port_forwards: Vec::new(),
            clipboard: ClipboardPolicy::Bidirectional,
            clipboard_images: false,
            display: DisplayMode::Auto,
            shares: Vec::new(),
            guest_tools: Self::default_guest_tools(guest),
            ubuntu_tools_network: false,
            firmware: FirmwareSelection::RuntimeDefault,
            image: None,
        }
    }

    /// 链式构造；最终必须经过 MachineSpec::validate。
    pub fn with_cpu_count(mut self, cpu_count: u16) -> Self {
        self.cpu_count = cpu_count;
        self
    }

    /// 链式构造；最终必须经过 MachineSpec::validate。
    pub fn with_memory_mib(mut self, memory_mib: u64) -> Self {
        self.memory_mib = memory_mib;
        self
    }

    /// 链式构造；最终必须经过 MachineSpec::validate。
    pub fn with_disk_gib(mut self, disk_gib: u64) -> Self {
        self.disk_gib = disk_gib;
        self
    }

    /// 链式构造；最终必须经过 MachineSpec::validate。
    pub fn with_network(mut self, network: NetworkMode) -> Self {
        self.network = network;
        self
    }

    /// 链式构造；最终必须经过 MachineSpec::validate。
    pub fn with_port_forwards(mut self, port_forwards: Vec<PortForward>) -> Self {
        self.port_forwards = port_forwards;
        self
    }

    /// 链式构造；最终必须经过 MachineSpec::validate。
    pub fn with_clipboard(mut self, clipboard: ClipboardPolicy) -> Self {
        self.clipboard = clipboard;
        self
    }

    /// 链式构造；最终必须经过 MachineSpec::validate。
    pub fn with_clipboard_images(mut self, enabled: bool) -> Self {
        self.clipboard_images = enabled;
        self
    }

    /// 链式构造；最终必须经过 MachineSpec::validate。
    pub fn with_display(mut self, display: DisplayMode) -> Self {
        self.display = display;
        self
    }

    /// 链式构造；最终必须经过 MachineSpec::validate。
    pub fn with_shares(mut self, shares: Vec<SharedFolder>) -> Self {
        self.shares = shares;
        self
    }

    /// 链式构造；最终必须经过 MachineSpec::validate。
    pub fn with_guest_tools(mut self, guest_tools: bool) -> Self {
        self.guest_tools = guest_tools;
        self
    }

    /// 显式启用 Ubuntu Continue 的固定受限 Tools 网络通道；旧记录默认关闭。
    pub fn with_ubuntu_tools_network(mut self, enabled: bool) -> Self {
        self.ubuntu_tools_network = enabled;
        self
    }

    /// 实际是否允许 Ubuntu Continue 接入固定受限 Tools 通道。
    ///
    /// 必须同时满足来宾为 Linux x86_64、用户启用 Tools 且显式开启本网络位；
    /// 任何一项不满足都保持 `-nic none`，旧记录不会因旧默认被静默放开。
    pub const fn ubuntu_continue_tools_enabled(&self) -> bool {
        matches!(
            (self.guest.family, self.guest.arch),
            (
                crate::guest::GuestFamily::Linux,
                crate::guest::GuestArch::X86_64
            )
        ) && self.guest_tools
            && self.ubuntu_tools_network
    }

    /// 链式构造；最终必须经过 MachineSpec::validate。
    pub fn with_firmware(mut self, firmware: FirmwareSelection) -> Self {
        self.firmware = firmware;
        self
    }

    /// Binds an install medium snapshot. The caller must have obtained it from
    /// the live image catalog; `validate` still re-checks family and architecture
    /// so a stale or hand-edited value cannot slip in.
    pub fn with_image(mut self, image: ImageBinding) -> Self {
        self.image = Some(image);
        self
    }

    /// 链式构造；最终必须经过 MachineSpec::validate。
    pub fn with_description(mut self, description: impl Into<String>) -> Self {
        self.description = description.into();
        self
    }

    /// 生成不含宿主专属状态的可移植配置投影。
    ///
    /// 快照清单、克隆与便携导出都复用这一条规则：名称/系统/CPU/内存/磁盘/显示与
    /// 剪贴板属于机器本身，可以保留；共享目录路径、端口转发、镜像引用路径、桥接
    /// 网卡、来宾授权与按安装链固定的固件选择都依赖原宿主，必须清掉或由接收端
    /// 重新验证后绑定。集中在这里是为了避免三个入口各自删字段而漏掉一个。
    pub fn portable_copy_spec(&self) -> Self {
        let mut safe = self.clone();
        safe.description.clear();
        safe.port_forwards.clear();
        safe.shares.clear();
        safe.image = None;
        safe.network = NetworkMode::Nat;
        safe.guest_tools = false;
        // 候选基线新增的 Ubuntu 受限网络授权与图片剪贴板二进制授权同样依赖宿主
        // 与来源机状态，不能随便携包/克隆继承；集中在这里一起清除并在导入端
        // 重新建立用户授权。
        safe.ubuntu_tools_network = false;
        safe.clipboard_images = false;
        safe.firmware = FirmwareSelection::RuntimeDefault;
        safe
    }

    /// Validate the whole spec against the host matrix. Called on create, on
    /// every accepted change and on every stored record before it is trusted.
    pub fn validate(&self, host: HostPlatform) -> DomainResult<()> {
        self.guest.validate()?;
        if host.support_level(self.guest) == SupportLevel::Unsupported {
            return Err(DomainError::new(
                ErrorCode::UnsupportedGuest,
                format!("{host} 不支持 {}", self.guest),
            )
            .with_hint("选择当前宿主支持的系统与架构"));
        }

        if self.ubuntu_tools_network {
            if !matches!(
                (self.guest.family, self.guest.arch),
                (
                    crate::guest::GuestFamily::Linux,
                    crate::guest::GuestArch::X86_64
                )
            ) {
                return Err(DomainError::new(
                    ErrorCode::InvalidNetwork,
                    "Ubuntu 受限 Tools 通道只适用于 Linux x86_64 来宾",
                )
                .with_hint("关闭该通道；其它系统不支持固定 guestfwd"));
            }
            if !self.guest_tools {
                return Err(DomainError::new(
                    ErrorCode::InvalidNetwork,
                    "启用 Ubuntu 受限 Tools 通道需要同时启用 TaoVM Tools",
                )
                .with_hint("先启用 TaoVM Tools；关闭 Tools 时不得保留受限通道位"));
            }
        }

        if !(Self::MIN_CPU..=Self::MAX_CPU).contains(&self.cpu_count) {
            return Err(DomainError::new(
                ErrorCode::InvalidResource,
                format!(
                    "处理器数量 {} 超出 {} 至 {}",
                    self.cpu_count,
                    Self::MIN_CPU,
                    Self::MAX_CPU
                ),
            ));
        }

        if !(Self::MIN_MEMORY_MIB..=Self::MAX_MEMORY_MIB).contains(&self.memory_mib)
            || !self.memory_mib.is_multiple_of(Self::MEMORY_STEP_MIB)
        {
            return Err(DomainError::new(
                ErrorCode::InvalidResource,
                format!(
                    "内存 {} MiB 必须是 {} 至 {} MiB 之间、{} MiB 的整数倍",
                    self.memory_mib,
                    Self::MIN_MEMORY_MIB,
                    Self::MAX_MEMORY_MIB,
                    Self::MEMORY_STEP_MIB
                ),
            ));
        }
        if self.guest.family == crate::guest::GuestFamily::Macos
            && self.memory_mib < Self::MACOS_MIN_MEMORY_MIB
        {
            return Err(DomainError::new(
                ErrorCode::InvalidResource,
                format!(
                    "macOS ARM 至少需要 {} MiB 内存，当前 {} MiB",
                    Self::MACOS_MIN_MEMORY_MIB,
                    self.memory_mib
                ),
            )
            .with_hint("参考恢复环境实测，低于 12 GiB 无法完成安装"));
        }

        if !(Self::MIN_DISK_GIB..=Self::MAX_DISK_GIB).contains(&self.disk_gib) {
            return Err(DomainError::new(
                ErrorCode::InvalidResource,
                format!(
                    "磁盘容量 {} GiB 超出 {} 至 {} GiB",
                    self.disk_gib,
                    Self::MIN_DISK_GIB,
                    Self::MAX_DISK_GIB
                ),
            ));
        }

        self.network.validate()?;
        self.validate_port_forwards()?;
        self.display.validate()?;
        self.firmware.validate()?;

        if self.description.chars().count() > 512 {
            return Err(DomainError::new(
                ErrorCode::InvalidSpec,
                "描述最多 512 个字符",
            ));
        }
        if self.description.chars().any(char::is_control) {
            return Err(DomainError::new(
                ErrorCode::InvalidSpec,
                "描述不能包含控制字符",
            ));
        }

        // A binding is part of the machine record, so the guest compatibility is
        // a domain rule rather than a UI filter. `None` stays valid: a saved
        // configuration without an installed medium must remain creatable.
        if let Some(image) = &self.image {
            image.validate()?;
            image.validate_for(self.guest)?;
        }

        if self.shares.len() > Self::MAX_SHARES {
            return Err(DomainError::new(
                ErrorCode::InvalidShare,
                format!("共享目录最多 {} 个", Self::MAX_SHARES),
            ));
        }
        let mut seen = Vec::with_capacity(self.shares.len());
        for share in &self.shares {
            SharedFolder::new(
                share.guest_name.clone(),
                share.host_path.clone(),
                share.read_only,
            )?;
            let key = share.guest_name.to_lowercase();
            if seen.contains(&key) {
                return Err(DomainError::new(
                    ErrorCode::InvalidShare,
                    format!("共享名称 `{}` 重复", share.guest_name),
                ));
            }
            seen.push(key);
        }

        Ok(())
    }

    /// 校验用户显式配置的环回转发列表。
    ///
    /// 三条规则：只允许 NAT、条目数有上限、宿主端口与来宾端口各自不能重复。
    /// 为什么在领域层就拒绝非 NAT：桥接/仅主机/断开还没有被真实 argv 支持，
    /// 如果这里放行、后端再默默建一个 NAT 网络，就是把“桥接”误标成“NAT”，
    /// 用户看到的地址与真实监听面都不对。宁可现在就给明确原因。
    fn validate_port_forwards(&self) -> DomainResult<()> {
        if self.port_forwards.is_empty() {
            return Ok(());
        }
        if !self.network.supports_loopback_forwarding() {
            return Err(DomainError::new(
                ErrorCode::InvalidNetwork,
                format!(
                    "端口转发只在 NAT 模式下可用，当前网络为{}",
                    self.network.label()
                ),
            )
            .with_hint("把网络模式改为 NAT；桥接/仅主机/断开的转发入口在后续阶段实现"));
        }
        if self.port_forwards.len() > Self::MAX_PORT_FORWARDS {
            return Err(DomainError::new(
                ErrorCode::InvalidNetwork,
                format!("端口转发最多 {} 条", Self::MAX_PORT_FORWARDS),
            ));
        }
        let mut host_ports = Vec::with_capacity(self.port_forwards.len());
        let mut guest_ports = Vec::with_capacity(self.port_forwards.len());
        for forward in &self.port_forwards {
            if host_ports.contains(&forward.host_port()) {
                return Err(DomainError::new(
                    ErrorCode::InvalidNetwork,
                    format!("宿主端口 {} 重复", forward.host_port()),
                )
                .with_hint("同一个宿主端口只能转发到一个来宾端口"));
            }
            if guest_ports.contains(&forward.guest_port()) {
                return Err(DomainError::new(
                    ErrorCode::InvalidNetwork,
                    format!("来宾端口 {} 重复", forward.guest_port()),
                )
                .with_hint("同一个来宾端口只能被一条宿主端口占用"));
            }
            host_ports.push(forward.host_port());
            guest_ports.push(forward.guest_port());
        }
        Ok(())
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfigField {
    Name,
    Description,
    Guest,
    CpuCount,
    MemoryMib,
    DiskGib,
    Network,
    Clipboard,
    /// 图片剪贴板独立开关（默认关闭）。
    ClipboardImages,
    Display,
    Shares,
    GuestTools,
    /// Ubuntu x86_64 Continue 的固定受限 Tools 通道显式启用位（NextStart）。
    UbuntuToolsNetwork,
    /// 宿主回环端口转发列表。改动只影响下一次启动的 argv，因此为“下次启动生效”。
    PortForwards,
    Firmware,
    /// Install-medium binding. Only editable while the machine is stopped; the
    /// value is a catalog snapshot, not a path to a file.
    Image,
}

impl ConfigField {
    /// 稳定的界面展示文本，不用于持久化或分支判断。
    pub const fn label(self) -> &'static str {
        match self {
            Self::Name => "名称",
            Self::Description => "描述",
            Self::Guest => "系统与架构",
            Self::CpuCount => "处理器",
            Self::MemoryMib => "内存",
            Self::DiskGib => "磁盘",
            Self::Network => "网络",
            Self::Clipboard => "剪贴板",
            Self::ClipboardImages => "图片剪贴板",
            Self::Display => "显示",
            Self::Shares => "共享目录",
            Self::GuestTools => "TaoVM Tools",
            Self::UbuntuToolsNetwork => "Ubuntu 受限 Tools 通道",
            Self::PortForwards => "端口转发",
            Self::Firmware => "固件",
            Self::Image => "安装镜像",
        }
    }

    /// The effect contract from plan section 4.1. New fields must choose one.
    pub const fn effect(self) -> ChangeEffect {
        match self {
            Self::Name | Self::Description | Self::Clipboard | Self::ClipboardImages => {
                ChangeEffect::Immediate
            }
            Self::CpuCount
            | Self::MemoryMib
            | Self::DiskGib
            | Self::Network
            | Self::Display
            | Self::Shares
            | Self::GuestTools
            | Self::UbuntuToolsNetwork
            | Self::PortForwards => ChangeEffect::NextStart,
            Self::Firmware => ChangeEffect::RequiresStopped,
            Self::Image => ChangeEffect::RequiresStopped,
            Self::Guest => ChangeEffect::Immutable,
        }
    }
}

/// When a change takes effect.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeEffect {
    Immediate,
    NextStart,
    RequiresStopped,
    Immutable,
}

impl ChangeEffect {
    /// 稳定的界面展示文本，不用于持久化或分支判断。
    pub const fn label(self) -> &'static str {
        match self {
            Self::Immediate => "立即生效",
            Self::NextStart => "下次启动生效",
            Self::RequiresStopped => "关机后修改",
            Self::Immutable => "创建后不可修改",
        }
    }
}

/// Typed value for a change. The variant must match the field; mismatch is
/// rejected rather than coerced.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum ConfigValue {
    Text(String),
    Count(u64),
    Network(NetworkMode),
    Clipboard(ClipboardPolicy),
    Display(DisplayMode),
    Shares(Vec<SharedFolder>),
    /// 环回转发列表；空列表表示“没有转发”，不是“未修改”。
    PortForwards(Vec<PortForward>),
    Toggle(bool),
    Firmware(FirmwareSelection),
    Guest(GuestProfile),
    /// `None` explicitly removes the binding; it is not the same as leaving a
    /// field untouched.
    Image(Option<ImageBinding>),
}

/// One requested edit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigChange {
    pub field: ConfigField,
    pub value: ConfigValue,
}

impl ConfigChange {
    /// 构造时完成必要校验或显式默认值，避免非法或未决状态进入后续流程。
    pub fn new(field: ConfigField, value: ConfigValue) -> Self {
        Self { field, value }
    }

    /// 只读名称；重命名是立即生效的配置变更。
    pub fn name(name: MachineName) -> Self {
        Self::new(
            ConfigField::Name,
            ConfigValue::Text(name.as_str().to_owned()),
        )
    }

    /// 构造描述变更；写入时仍按字段类型校验。
    pub fn description(text: impl Into<String>) -> Self {
        Self::new(ConfigField::Description, ConfigValue::Text(text.into()))
    }

    /// 构造处理器变更；数量范围由校验统一执行。
    pub fn cpu_count(count: u16) -> Self {
        Self::new(ConfigField::CpuCount, ConfigValue::Count(u64::from(count)))
    }

    /// 构造内存变更；容量与步进由校验统一执行。
    pub fn memory_mib(mib: u64) -> Self {
        Self::new(ConfigField::MemoryMib, ConfigValue::Count(mib))
    }

    /// 构造磁盘变更；容量范围由校验统一执行。
    pub fn disk_gib(gib: u64) -> Self {
        Self::new(ConfigField::DiskGib, ConfigValue::Count(gib))
    }

    /// 构造网络变更；桥接网卡仍由领域校验。
    pub fn network(mode: NetworkMode) -> Self {
        Self::new(ConfigField::Network, ConfigValue::Network(mode))
    }

    /// 构造剪贴板策略变更；方向枚举限定取值。
    pub fn clipboard(policy: ClipboardPolicy) -> Self {
        Self::new(ConfigField::Clipboard, ConfigValue::Clipboard(policy))
    }

    /// 构造图片剪贴板独立开关变更；默认关闭，需用户显式开启。
    pub fn clipboard_images(enabled: bool) -> Self {
        Self::new(ConfigField::ClipboardImages, ConfigValue::Toggle(enabled))
    }

    /// 构造显示变更；固定分辨率仍由领域校验。
    pub fn display(mode: DisplayMode) -> Self {
        Self::new(ConfigField::Display, ConfigValue::Display(mode))
    }

    /// 构造共享目录变更；名称与数量在保存前校验。
    pub fn shares(shares: Vec<SharedFolder>) -> Self {
        Self::new(ConfigField::Shares, ConfigValue::Shares(shares))
    }

    /// 构造 Tools 开关变更。
    pub fn guest_tools(enabled: bool) -> Self {
        Self::new(ConfigField::GuestTools, ConfigValue::Toggle(enabled))
    }

    /// 构造 Ubuntu Continue 受限 Tools 通道显式开关变更。
    pub fn ubuntu_tools_network(enabled: bool) -> Self {
        Self::new(
            ConfigField::UbuntuToolsNetwork,
            ConfigValue::Toggle(enabled),
        )
    }

    /// 构造转发变更；候选配置保存时会重新校验 NAT、条目上限与端口重复。
    pub fn port_forwards(forwards: Vec<PortForward>) -> Self {
        Self::new(
            ConfigField::PortForwards,
            ConfigValue::PortForwards(forwards),
        )
    }

    /// 构造固件选择变更；重绑仍需要关机与显式策略。
    pub fn firmware(selection: FirmwareSelection) -> Self {
        Self::new(ConfigField::Firmware, ConfigValue::Firmware(selection))
    }

    /// Change or explicitly clear the install-medium binding. The domain re-checks
    /// that this is a stopped machine and that the snapshot still matches the
    /// guest; existence/usage in the catalog is the application adapter's check.
    pub fn image(image: Option<ImageBinding>) -> Self {
        Self::new(ConfigField::Image, ConfigValue::Image(image))
    }

    /// Produce a candidate spec. Type mismatches are reported as `InvalidSpec`
    /// so a corrupted pending record cannot be applied half-way.
    pub fn apply_to(&self, spec: &MachineSpec) -> DomainResult<MachineSpec> {
        let mut next = spec.clone();
        match (&self.field, &self.value) {
            (ConfigField::Name, ConfigValue::Text(text)) => {
                next.name = MachineName::parse(text)?;
            }
            (ConfigField::Description, ConfigValue::Text(text)) => {
                next.description = text.clone();
            }
            (ConfigField::Guest, ConfigValue::Guest(guest)) => {
                next.guest = *guest;
            }
            (ConfigField::CpuCount, ConfigValue::Count(value)) => {
                next.cpu_count = u16::try_from(*value).map_err(|_| {
                    DomainError::new(
                        ErrorCode::InvalidResource,
                        format!("处理器数量 {value} 超出范围"),
                    )
                })?;
            }
            (ConfigField::MemoryMib, ConfigValue::Count(value)) => {
                next.memory_mib = *value;
            }
            (ConfigField::DiskGib, ConfigValue::Count(value)) => {
                next.disk_gib = *value;
            }
            (ConfigField::Network, ConfigValue::Network(mode)) => {
                next.network = mode.clone();
            }
            (ConfigField::Clipboard, ConfigValue::Clipboard(policy)) => {
                next.clipboard = *policy;
            }
            (ConfigField::ClipboardImages, ConfigValue::Toggle(enabled)) => {
                next.clipboard_images = *enabled;
            }
            (ConfigField::Display, ConfigValue::Display(mode)) => {
                next.display = *mode;
            }
            (ConfigField::Shares, ConfigValue::Shares(shares)) => {
                next.shares = shares.clone();
            }
            (ConfigField::PortForwards, ConfigValue::PortForwards(forwards)) => {
                next.port_forwards = forwards.clone();
            }
            (ConfigField::GuestTools, ConfigValue::Toggle(enabled)) => {
                next.guest_tools = *enabled;
                if !*enabled {
                    // 关闭 Tools 时同步撤销 Ubuntu 受限网络意愿，防止以后重新开启
                    // Tools 时沿用旧通道位而不经过用户再次确认。
                    next.ubuntu_tools_network = false;
                }
            }
            (ConfigField::UbuntuToolsNetwork, ConfigValue::Toggle(enabled)) => {
                if *enabled && !next.guest_tools {
                    return Err(DomainError::new(
                        ErrorCode::InvalidNetwork,
                        "启用 Ubuntu 受限 Tools 通道需要同时启用 TaoVM Tools",
                    )
                    .with_hint("先启用 TaoVM Tools，再开启受限通道"));
                }
                next.ubuntu_tools_network = *enabled;
            }
            (ConfigField::Firmware, ConfigValue::Firmware(selection)) => {
                next.firmware = selection.clone();
            }
            (ConfigField::Image, ConfigValue::Image(image)) => {
                next.image = image.clone();
            }
            _ => {
                return Err(DomainError::new(
                    ErrorCode::InvalidSpec,
                    format!("「{}」的取值类型不匹配", self.field.label()),
                ));
            }
        }
        Ok(next)
    }
}

/// Deferred edits for the next successful start. Stored as an ordered list with
/// last-write-wins per field, so "set memory 8G, then 16G" sends one change.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingChanges {
    #[serde(default)]
    changes: Vec<ConfigChange>,
}

impl PendingChanges {
    /// 待生效列表为空时 UI 不显示待生效入口。
    pub fn is_empty(&self) -> bool {
        self.changes.is_empty()
    }

    /// 待生效项按字段去重后的数量，供列表与提示使用。
    pub fn len(&self) -> usize {
        self.changes.len()
    }

    /// 只读暴露待生效项，写入必须经过 record 维持字段唯一。
    pub fn changes(&self) -> &[ConfigChange] {
        &self.changes
    }

    /// 按字段读取待生效项，供成功启动后报告实际应用了哪些字段。
    pub fn fields(&self) -> Vec<ConfigField> {
        self.changes.iter().map(|change| change.field).collect()
    }

    /// Replace any earlier value for the same field; ordering is irrelevant
    /// afterward because each field appears once.
    pub fn record(&mut self, change: ConfigChange) {
        self.changes
            .retain(|existing| existing.field != change.field);
        self.changes.push(change);
    }

    /// 仅在成功启动并写入新配置后调用，失败路径必须保留待生效值。
    pub fn clear(&mut self) {
        self.changes.clear();
    }

    /// Remove a pending field; returns whether anything was removed.
    pub fn remove(&mut self, field: ConfigField) -> bool {
        let before = self.changes.len();
        self.changes.retain(|existing| existing.field != field);
        before != self.changes.len()
    }

    /// Project pending changes onto a spec. The caller validates the result;
    /// this only applies typed values.
    pub fn apply_to(&self, spec: &MachineSpec) -> DomainResult<MachineSpec> {
        let mut next = spec.clone();
        for change in &self.changes {
            next = change.apply_to(&next)?;
        }
        Ok(next)
    }
}

/// Outcome of applying one edit to a machine in a given lifecycle state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangeOutcome {
    pub field: ConfigField,
    pub effect: ChangeEffect,
    /// True when the desired spec changed now; false when the edit was deferred.
    pub applied: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guest::{GuestArch, GuestFamily};
    use crate::image::{ImageArch, ImageTrust};

    /// 测试构造指定系统家族的合法配置，宿主矩阵用例复用。
    fn spec(family: GuestFamily) -> MachineSpec {
        MachineSpec::new(
            MachineName::parse("开发环境").unwrap(),
            GuestProfile::new(
                family,
                if family == GuestFamily::Macos {
                    GuestArch::Aarch64
                } else {
                    GuestArch::X86_64
                },
            ),
        )
        .with_memory_mib(16_384)
    }

    /// Names are trimmed once, so the stored value is what the list shows.
    #[test]
    fn names_are_trimmed_and_limited() {
        let name = MachineName::parse("  macOS 开发  ").unwrap();
        assert_eq!(name.as_str(), "macOS 开发");
        assert!(MachineName::parse("   ").is_err());
        assert!(MachineName::parse(&"a".repeat(65)).is_err());
        assert!(MachineName::parse("bad\nname").is_err());
    }

    /// Case and whitespace variants must collide for uniqueness purposes.
    #[test]
    fn name_keys_collapse_case_and_spaces() {
        assert_eq!(
            MachineName::parse("macOS   Dev").unwrap().key(),
            MachineName::parse("macos dev").unwrap().key()
        );
    }

    /// macOS memory below the reference minimum is refused outright.
    #[test]
    fn macos_memory_floor_is_enforced() {
        let mut macos = spec(GuestFamily::Macos);
        macos.memory_mib = 8_192;
        assert_eq!(
            macos.validate(HostPlatform::WindowsX64).unwrap_err().code(),
            ErrorCode::InvalidResource
        );
        macos.memory_mib = 12_288;
        assert!(macos.validate(HostPlatform::WindowsX64).is_ok());
    }

    /// Unsupported host/guest pairs are refused; experimental ones are allowed
    /// so the Windows x64 macOS chain can be prepared.
    #[test]
    fn host_matrix_is_applied_to_specs() {
        let macos = spec(GuestFamily::Macos);
        assert!(macos.validate(HostPlatform::WindowsX64).is_ok());
        let error = macos.validate(HostPlatform::LinuxX64).unwrap_err();
        assert_eq!(error.code(), ErrorCode::UnsupportedGuest);
    }

    /// Bridged networking cannot be saved without a concrete interface.
    #[test]
    fn bridged_requires_interface() {
        assert!(NetworkMode::bridged("").is_err());
        assert!(NetworkMode::bridged("以太网").is_ok());
        let mut machine = spec(GuestFamily::Windows);
        machine.network = NetworkMode::Bridged {
            interface: " ".to_owned(),
        };
        assert_eq!(
            machine
                .validate(HostPlatform::WindowsX64)
                .unwrap_err()
                .code(),
            ErrorCode::InvalidNetwork
        );
    }

    /// Shares must be distinct by guest name; duplicate mounts are ambiguous.
    #[test]
    fn duplicate_share_names_are_rejected() {
        let mut machine = spec(GuestFamily::Linux);
        machine.shares = vec![
            SharedFolder::new("Projects", "/host/projects", true).unwrap(),
            SharedFolder::new("projects", "/host/other", false).unwrap(),
        ];
        assert_eq!(
            machine
                .validate(HostPlatform::WindowsX64)
                .unwrap_err()
                .code(),
            ErrorCode::InvalidShare
        );
    }

    /// Pending changes are field-keyed and last write wins.
    #[test]
    fn pending_changes_last_write_wins() {
        let machine = spec(GuestFamily::Linux);
        let mut pending = PendingChanges::default();
        pending.record(ConfigChange::memory_mib(4_096));
        pending.record(ConfigChange::memory_mib(8_192));
        pending.record(ConfigChange::cpu_count(8));
        assert_eq!(pending.len(), 2);
        let next = pending.apply_to(&machine).unwrap();
        assert_eq!(next.memory_mib, 8_192);
        assert_eq!(next.cpu_count, 8);
    }

    /// The effect table is a contract; every field must answer it.
    #[test]
    fn effect_classification_matches_the_plan() {
        assert_eq!(ConfigField::Name.effect(), ChangeEffect::Immediate);
        assert_eq!(ConfigField::Clipboard.effect(), ChangeEffect::Immediate);
        assert_eq!(
            ConfigField::ClipboardImages.effect(),
            ChangeEffect::Immediate
        );
        let default_spec = MachineSpec::new(
            crate::MachineName::parse("默认图片关闭").unwrap(),
            spec(GuestFamily::Macos).guest,
        );
        assert!(!default_spec.clipboard_images);
        let enabled = ConfigChange::clipboard_images(true)
            .apply_to(&default_spec)
            .unwrap();
        assert!(enabled.clipboard_images);
        assert_eq!(enabled.clipboard, default_spec.clipboard);
        let serialized = serde_json::to_value(&default_spec).unwrap();
        assert!(
            serialized.get("clipboard_images").is_none(),
            "关闭的图片开关不应改变旧记录形态"
        );
        assert_eq!(ConfigField::MemoryMib.effect(), ChangeEffect::NextStart);
        assert_eq!(ConfigField::DiskGib.effect(), ChangeEffect::NextStart);
        assert_eq!(
            ConfigField::Firmware.effect(),
            ChangeEffect::RequiresStopped
        );
        assert_eq!(ConfigField::Guest.effect(), ChangeEffect::Immutable);
    }

    /// Persisted/hand-edited names must pass the same parser as user input.
    #[test]
    fn name_deserialization_rejects_invalid_values() {
        assert!(serde_json::from_str::<MachineName>("\"   \"").is_err());
        assert!(serde_json::from_str::<MachineName>("\"bad\\nname\"").is_err());
        assert!(serde_json::from_str::<MachineName>("\" 开发环境 \"").is_err());
        let name: MachineName = serde_json::from_str("\"开发环境\"").unwrap();
        assert_eq!(name.as_str(), "开发环境");
    }

    /// Removing a pending field is what prevents a stale deferred value from
    /// overriding a newer edit made while the machine is stopped.
    #[test]
    fn pending_can_drop_a_superseded_field() {
        let mut pending = PendingChanges::default();
        pending.record(ConfigChange::memory_mib(32_768));
        assert!(pending.remove(ConfigField::MemoryMib));
        assert!(!pending.remove(ConfigField::MemoryMib));
        assert!(pending.is_empty());
    }

    /// The image binding is explicitly replaceable/removable while stopped, and
    /// the change table must classify it as requiring a stop.
    #[test]
    fn image_binding_can_be_changed_or_cleared_while_stopped() {
        let binding = crate::image::ImageBinding {
            reference_id: 4,
            content_sha256: "b".repeat(64),
            path: "D:\\images\\mac.ipsw".to_owned(),
            display_name: "mac.ipsw".to_owned(),
            family: GuestFamily::Macos,
            platform: "macOS".to_owned(),
            product_version: "27.2.1".to_owned(),
            product_build: "26B131".to_owned(),
            architectures: vec![ImageArch::Arm64],
            size_bytes: 1_024,
            trust: ImageTrust::Unverified,
        };
        let spec = spec(GuestFamily::Macos);
        assert_eq!(ConfigField::Image.effect(), ChangeEffect::RequiresStopped);
        let with_image = ConfigChange::image(Some(binding.clone()))
            .apply_to(&spec)
            .expect("bind image");
        assert_eq!(with_image.image, Some(binding));
        let cleared = ConfigChange::image(None)
            .apply_to(&with_image)
            .expect("clear image");
        assert!(cleared.image.is_none());
    }

    /// 转发条目本身就是校验边界：0 端口、非 NAT、重复端口都必须在这里被拒，
    /// 而不是留到 argv 生成阶段才发现“配置无法执行”。
    #[test]
    fn port_forwards_require_nat_and_unique_fixed_ports() {
        assert!(PortForward::new(0, 22).is_err());
        assert!(PortForward::new(2_200, 0).is_err());
        let one = PortForward::new(2_200, 22).expect("forward");
        assert_eq!(one.qemu_rule(), "tcp:127.0.0.1:2200-:22");

        let nat = spec(GuestFamily::Macos).with_port_forwards(vec![one]);
        nat.validate(HostPlatform::WindowsX64)
            .expect("nat forwards are valid");

        // 桥接下的转发在保存阶段就被拒绝，不会先存下来再默默按 NAT 启动。
        let bridged = nat
            .clone()
            .with_network(NetworkMode::bridged("以太网").expect("bridge"));
        assert_eq!(
            bridged
                .validate(HostPlatform::WindowsX64)
                .unwrap_err()
                .code(),
            ErrorCode::InvalidNetwork
        );

        let duplicate_host = nat
            .clone()
            .with_port_forwards(vec![one, PortForward::new(2_200, 5_900).expect("forward")]);
        assert!(duplicate_host.validate(HostPlatform::WindowsX64).is_err());

        let duplicate_guest = nat
            .clone()
            .with_port_forwards(vec![one, PortForward::new(2_201, 22).expect("forward")]);
        assert!(duplicate_guest.validate(HostPlatform::WindowsX64).is_err());
    }

    /// 手改的 JSON 不能绕过同一个校验器；未配置转发的旧记录仍能读入。
    #[test]
    fn port_forward_deserialization_is_strict_and_backward_compatible() {
        assert!(serde_json::from_str::<PortForward>(r#"{"host_port":0,"guest_port":22}"#).is_err());
        assert!(
            serde_json::from_str::<PortForward>(
                r#"{"host_port":2200,"guest_port":22,"protocol":"udp"}"#
            )
            .is_err()
        );
        let forward: PortForward =
            serde_json::from_str(r#"{"host_port":2200,"guest_port":22}"#).expect("forward");
        assert_eq!(forward.host_port(), 2_200);

        let legacy: MachineSpec = serde_json::from_value(serde_json::json!({
            "name": "旧记录",
            "description": "",
            "guest": spec(GuestFamily::Macos).guest,
            "cpu_count": 8,
            "memory_mib": 16384,
            "disk_gib": 100,
            "network": {"mode": "nat"},
            "clipboard": "bidirectional",
            "display": {"mode": "auto"},
            "shares": [],
            "guest_tools": true,
            "firmware": {"source": "runtime_default"},
        }))
        .expect("legacy spec");
        assert!(legacy.port_forwards.is_empty());
        assert!(
            !legacy.ubuntu_tools_network,
            "old records must not inherit the new Ubuntu Tools network opt-in"
        );
        assert!(!legacy.clipboard_images, "旧记录必须保持图片剪贴板关闭");

        // 字段分类是“下次启动生效”：修改转发不需要关机，也不会需要重装。
        assert_eq!(ConfigField::PortForwards.effect(), ChangeEffect::NextStart);
        let changed = ConfigChange::port_forwards(vec![forward])
            .apply_to(&legacy)
            .expect("apply");
        assert_eq!(changed.port_forwards, vec![forward]);
    }

    /// 旧记录只有 `guest_tools=true`、没有新通道位时，升级后必须保持断网；只有显式
    /// 启用 `ubuntu_tools_network` 才接入固定受限通道。
    #[test]
    fn legacy_ubuntu_guest_tools_does_not_enable_tools_network() {
        let legacy: MachineSpec = serde_json::from_value(serde_json::json!({
            "name": "旧 Ubuntu",
            "description": "",
            "guest": {"family": "linux", "arch": "x86_64"},
            "cpu_count": 4,
            "memory_mib": 4096,
            "disk_gib": 20,
            "network": {"mode": "disconnected"},
            "clipboard": "disabled",
            "display": {"mode": "auto"},
            "shares": [],
            "guest_tools": true,
            "firmware": {"source": "runtime_default"},
        }))
        .expect("legacy ubuntu spec");
        assert!(legacy.guest_tools);
        assert!(!legacy.ubuntu_tools_network);
        assert!(!legacy.ubuntu_continue_tools_enabled());

        let opted_in = legacy.clone().with_ubuntu_tools_network(true);
        assert!(opted_in.ubuntu_continue_tools_enabled());
        assert_eq!(
            ConfigField::UbuntuToolsNetwork.effect(),
            ChangeEffect::NextStart
        );
        let changed = ConfigChange::ubuntu_tools_network(false)
            .apply_to(&opted_in)
            .expect("apply");
        assert!(!changed.ubuntu_tools_network);
    }

    /// 受限通道位必须与 Tools 同时启用：禁止留下 Tools=false + 通道=true，
    /// 关闭 Tools 时同步清除通道位，避免之后仅开 Tools 就自动启用网络。
    #[test]
    fn ubuntu_tools_network_requires_guest_tools() {
        let guest = GuestProfile::new(GuestFamily::Linux, GuestArch::X86_64);
        let base = MachineSpec::new(MachineName::parse("Ubuntu 通道不变量").unwrap(), guest);
        assert!(base.validate(HostPlatform::WindowsX64).is_ok());
        assert!(
            ConfigChange::ubuntu_tools_network(true)
                .apply_to(&base)
                .is_err()
        );
        let mut invalid = base.clone();
        invalid.ubuntu_tools_network = true;
        assert_eq!(
            invalid
                .validate(HostPlatform::WindowsX64)
                .unwrap_err()
                .code(),
            ErrorCode::InvalidNetwork
        );
        let tools_on = ConfigChange::guest_tools(true).apply_to(&base).unwrap();
        let channel_on = ConfigChange::ubuntu_tools_network(true)
            .apply_to(&tools_on)
            .unwrap();
        assert!(channel_on.ubuntu_continue_tools_enabled());
        let tools_off = ConfigChange::guest_tools(false)
            .apply_to(&channel_on)
            .unwrap();
        assert!(!tools_off.guest_tools);
        assert!(!tools_off.ubuntu_tools_network);
        assert!(tools_off.validate(HostPlatform::WindowsX64).is_ok());
    }

    /// Linux 的默认网络必须是断开：Ubuntu 路径固定 `-nic none`，默认 NAT 会在
    /// 建机时被家族范围拒绝。macOS/Windows 的默认保持 NAT。
    #[test]
    fn default_network_follows_the_family_engine() {
        assert_eq!(spec(GuestFamily::Linux).network, NetworkMode::Disconnected);
        // 新建 Ubuntu x64 默认不启用 Tools；必须由用户主动打开才建立受限
        // Tools 通道，其它系统沿用推荐默认。
        assert!(!spec(GuestFamily::Linux).guest_tools);
        assert!(!spec(GuestFamily::Linux).ubuntu_tools_network);
        assert!(spec(GuestFamily::Macos).guest_tools);
        assert!(spec(GuestFamily::Windows).guest_tools);
        // Linux ARM64 仍是未接入安装链的路径，默认值保持 NAT。
        let arm = MachineSpec::new(
            MachineName::parse("Linux ARM64").unwrap(),
            GuestProfile::new(GuestFamily::Linux, GuestArch::Aarch64),
        );
        assert_eq!(arm.network, NetworkMode::Nat);
        assert_eq!(spec(GuestFamily::Windows).network, NetworkMode::Nat);
        assert_eq!(spec(GuestFamily::Macos).network, NetworkMode::Nat);
    }
}
