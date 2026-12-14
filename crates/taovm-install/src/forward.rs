// @author kongweiguang

//! 回环转发报告：把“启动时的证据”和“此刻的监听事实”分开取证并组合。
//!
//! 为什么单独一层：报告最容易犯的错就是拿**当前配置**当答案。配置可以改（而且
//! 改动是“下次启动生效”），已经打开的监听不会因此消失；反过来，配置里写着端口
//! 也不代表有人在听。因此本模块的输入只有两类：
//!
//! 1. **启动证据**（[`ForwardEvidence`]）：本次启动记录的规则、进程标识、来源
//!    （受控会话 / 运行许可 / 安装阶段）。
//! 2. **现场事实**：真实独占绑定结果、监听归属查询、以及（有控制通道时）
//!    运行中 QEMU 自己报告的 slirp 转发表。
//!
//! 输出分成四个可区分状态：
//! - `Confirmed`：受控会话 + 进程身份（pid+启动时间）已确认 + 端口被占用 +
//!   QEMU 自报该规则；
//! - `Observed`：没有控制通道（重开后），但启动证据 + 进程身份 + 端口占用成立；
//! - `Invalidated`：进程身份核对为早已不在、监听消失，或端口被其它进程监听；
//! - `Unconfirmed`：关键事实缺失（身份无法证明、端口状态未知等）。
//!
//! 无论哪种状态，`facts` 与 `missing` 都会列出“能证明什么、缺什么”，界面直接展示，
//! 不自己推导。报告不落盘、不缓存。身份未核对时，相同 pid 不判归属（PID 会被复用）。

use crate::runtime::RunExitReason;
use std::fmt;
use taovm_restore::network::{LoopbackForward, LoopbackPortProbe, PortAvailability};
use taovm_restore::time::Timestamp;
use uuid::Uuid;

/// 启动证据的来源。它决定“这份规则属于哪一次启动”，也是连接区域确认地址归属的
/// 依据；不带来源的规则只能算配置，不能算证据。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ForwardEvidenceSource {
    /// 本进程持有 QMP 控制通道的正常运行会话。
    RunSession { generation: u64 },
    /// 持久化运行许可（重开后没有控制通道，但进程身份可核对）。
    PersistedRun { generation: u64 },
    /// 安装/首次启动阶段由安装监督会话持有的 QEMU。
    InstallPhase { stage: String, attempt: u32 },
}

impl ForwardEvidenceSource {
    /// 稳定的短标签，用于展示与日志（不是界面主文案）。
    pub fn label(&self) -> String {
        match self {
            Self::RunSession { generation } => format!("本次运行会话（代次 {generation}）"),
            Self::PersistedRun { generation } => {
                format!("运行许可（代次 {generation}，无控制通道）")
            }
            Self::InstallPhase { stage, attempt } => {
                format!("安装阶段 {stage}（第 {attempt} 次）")
            }
        }
    }

    /// 是否属于本进程的受控会话（只有它能向 QEMU 索取 slirp 报告）。
    pub fn is_controlled_session(&self) -> bool {
        matches!(self, Self::RunSession { .. })
    }

    /// 关联的启动代次；安装阶段没有领域运行代次。
    pub fn generation(&self) -> Option<u64> {
        match self {
            Self::RunSession { generation } | Self::PersistedRun { generation } => {
                Some(*generation)
            }
            Self::InstallPhase { .. } => None,
        }
    }
}

/// 一次启动留下的、可核对的转发证据。
///
/// 字段全部来自**启动时写入**的记录（运行许可或安装记录），不接受调用方临时拼装
/// 当前配置。`launcher_checked` 记录启动前是否通过了真实独占绑定检查：
/// 它是“这个端口在启动那一刻没人监听”的证据，缺它时报告会把它列进 `missing`。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForwardEvidence {
    pub source: ForwardEvidenceSource,
    pub pid: Option<u32>,
    pub process_start_time: Option<u64>,
    pub rules: Vec<LoopbackForward>,
    pub launcher_checked: bool,
    /// 记录的 pid 是否已用“pid + 进程启动时间”核对并确认仍是当初的进程。
    ///
    /// 为什么必须随证据传递：报告把“监听者 pid == 记录的 pid”判为 `Recorded`，
    /// 这个结论只有在记录的 pid 已被证明是当初那个进程时才成立。缺了它，一个
    /// 被系统复用的 pid 会让其它进程的监听看起来像本次启动的转发。三条证据路径
    /// （受控会话 / 运行许可 / 安装记录）都必须自己给出这个事实；报告不会替调用方猜。
    pub identity_verified: bool,
}

impl ForwardEvidence {
    /// 稳定文本，用于诊断与证据输出。
    pub fn describe(&self) -> String {
        format!(
            "{}；规则 {} 条；pid {}；进程启动时间 {}；{}",
            self.source.label(),
            self.rules.len(),
            self.pid
                .map_or_else(|| "未知".to_owned(), |pid| pid.to_string()),
            self.process_start_time
                .map_or_else(|| "未知".to_owned(), |time| time.to_string()),
            if self.identity_verified {
                "进程身份已确认"
            } else {
                "进程身份未确认"
            },
        )
    }
}

/// 单个端口的监听归属。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ListenerOwner {
    /// 归属启动证据里记录的那个进程。
    Recorded,
    /// 归属其它进程：端口已经不属于本次启动的 QEMU。
    Other(u32),
    /// 无法查询归属（平台限制、查询失败）。不得当成“没有监听者”。
    Unavailable(String),
}

impl ListenerOwner {
    /// 展示文本；不用于分支判断。
    pub fn label(&self) -> String {
        match self {
            Self::Recorded => "记录中的 QEMU 进程".to_owned(),
            Self::Other(pid) => format!("其它进程（pid {pid}）"),
            Self::Unavailable(reason) => format!("无法查询（{reason}）"),
        }
    }

    /// 是否已经确认归属其它进程。
    pub fn is_foreign(&self) -> bool {
        matches!(self, Self::Other(_))
    }
}

/// 监听归属查询契约。
///
/// 为什么做成端口而不是直接内联平台调用：报告要能逐条解释“谁在听”，而平台调用
/// 只允许出现在唯一的 Windows 模块里（`unsafe` 由主控批准，并配每块安全依据）。
/// 端口化后，其它平台与所有测试都能给出确定性答案：生产在 Windows 上读系统 IPv4
/// 监听表（[`system_listener_ownership`]），其余宿主继续明确报“不可用”。
/// 无论哪条路径，查不到就返回 `Err`，绝不猜测“没有别的监听者”。
pub trait ListenerOwnership: fmt::Debug + Send + Sync {
    /// 查询 `127.0.0.1:<port>` 的监听者 PID；无法查询时返回原因。
    fn owner_of(&self, host_port: u16) -> std::result::Result<u32, String>;
}

/// 平台的归属查询实现。
///
/// Windows 上使用 [`crate::listener_windows::WindowsListenerOwnership`]：只读一次
/// 系统 IPv4 TCP 监听表，不建连、不发包、不调外部命令。其它宿主没有经批准的窄
/// API 路径，因此返回明确不可用；这个差别只影响“能否核对 pid”，不影响报告是否
/// 能声称已确认（那还需要受控 QMP 会话与 QEMU 自报）。
pub fn system_listener_ownership() -> std::sync::Arc<dyn ListenerOwnership> {
    #[cfg(windows)]
    {
        std::sync::Arc::new(crate::listener_windows::WindowsListenerOwnership)
    }
    #[cfg(not(windows))]
    {
        std::sync::Arc::new(UnavailableListenerOwnership)
    }
}

/// 未启用归属查询的宿主上的实现：明确报告“不可用”，不返回猜测值。
///
/// 它仍是测试与非 Windows 构建的生产实现；报告把原因写进 `missing`，界面直接
/// 展示缺口，而不是把“查不到”翻译成“没有监听”或“已确认”。
#[derive(Debug, Default, Clone, Copy)]
pub struct UnavailableListenerOwnership;

impl ListenerOwnership for UnavailableListenerOwnership {
    fn owner_of(&self, _host_port: u16) -> std::result::Result<u32, String> {
        Err(
            "本宿主没有经批准的监听归属查询路径（Windows 使用窄 API 读 IPv4 监听表；其余宿主明确不可用，且不允许外部命令探测）"
                .to_owned(),
        )
    }
}

/// 报告结论。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForwardReportState {
    /// 启动证据里没有转发规则（不是“当前配置空”）。
    NotRequested,
    /// 受控会话确认：进程身份已确认、端口被占用且运行中的 QEMU 自报了这条规则。
    Confirmed,
    /// 失去控制通道后的可证明监听：启动证据 + 进程身份 + 端口占用成立。
    Observed,
    /// 曾经存在但已失效：进程退出、监听消失或端口被其它进程占用。
    Invalidated,
    /// 关键事实缺失，无法给出结论。
    Unconfirmed,
}

impl ForwardReportState {
    /// 稳定的界面标签。
    pub const fn label(self) -> &'static str {
        match self {
            Self::NotRequested => "本次启动未配置转发",
            Self::Confirmed => "已确认监听",
            Self::Observed => "已观察到监听",
            Self::Invalidated => "已失效",
            Self::Unconfirmed => "待确认",
        }
    }

    /// 只有 `Confirmed` 是“受控会话确认”。
    pub const fn is_confirmed(self) -> bool {
        matches!(self, Self::Confirmed)
    }

    /// 是否仍可作为“这台机器的监听事实”使用（Confirmed/Observed）。
    ///
    /// 仅表示报告里有可展示的监听事实；`Observed` 不等于受控会话确认，也不等于
    /// SSH 可登录（连接区域只接受 `Confirmed`）。
    pub const fn is_usable(self) -> bool {
        matches!(self, Self::Confirmed | Self::Observed)
    }
}

/// 一条规则的现场取证结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForwardRuleReport {
    pub host_port: u16,
    pub guest_port: u16,
    /// 真实独占绑定失败（端口上确实有监听）。
    pub listener_present: bool,
    /// 监听归属；`Unavailable` 表示无法查询，不是“无人监听”。
    pub owner: ListenerOwner,
    /// 运行中的 QEMU 在 `info usernet` 里报告了这条规则。
    pub qemu_reported: bool,
}

/// 一次转发报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForwardReport {
    pub machine_id: Uuid,
    /// 请求/证据关联的启动代次；安装阶段为 0。
    pub generation: u64,
    pub source: Option<ForwardEvidenceSource>,
    pub pid: Option<u32>,
    pub process_start_time: Option<u64>,
    pub rules: Vec<ForwardRuleReport>,
    /// 可证明的事实（逐条，人可读）。
    pub facts: Vec<String>,
    /// 缺失的条件（逐条）。非空不等于失败，但界面必须展示。
    pub missing: Vec<String>,
    pub state: ForwardReportState,
    pub detail: String,
    pub checked_at: Timestamp,
}

impl ForwardReport {
    /// 是否包含可展示的监听事实（Confirmed 或 Observed）。
    ///
    /// 仅供展示与诊断；`Observed` 不等于受控会话确认，连接区域只接受
    /// [`Self::is_confirmed`]。
    pub fn is_usable(&self) -> bool {
        self.state.is_usable()
    }

    /// 是否由受控会话确认（最严的状态）。
    pub fn is_confirmed(&self) -> bool {
        self.state.is_confirmed()
    }

    /// 稳定短文本。
    pub fn state_label(&self) -> &'static str {
        self.state.label()
    }
}

/// 生成报告所需的现场事实。
///
/// 全部由调用方（引擎）测量后传入，本模块只做组合与判定，因此可以用合成事实
/// 覆盖每一条分支，不需要真实 QEMU 或真实端口。
pub struct LiveFacts<'a> {
    /// 证据里记录的进程是否仍被证明存活（pid + 启动时间一致）。
    pub process_alive: bool,
    /// 本进程是否持有该会话的 QMP 控制通道。
    pub control_channel: bool,
    /// `info usernet` 的原始文本（仅受控会话时提供）；`Err` 表示取证失败。
    pub slirp: Option<std::result::Result<String, String>>,
    /// 端口探测实现。
    pub probe: &'a dyn LoopbackPortProbe,
    /// 归属查询实现。
    pub ownership: &'a dyn ListenerOwnership,
}

/// 由启动证据 + 现场事实组合出报告。
///
/// 判定顺序（每一步都会写入 `facts`/`missing`，便于界面解释）：
/// 1. 没有证据 → `NotRequested`（调用方负责把“读不到证据”单独报成错误）；
/// 2. 证据里没有规则 → `NotRequested`；
/// 3. 进程已不在 → `Invalidated`；
/// 4. 逐个端口：空闲 → `Invalidated`；被其它进程监听 → `Invalidated`；
/// 5. 全部被占用 → 有控制通道且 QEMU 自报 → `Confirmed`，否则 `Observed`；
/// 6. 端口状态未知或规则与自报不一致 → `Unconfirmed`。
pub fn build_report(
    machine_id: Uuid,
    generation: u64,
    evidence: Option<&ForwardEvidence>,
    live: LiveFacts<'_>,
    checked_at: Timestamp,
) -> ForwardReport {
    let mut report = ForwardReport {
        machine_id,
        generation,
        source: evidence.map(|evidence| evidence.source.clone()),
        pid: evidence.and_then(|evidence| evidence.pid),
        process_start_time: evidence.and_then(|evidence| evidence.process_start_time),
        rules: Vec::new(),
        facts: Vec::new(),
        missing: Vec::new(),
        state: ForwardReportState::Unconfirmed,
        detail: String::new(),
        checked_at,
    };
    let Some(evidence) = evidence else {
        report.state = ForwardReportState::NotRequested;
        report.detail = "没有可用的启动证据：当前配置不是监听事实".to_owned();
        report
            .missing
            .push("没有找到运行许可或安装记录中的启动证据".to_owned());
        return report;
    };
    report.facts.push(evidence.describe());
    if evidence.pid.is_none() || evidence.process_start_time.is_none() {
        report
            .missing
            .push("启动证据缺少 pid 或进程启动时间，无法证明监听归属".to_owned());
    }
    if !evidence.launcher_checked {
        report
            .missing
            .push("启动记录没有标注“启动前端口检查通过”，归属链条不完整".to_owned());
    }
    if evidence.rules.is_empty() {
        report.state = ForwardReportState::NotRequested;
        report.detail = "本次启动记录里没有回环转发规则".to_owned();
        return report;
    }
    report.rules = evidence
        .rules
        .iter()
        .map(|rule| ForwardRuleReport {
            host_port: rule.host_port(),
            guest_port: rule.guest_port(),
            listener_present: false,
            owner: ListenerOwner::Unavailable("未查询".to_owned()),
            qemu_reported: false,
        })
        .collect();

    // 防御性门禁：正常装配只会在身份已核对时传 `process_alive=true`。万一
    // 调用方把“会话还在内存里”当成“记录的进程仍存活”，这里必须先拦住，否则
    // 相同 pid 会被归给本次启动。不探测端口、不声称存活，只列规则与缺口。
    if live.process_alive && !evidence.identity_verified {
        report.state = ForwardReportState::Unconfirmed;
        report.detail = "声称进程存活，但启动记录没有已确认的进程身份（pid + 启动时间）".to_owned();
        report.missing.push(
            "先核对启动记录的 pid 与进程启动时间；同一个 pid 不能证明还是当初的进程".to_owned(),
        );
        return report;
    }

    if !live.process_alive {
        report.state = ForwardReportState::Invalidated;
        report.detail = "启动证据里的 QEMU 进程已不在（或身份不一致），转发随之失效".to_owned();
        return report;
    }
    report.facts.push(format!(
        "QEMU 进程仍存活：pid {}（启动时间 {}）",
        report
            .pid
            .map_or_else(|| "未知".to_owned(), |pid| pid.to_string()),
        report
            .process_start_time
            .map_or_else(|| "未知".to_owned(), |time| time.to_string()),
    ));
    if live.control_channel {
        report
            .facts
            .push("本进程持有该会话的 QMP 控制通道".to_owned());
    } else {
        report
            .missing
            .push("本进程没有该 QEMU 的 QMP 控制通道：无法读取它自己的 slirp 转发表".to_owned());
        // 处理路径必须明确：本构建不重连 stdio QMP，也不按 PID 终止进程。
        report.missing.push(
            "恢复受控会话：正常关机后重新启动该虚拟机（新会话会重写许可并回到“已确认监听”）；无法证明进程已退出时用「放弃未确认运行…」写回退出"
                .to_owned(),
        );
    }

    // 逐个端口取证。任何“失效”事实立即定案，不继续拼凑乐观结论。
    let mut occupied = true;
    let mut owner_known_all = true;
    let mut foreign: Option<u16> = None;
    let mut unknown_port: Option<u16> = None;
    for index in 0..report.rules.len() {
        let port = report.rules[index].host_port;
        let guest_port = report.rules[index].guest_port;
        match live.probe.probe(port) {
            PortAvailability::InUse { .. } => {
                report.rules[index].listener_present = true;
                report.facts.push(format!(
                    "宿主回环端口 {port} 此刻被占用（真实独占绑定失败）"
                ));
            }
            PortAvailability::Free => {
                occupied = false;
                report.rules[index].listener_present = false;
                report
                    .facts
                    .push(format!("宿主回环端口 {port} 没有监听者（独占绑定成功）"));
            }
            PortAvailability::Undetermined { detail } => {
                report
                    .missing
                    .push(format!("无法确认端口 {port} 的状态：{detail}"));
                unknown_port = Some(port);
            }
        }
        match live.ownership.owner_of(port) {
            Ok(owner) => {
                let recorded = report.pid;
                if recorded == Some(owner) {
                    if evidence.identity_verified && report.process_start_time.is_some() {
                        report.rules[index].owner = ListenerOwner::Recorded;
                        report
                            .facts
                            .push(format!("端口 {port} 的监听者是记录中的 pid {owner}"));
                    } else {
                        // pid 相同但身份未确认：可能是 PID 复用，不能归给本次启动。
                        owner_known_all = false;
                        report.rules[index].owner =
                            ListenerOwner::Unavailable("启动记录的进程身份未确认".to_owned());
                        report.missing.push(format!(
                            "端口 {port} 的监听者 pid 与记录相同，但进程身份未确认，不能据此认定归属"
                        ));
                    }
                } else {
                    report.rules[index].owner = ListenerOwner::Other(owner);
                    report.facts.push(format!(
                        "端口 {port} 的监听者是 pid {owner}，与启动记录的 pid {} 不一致",
                        recorded.map_or_else(|| "未知".to_owned(), |pid| pid.to_string())
                    ));
                    foreign = Some(port);
                }
            }
            Err(reason) => {
                owner_known_all = false;
                report.rules[index].owner = ListenerOwner::Unavailable(reason.clone());
                report
                    .missing
                    .push(format!("无法查询端口 {port} 的监听归属：{reason}"));
            }
        }
        // 自报：只有受控会话能提供。
        if let Some(slirp) = live.slirp.as_ref() {
            match slirp {
                Ok(output) => match taovm_restore::network::slirp_confirms_rules(
                    output,
                    &[LoopbackForward::new(port, guest_port).expect("recorded rule")],
                ) {
                    Ok(true) => {
                        report.rules[index].qemu_reported = true;
                        report
                            .facts
                            .push(format!("QEMU 自报 127.0.0.1:{port} → 来宾 {guest_port}"));
                    }
                    Ok(false) => report.missing.push(format!(
                        "QEMU 的 slirp 报告里没有 127.0.0.1:{port} → 来宾 {guest_port}"
                    )),
                    Err(detail) => report
                        .missing
                        .push(format!("无法解析端口 {port} 的 QEMU slirp 报告：{detail}")),
                },
                Err(detail) => {
                    report
                        .missing
                        .push(format!("向 QEMU 索取端口 {port} 的转发报告失败：{detail}"));
                }
            }
        }
    }

    if let Some(port) = foreign {
        report.state = ForwardReportState::Invalidated;
        report.detail = format!("宿主回环端口 {port} 已被其它进程监听：本次启动的转发不再可用");
        return report;
    }
    if !occupied {
        report.state = ForwardReportState::Invalidated;
        report.detail = "启动记录中的宿主端口已没有监听者：转发不再可用".to_owned();
        return report;
    }
    if unknown_port.is_some() {
        report.state = ForwardReportState::Unconfirmed;
        report.detail = "无法确认端口状态，不能报告监听".to_owned();
        return report;
    }

    let all_reported = report.rules.iter().all(|rule| rule.qemu_reported);
    let audited = live.slirp.as_ref().is_some_and(|slirp| slirp.is_ok());
    if live.control_channel && audited {
        if all_reported {
            report.state = ForwardReportState::Confirmed;
            report.detail = format!(
                "{} 条回环转发由该 QEMU 报告，且端口此刻被占用；这不等于 SSH 可以登录",
                report.rules.len()
            );
        } else {
            // 有控制通道且报告可读，但报告里没有这条规则：监听不是该 QEMU 建立的。
            report.state = ForwardReportState::Invalidated;
            report.detail = "QEMU 的 slirp 转发表里没有启动记录的规则，转发不再可用".to_owned();
        }
    } else {
        report.state = ForwardReportState::Observed;
        report.detail = format!(
            "启动证据、进程身份与端口占用成立，但缺少 QEMU 自报或归属证明；这不等于 SSH 可以登录（{}）",
            if owner_known_all {
                "归属已核对"
            } else {
                "归属不可查询"
            }
        );
    }
    report
}

/// 构造“本次启动已退出”的报告：规则存在但进程已结束。
///
/// 与 `build_report` 分开是因为它不需要探测端口：进程都不在了，没有监听可言；
/// 但仍要把“曾经记录了什么”展示出来，避免界面把它说成“未配置转发”。
pub fn exited_report(
    machine_id: Uuid,
    generation: u64,
    evidence: &ForwardEvidence,
    reason: Option<RunExitReason>,
    checked_at: Timestamp,
) -> ForwardReport {
    let rules = &evidence.rules;
    let mut report = ForwardReport {
        machine_id,
        generation,
        source: Some(evidence.source.clone()),
        pid: evidence.pid,
        process_start_time: evidence.process_start_time,
        rules: rules
            .iter()
            .map(|rule| ForwardRuleReport {
                host_port: rule.host_port(),
                guest_port: rule.guest_port(),
                listener_present: false,
                owner: ListenerOwner::Unavailable("进程已退出".to_owned()),
                qemu_reported: false,
            })
            .collect(),
        facts: vec![format!(
            "启动记录记录了退出（{}）",
            reason.map_or("未知原因", RunExitReason::as_str)
        )],
        missing: Vec::new(),
        state: ForwardReportState::Invalidated,
        detail: "进程已结束；转发随进程退出而失效".to_owned(),
        checked_at,
    };
    if report.rules.is_empty() {
        report.state = ForwardReportState::NotRequested;
        report.detail = "上次启动没有建立回环转发".to_owned();
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use taovm_restore::network::{Attachment, NetworkPlan};

    /// 固定探测：按预设回答每个端口。
    #[derive(Debug)]
    struct FixedProbe(Vec<(u16, PortAvailability)>);

    impl LoopbackPortProbe for FixedProbe {
        fn probe(&self, host_port: u16) -> PortAvailability {
            self.0
                .iter()
                .find(|(port, _)| *port == host_port)
                .map(|(_, state)| state.clone())
                .unwrap_or(PortAvailability::Free)
        }
    }

    /// 固定归属：按预设回答，缺失端口回答“无法查询”。
    #[derive(Debug)]
    struct FixedOwner(Vec<(u16, u32)>);

    impl ListenerOwnership for FixedOwner {
        fn owner_of(&self, host_port: u16) -> std::result::Result<u32, String> {
            self.0
                .iter()
                .find(|(port, _)| *port == host_port)
                .map(|(_, pid)| *pid)
                .ok_or_else(|| "unavailable in test".to_owned())
        }
    }

    fn evidence(pid: u32) -> ForwardEvidence {
        ForwardEvidence {
            source: ForwardEvidenceSource::RunSession { generation: 3 },
            pid: Some(pid),
            process_start_time: Some(42),
            rules: vec![LoopbackForward::new(2_200, 22).expect("rule")],
            launcher_checked: true,
            identity_verified: true,
        }
    }

    fn now() -> Timestamp {
        Timestamp::from_unix_ms(1)
    }

    const USERS: &str = "Hub -1 (stela-net):\r\n  Protocol[State]    FD  Source Address  Port   Dest. Address  Port RecvQ SendQ\r\n  TCP[HOST_FORWARD] 4c8       127.0.0.1 57979       10.0.2.15    22     0     0\r\n";

    /// 受控会话 + 端口占用 + QEMU 自报 → 已确认。
    #[test]
    fn controlled_session_with_audit_is_confirmed() {
        let data = evidence(7844);
        let probe = FixedProbe(vec![(
            2_200,
            PortAvailability::InUse {
                detail: "synthetic".to_owned(),
            },
        )]);
        let owner = FixedOwner(vec![(2_200, 7844)]);
        let report = build_report(
            Uuid::new_v4(),
            3,
            Some(&data),
            LiveFacts {
                process_alive: true,
                control_channel: true,
                slirp: Some(Ok(USERS.replace("57979", "2200"))),
                probe: &probe,
                ownership: &owner,
            },
            now(),
        );
        assert_eq!(report.state, ForwardReportState::Confirmed);
        assert!(report.is_usable());
    }

    /// 身份未核对时，即便 pid 相同也不能把监听归给本次启动。
    ///
    /// 这是 PID 复用的防线：会话对象还在内存里、端口也被占用，但只要运行许可
    /// 缺失或对不上，报告就只能给 `Unconfirmed`，不能输出“QEMU 仍存活”或 `Recorded`。
    #[test]
    fn an_unverified_identity_never_attributes_the_listener() {
        let data = ForwardEvidence {
            identity_verified: false,
            ..evidence(7_844)
        };
        let probe = FixedProbe(vec![(
            2_200,
            PortAvailability::InUse {
                detail: "synthetic".to_owned(),
            },
        )]);
        let owner = FixedOwner(vec![(2_200, 7_844)]);
        let report = build_report(
            Uuid::new_v4(),
            3,
            Some(&data),
            LiveFacts {
                process_alive: true,
                control_channel: true,
                slirp: Some(Ok(USERS.replace("57979", "2200"))),
                probe: &probe,
                ownership: &owner,
            },
            now(),
        );
        assert_eq!(report.state, ForwardReportState::Unconfirmed);
        assert!(
            report
                .rules
                .iter()
                .all(|rule| rule.owner != ListenerOwner::Recorded),
            "rules: {:?}",
            report.rules
        );
        assert!(
            report.facts.iter().all(|fact| !fact.contains("仍存活")),
            "facts: {:?}",
            report.facts
        );
        assert!(
            report.missing.iter().any(|item| item.contains("启动时间")),
            "missing: {:?}",
            report.missing
        );
    }

    /// 没有控制通道时不得谎称“已确认”，但仍要给出可证明的监听事实与缺口。
    #[test]
    fn without_a_control_channel_the_report_is_observed_with_missing_conditions() {
        let data = evidence(7844);
        let probe = FixedProbe(vec![(
            2_200,
            PortAvailability::InUse {
                detail: "synthetic".to_owned(),
            },
        )]);
        let owner = UnavailableListenerOwnership;
        let report = build_report(
            Uuid::new_v4(),
            3,
            Some(&data),
            LiveFacts {
                process_alive: true,
                control_channel: false,
                slirp: None,
                probe: &probe,
                ownership: &owner,
            },
            now(),
        );
        assert_eq!(report.state, ForwardReportState::Observed);
        assert!(report.is_usable());
        assert!(
            report
                .missing
                .iter()
                .any(|item| item.contains("QMP 控制通道"))
        );
        assert!(report.missing.iter().any(|item| item.contains("监听归属")));
        assert!(
            report
                .facts
                .iter()
                .any(|item| item.contains("端口 2200 此刻被占用"))
        );
    }

    /// 端口被其它进程监听：立即失效，而不是“待确认”。
    #[test]
    fn a_foreign_listener_invalidates_the_report() {
        let data = evidence(7844);
        let probe = FixedProbe(vec![(
            2_200,
            PortAvailability::InUse {
                detail: "synthetic".to_owned(),
            },
        )]);
        let owner = FixedOwner(vec![(2_200, 9_999)]);
        let report = build_report(
            Uuid::new_v4(),
            3,
            Some(&data),
            LiveFacts {
                process_alive: true,
                control_channel: true,
                slirp: Some(Ok(USERS.replace("57979", "2200"))),
                probe: &probe,
                ownership: &owner,
            },
            now(),
        );
        assert_eq!(report.state, ForwardReportState::Invalidated);
        assert!(report.detail.contains("其它进程"));
    }

    /// 监听消失 → 失效；进程已不在 → 失效。
    #[test]
    fn released_listener_or_exited_process_invalidates() {
        let data = evidence(7844);
        let probe = FixedProbe(Vec::new());
        let owner = FixedOwner(Vec::new());
        let released = build_report(
            Uuid::new_v4(),
            3,
            Some(&data),
            LiveFacts {
                process_alive: true,
                control_channel: true,
                slirp: None,
                probe: &probe,
                ownership: &owner,
            },
            now(),
        );
        assert_eq!(released.state, ForwardReportState::Invalidated);

        let exited = build_report(
            Uuid::new_v4(),
            3,
            Some(&data),
            LiveFacts {
                process_alive: false,
                control_channel: true,
                slirp: None,
                probe: &probe,
                ownership: &owner,
            },
            now(),
        );
        assert_eq!(exited.state, ForwardReportState::Invalidated);
    }

    /// 端口状态未知 → 待确认，绝不当作“没有监听”。
    #[test]
    fn undetermined_port_state_is_unconfirmed() {
        let data = evidence(7844);
        let probe = FixedProbe(vec![(
            2_200,
            PortAvailability::Undetermined {
                detail: "access denied".to_owned(),
            },
        )]);
        let owner = FixedOwner(vec![(2_200, 7844)]);
        let report = build_report(
            Uuid::new_v4(),
            3,
            Some(&data),
            LiveFacts {
                process_alive: true,
                control_channel: true,
                slirp: Some(Ok(USERS.replace("57979", "2200"))),
                probe: &probe,
                ownership: &owner,
            },
            now(),
        );
        assert_eq!(report.state, ForwardReportState::Unconfirmed);
        assert!(
            report
                .missing
                .iter()
                .any(|item| item.contains("无法确认端口 2200"))
        );
    }

    /// 没有启动证据时不能说“未配置转发”吗——这里只报告“没有证据”，
    /// 由调用方区分“机器从未启动”与“记录不可读”。
    #[test]
    fn no_evidence_is_not_requested_with_an_explicit_gap() {
        let probe = FixedProbe(Vec::new());
        let owner = UnavailableListenerOwnership;
        let report = build_report(
            Uuid::new_v4(),
            0,
            None,
            LiveFacts {
                process_alive: false,
                control_channel: false,
                slirp: None,
                probe: &probe,
                ownership: &owner,
            },
            now(),
        );
        assert_eq!(report.state, ForwardReportState::NotRequested);
        assert!(report.missing.iter().any(|item| item.contains("启动证据")));
    }

    /// 规则来自启动证据，而不是当前配置：证据里有规则就必须报告它。
    #[test]
    fn rules_come_from_evidence_only() {
        let plan = NetworkPlan::new(
            Attachment::Nat,
            vec![LoopbackForward::new(2_200, 22).expect("rule")],
        )
        .expect("plan");
        assert_eq!(plan.forwards().len(), 1);
        let data = evidence(1);
        assert_eq!(data.rules, plan.forwards());
    }
}
