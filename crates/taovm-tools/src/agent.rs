// @author kongweiguang
//! TaoVM Tools 后台入口（P12h）：只恢复用户已经手动完成的首次配对。
//!
//! 为什么需要独立入口：launchd 启动的进程没有控制终端，`rpassword` 那种无回显
//! 输入在这里行不通。任何"从标准输入读一行配对码"的做法都会把一次性凭证暴露给
//! 文件或日志，所以本入口**不接受任何配对码**，只使用用户在终端里完成首次配对
//! 时写入平台安全存储的运行凭据。
//!
//! 不可放宽的约束：
//! - 凭据绑定本机身份、宿主身份（UUID + 指纹）、配对标识与宿主当前运行代次；
//!   加载时逐项校验，任何一项不符都要求重新配对，不做"尽量兼容"；
//! - 宿主换代、撤销、身份不符与旧快照都不能通过重试"熬过去"：这些原因直接
//!   结束进程并给出稳定码，重试预算只用于真正可能恢复的中断；
//! - 认证成功前不发任何"已连接"事件；文本面未就绪时只报告 blocker，不声称
//!   剪贴板可用，也不假装已经获得系统授权；
//! - 后台入口不创建持久身份、不重置状态、不代替用户同意任何授权。
//!
//! 退出语义：本进程是"有界看护"而不是常驻服务。重试有上界，正常结束（宿主
//! 退出、被新会话取代、按请求停止、达到验收上限）都以稳定事件退出；launchd
//! 模板使用 `KeepAlive=false`，所以失败不会变成重启循环。

use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use guest_protocol::capability::{Capability, CapabilityOffer};
use guest_protocol::error::{CloseReason, DenialReason, ProtocolError};
use guest_protocol::guest::{GuestClient, GuestSession, StoredRunCredentialState};
use guest_protocol::identity::{IdentityRole, identity_slot, load_or_create_identity};
use guest_protocol::secure_store::SecureStore;
use taovm_guest_exec::{ExecFence, GuestExecHost};
use taovm_guest_files::{FileFence, GuestFileHost};
use taovm_transfer::{
    ClipboardDirection, MountAccess, MountId, PathIdentity, SendOutcome, ServiceConfig,
    TransferLimits, TransferService,
};
use taovm_transfer_session::{
    ClipboardReadiness, GuestTransferSession, ImageSync, IntegrationError, TextSync,
    TextSyncBlocker, TextSyncError,
};
use uuid::Uuid;

use crate::{
    AgentConfig, AppsConfig, CommandConfig, ExecConfig, FilesConfig, TextAdapter, TextSyncConfig,
    ToolError, build_clipboard_sync, build_store, channel_policy, emit, exit_code, parse_peer,
};

/// 退避上限：单次失败后最多等 5 秒。
///
/// 有上限的原因：后台入口的等待不接受用户观察，过长的退避会让"宿主刚恢复"
/// 与"进程已经卡死"无法区分。5 秒足够覆盖本地端口重新绑定。
const MAX_BACKOFF: Duration = Duration::from_secs(5);

/// 后台代理的结束结果：总是带稳定码、用户可执行动作与退出码。
///
/// 单独建模而不复用 `ToolError`：`pairing_required` 并不是错误（用户本来
/// 就没有完成配对），而"连接失败"与"需要重新配对"对应不同的退出码与提示。
pub(super) struct AgentStop {
    event: &'static str,
    code: String,
    message: String,
    action: String,
    exit_code: u8,
}

impl std::fmt::Debug for AgentStop {
    /// 只输出稳定事实；事件里的用户文本不进入调试输出。
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AgentStop")
            .field("event", &self.event)
            .field("code", &self.code)
            .field("exit_code", &self.exit_code)
            .finish()
    }
}

impl AgentStop {
    /// 需要用户重新配对：退出码与协议层的身份/凭据组一致（3）。
    fn pairing_required(
        code: impl Into<String>,
        message: impl Into<String>,
        action: impl Into<String>,
    ) -> Self {
        Self {
            event: "agent_pairing_required",
            code: code.into(),
            message: message.into(),
            action: action.into(),
            exit_code: 3,
        }
    }

    /// 正常或可解释地停止；退出码由调用方给出，不默认包装成成功。
    fn stopped(
        code: impl Into<String>,
        message: impl Into<String>,
        action: impl Into<String>,
        exit_code: u8,
    ) -> Self {
        Self {
            event: "agent_stopped",
            code: code.into(),
            message: message.into(),
            action: action.into(),
            exit_code,
        }
    }

    /// 标准输出事件；字段全部是可配置事实，不含秘密、路径或内容。
    pub(super) fn event(&self) -> serde_json::Value {
        serde_json::json!({
            "event": self.event,
            "code": self.code,
            "message": self.message,
            "action": self.action,
        })
    }

    /// 进程退出码。
    pub(super) fn exit_code(&self) -> u8 {
        self.exit_code
    }
}

/// 单次会话确认码的展示渠道。
///
/// 设计约束：临时确认信息不写文件、不进事件/日志、不经普通 stdout/stderr
/// 打印；只有交互终端或系统界面能把代码呈现给用户。返回 `false` 表示当前
/// 进程没有可用展示渠道（例如 launchd 后台代理），事件只记录该事实，不能
/// 假装用户已核对。
pub(super) trait ConfirmationSink {
    /// 在用户可见渠道展示本次活跃会话的一次性确认码；不持久化、不记录。
    fn show(&mut self, request_id: Uuid, code: &str) -> bool;
}

/// 生产实现的交互终端展示：直接打开控制终端（Unix `/dev/tty`，Windows
/// `CONOUT$`），不经过 stdout/stderr。
///
/// 为什么不写到 stdout/stderr：代理的 JSON 事件写到 stdout、错误写到 stderr，
/// 混入确认码会把临时信息带进日志与自动化证据。后台代理没有控制终端时
/// 打开失败即返回 `false`，由宿主界面如实提示无法核验。
pub(super) struct TerminalConfirmationSink;

impl ConfirmationSink for TerminalConfirmationSink {
    /// 只向当前交互终端输出一次；失败不重试、不回退到日志。
    fn show(&mut self, request_id: Uuid, code: &str) -> bool {
        #[cfg(unix)]
        let target = "/dev/tty";
        #[cfg(not(unix))]
        let target = "CONOUT$";
        let Ok(mut terminal) = std::fs::OpenOptions::new().write(true).open(target) else {
            return false;
        };
        writeln!(
            terminal,
            "\r\nTaoVM 接入请求 {request_id}: 单次会话确认码 {code}（仅本次会话有效；不写入磁盘或日志）"
        )
        .is_ok()
            && terminal.flush().is_ok()
    }
}

/// 已认证文本数据面：跨重连复用，避免每次重连重建暂存目录与协调器状态。
struct AgentPlane {
    service: TransferService,
    sync: TextSync,
    /// 可选的图片协调器；只有配置 `images=true` 且平台适配器可用时存在。
    image_sync: Option<ImageSync>,
    /// 适配器来源；事件必须如实报告，验收才能判定 memory 只是测试替身。
    adapter: TextAdapter,
    images_enabled: bool,
    initial_locked: bool,
    focused: bool,
    /// 上一次已报告的文本阻断码；用于去重，避免每秒刷同一条事件。
    reported_blocker: Option<&'static str>,
    /// 可选的来宾命令配置：与文本数据面共用同一条 P12 会话，跨重连保留配置。
    exec_config: Option<ExecConfig>,
    /// 可选的应用程序助手配置：同样复用这条会话，不另开连接。
    apps_config: Option<AppsConfig>,
    /// 可选的来宾文件配置；根在来宾本地授权，与文本/命令共用同一条会话。
    files_config: Option<FilesConfig>,
    /// 可选的本机只读源目录（供既有共享取回/发送使用）。
    source_root: Option<std::path::PathBuf>,
    /// 用户显式配置的来宾可写下载目录；拖放上传的唯一目标。
    download_root: Option<std::path::PathBuf>,
}

/// 期望保留/安装的一个来宾本地普通挂载（只存在宿主本机）。
struct AgentMountSpec {
    configured: std::path::PathBuf,
    canonical: std::path::PathBuf,
    access: MountAccess,
    identity: PathIdentity,
}

/// 按当前配置协调同一来宾的普通挂载：未变化的根保留原 MountId 与目录身份，
/// 只移除不再配置/权限变化/身份变化的旧挂载。
///
/// 为什么不能在每次重连时全部删除重建：P14 的共享文件恢复记录按 MountId
/// 绑定，删除挂载会取消在途传输并清掉恢复暂存，导致断线续传永久丢失；保留
/// 同身份挂载才能让新会话继续恢复。根链接检查在每次连接前重新执行，避免配置
/// 目录在重连间隔内被换成符号链接/Windows junction。
fn ensure_agent_mounts(
    service: &mut TransferService,
    host_machine: Uuid,
    source_root: Option<&std::path::Path>,
    download_root: Option<&std::path::Path>,
) -> Result<Option<MountId>, ToolError> {
    let mut desired = Vec::new();
    for (root, access) in [
        (source_root, MountAccess::ReadOnly),
        (download_root, MountAccess::ReadWrite),
    ] {
        let Some(root) = root else {
            continue;
        };
        crate::validate_guest_root_directory(root)?;
        if access == MountAccess::ReadWrite {
            crate::ensure_private_directory(root, false)?;
        }
        let canonical = std::fs::canonicalize(root)?;
        let identity = PathIdentity::of_path(root)?;
        desired.push(AgentMountSpec {
            configured: root.to_path_buf(),
            canonical,
            access,
            identity,
        });
    }
    let existing: Vec<(MountId, std::path::PathBuf, MountAccess, PathIdentity)> = service
        .mounts()
        .filter(|mount| mount.remote_machine() == host_machine)
        .map(|mount| {
            (
                mount.id(),
                mount.root().to_path_buf(),
                mount.access(),
                mount.identity(),
            )
        })
        .collect();
    let mut kept: Vec<Option<MountId>> = vec![None; desired.len()];
    for (mount_id, root, access, identity) in &existing {
        if let Some(index) = desired.iter().position(|spec| {
            spec.canonical == *root && spec.access == *access && spec.identity == *identity
        }) {
            kept[index] = Some(*mount_id);
        }
    }
    for (mount_id, root, access, identity) in existing {
        let retain = desired.iter().any(|spec| {
            spec.canonical == root && spec.access == access && spec.identity == identity
        });
        if !retain {
            service.remove_local_mount(mount_id)?;
        }
    }
    let mut download_mount = None;
    for (index, spec) in desired.iter().enumerate() {
        let mount_id = match kept[index] {
            Some(mount_id) => mount_id,
            None => crate::add_mount(service, &spec.configured, host_machine, spec.access)?,
        };
        if spec.access == MountAccess::ReadWrite {
            download_mount = Some(mount_id);
        }
    }
    Ok(download_mount)
}

impl AgentPlane {
    /// 用代理配置建立数据面。
    ///
    /// `staging_root` 必须由调用方显式给出（与交互式数据面同一约束）：后台入口
    /// 不猜测暂存目录，也不把文本写进任何默认位置。
    fn new(
        config: &TextSyncConfig,
        staging_root: &std::path::Path,
        source_root: Option<std::path::PathBuf>,
        download_root: Option<std::path::PathBuf>,
        exec_config: Option<ExecConfig>,
        apps_config: Option<AppsConfig>,
        files_config: Option<FilesConfig>,
    ) -> Result<Self, ToolError> {
        crate::ensure_private_directory(staging_root, true)?;
        // 与交互式计划相同：下载目录必须由用户显式给出且是真实私有目录；
        // 后台代理绝不自动创建/猜测一个可写落点。先按配置路径本身拒绝链接/
        // 重解析点，绝不先 canonicalize 再交给挂载层。
        if let Some(root) = download_root.as_ref() {
            crate::validate_guest_root_directory(root)?;
            crate::ensure_private_directory(root, false)?;
        }
        if let Some(root) = source_root.as_ref() {
            crate::validate_guest_root_directory(root)?;
        }
        let service = TransferService::new(ServiceConfig {
            staging_root: staging_root.to_path_buf(),
            limits: TransferLimits::default(),
        })?;
        let syncs = build_clipboard_sync(config)?;
        // 系统适配器在拿到真实锁屏证据前一律按锁定处理；内存适配器只用于验收，
        // 由配置显式声明锁屏状态（`with_caller_lock_evidence`）。
        let initial_locked = match config.adapter {
            TextAdapter::System => true,
            TextAdapter::Memory => config.locked,
        };
        Ok(Self {
            service,
            sync: syncs.text,
            image_sync: syncs.image,
            adapter: config.adapter,
            images_enabled: config.images,
            initial_locked,
            focused: config.focused,
            reported_blocker: None,
            exec_config,
            apps_config,
            files_config,
            source_root,
            download_root,
        })
    }
}

/// 一次会话的结束方式；决定是重试、要求重新配对，还是正常退出。
enum SessionEnd {
    /// 会话被取代或达到显式验收上限：正常结束，不再争抢重连。
    HostGone { reason: &'static str },
    /// 明确需要用户重新配对（撤销、换代、身份不符、旧快照）。
    PairingRequired {
        reason: &'static str,
        message: &'static str,
        action: &'static str,
    },
    /// 不可重试的协议/能力问题；保留原始错误以计算稳定退出码。
    Terminal { error: ProtocolError },
    /// 本机用户拒绝了本次续接请求：只作废请求，不删除配对与身份。
    ApprovalRejected,
    /// 可重连的中断；`healthy` 表示本次会话至少完成过一个文本周期。
    Interrupted { healthy: bool },
    /// 按请求停止（有界验收或外部取消）。
    Cancelled,
}

/// 共享控制面推进失败：会话级结束或普通错误；用于在图片分片 `pump`
/// 回调中保留后台代理原有的协议/撤销/文件失效分类，而不是把所有错误
/// 压成同一层。
enum AgentControlError {
    /// 应结束本次会话的协议/撤销/重连结果。
    Stop(SessionEnd),
    /// 继续上抛的工具错误。
    Fail(ToolError),
}

impl From<IntegrationError> for AgentControlError {
    /// 图片传输自身的数据面错误包装后由外层统一分类；网络/取消/策略
    /// 映射仍走 `handle_data_plane_error`，不在这里吞掉。
    fn from(error: IntegrationError) -> Self {
        Self::Fail(ToolError::Integration(error))
    }
}

/// 推进同一会话上的应用中继、命令与文件控制面；图片分片循环与普通
/// 轮询共用这一入口，确保大图传输期间输入释放/停止采集仍被处理。
/// 需要同时更新轮询上限、动态睡眠间隔与三类控制面，参数由同一循环状态
/// 组成，拆成结构会引入不必要的所有权搬运。
#[allow(clippy::too_many_arguments)]
fn pump_agent_control(
    data: &mut GuestTransferSession,
    healthy: bool,
    apps_relay: &mut Option<&mut crate::apps::AppsRelay>,
    app_limit: Option<u32>,
    app_polls: &mut u32,
    tick_sleep: &mut Duration,
    exec_host: &mut Option<&mut GuestExecHost>,
    file_host: &mut Option<&mut GuestFileHost>,
) -> Result<(), AgentControlError> {
    if let Some(relay) = apps_relay.as_deref_mut()
        && app_limit.is_none_or(|limit| *app_polls < limit)
    {
        match crate::pump_apps_round(relay, data.p12_mut()) {
            Ok(next_poll_ms) => {
                *app_polls = app_polls.saturating_add(1);
                *tick_sleep = (*tick_sleep).min(Duration::from_millis(next_poll_ms));
            }
            Err(ToolError::Apps(error)) => {
                if let Some(protocol) = error.protocol_error() {
                    return Err(AgentControlError::Stop(session_end_from_protocol(
                        protocol, healthy,
                    )));
                }
                if error.retryable() {
                    return Err(AgentControlError::Stop(SessionEnd::Interrupted { healthy }));
                }
                return Err(AgentControlError::Fail(ToolError::Apps(error)));
            }
            Err(ToolError::Protocol(error)) => {
                return Err(AgentControlError::Stop(session_end_from_protocol(
                    &error, healthy,
                )));
            }
            Err(error) => return Err(AgentControlError::Fail(error)),
        }
    }
    if let Some(host) = exec_host.as_deref_mut() {
        match crate::pump_exec_round(host, data.p12_mut()) {
            Ok(()) => {}
            Err(ToolError::Protocol(error)) => {
                return Err(AgentControlError::Stop(session_end_from_protocol(
                    &error, healthy,
                )));
            }
            Err(error) => return Err(AgentControlError::Fail(error)),
        }
    }
    if let Some(host) = file_host.as_deref_mut() {
        match crate::pump_file_round(host, data.p12_mut()) {
            Ok(()) => {}
            Err(ToolError::Protocol(error)) => {
                return Err(AgentControlError::Stop(session_end_from_protocol(
                    &error, healthy,
                )));
            }
            Err(ToolError::File(taovm_guest_files::FileError::SessionSuperseded))
            | Err(ToolError::File(taovm_guest_files::FileError::StaleGeneration)) => {
                return Err(AgentControlError::Stop(SessionEnd::HostGone {
                    reason: "superseded",
                }));
            }
            Err(error) => return Err(AgentControlError::Fail(error)),
        }
    }
    Ok(())
}

/// 后台入口：没有外部停止标志时一直运行到宿主离开或失败预算耗尽。
pub(super) fn run(config: CommandConfig) -> Result<AgentStop, ToolError> {
    let stop = AtomicBool::new(false);
    run_with_stop(config, &stop)
}

/// 可注入停止标志的入口。
///
/// 只给有界验收使用：产品路径没有外部停止源（进程退出由 launchd/登录会话
/// 负责），测试需要一个确定的收尾点，否则代理会一直等到宿主关闭。
pub(super) fn run_with_stop(
    config: CommandConfig,
    stop: &AtomicBool,
) -> Result<AgentStop, ToolError> {
    let store = build_store(&config.store)?;
    run_with_parts(config, store, stop)
}

/// 后台入口主体；存储由调用方给出。
///
/// 测试通过这个入口注入受保护存储替身并预置已配对状态；产品路径只从
/// `config.store` 构造存储，不接受任何注入参数。确认码只走交互终端展示，
/// 需要记录展示结果的测试走 `run_with_parts_and_sink` 注入进程内 sink。
fn run_with_parts(
    config: CommandConfig,
    store: Box<dyn SecureStore>,
    stop: &AtomicBool,
) -> Result<AgentStop, ToolError> {
    let mut sink = TerminalConfirmationSink;
    run_with_parts_and_sink(config, store, stop, &mut sink)
}

/// 可注入确认码展示渠道的后台入口主体。
///
/// 生产只注入交互终端 sink；测试用内存 sink 验证“确认码只在当前进程内
/// 用户可见渠道展示”，不会写文件或进入事件。
fn run_with_parts_and_sink(
    mut config: CommandConfig,
    mut store: Box<dyn SecureStore>,
    stop: &AtomicBool,
    confirmation_sink: &mut dyn ConfirmationSink,
) -> Result<AgentStop, ToolError> {
    config.agent.validate()?;
    // 后台启动不是用户动作：重置会删除持久身份与配对记录，必须留在终端里。
    if config.reset_guest_identity {
        return Err(ToolError::Mode {
            code: "agent_reset_not_allowed",
            message: "后台代理不能重置来宾身份与配对记录",
            action: "重置会删除持久身份并让所有已配对记录失效；请在来宾终端里交互式运行",
        });
    }
    let peer = parse_peer(&config.peer, config.peer_transport)?;
    let policy = channel_policy(&config)?;
    let transfer = config.transfer.take().ok_or(ToolError::Mode {
        code: "agent_transfer_required",
        message: "后台代理必须配置文本互通数据面",
        action: "在配置里提供 transfer.staging_root 与 transfer.text_sync；后台入口不接受空连接",
    })?;
    if !transfer.plan.is_empty() {
        return Err(ToolError::Mode {
            code: "agent_plan_not_allowed",
            message: "后台代理不接受一次性数据面计划",
            action: "把 plan 留给交互式验收；后台入口只做持续文本互通",
        });
    }
    let text_configured = transfer.text_sync.is_some();
    let text_config = match transfer.text_sync.clone() {
        Some(config) => config,
        // 只配置了下载/源目录时允许后台代理专门接收用户拖放上传：内部仍构造
        // 一个方向关闭且不声明 clipboard_text 的内存文本协调器占位，剪贴板
        // 路径保持未就绪，仅文件数据面可用。
        None if transfer.download_root.is_some() || transfer.source_root.is_some() => {
            TextSyncConfig {
                adapter: TextAdapter::Memory,
                direction: ClipboardDirection::Off,
                readiness: ClipboardReadiness::Ready,
                focused: true,
                locked: false,
                images: false,
            }
        }
        None => {
            return Err(ToolError::Mode {
                code: "agent_text_sync_required",
                message: "后台代理必须配置文本同步或可写 download_root，否则无法恢复任何互通能力",
                action: "在 transfer.text_sync 里给出适配器与方向，或配置 download_root 用于接收拖放文件",
            });
        }
    };
    if text_configured && text_config.direction == ClipboardDirection::Off {
        return Err(ToolError::Mode {
            code: "agent_text_direction_off",
            message: "文本方向为关闭时后台代理没有可恢复的能力",
            action: "把 transfer.text_sync.direction 设为 host_to_guest、guest_to_host 或 both",
        });
    }

    // 身份缺失时不能创建：后台启动不是用户动作，也不应把“从未配对”变成
    // “已经设置好”。凭据槽缺失则不同：只要配对记录与身份还在，就可以用
    // 设备刷新拿回当前代次的凭据，不需要重新输入配对码。
    if store
        .get(identity_slot(IdentityRole::Guest))
        .map_err(store_error)?
        .is_none()
    {
        return Ok(AgentStop::pairing_required(
            "guest_identity_missing",
            "来宾还没有完成首次配对",
            "在来宾的终端里运行 TaoVM Tools，并手动输入宿主互通页显示的一次性配对码",
        ));
    }

    let identity = load_or_create_identity(&mut *store, IdentityRole::Guest, config.machine_uuid)?;
    let identity = if let Some(days) = config.renew_identity_days {
        drop(identity);
        // 同钥续期只延长有效期，不改变 SAN 绑定的机器身份；这是后台可做的
        // 维护动作，不属于授权变更。
        guest_protocol::identity::renew_identity_certificate(
            &mut *store,
            IdentityRole::Guest,
            config.machine_uuid,
            time::Duration::seconds((days.min(3650) * 86_400) as i64),
        )?;
        load_or_create_identity(&mut *store, IdentityRole::Guest, config.machine_uuid)?
    } else {
        identity
    };

    let mut client = GuestClient::new(identity, store, peer, policy)?;
    let expected_host = match &config.host_fingerprint {
        Some(hex) => Some(
            guest_protocol::identity::Fingerprint::from_hex(hex).map_err(|_| {
                ProtocolError::InvalidInput {
                    reason: "host_fingerprint must be 64 hexadecimal characters",
                }
            })?,
        ),
        None => None,
    };
    if let Some(expected) = &expected_host {
        client.expect_host_fingerprint(expected.clone());
    }
    // 后台入口按配置声明最小可选能力：文本互通必需；只有显式开启图片且
    // 适配器就绪时才声明 clipboard_image 与底层 file_transfer；显式配置 exec
    // 时再声明 guest_exec（不配置就不声明，能力交集越小数据面暴露越少）。
    let mut optional = Vec::new();
    if text_configured {
        optional.push(Capability::ClipboardText);
    }
    if !optional.contains(&Capability::FileTransfer) {
        // 拖放上传共用现有 P13 分块文件面：只要显式配置了 transfer，就要声明
        // file_transfer，否则宿主无法把用户拖入的文件传到 guest download_root。
        optional.push(Capability::FileTransfer);
    }
    if text_configured
        && transfer.text_sync.as_ref().is_some_and(|text| text.images)
        && crate::configured_image_adapter_ready(&transfer)
    {
        optional.extend([Capability::ClipboardImage, Capability::FileTransfer]);
    }
    if config.exec.is_some() {
        optional.push(Capability::GuestExec);
    }
    if config.apps.is_some() {
        optional.push(Capability::Apps);
    }
    if config.files.is_some() {
        optional.push(Capability::GuestFiles);
    }
    client.set_capabilities(CapabilityOffer::implemented().with_optional(&optional))?;

    // 有可用凭据就直接用；缺失或不再适用于当前配对时，先尝试一次设备刷新。
    // 刷新不需要旧运行秘密：配对记录 + 持久身份 + 新鲜性证明构成授权，
    // 宿主仍会校验注册表、撤销、目标机器与代次。
    let mut initial_reason = None;
    let needs_refresh = match client.load_stored_run_credential()? {
        StoredRunCredentialState::Loaded { .. } => false,
        StoredRunCredentialState::Missing => {
            initial_reason = Some("stored_credential_missing");
            true
        }
        StoredRunCredentialState::Rejected { reason } => {
            initial_reason = Some(reason);
            true
        }
    };
    // 设备绑定：配置里预先固定的宿主指纹必须与已授权的宿主记录一致。
    // 不一致时不发任何帧，直接要求重新核对与配对。
    if let Some(expected) = &expected_host
        && client
            .paired_host()
            .is_some_and(|record| &record.host.fingerprint != expected)
    {
        return Ok(AgentStop::pairing_required(
            "host_fingerprint_mismatch",
            "配置固定的宿主指纹与已配对记录不一致",
            "核对宿主互通页显示的指纹后再决定是否重新配对；后台入口不会自行改信",
        ));
    }

    let mut plane = AgentPlane::new(
        &text_config,
        &transfer.staging_root,
        transfer.source_root.clone(),
        transfer.download_root.clone(),
        config.exec.clone(),
        config.apps.clone(),
        config.files.clone(),
    )?;
    run_loop(
        &mut client,
        &mut plane,
        &config.agent,
        confirmation_sink,
        stop,
        needs_refresh,
        initial_reason,
    )
}

/// 主循环：建立会话、执行文本周期、按错误分类决定重试、慢等待或退出。
///
/// 两段式等待：快速重试（次数 + 窗口）覆盖宿主短暂不可达；预算用完后进入
/// 慢等待，直到宿主出现或请求被拒绝。续接等待本机用户批准时，在同一条
/// 活跃连接上按 `approval_poll_ms` 起步、指数退避到 `approval_poll_max_ms`
/// （有上界且明显小于批准有效期）轮询；确认码只在同进程内经交互终端展示，
/// 用户不操作时持续重试而不是退出，用户拒绝时立即停止，不骚扰。
fn run_loop(
    client: &mut GuestClient,
    plane: &mut AgentPlane,
    config: &AgentConfig,
    confirmation_sink: &mut dyn ConfirmationSink,
    stop: &AtomicBool,
    mut refresh_pending: bool,
    mut initial_reason: Option<&'static str>,
) -> Result<AgentStop, ToolError> {
    let mut attempts = 0u32;
    let mut window_start: Option<Instant> = None;
    let window = Duration::from_millis(config.retry_window_ms);
    let mut approval_request: Option<Uuid> = None;
    let mut approval_poll = Duration::from_millis(config.approval_poll_ms);
    let mut slow_waiting = false;
    loop {
        if stop.load(Ordering::SeqCst) {
            return Ok(cancelled());
        }
        let result = if refresh_pending {
            match approval_request {
                Some(request_id) => client.retry_refresh(request_id),
                None => {
                    emit(serde_json::json!({
                        "event": "agent_refreshing",
                        "reason": initial_reason.take().unwrap_or("credential_rejected"),
                    }));
                    client.refresh_session()
                }
            }
        } else {
            client.open_session()
        };

        let session = match result {
            Ok(session) => {
                refresh_pending = false;
                approval_request = None;
                // 仅建立连接不代表会话健康；立即断开不能重置连续故障预算。
                emit(session_opened_event(&session));
                session
            }
            Err(ProtocolError::RefreshApprovalPending {
                request_id,
                expires_in_ms,
            }) => {
                let new_request = approval_request != Some(request_id);
                approval_request = Some(request_id);
                if new_request {
                    approval_poll = Duration::from_millis(config.approval_poll_ms);
                    // 确认码只在当前进程内经交互终端展示；绝不写文件、事件或日志，
                    // 事件里只报告“是否确有可用展示渠道”。
                    let displayed = match client.take_pending_confirmation() {
                        Some(code) => confirmation_sink.show(request_id, &code),
                        None => false,
                    };
                    emit(serde_json::json!({
                        "event": "agent_awaiting_approval",
                        "request_id": request_id.to_string(),
                        "expires_in_ms": expires_in_ms,
                        "confirmation_displayed": displayed,
                    }));
                } else {
                    // 同一请求重复返回：丢弃重复的确认码副本，不在内存里堆积。
                    let _ = client.take_pending_confirmation();
                }
                thread::sleep(approval_poll);
                approval_poll =
                    (approval_poll * 2).min(Duration::from_millis(config.approval_poll_max_ms));
                continue;
            }
            Err(error) => {
                // 旧运行秘密被宿主拒绝（换代/受控重启）：先尝试设备续接，
                // 而不是要求用户重新配对。续接会请求本机用户批准。
                if !refresh_pending && credential_was_rejected(&error) {
                    refresh_pending = true;
                    approval_request = None;
                    approval_poll = Duration::from_millis(config.approval_poll_ms);
                    attempts = attempts.saturating_add(1);
                    begin_window(&mut window_start);
                    if !retry_exhausted(attempts, window_start, window, config) {
                        thread::sleep(backoff(config.backoff_ms, attempts));
                        continue;
                    }
                    // 快速预算已在切换前用完：直接进入续接的慢等待，不能
                    // 把旧错误当成终局原因而要求重新配对。
                    if !slow_waiting {
                        slow_waiting = true;
                        emit(serde_json::json!({
                            "event": "agent_waiting_for_host",
                            "retry_ms": config.slow_retry_ms,
                            "code": error.code(),
                        }));
                    }
                    thread::sleep(Duration::from_millis(config.slow_retry_ms));
                    continue;
                }
                // 不要在这里清掉续接状态：可重试的失败（断线/超时/忙/冲突）
                // 必须用同一尝试随机数继续等待，否则会退回去用已失效的
                // 运行秘密，得到 `run_credential_missing` 而退出。
                match session_end_from_protocol(&error, false) {
                    SessionEnd::PairingRequired {
                        reason,
                        message,
                        action,
                    } => {
                        // 确定不可复用：清掉持久槽，避免每次启动都拿死凭据
                        // 再撞一次。删除失败不回退为“继续重试”。
                        let _ = client.forget_run_credential();
                        return Ok(AgentStop::pairing_required(reason, message, action));
                    }
                    SessionEnd::ApprovalRejected => {
                        // 用户拒绝只作废这条请求，不删除配对与身份；下次启动
                        // 会重新发起请求，由用户再决定。
                        return Ok(AgentStop::stopped(
                            "agent_refresh_rejected",
                            "本机用户在宿主拒绝了本次接入请求",
                            "在互通页重新发起接入并选择允许；不需要重新配对",
                            3,
                        ));
                    }
                    SessionEnd::Terminal { error } => {
                        return Ok(AgentStop::stopped(
                            error.code(),
                            error.to_string(),
                            error.user_action(),
                            exit_code(&error),
                        ));
                    }
                    _ => {}
                }
                attempts = attempts.saturating_add(1);
                begin_window(&mut window_start);
                if !retry_exhausted(attempts, window_start, window, config) {
                    emit(serde_json::json!({
                        "event": "agent_retrying",
                        "attempt": attempts.saturating_add(1),
                        "max_attempts": config.max_attempts,
                        "retry_window_ms": config.retry_window_ms,
                        "code": error.code(),
                    }));
                    thread::sleep(backoff(config.backoff_ms, attempts));
                    continue;
                }
                // 快速预算用完：不退出，也不忙轮询；慢等待宿主出现。
                if !slow_waiting {
                    slow_waiting = true;
                    emit(serde_json::json!({
                        "event": "agent_waiting_for_host",
                        "retry_ms": config.slow_retry_ms,
                        "code": error.code(),
                    }));
                }
                thread::sleep(Duration::from_millis(config.slow_retry_ms));
                continue;
            }
        };

        let end = match run_attached(session, plane, config, stop) {
            Ok(end) => end,
            Err(error) => {
                return Err(error);
            }
        };
        match end {
            SessionEnd::HostGone { reason } => {
                return Ok(AgentStop::stopped(
                    "agent_host_gone",
                    host_gone_message(reason),
                    "无需处理；宿主下次运行并重新启动后台代理时会重新连接",
                    0,
                ));
            }
            SessionEnd::PairingRequired {
                reason,
                message,
                action,
            } => {
                // 与打开失败同一条路径：这类原因不可能通过重试恢复。
                let _ = client.forget_run_credential();
                return Ok(AgentStop::pairing_required(reason, message, action));
            }
            SessionEnd::ApprovalRejected => {
                return Ok(AgentStop::stopped(
                    "agent_refresh_rejected",
                    "本机用户在宿主拒绝了本次接入请求",
                    "在互通页重新发起接入并选择允许；不需要重新配对",
                    3,
                ));
            }
            SessionEnd::Terminal { error } => {
                return Ok(AgentStop::stopped(
                    error.code(),
                    error.to_string(),
                    error.user_action(),
                    exit_code(&error),
                ));
            }
            SessionEnd::Cancelled => {
                return Ok(cancelled());
            }
            SessionEnd::Interrupted { healthy } => {
                let delay =
                    interruption_delay(&mut attempts, &mut window_start, window, config, healthy);
                if healthy {
                    slow_waiting = false;
                }
                if retry_exhausted(attempts, window_start, window, config) {
                    if !slow_waiting {
                        slow_waiting = true;
                        emit(
                            serde_json::json!({ "event": "agent_waiting_for_host", "retry_ms": config.slow_retry_ms, "code": "session_interrupted" }),
                        );
                    }
                    thread::sleep(delay);
                    continue;
                }
                emit(serde_json::json!({
                    "event": "agent_retrying",
                    "attempt": attempts.saturating_add(1),
                    "max_attempts": config.max_attempts,
                    "retry_window_ms": config.retry_window_ms,
                    "code": "session_interrupted",
                }));
                thread::sleep(delay);
            }
        }
    }
}

/// 健康会话后的中断重置连续预算；反复秒断则进入有界频率的慢等待。
fn interruption_delay(
    attempts: &mut u32,
    window_start: &mut Option<Instant>,
    window: Duration,
    config: &AgentConfig,
    healthy: bool,
) -> Duration {
    if healthy {
        *attempts = 0;
        *window_start = None;
    } else {
        *attempts = attempts.saturating_add(1);
    }
    begin_window(window_start);
    if retry_exhausted(*attempts, *window_start, window, config) {
        Duration::from_millis(config.slow_retry_ms)
    } else {
        backoff(config.backoff_ms, (*attempts).max(1))
    }
}

/// 旧运行秘密被拒的两类原因：只有它们值得尝试设备续接。
///
/// 其他错误（网络中断、忙、撤销）不能触发续接：续接是“宿主换代后请求
/// 本机用户批准接入当前运行”的动作，不是把任何失败都重试一遍。
fn credential_was_rejected(error: &ProtocolError) -> bool {
    matches!(
        error,
        ProtocolError::RunBindingMismatch
            | ProtocolError::Denied(DenialReason::RunBindingMismatch)
            | ProtocolError::StaleGeneration
            | ProtocolError::Denied(DenialReason::StaleGeneration)
    )
}

/// 第一次失败时开始计时；窗口只从第一次失败算起。
fn begin_window(window_start: &mut Option<Instant>) {
    if window_start.is_none() {
        *window_start = Some(Instant::now());
    }
}

/// 次数或时间窗口任一用完即视为快速预算耗尽。
fn retry_exhausted(
    attempts: u32,
    window_start: Option<Instant>,
    window: Duration,
    config: &AgentConfig,
) -> bool {
    attempts >= config.max_attempts || window_start.is_some_and(|start| start.elapsed() >= window)
}
/// 取消事件的固定结果。
fn cancelled() -> AgentStop {
    AgentStop::stopped("agent_cancelled", "后台代理已按请求停止", "无需处理", 0)
}

/// 建立数据面并执行文本周期；结束时总是解绑并关闭数据会话。
///
/// 用"先跑内部函数、再收尾"的写法，是为了让设置阶段的 `?` 也能走到关闭路径：
/// 否则一个配置错误会留下半开的 P13 会话，宿主侧要多等一次心跳超时。
///
/// P16：若配置了 `exec` 或 `files` 且会话协商到对应能力，命令/文件宿主与文本/
/// 共享数据面**复用同一条 P12 会话**（`data.p12_mut()`）；不另开连接。能力未
/// 协商时不发对应帧，只报告 `agent_*_blocked` 并让文本互通继续工作。
fn run_attached(
    session: GuestSession,
    plane: &mut AgentPlane,
    config: &AgentConfig,
    stop: &AtomicBool,
) -> Result<SessionEnd, ToolError> {
    let mut exec_host: Option<GuestExecHost> = None;
    let mut file_host: Option<GuestFileHost> = None;
    if let Some(exec_config) = plane.exec_config.as_ref() {
        if session
            .capabilities()
            .iter()
            .any(|name| name == "guest_exec")
        {
            let fence = ExecFence::new(session.session_id(), session.host_generation())?;
            // 与交互式/共享数据面复用同一个策略绑定宿主工厂：agent 不能绕开
            // GuestExecHost 的策略校验直接接触 SystemRunner。
            let host = crate::build_exec_host(fence, exec_config)?;
            emit(serde_json::json!({
                "event": "agent_exec_ready",
                "host_generation": session.host_generation(),
                "shared_session": true,
                "allowed_programs": exec_config.allowed_programs.len(),
                "allow_shell_interpreters": exec_config.allow_shell_interpreters,
            }));
            exec_host = Some(host);
        } else {
            emit(serde_json::json!({
                "event": "agent_exec_blocked",
                "blocker": "capability_missing",
            }));
        }
    }
    if let Some(files_config) = plane.files_config.as_ref() {
        if session
            .capabilities()
            .iter()
            .any(|name| name == "guest_files")
        {
            let roots = files_config.roots()?;
            let fence = FileFence::new(session.session_id(), session.host_generation())?;
            let host = GuestFileHost::new(fence, roots)?;
            emit(serde_json::json!({
                "event": "agent_file_ready",
                "host_generation": session.host_generation(),
                "shared_session": true,
                "roots": files_config.roots.len(),
            }));
            file_host = Some(host);
        } else {
            emit(serde_json::json!({
                "event": "agent_file_blocked",
                "blocker": "capability_missing",
            }));
        }
    }
    // 把本机显式配置的目录登记为 P13 来宾挂载，再打开数据会话：source_root
    // 只读，download_root 显式读写；宿主只会看到 UUID 与可写子集，看不到路径。
    // 协调而非全删重建：同身份挂载保留原 MountId 以维持 P14 恢复暂存；
    // 只清理不再配置/权限或身份变化的旧挂载，且每次重连重新校验根链接。
    let host_machine = session.peer().machine_uuid;
    let download_mount = ensure_agent_mounts(
        &mut plane.service,
        host_machine,
        plane.source_root.as_deref(),
        plane.download_root.as_deref(),
    )?;
    let mut data = match GuestTransferSession::open(session, &mut plane.service) {
        Ok(data) => data,
        Err(error) => match error {
            IntegrationError::Protocol(error) => {
                return Ok(session_end_from_protocol(&error, false));
            }
            other => return Err(ToolError::Integration(other)),
        },
    };
    data.set_download_mount(download_mount);
    let mut apps_relay =
        crate::attach_apps_relay(data.p12_mut(), plane.apps_config.as_ref(), false)?;
    let outcome = run_attached_inner(
        &mut data,
        plane,
        config,
        stop,
        exec_host.as_mut(),
        apps_relay.as_mut(),
        file_host.as_mut(),
    );
    // 会话结束：先杀掉归属这条会话的本地命令进程并删除未提交上传临时文件。
    if let Some(host) = exec_host.as_mut() {
        host.shutdown();
    }
    if let Some(host) = file_host.as_mut() {
        host.shutdown();
    }
    plane.sync.unbind();
    if let Some(image) = plane.image_sync.as_mut() {
        image.unbind();
    }
    let _ = data.close(&mut plane.service);
    outcome
}

/// 数据面已建立后的文本周期主体。
fn run_attached_inner(
    data: &mut GuestTransferSession,
    plane: &mut AgentPlane,
    config: &AgentConfig,
    stop: &AtomicBool,
    mut exec_host: Option<&mut GuestExecHost>,
    mut apps_relay: Option<&mut crate::apps::AppsRelay>,
    mut file_host: Option<&mut GuestFileHost>,
) -> Result<SessionEnd, ToolError> {
    let grant = data.grant()?;
    match plane.sync.bind(&grant) {
        Ok(()) => {}
        // 能力未协商时不能判死整条数据通道：明确报告 blocker，会话本身由心跳
        // 保持，宿主仍能看到这台来宾在线。
        Err(TextSyncError::NotReady(TextSyncBlocker::CapabilityMissing)) => {}
        Err(error) => return Err(ToolError::TextSync(error)),
    }
    if let Some(image) = plane.image_sync.as_mut() {
        match image.bind(&grant) {
            Ok(()) => {}
            Err(TextSyncError::NotReady(TextSyncBlocker::CapabilityMissing)) => {}
            Err(error) => return Err(ToolError::TextSync(error)),
        }
        image.set_locked(&mut plane.service, plane.initial_locked)?;
        image.set_focus(&mut plane.service, plane.focused)?;
    }
    plane
        .sync
        .set_locked(&mut plane.service, plane.initial_locked)?;
    plane.sync.set_focus(&mut plane.service, plane.focused)?;
    let text_capability = data
        .capabilities()
        .iter()
        .any(|name| name == taovm_transfer::CAPABILITY_CLIPBOARD_TEXT);
    let image_capability = data
        .capabilities()
        .iter()
        .any(|name| name == taovm_transfer::CAPABILITY_CLIPBOARD_IMAGE);
    let status = plane.sync.status(&mut plane.service);
    let image_status = plane
        .image_sync
        .as_mut()
        .map(|image| image.status(&mut plane.service));
    // 能力未协商时 `bind` 失败，协调器只会报 `not_bound`；对用户与验收来说真正
    // 的原因是能力缺失，所以事件与后续阻断统一按 `capability_missing` 描述。
    let blocker = if text_capability {
        status.blocker
    } else {
        Some(TextSyncBlocker::CapabilityMissing)
    };
    let image_blocker = if image_status.is_some() && !image_capability {
        Some(TextSyncBlocker::CapabilityMissing)
    } else {
        image_status.as_ref().and_then(|status| status.blocker)
    };
    emit(serde_json::json!({
        "event": "agent_data_ready",
        "host_generation": data.host_generation(),
        // 适配器事实必须出现在事件里：真实来宾验收看到 memory 就应判为无效证据。
        "text_adapter": match plane.adapter {
            TextAdapter::System => "system",
            TextAdapter::Memory => "memory",
        },
        "text_capability": text_capability,
        "text_ready": status.ready,
        "text_blocker": blocker,
        "image_enabled": plane.images_enabled,
        "image_adapter": if plane.images_enabled {
            Some(match plane.adapter {
                TextAdapter::System => "system",
                TextAdapter::Memory => "memory",
            })
        } else {
            None
        },
        "image_capability": image_capability,
        "image_ready": image_status.as_ref().is_some_and(|status| status.ready),
        "image_blocker": image_blocker,
    }));

    let heartbeat = data.p12_mut().heartbeat();
    let poll = Duration::from_millis(config.poll_ms);
    let mut seq = 0u64;
    // 首次心跳立即发送：批准后的接受帧可能在代理等待轮询后才被读到，
    // 立刻证明会话存活，避免宿主以“静默”误关刚建立的已批准会话。
    let mut last_ping = Instant::now()
        .checked_sub(heartbeat.interval)
        .unwrap_or_else(Instant::now);
    let mut ticks = 0u32;
    let mut healthy = false;
    let app_limit = plane
        .apps_config
        .as_ref()
        .and_then(|config| config.max_polls);
    let mut app_polls = 0u32;
    loop {
        if stop.load(Ordering::SeqCst) {
            return Ok(SessionEnd::Cancelled);
        }
        if config.max_ticks.is_some_and(|limit| ticks >= limit) {
            return Ok(SessionEnd::HostGone {
                reason: "tick_limit",
            });
        }
        // 心跳与文本轮询共用同一条连接：先确认对端还在，再决定是否读写文本。
        if last_ping.elapsed() >= heartbeat.interval {
            seq = seq.saturating_add(1);
            if let Err(error) = data.p12_mut().ping(seq) {
                return Ok(session_end_from_protocol(&error, healthy));
            }
            if let Err(error) = data.p12_mut().wait_pong(seq) {
                return Ok(session_end_from_protocol(&error, healthy));
            }
            last_ping = Instant::now();
        }

        // 应用控制（含输入释放/停止采集）先于命令执行面轮询；心跳之后、
        // 锁屏判断之前处理，锁屏/文本忙不会阻塞已授权的输入释放。
        let mut tick_sleep = poll;
        if let Err(error) = pump_agent_control(
            data,
            healthy,
            &mut apps_relay,
            app_limit,
            &mut app_polls,
            &mut tick_sleep,
            &mut exec_host,
            &mut file_host,
        ) {
            return match error {
                AgentControlError::Stop(end) => Ok(end),
                AgentControlError::Fail(error) => Err(error),
            };
        }

        // 锁屏证据：系统适配器用平台探测；进程内验收适配器用配置里的显式
        // 状态，避免无头或已锁屏的测试机把验收变成“永远锁定”。Unknown 按
        // 锁定处理（fail closed），不读也不写剪贴板。
        let (locked_evidence, unknown) = match plane.adapter {
            TextAdapter::System => match taovm_platform_clipboard::session_lock_state() {
                taovm_platform_clipboard::SessionLockState::Unlocked => (false, false),
                taovm_platform_clipboard::SessionLockState::Locked => (true, false),
                taovm_platform_clipboard::SessionLockState::Unknown => (true, true),
            },
            TextAdapter::Memory => (plane.initial_locked, false),
        };
        // 平台状态可能在两次检查之间变化；`Err(Locked)` 只代表“证据说锁定”，
        // 按锁定轮询处理，不能把它变成进程退出。
        let locked = match plane.sync.set_locked(&mut plane.service, locked_evidence) {
            Ok(_) => locked_evidence,
            Err(TextSyncError::NotReady(TextSyncBlocker::Locked)) => true,
            Err(error) => return Err(ToolError::TextSync(error)),
        };
        if let Some(image) = plane.image_sync.as_mut() {
            match image.set_locked(&mut plane.service, locked_evidence) {
                Ok(_) => {}
                Err(TextSyncError::NotReady(TextSyncBlocker::Locked)) => {}
                Err(error) => return Err(ToolError::TextSync(error)),
            }
        }
        if locked {
            let blocker = if unknown { "lock_unknown" } else { "locked" };
            if plane.reported_blocker != Some(blocker) {
                emit(serde_json::json!({
                    "event": "agent_text_blocked",
                    "blocker": blocker,
                }));
                plane.reported_blocker = Some(blocker);
            }
            // 锁屏期间仍消费宿主动作：图片附件/offer 在 ImageSync 锁屏拒绝
            // 路径中被取消并回收，不能留到解锁后才落盘而补发历史图片。
            let drained = match data.receive_host_actions_synced_limited_with_image(
                &mut plane.service,
                &mut plane.sync,
                plane.image_sync.as_mut(),
                crate::HOST_ACTION_SLICE,
            ) {
                Ok(handled) => handled,
                Err(error) => match handle_data_plane_error(error, healthy, plane)? {
                    Some(end) => return Ok(end),
                    None => 0,
                },
            };
            ticks = ticks.saturating_add(1);
            if drained > 0 {
                continue;
            }
            thread::sleep(tick_sleep);
            continue;
        }

        let status = plane.sync.status(&mut plane.service);
        if !status.ready {
            let effective = if text_capability {
                status.blocker
            } else {
                Some(TextSyncBlocker::CapabilityMissing)
            };
            if let Some(blocker) = effective {
                // 锁屏与忙是瞬时的：不把可恢复状态报告成永久阻断。
                if !matches!(blocker, TextSyncBlocker::Locked | TextSyncBlocker::Busy)
                    && plane.reported_blocker != Some(blocker.code())
                {
                    emit(serde_json::json!({
                        "event": "agent_text_blocked",
                        "blocker": blocker.code(),
                    }));
                    plane.reported_blocker = Some(blocker.code());
                }
            }
            // 文本未就绪/未协商时仍消费宿主动作：拖放文件不依赖剪贴板，
            // 否则宿主的 FileOffer 会永远卡在队列里直到超时。
            let drained = match data.receive_host_actions_synced_limited_with_image(
                &mut plane.service,
                &mut plane.sync,
                plane.image_sync.as_mut(),
                crate::HOST_ACTION_SLICE,
            ) {
                Ok(handled) => handled,
                Err(error) => match handle_data_plane_error(error, healthy, plane)? {
                    Some(end) => return Ok(end),
                    None => 0,
                },
            };
            ticks = ticks.saturating_add(1);
            if drained > 0 {
                continue;
            }
            thread::sleep(tick_sleep);
            continue;
        }
        plane.reported_blocker = None;

        let received_actions = match data.receive_host_actions_synced_limited_with_image(
            &mut plane.service,
            &mut plane.sync,
            plane.image_sync.as_mut(),
            crate::HOST_ACTION_SLICE,
        ) {
            Ok(handled) => {
                if handled > 0 {
                    emit(serde_json::json!({
                        "event": "agent_text_received",
                        "handled": handled,
                    }));
                }
                handled
            }
            Err(error) => match handle_data_plane_error(error, healthy, plane)? {
                Some(end) => return Ok(end),
                // 瞬时文本错误：本周期跳过，下个周期重试；会话由心跳保持。
                None => {
                    ticks = ticks.saturating_add(1);
                    thread::sleep(tick_sleep);
                    continue;
                }
            },
        };
        match data.poll_local_text(&mut plane.service, &mut plane.sync) {
            Ok(Some(outcome)) => {
                let status = plane.sync.status(&mut plane.service);
                emit(serde_json::json!({
                    "event": "agent_text_sent",
                    "confirmed": matches!(outcome, SendOutcome::Confirmed { .. }),
                    "applied_total": status.applied,
                    "suppressed_total": status.suppressed,
                }));
            }
            Ok(None) => {}
            Err(error) => match handle_data_plane_error(error, healthy, plane)? {
                Some(end) => return Ok(end),
                None => {
                    ticks = ticks.saturating_add(1);
                    thread::sleep(tick_sleep);
                    continue;
                }
            },
        }
        if plane.image_sync.is_some() {
            let ready = plane
                .image_sync
                .as_mut()
                .is_some_and(|image| image.status(&mut plane.service).ready);
            if ready {
                let image_result = {
                    let image = plane.image_sync.as_mut().expect("checked above");
                    data.poll_local_image_interleaved(
                        &mut plane.service,
                        image,
                        crate::TRANSFER_SLICE_CHUNKS,
                        |session| {
                            pump_agent_control(
                                session,
                                healthy,
                                &mut apps_relay,
                                app_limit,
                                &mut app_polls,
                                &mut tick_sleep,
                                &mut exec_host,
                                &mut file_host,
                            )
                        },
                    )
                };
                match image_result {
                    Ok(Some(outcome)) => {
                        let status = plane
                            .image_sync
                            .as_mut()
                            .map(|image| image.status(&mut plane.service));
                        emit(serde_json::json!({
                            "event": "agent_image_sent",
                            "confirmed": matches!(outcome, SendOutcome::Confirmed { .. }),
                            "applied_total": status.as_ref().map(|status| status.applied),
                            "suppressed_total": status.as_ref().map(|status| status.suppressed),
                        }));
                    }
                    Ok(None) => {}
                    Err(AgentControlError::Stop(end)) => return Ok(end),
                    Err(AgentControlError::Fail(ToolError::Integration(error))) => {
                        // 本地剪贴板里可能是一张不支持/损坏的图片：这是内容
                        // 级拒绝，不应终止为其它类型继续服务的后台代理。
                        if let IntegrationError::TextSync(ref sync_error) = error
                            && !sync_error.is_transient()
                        {
                            let code = sync_error.code();
                            if plane.reported_blocker != Some(code) {
                                emit(serde_json::json!({
                                    "event": "agent_image_blocked",
                                    "blocker": code,
                                }));
                                plane.reported_blocker = Some(code);
                            }
                            ticks = ticks.saturating_add(1);
                            thread::sleep(tick_sleep);
                            continue;
                        }
                        match handle_data_plane_error(error, healthy, plane)? {
                            Some(end) => return Ok(end),
                            None => {
                                ticks = ticks.saturating_add(1);
                                thread::sleep(tick_sleep);
                                continue;
                            }
                        }
                    }
                    Err(AgentControlError::Fail(error)) => return Err(error),
                }
            }
        }
        healthy = true;
        ticks = ticks.saturating_add(1);
        if received_actions > 0 {
            // 持续宿主动作按有界切片快速推进，但每一轮仍回到心跳、命令与
            // 应用/控制轮询，避免一次 drain 到大文件结束才处理输入释放或撤销。
            continue;
        }
        thread::sleep(tick_sleep);
    }
}

/// 数据面错误处理：协议错误结束会话；瞬时文本错误只报告 blocker（本周期
/// 跳过），其他错误带底层稳定码终止。
///
/// 为什么要区分：剪贴板被其他程序短暂占用（`busy`/`adapter`）是 Windows
/// 上的常见瞬时状态，库已把它标成 `is_transient`；把它当成连接失败会让
/// 代理在本次登录内永久失效。
fn handle_data_plane_error(
    error: IntegrationError,
    healthy: bool,
    plane: &mut AgentPlane,
) -> Result<Option<SessionEnd>, ToolError> {
    match error {
        IntegrationError::Protocol(error) => Ok(Some(session_end_from_protocol(&error, healthy))),
        IntegrationError::TextSync(error) if error.is_transient() => {
            let code = error.code();
            if plane.reported_blocker != Some(code) {
                emit(serde_json::json!({
                    "event": "agent_text_blocked",
                    "blocker": code,
                }));
                plane.reported_blocker = Some(code);
            }
            Ok(None)
        }
        other => Err(ToolError::Integration(other)),
    }
}

/// 协议错误 → 会话结束分类。
///
/// 分类决定"重试"还是"重新配对"：把撤销/换代当可重试会掩盖安全边界，把
/// 瞬时断线当致命会逼用户反复手动配对。这里只依据协议库的稳定码，不解析文本。
fn session_end_from_protocol(error: &ProtocolError, healthy: bool) -> SessionEnd {
    let pairing_required = |reason, message, action| SessionEnd::PairingRequired {
        reason,
        message,
        action,
    };
    match error {
        // 宿主暂时关闭可低频等待；新会话取代则必须停止，避免互相踢下线。
        ProtocolError::Closed(CloseReason::ServerShutdown) => SessionEnd::Interrupted { healthy },
        ProtocolError::Closed(CloseReason::Superseded) => SessionEnd::HostGone {
            reason: "superseded",
        },
        ProtocolError::Closed(CloseReason::Revoked)
        | ProtocolError::Denied(DenialReason::IdentityRevoked) => pairing_required(
            "identity_revoked",
            "宿主已撤销这台来宾的配对",
            "在宿主互通页重新生成配对码，并在来宾终端里重新配对",
        ),
        ProtocolError::Denied(DenialReason::StaleGeneration) | ProtocolError::StaleGeneration => {
            pairing_required(
                "host_generation_changed",
                "宿主已经进入新的一次运行，旧凭据不能再用于当前代次",
                "在互通页重新生成配对码，并在来宾终端里重新配对；旧快照与旧进程不会拿回权限",
            )
        }
        ProtocolError::Denied(DenialReason::RunBindingMismatch)
        | ProtocolError::RunBindingMismatch => pairing_required(
            "run_binding_mismatch",
            "宿主不承认本次运行的凭据（通常是宿主重启或旧快照）",
            "在互通页重新生成配对码，并在来宾终端里重新配对",
        ),
        ProtocolError::Denied(DenialReason::MachineIdentityMismatch)
        | ProtocolError::MachineIdentityMismatch { .. } => pairing_required(
            "machine_identity_mismatch",
            "来宾身份与本机记录或宿主目标机器不一致",
            "检查是否复制了其他虚拟机的数据；必要时在终端里重置来宾身份后重新配对",
        ),
        ProtocolError::Denied(DenialReason::IdentityUnknown) | ProtocolError::IdentityUnknown => {
            pairing_required(
                "identity_unknown",
                "宿主注册表里已经没有这台来宾的配对记录",
                "在宿主互通页重新生成配对码，并在来宾终端里重新配对",
            )
        }
        ProtocolError::HostIdentityMismatch => pairing_required(
            "host_identity_mismatch",
            "对端证书与已配对记录的宿主身份不一致",
            "核对宿主指纹；确认宿主未被替换后在互通页重新配对",
        ),
        // 对端在首帧前关闭/重置：可能是身份未被接受，也可能只是链路中断。
        // 不能据此删凭据或判定撤销；交给有界重试，耗尽后由用户核对。
        ProtocolError::PeerRejectedChannel => SessionEnd::Interrupted { healthy },
        // 续接被宿主明确拒绝：用户拒绝、批准过期或已被消费。它不是撤销，
        // 不能删除配对记录；停止后由用户重新发起请求。
        ProtocolError::Denied(DenialReason::RefreshRejected) => SessionEnd::ApprovalRejected,
        ProtocolError::Denied(DenialReason::RefreshProofInvalid) => pairing_required(
            "refresh_proof_invalid",
            "设备续接证明无效，宿主未签发新凭据",
            "确认来宾身份未被复制或篡改；必要时在终端重新配对一次",
        ),
        ProtocolError::HostIdentityResetRequired { .. } => pairing_required(
            "host_identity_reset_required",
            "本地宿主身份与当前机器不一致",
            "在宿主端重置本机通道身份后重新配对",
        ),
        ProtocolError::GuestIdentityResetRequired { .. } => pairing_required(
            "guest_identity_reset_required",
            "本地来宾身份属于另一台机器（常见于克隆磁盘）",
            "在来宾终端里显式重置来宾身份后重新配对；不要复制身份文件",
        ),
        ProtocolError::RunCredentialMissing | ProtocolError::NotPaired => pairing_required(
            "pairing_required",
            "本地没有可用的配对或运行凭据",
            "在宿主互通页生成配对码，并在来宾终端里完成一次配对",
        ),
        // 宿主关闭会话但未给出终态原因：按瞬时中断重试，预算仍然有界。
        ProtocolError::Closed(CloseReason::HostClosed | CloseReason::ProtocolError)
        | ProtocolError::Closed(CloseReason::Unknown) => SessionEnd::Interrupted { healthy },
        ProtocolError::Closed(CloseReason::ClientClosed) => SessionEnd::HostGone {
            reason: "client_closed",
        },
        ProtocolError::Closed(CloseReason::HeartbeatTimeout) | ProtocolError::HeartbeatTimeout => {
            SessionEnd::Interrupted { healthy }
        }
        other if other.retryable() => SessionEnd::Interrupted { healthy },
        other => SessionEnd::Terminal {
            error: other.clone(),
        },
    }
}

/// 会话建立事件；只在 P12 认证与能力协商完成后发出。
fn session_opened_event(session: &GuestSession) -> serde_json::Value {
    serde_json::json!({
        "event": "agent_session_opened",
        "host_machine_uuid": session.peer().machine_uuid.to_string(),
        "host_fingerprint": session.peer().fingerprint.as_str(),
        "protocol": session.protocol().to_string(),
        "capabilities": session.capabilities(),
        "host_generation": session.host_generation(),
    })
}

/// 宿主离开的用户说明。
fn host_gone_message(reason: &'static str) -> String {
    match reason {
        "superseded" => "同一台来宾已建立更新的会话，后台代理让出通道".to_owned(),
        "tick_limit" => "已达到本次验收的轮询上限，后台代理正常结束".to_owned(),
        _ => "会话已由对端正常结束".to_owned(),
    }
}

/// 指数退避并封顶；`attempt` 从 1 开始。
fn backoff(base_ms: u64, attempt: u32) -> Duration {
    let shift = attempt.saturating_sub(1).min(8);
    let scaled = base_ms.saturating_mul(1u64 << shift);
    Duration::from_millis(scaled).min(MAX_BACKOFF)
}

/// 存储错误 → 协议错误，沿用工具的分层错误码。
fn store_error(error: guest_protocol::secure_store::StoreError) -> ProtocolError {
    ProtocolError::Store {
        reason: error.code(),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use uuid::Uuid;

    /// 进程内确认渠道：只记录展示过的事实，不写文件/日志/事件。
    #[derive(Clone, Default)]
    struct RecordingSink {
        shown: Arc<std::sync::Mutex<Vec<(Uuid, String)>>>,
    }

    impl RecordingSink {
        /// 创建一个空的内存展示记录。
        fn new() -> Self {
            Self::default()
        }

        /// 最近一次被要求展示的请求与确认码。
        fn last(&self) -> Option<(Uuid, String)> {
            self.shown.lock().unwrap().last().cloned()
        }
    }

    impl ConfirmationSink for RecordingSink {
        /// 内存记录模拟“交互终端/系统界面展示成功”，不触碰文件系统。
        fn show(&mut self, request_id: Uuid, code: &str) -> bool {
            self.shown
                .lock()
                .unwrap()
                .push((request_id, code.to_owned()));
            true
        }
    }

    /// 临时目录里是否存在名为 approval-code 的公开文件（回归：确认码不得落盘）。
    fn has_approval_code_file(root: &std::path::Path) -> bool {
        let Ok(entries) = std::fs::read_dir(root) else {
            return false;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                if has_approval_code_file(&path) {
                    return true;
                }
            } else if path.file_name().is_some_and(|name| name == "approval-code") {
                return true;
            }
        }
        false
    }

    /// 无秘密的最小代理配置；存储为内存实现，因此预置槽位只能在内存里进行。
    fn agent_config() -> CommandConfig {
        serde_json::from_value(serde_json::json!({
            "peer": "127.0.0.1:9",
            "machine_uuid": Uuid::new_v4().to_string(),
            "heartbeat_interval_ms": 100,
            "heartbeat_timeout_ms": 500,
            "heartbeat_count": 0,
            "transfer": {
                "staging_root": "C:\\Temp\\taovm-agent-stage",
                "text_sync": { "direction": "both" }
            },
            "store": { "kind": "memory" }
        }))
        .unwrap()
    }

    /// 后台入口不得创建身份：内存存储为空时直接要求配对，且不触碰网络。
    #[test]
    fn missing_identity_requires_pairing_without_connecting() {
        let stop = AtomicBool::new(false);
        let stop_result = run_with_stop(agent_config(), &stop).unwrap();
        assert_eq!(stop_result.event()["event"], "agent_pairing_required");
        assert_eq!(stop_result.event()["code"], "guest_identity_missing");
        assert_eq!(stop_result.exit_code(), 3);
    }

    /// 重置来宾身份是交互式用户动作，后台入口必须拒绝而不是静默忽略。
    #[test]
    fn agent_refuses_to_reset_guest_identity() {
        let mut config = agent_config();
        config.reset_guest_identity = true;
        let error = run_with_stop(config, &AtomicBool::new(false)).unwrap_err();
        assert_eq!(error.code(), "agent_reset_not_allowed");
        assert_eq!(error.exit_code(), 2);
    }

    /// 后台入口没有数据面就不工作：空连接没有可恢复能力。
    #[test]
    fn agent_requires_the_text_data_plane() {
        let mut config = agent_config();
        config.transfer = None;
        let error = run_with_stop(config, &AtomicBool::new(false)).unwrap_err();
        assert_eq!(error.code(), "agent_transfer_required");

        let mut config = agent_config();
        config.transfer.as_mut().unwrap().text_sync = None;
        let error = run_with_stop(config, &AtomicBool::new(false)).unwrap_err();
        assert_eq!(error.code(), "agent_text_sync_required");
    }

    /// 重连协调挂载必须保留未变化根的 MountId（P14 恢复区按 MountId 绑定），
    /// 只移除不再配置的旧挂载，不能每次重连全删重建。
    #[test]
    fn agent_mount_reconcile_preserves_unchanged_mount_ids() {
        let base = tempfile::Builder::new()
            .prefix("taovm-agent-mount-")
            .tempdir_in(env!("CARGO_MANIFEST_DIR"))
            .unwrap();
        let source = base.path().join("source");
        let download = base.path().join("download");
        let staging = base.path().join("staging");
        std::fs::create_dir(&source).unwrap();
        std::fs::create_dir(&download).unwrap();
        std::fs::create_dir(&staging).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&download, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let mut service = TransferService::new(ServiceConfig {
            staging_root: staging,
            limits: TransferLimits::default(),
        })
        .unwrap();
        let host = Uuid::new_v4();
        let first_download = ensure_agent_mounts(
            &mut service,
            host,
            Some(source.as_path()),
            Some(download.as_path()),
        )
        .unwrap()
        .unwrap();
        let first_ids: Vec<MountId> = service
            .mounts()
            .filter(|mount| mount.remote_machine() == host)
            .map(|mount| mount.id())
            .collect();
        assert_eq!(first_ids.len(), 2);
        let second_download = ensure_agent_mounts(
            &mut service,
            host,
            Some(source.as_path()),
            Some(download.as_path()),
        )
        .unwrap()
        .unwrap();
        let second_ids: Vec<MountId> = service
            .mounts()
            .filter(|mount| mount.remote_machine() == host)
            .map(|mount| mount.id())
            .collect();
        assert_eq!(first_download, second_download);
        assert_eq!(
            first_ids, second_ids,
            "unchanged mounts must keep their ids"
        );
        // 移除 source_root 配置只删除只读源挂载，当前下载挂载 id 保持不变。
        let third_download =
            ensure_agent_mounts(&mut service, host, None, Some(download.as_path()))
                .unwrap()
                .unwrap();
        assert_eq!(third_download, first_download);
        let remaining: Vec<MountId> = service
            .mounts()
            .filter(|mount| mount.remote_machine() == host)
            .map(|mount| mount.id())
            .collect();
        assert_eq!(remaining, vec![first_download]);
    }

    /// 只配置可写 download_root 的后台代理也允许启动到配对检查：用于无文本
    /// 能力的来宾接收用户拖放上传，不因缺少 text_sync 被误判为无能力。
    #[test]
    fn agent_accepts_download_root_without_text_sync() {
        let mut config = agent_config();
        let transfer = config.transfer.as_mut().unwrap();
        transfer.text_sync = None;
        transfer.download_root = Some(std::path::PathBuf::from("C:\\Temp\\taovm-download"));
        assert!(config.transfer.as_ref().unwrap().text_sync.is_none());
        let stop = run_with_stop(config, &AtomicBool::new(false)).unwrap();
        assert_eq!(stop.event()["event"], "agent_pairing_required");
        assert_eq!(stop.event()["code"], "guest_identity_missing");
    }

    /// 一次性数据面计划属于交互式验收；后台入口不得静默丢弃它。
    #[test]
    fn agent_refuses_one_shot_plans() {
        let mut config = agent_config();
        config.transfer.as_mut().unwrap().plan = vec![crate::TransferOp::OpenData];
        let error = run_with_stop(config, &AtomicBool::new(false)).unwrap_err();
        assert_eq!(error.code(), "agent_plan_not_allowed");
    }

    /// 确认码只通过进程内用户可见渠道展示，不进事件、不落盘；事件只报告
    /// 是否确有可用展示渠道。
    #[test]
    fn approval_code_is_displayed_outside_events() {
        let mut sink = RecordingSink::new();
        let request_id = Uuid::from_u128(1);
        assert!(sink.show(request_id, "135790"));
        assert_eq!(sink.last(), Some((request_id, "135790".to_owned())));
        let event = serde_json::json!({
            "event": "agent_awaiting_approval",
            "request_id": request_id.to_string(),
            "expires_in_ms": 1,
            "confirmation_displayed": true,
        });
        assert!(!event.to_string().contains("135790"));
        // 展示渠道在内存里；不存在共享的公开文件约定。
        let dir = temp_dir("approval-channel");
        assert!(!has_approval_code_file(&dir));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 重试参数越界必须报错，不能静默钳制。
    #[test]
    fn agent_config_bounds_are_enforced() {
        let mut config = agent_config();
        config.agent.max_attempts = 0;
        assert_eq!(
            run_with_stop(config, &AtomicBool::new(false))
                .unwrap_err()
                .code(),
            "agent_attempts_out_of_range"
        );
        let mut config = agent_config();
        config.agent.poll_ms = 1;
        assert_eq!(
            run_with_stop(config, &AtomicBool::new(false))
                .unwrap_err()
                .code(),
            "agent_poll_out_of_range"
        );
        let mut config = agent_config();
        config.agent.retry_window_ms = 10;
        assert_eq!(
            run_with_stop(config, &AtomicBool::new(false))
                .unwrap_err()
                .code(),
            "agent_window_out_of_range"
        );
        let mut config = agent_config();
        config.agent.max_ticks = Some(0);
        assert_eq!(
            run_with_stop(config, &AtomicBool::new(false))
                .unwrap_err()
                .code(),
            "agent_ticks_out_of_range"
        );
        // 批准轮询上限必须严格小于批准有效期：曾经允许 60 秒而批准只活
        // 60 秒，退避到最大间隔后批准永远来不及兑换。
        let mut config = agent_config();
        config.agent.approval_poll_max_ms = 60_000;
        assert_eq!(
            run_with_stop(config, &AtomicBool::new(false))
                .unwrap_err()
                .code(),
            "agent_approval_poll_max_out_of_range"
        );
        let mut config = agent_config();
        config.agent.approval_poll_ms = 1_000;
        config.agent.approval_poll_max_ms = 500;
        assert_eq!(
            run_with_stop(config, &AtomicBool::new(false))
                .unwrap_err()
                .code(),
            "agent_approval_poll_max_out_of_range"
        );
        let defaults = AgentConfig::default();
        assert!(defaults.approval_poll_ms <= defaults.approval_poll_max_ms);
        assert!(defaults.approval_poll_max_ms < guest_protocol::host::REFRESH_APPROVAL_TTL_MS);
        // 未提供 agent 字段时使用有界默认值。
        let config: CommandConfig = serde_json::from_value(serde_json::json!({
            "peer": "127.0.0.1:9",
            "machine_uuid": Uuid::new_v4().to_string(),
            "heartbeat_interval_ms": 100,
            "heartbeat_timeout_ms": 500,
            "heartbeat_count": 0,
            "store": { "kind": "memory" }
        }))
        .unwrap();
        assert_eq!(config.agent, AgentConfig::default());
    }

    /// 撤销、刷新失效与身份不符必须要求“重新配对”，不能被当成可重试中断。
    #[test]
    fn terminal_credential_errors_require_a_new_pairing() {
        for (error, code) in [
            (
                ProtocolError::Denied(DenialReason::IdentityRevoked),
                "identity_revoked",
            ),
            (ProtocolError::StaleGeneration, "host_generation_changed"),
            (ProtocolError::RunBindingMismatch, "run_binding_mismatch"),
            (
                ProtocolError::HostIdentityMismatch,
                "host_identity_mismatch",
            ),
            (
                ProtocolError::Denied(DenialReason::RefreshProofInvalid),
                "refresh_proof_invalid",
            ),
            (
                ProtocolError::MachineIdentityMismatch { context: "test" },
                "machine_identity_mismatch",
            ),
            (ProtocolError::IdentityUnknown, "identity_unknown"),
            (ProtocolError::RunCredentialMissing, "pairing_required"),
        ] {
            match session_end_from_protocol(&error, false) {
                SessionEnd::PairingRequired { reason, .. } => assert_eq!(reason, code),
                _ => panic!("{code} must require a new pairing"),
            }
        }
    }

    /// 用户拒绝续接只作废本次请求，不能删除配对或要求重新配对。
    #[test]
    fn rejected_refresh_does_not_require_a_new_pairing() {
        match session_end_from_protocol(
            &ProtocolError::Denied(DenialReason::RefreshRejected),
            false,
        ) {
            SessionEnd::ApprovalRejected => {}
            _ => panic!("a rejected refresh must not be treated as revocation"),
        }
    }

    /// 首帧前被关闭/重置不能当成“已撤销”：必须可重试且不删凭据。
    #[test]
    fn peer_rejected_channel_is_transient() {
        match session_end_from_protocol(&ProtocolError::PeerRejectedChannel, false) {
            SessionEnd::Interrupted { .. } => {}
            _ => panic!("peer rejected channel must stay retryable"),
        }
    }

    /// 只有旧运行秘密被拒的两类原因会触发设备刷新。
    #[test]
    fn only_rejected_run_credentials_trigger_a_device_refresh() {
        assert!(credential_was_rejected(&ProtocolError::RunBindingMismatch));
        assert!(credential_was_rejected(&ProtocolError::StaleGeneration));
        assert!(!credential_was_rejected(
            &ProtocolError::PeerRejectedChannel
        ));
        assert!(!credential_was_rejected(&ProtocolError::HeartbeatTimeout));
        assert!(!credential_was_rejected(&ProtocolError::Denied(
            DenialReason::IdentityRevoked
        )));
    }

    /// 重试预算：次数或时间窗口任一用尽就停。
    #[test]
    fn retry_budget_uses_attempts_and_window() {
        let config = AgentConfig::default();
        let window = Duration::from_millis(config.retry_window_ms);
        assert!(retry_exhausted(
            config.max_attempts,
            Some(Instant::now()),
            window,
            &config
        ));
        assert!(!retry_exhausted(1, Some(Instant::now()), window, &config));
        let past = Instant::now()
            .checked_sub(window + Duration::from_millis(1))
            .unwrap_or_else(Instant::now);
        assert!(retry_exhausted(1, Some(past), window, &config));
        // 尚未开始计时（首次失败前）不按窗口判定。
        assert!(!retry_exhausted(1, None, window, &config));
    }

    /// 多次健康断线不触发生命期退出；连续秒断转为慢等待，撤销和接管分类不变。
    #[test]
    fn remote_login_agent_interruption_keeps_bounded_recovery() {
        let config = AgentConfig::default();
        let window = Duration::from_millis(config.retry_window_ms);
        let mut attempts = 0;
        let mut start = None;
        for _ in 0..40 {
            let delay = interruption_delay(&mut attempts, &mut start, window, &config, true);
            assert_eq!(attempts, 0);
            assert!(delay <= MAX_BACKOFF);
        }
        for _ in 0..(config.max_attempts + 3) {
            let _ = interruption_delay(&mut attempts, &mut start, window, &config, false);
        }
        assert_eq!(
            interruption_delay(&mut attempts, &mut start, window, &config, false),
            Duration::from_millis(config.slow_retry_ms)
        );
        assert!(matches!(
            session_end_from_protocol(&ProtocolError::Closed(CloseReason::ServerShutdown), false),
            SessionEnd::Interrupted { .. }
        ));
        assert!(matches!(
            session_end_from_protocol(&ProtocolError::Closed(CloseReason::Superseded), false),
            SessionEnd::HostGone { .. }
        ));
        assert!(matches!(
            session_end_from_protocol(&ProtocolError::Closed(CloseReason::Revoked), false),
            SessionEnd::PairingRequired { .. }
        ));
        assert!(matches!(
            session_end_from_protocol(&ProtocolError::Denied(DenialReason::RefreshRejected), false),
            SessionEnd::ApprovalRejected
        ));
    }

    /// 心跳超时与超时属于可重试中断；协议违规属于不可重试终止。
    #[test]
    fn transient_errors_are_retryable_and_protocol_errors_are_terminal() {
        match session_end_from_protocol(&ProtocolError::HeartbeatTimeout, true) {
            SessionEnd::Interrupted { healthy } => assert!(healthy),
            _ => panic!("heartbeat timeout must be retryable"),
        }
        match session_end_from_protocol(&ProtocolError::ProtocolViolation { reason: "test" }, false)
        {
            SessionEnd::Terminal { error } => assert_eq!(error.code(), "protocol_violation"),
            _ => panic!("protocol violation must be terminal"),
        }
        match session_end_from_protocol(&ProtocolError::Closed(CloseReason::Superseded), false) {
            SessionEnd::HostGone { reason } => assert_eq!(reason, "superseded"),
            _ => panic!("superseded must end the agent"),
        }
    }

    /// 宿主暂时不可达必须按可重试中断处理，不能要求重新配对。
    ///
    /// 回归点：连接被拒曾被协议层折叠成 `peer_rejected_channel`；如果代理把它
    /// 当成“宿主不认凭据”，就会在通道刚重启时让用户白做一次配对。
    #[test]
    fn unreachable_host_is_retryable_not_a_pairing_reset() {
        let error = ProtocolError::Io {
            kind: std::io::ErrorKind::ConnectionRefused,
        };
        match session_end_from_protocol(&error, false) {
            SessionEnd::Interrupted { .. } => {}
            _ => panic!("connection refused must be retryable"),
        }
    }

    /// 退避递增并封顶，attempt 很大时也不溢出。
    #[test]
    fn backoff_is_bounded() {
        assert_eq!(backoff(200, 1), Duration::from_millis(200));
        assert_eq!(backoff(200, 2), Duration::from_millis(400));
        assert_eq!(backoff(200, 64), MAX_BACKOFF);
        assert_eq!(backoff(u64::MAX, 3), MAX_BACKOFF);
    }

    /// 结束事件只包含稳定码与用户动作，不带路径、秘密或内容字段。
    #[test]
    fn agent_events_carry_no_secret_fields() {
        let stop = AgentStop::pairing_required(
            "identity_revoked",
            "宿主已撤销这台来宾的配对",
            "重新生成配对码",
        );
        let rendered = stop.event().to_string();
        for forbidden in ["run_secret", "token", "pairing_code", "credential.guest"] {
            assert!(
                !rendered.contains(forbidden),
                "{forbidden} leaked: {rendered}"
            );
        }
    }

    // ---- P12i 真实回环端到端：代理恢复、断线保留与撤销 ---------------------

    use std::net::{SocketAddr, TcpListener};
    use std::sync::atomic::AtomicUsize;
    use std::sync::{Arc, Mutex};
    use std::thread::{self, JoinHandle};

    use guest_protocol::application::{DataHandler, SessionDataContext};
    use guest_protocol::crypto::{PairingToken, RunSecret};
    use guest_protocol::error::{ProtocolError, ProtocolResult};
    use guest_protocol::guest::{GUEST_RUN_CREDENTIAL_SLOT_NAME, StoredRunCredential};
    use guest_protocol::host::{HostAuthority, ServeReport};
    use guest_protocol::secure_store::{MemorySecureStore, StoreError};
    use guest_protocol::session::{ChannelPolicy, HeartbeatPolicy};
    use guest_protocol::wire::unix_ms_now;
    use taovm_guest_exec::{
        ExecDirective, ExecFence, ExecPlane, ExecPolicy, decode_poll, is_exec_frame,
    };
    use taovm_transfer::{ClipboardPolicy, ServiceConfig, TransferLimits, TransferService};
    use taovm_transfer_session::{HostDataHandler, HostTransferState};
    use zeroize::Zeroizing;

    /// 测试宿主组合处理器：同一会话按 `exec_` 前缀分流到执行面，其余交给文本数据面。
    ///
    /// 两者共用一个 `GuestSession` 正是产品设计：不能为了验证共享反而只测文本或只测执行。
    struct TestHostHandler {
        data: HostDataHandler,
        exec: Arc<Mutex<ExecPlane>>,
        exec_polls: Arc<AtomicUsize>,
        bound: Option<ExecFence>,
    }

    impl DataHandler for TestHostHandler {
        /// 文本数据面先建立，再按已认证会话事实绑定执行面围栏。
        fn on_open(&mut self, context: &SessionDataContext) -> ProtocolResult<()> {
            self.data.on_open(context)?;
            let fence =
                ExecFence::new(context.session_id, context.host_generation).map_err(|_| {
                    ProtocolError::ProtocolViolation {
                        reason: "test exec fence unusable",
                    }
                })?;
            self.exec
                .lock()
                .unwrap()
                .bind(fence, unix_ms_now())
                .map_err(|_| ProtocolError::ProtocolViolation {
                    reason: "test exec bind rejected",
                })?;
            self.bound = Some(fence);
            Ok(())
        }

        /// 按帧类型分流：执行帧计入轮询计数并返回稳定应答；其它帧沿用文本数据面。
        fn on_data(
            &mut self,
            payload: &serde_json::Value,
        ) -> ProtocolResult<Option<serde_json::Value>> {
            if is_exec_frame(payload) {
                self.exec_polls
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let Some(poll) = decode_poll(payload) else {
                    return Ok(Some(serde_json::json!({
                        "type": "exec_error",
                        "code": "exec_invalid_request"
                    })));
                };
                let directive = self
                    .exec
                    .lock()
                    .unwrap()
                    .poll(&poll, unix_ms_now())
                    .unwrap_or_else(|error| ExecDirective::ExecError {
                        code: error.code().to_owned(),
                    });
                return Ok(Some(serde_json::to_value(directive).map_err(|_| {
                    ProtocolError::FrameInvalid {
                        reason: "test exec reply encoding failed",
                    }
                })?));
            }
            self.data.on_data(payload)
        }

        /// 会话结束时解绑自己那一代的围栏（与产品处理器同一约束）。
        fn on_close(&mut self) {
            if self.bound.take().is_some() {
                self.exec.lock().unwrap().unbind(unix_ms_now());
            }
            self.data.on_close();
        }
    }

    /// 测试用共享安全存储：同一份内存槽位可在配对客户端与代理之间共享，
    /// 等价于“同一台机器、同一用户，重启进程后仍能读到平台保护的槽位”。
    #[derive(Clone)]
    struct SharedStore {
        inner: Arc<Mutex<MemorySecureStore>>,
    }

    impl SharedStore {
        fn new() -> Self {
            Self {
                inner: Arc::new(Mutex::new(MemorySecureStore::new())),
            }
        }

        fn has_slot(&self, slot: &str) -> bool {
            self.inner.lock().unwrap().get(slot).unwrap().is_some()
        }
    }

    impl SecureStore for SharedStore {
        fn get(&mut self, slot: &str) -> Result<Option<Zeroizing<Vec<u8>>>, StoreError> {
            self.inner.lock().unwrap().get(slot)
        }

        fn put(&mut self, slot: &str, value: &[u8]) -> Result<(), StoreError> {
            self.inner.lock().unwrap().put(slot, value)
        }

        fn remove(&mut self, slot: &str) -> Result<(), StoreError> {
            self.inner.lock().unwrap().remove(slot)
        }
    }

    /// 真实回环宿主：真实 `HostAuthority` + 文本数据面 + 每条连接一个线程。
    struct HostThread {
        addr: SocketAddr,
        authority: Arc<HostAuthority>,
        stop: Arc<AtomicBool>,
        reports: Arc<Mutex<Vec<ProtocolResult<ServeReport>>>>,
        workers: Arc<Mutex<Vec<JoinHandle<()>>>>,
        join: Option<JoinHandle<()>>,
        /// 测试宿主执行面轮询计数：用于断言命令走同一条已认证会话。
        exec_polls: Arc<AtomicUsize>,
    }

    impl HostThread {
        /// 在 `addr`（端口 0 表示随机）启动宿主；`staging` 只用于数据面暂存。
        fn start_at(
            addr: SocketAddr,
            machine: Uuid,
            target: Uuid,
            generation: u64,
            secret: RunSecret,
            staging: &std::path::Path,
            store: SharedStore,
        ) -> Self {
            let authority = Arc::new(
                HostAuthority::open(
                    machine,
                    target,
                    generation,
                    secret,
                    Box::new(store.clone()),
                    host_policy(),
                )
                .unwrap()
                .with_capabilities(
                    CapabilityOffer::implemented()
                        .with_optional(&[Capability::ClipboardText, Capability::GuestExec]),
                )
                .unwrap(),
            );
            let listener = TcpListener::bind(addr).unwrap();
            let addr = listener.local_addr().unwrap();
            listener.set_nonblocking(true).unwrap();
            let state = Arc::new(Mutex::new(
                HostTransferState::new(
                    TransferService::new(ServiceConfig {
                        staging_root: staging.to_path_buf(),
                        limits: TransferLimits::default(),
                    })
                    .unwrap(),
                )
                .with_clipboard_policy(ClipboardPolicy {
                    direction: ClipboardDirection::Both,
                    allow_text: true,
                    allow_images: false,
                    allow_files: false,
                }),
            ));
            let stop = Arc::new(AtomicBool::new(false));
            let reports = Arc::new(Mutex::new(Vec::new()));
            let workers = Arc::new(Mutex::new(Vec::new()));
            let exec = Arc::new(Mutex::new(
                ExecPlane::new(ExecPolicy::restricted(&["uname"])).unwrap(),
            ));
            let exec_polls = Arc::new(AtomicUsize::new(0));
            let thread_stop = Arc::clone(&stop);
            let thread_authority = Arc::clone(&authority);
            let thread_reports = Arc::clone(&reports);
            let thread_workers = Arc::clone(&workers);
            let thread_state = Arc::clone(&state);
            let thread_exec = Arc::clone(&exec);
            let thread_exec_polls = Arc::clone(&exec_polls);
            let join = thread::spawn(move || {
                while !thread_stop.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((tcp, _peer)) => {
                            let authority = Arc::clone(&thread_authority);
                            let stop = Arc::clone(&thread_stop);
                            let reports = Arc::clone(&thread_reports);
                            let state = Arc::clone(&thread_state);
                            let exec = Arc::clone(&thread_exec);
                            let exec_polls = Arc::clone(&thread_exec_polls);
                            let worker = thread::spawn(move || {
                                let mut handler = TestHostHandler {
                                    data: HostDataHandler::new(state),
                                    exec,
                                    exec_polls,
                                    bound: None,
                                };
                                let report = authority.serve_with_data(tcp, stop, &mut handler);
                                reports.lock().unwrap().push(report);
                            });
                            thread_workers.lock().unwrap().push(worker);
                        }
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(5));
                        }
                        Err(_) => break,
                    }
                }
            });
            Self {
                addr,
                authority,
                stop,
                reports,
                workers,
                join: Some(join),
                exec_polls,
            }
        }

        /// 等待至少 `count` 份宿主报告；超时直接失败，避免测试挂死。
        fn wait_reports(&self, count: usize) -> Vec<ProtocolResult<ServeReport>> {
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                {
                    let reports = self.reports.lock().unwrap();
                    if reports.len() >= count {
                        return reports.clone();
                    }
                }
                assert!(
                    Instant::now() < deadline,
                    "timed out waiting for host reports"
                );
                thread::sleep(Duration::from_millis(5));
            }
        }
    }

    impl Drop for HostThread {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Relaxed);
            if let Some(join) = self.join.take() {
                let _ = join.join();
            }
            let workers = std::mem::take(&mut *self.workers.lock().unwrap());
            for worker in workers {
                let _ = worker.join();
            }
        }
    }

    /// 宿主测试策略：短心跳，仍在协议允许范围内。
    fn host_policy() -> ChannelPolicy {
        ChannelPolicy {
            heartbeat: HeartbeatPolicy::from_millis(100, 600).unwrap(),
            handshake_timeout: Duration::from_secs(3),
            frame_timeout: Duration::from_secs(3),
            pairing: guest_protocol::pairing::PairingPolicy::default(),
            max_concurrent_connections: 4,
        }
    }

    /// 测试临时目录；用例结束时显式删除。
    fn temp_dir(label: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("taovm-agent-{label}-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// 用共享存储构造来宾客户端（不注入运行秘密：凭据只能来自配对/刷新）。
    fn guest_for(store: &SharedStore, machine: Uuid, addr: SocketAddr) -> GuestClient {
        let mut loader = store.clone();
        let identity = load_or_create_identity(&mut loader, IdentityRole::Guest, machine).unwrap();
        GuestClient::new(identity, Box::new(store.clone()), addr, host_policy()).unwrap()
    }

    /// 首次手动配对并持久化，返回来宾身份指纹。
    fn pair_and_persist(
        store: &SharedStore,
        machine: Uuid,
        host: &HostThread,
    ) -> guest_protocol::identity::Fingerprint {
        let mut guest = guest_for(store, machine, host.addr);
        let token = PairingToken::generate().unwrap();
        host.authority.arm_pairing(token.clone()).unwrap();
        guest.pair(&token).unwrap();
        guest.persist_run_credential().unwrap();
        guest.identity().fingerprint().clone()
    }

    /// 代理端到端配置：真实回环端点 + 进程内文本适配器 + 有界轮询。
    fn e2e_config(peer: &str, machine: Uuid, staging: &std::path::Path) -> CommandConfig {
        serde_json::from_value(serde_json::json!({
            "peer": peer,
            "machine_uuid": machine.to_string(),
            "heartbeat_interval_ms": 100,
            "heartbeat_timeout_ms": 600,
            "heartbeat_count": 0,
            "transfer": {
                "staging_root": staging.to_string_lossy(),
                "text_sync": { "adapter": "memory", "direction": "both", "locked": false }
            },
            "agent": {
                "max_attempts": 3,
                "retry_window_ms": 3000,
                "slow_retry_ms": 1000,
                "approval_poll_ms": 100,
                "approval_poll_max_ms": 100,
                "backoff_ms": 50,
                "poll_ms": 50,
                "max_ticks": 3
            },
            "store": { "kind": "memory" }
        }))
        .unwrap()
    }

    /// 读取持久凭据的代次（没记录返回 None）。
    fn stored_generation(store: &SharedStore) -> Option<u64> {
        let mut handle = store.clone();
        let bytes = handle.get(GUEST_RUN_CREDENTIAL_SLOT_NAME).unwrap()?;
        let record: StoredRunCredential = serde_json::from_slice(&bytes).unwrap();
        Some(record.host_generation)
    }

    /// 真实回环端到端：首次配对 → 宿主受控重启（同地址、新代次）→ 代理
    /// 请求续接 → 本机用户批准 → 取回当前代次凭据并接入文本数据面。
    #[test]
    fn agent_recovers_after_user_approves_the_continuation() {
        let staging = temp_dir("e2e");
        let host_staging = staging.join("host");
        std::fs::create_dir_all(&host_staging).unwrap();
        let host_machine = Uuid::new_v4();
        let target = Uuid::new_v4();
        let host_store = SharedStore::new();
        let first = HostThread::start_at(
            "127.0.0.1:0".parse().unwrap(),
            host_machine,
            target,
            1,
            RunSecret::generate().unwrap(),
            &host_staging,
            host_store.clone(),
        );
        let addr = first.addr;
        let store = SharedStore::new();
        let fingerprint = pair_and_persist(&store, target, &first);
        assert_eq!(stored_generation(&store), Some(1));
        first.wait_reports(1);
        drop(first);
        let second = HostThread::start_at(
            addr,
            host_machine,
            target,
            2,
            RunSecret::generate().unwrap(),
            &host_staging,
            host_store,
        );

        // 代理在后台运行：先被旧凭据拒绝，再发续接请求并等待批准。
        // 确认码只注入进程内展示渠道，不写文件也不经事件输出。
        let stop = Arc::new(AtomicBool::new(false));
        let thread_stop = Arc::clone(&stop);
        let thread_store = store.clone();
        let config = e2e_config(&addr.to_string(), target, &staging.join("guest-first"));
        let sink = RecordingSink::new();
        let mut thread_sink = sink.clone();
        let agent = thread::spawn(move || {
            run_with_parts_and_sink(
                config,
                Box::new(thread_store),
                &thread_stop,
                &mut thread_sink,
            )
        });

        // 本机用户看到请求（经活跃连接确认）并批准（测试代替互通页按钮，不隐式代批）。
        let deadline = Instant::now() + Duration::from_secs(5);
        let request = loop {
            if let Some(request) = second.authority.pending_refresh()
                && request.confirmed
            {
                break request;
            }
            assert!(
                Instant::now() < deadline,
                "agent must confirm its active session"
            );
            thread::sleep(Duration::from_millis(10));
        };
        assert_eq!(request.host_generation, 2);
        let displayed = loop {
            if let Some((request_id, code)) = sink.last()
                && request_id == request.request_id
            {
                break code;
            }
            assert!(
                Instant::now() < deadline,
                "the guest sink must show the code"
            );
            thread::sleep(Duration::from_millis(10));
        };
        assert_eq!(displayed, request.confirmation_code);
        assert!(displayed.len() == 6 && displayed.bytes().all(|b| b.is_ascii_digit()));
        second
            .authority
            .approve_refresh(request.request_id)
            .unwrap();
        let result = agent.join().unwrap().unwrap();
        assert_eq!(result.event()["event"], "agent_stopped");
        assert_eq!(result.event()["code"], "agent_host_gone");
        assert_eq!(result.exit_code(), 0);
        // 确认码从未落盘：整个临时目录里不存在公开的 approval-code 文件。
        assert!(
            !has_approval_code_file(&staging),
            "the confirmation code must never be persisted as a public file"
        );

        // 报告顺序：旧凭据被拒 → 同一活跃连接获批准后的会话。
        let reports = second.wait_reports(2);
        assert!(
            reports[1].is_ok(),
            "host must authenticate the approved continuation: {:?}",
            reports[1]
        );
        assert_eq!(stored_generation(&store), Some(2));

        // 撤销后同一存储的会话被拒：代理必须要求重新配对并清除凭据。
        assert!(second.authority.revoke(&fingerprint).unwrap().was_paired);
        let config = e2e_config(&addr.to_string(), target, &staging.join("guest-second"));
        let result =
            run_with_parts(config, Box::new(store.clone()), &AtomicBool::new(false)).unwrap();
        assert_eq!(result.event()["event"], "agent_pairing_required");
        assert_eq!(result.event()["code"], "identity_revoked");
        assert_eq!(result.exit_code(), 3);
        assert!(!store.has_slot(GUEST_RUN_CREDENTIAL_SLOT_NAME));
        let _ = std::fs::remove_dir_all(&staging);
    }

    /// 用户拒绝续接：只作废本次请求，不删除配对与凭据，也不需要重新配对。
    #[test]
    fn agent_keeps_pairing_when_the_user_rejects_the_continuation() {
        let staging = temp_dir("reject");
        let host_staging = staging.join("host");
        std::fs::create_dir_all(&host_staging).unwrap();
        let host_machine = Uuid::new_v4();
        let target = Uuid::new_v4();
        let host_store = SharedStore::new();
        let first = HostThread::start_at(
            "127.0.0.1:0".parse().unwrap(),
            host_machine,
            target,
            1,
            RunSecret::generate().unwrap(),
            &host_staging,
            host_store.clone(),
        );
        let addr = first.addr;
        let store = SharedStore::new();
        pair_and_persist(&store, target, &first);
        first.wait_reports(1);
        drop(first);
        let second = HostThread::start_at(
            addr,
            host_machine,
            target,
            2,
            RunSecret::generate().unwrap(),
            &host_staging,
            host_store,
        );

        let stop = Arc::new(AtomicBool::new(false));
        let thread_stop = Arc::clone(&stop);
        let thread_store = store.clone();
        let config = e2e_config(&addr.to_string(), target, &staging.join("guest"));
        let sink = RecordingSink::new();
        let mut thread_sink = sink.clone();
        let agent = thread::spawn(move || {
            run_with_parts_and_sink(
                config,
                Box::new(thread_store),
                &thread_stop,
                &mut thread_sink,
            )
        });
        let deadline = Instant::now() + Duration::from_secs(5);
        let request = loop {
            if let Some(request) = second.authority.pending_refresh()
                && request.confirmed
            {
                break request;
            }
            assert!(Instant::now() < deadline, "agent must request approval");
            thread::sleep(Duration::from_millis(10));
        };
        assert!(sink.last().is_some_and(|(_, code)| code.len() == 6));
        second.authority.reject_refresh(request.request_id).unwrap();
        let result = agent.join().unwrap().unwrap();
        assert_eq!(result.event()["code"], "agent_refresh_rejected");
        assert_eq!(result.exit_code(), 3);
        // 拒绝不是撤销：配对记录保留，下次启动可重新发起请求。旧运行秘密
        // 在宿主拒绝运行绑定时已经被协议层证明失效（不是本次拒绝删除的）。
        assert!(store.has_slot("pairing.guest.v1"));
        // 确认码从未落盘，拒绝后也不留公开文件。
        assert!(!has_approval_code_file(&staging));
        let _ = std::fs::remove_dir_all(&staging);
    }

    /// 宿主暂时不可达：快速预算用完后进入慢等待（不退出、不忙轮询），
    /// 停止时保留凭据（断线不是撤销）。
    #[test]
    fn agent_slow_waits_for_the_host_and_keeps_the_credential() {
        let staging = temp_dir("unreachable");
        let host_staging = staging.join("host");
        std::fs::create_dir_all(&host_staging).unwrap();
        let host_machine = Uuid::new_v4();
        let target = Uuid::new_v4();
        let host = HostThread::start_at(
            "127.0.0.1:0".parse().unwrap(),
            host_machine,
            target,
            1,
            RunSecret::generate().unwrap(),
            &host_staging,
            SharedStore::new(),
        );
        let addr = host.addr;
        let store = SharedStore::new();
        pair_and_persist(&store, target, &host);
        drop(host);

        let mut config = e2e_config(&addr.to_string(), target, &staging.join("guest"));
        config.agent.max_attempts = 2;
        config.agent.retry_window_ms = 1_000;
        config.agent.backoff_ms = 50;
        config.agent.slow_retry_ms = 1_000;
        let stop = Arc::new(AtomicBool::new(false));
        let thread_stop = Arc::clone(&stop);
        let thread_store = store.clone();
        let agent =
            thread::spawn(move || run_with_parts(config, Box::new(thread_store), &thread_stop));
        // 快速预算 2 次后退避 + 慢等待一轮，足以确认它没有退出。
        thread::sleep(Duration::from_millis(1_300));
        assert!(
            !agent.is_finished(),
            "agent must keep waiting for a late host"
        );
        stop.store(true, Ordering::SeqCst);
        let result = agent.join().unwrap().unwrap();
        assert_eq!(result.event()["code"], "agent_cancelled");
        assert!(
            store.has_slot(GUEST_RUN_CREDENTIAL_SLOT_NAME),
            "a transient outage must not delete the run credential"
        );
        let _ = std::fs::remove_dir_all(&staging);
    }

    /// P16：后台代理在已认证的同一会话上轮询执行面，不为命令另开会话。
    ///
    /// 旧做法是命令单独 `open_session()`：在 P12 同机新会话规则下会把文本数据面
    /// 踢下线（`superseded`）。这里让代理配置 `exec`，宿主同时声明 `clipboard_text`
    /// 与 `guest_exec`，断言文本会话正常建立、执行面轮询发生在同一条连接上
    /// （宿主只收到配对 + 一份数据会话两份报告，且 `exec_polls > 0`）。
    #[test]
    fn agent_polls_exec_on_the_same_session_as_text_sync() {
        let staging = temp_dir("agent-shared-exec");
        let host_staging = staging.join("host");
        std::fs::create_dir_all(&host_staging).unwrap();
        let host_machine = Uuid::new_v4();
        let target = Uuid::new_v4();
        let host_store = SharedStore::new();
        let host = HostThread::start_at(
            "127.0.0.1:0".parse().unwrap(),
            host_machine,
            target,
            1,
            RunSecret::generate().unwrap(),
            &host_staging,
            host_store,
        );
        let addr = host.addr;
        let store = SharedStore::new();
        pair_and_persist(&store, target, &host);
        // 配对也是一条 ServeReport；之后的报告只应有一条数据会话。
        host.wait_reports(1);

        let mut config = e2e_config(&addr.to_string(), target, &staging.join("guest"));
        config.exec = Some(
            serde_json::from_value(serde_json::json!({
                "allowed_programs": ["uname"],
                "max_polls": 1
            }))
            .unwrap(),
        );
        config.agent.max_ticks = Some(10);
        let stop = AtomicBool::new(false);
        let mut sink = RecordingSink::new();
        run_with_parts_and_sink(config, Box::new(store.clone()), &stop, &mut sink).unwrap();

        let reports = host.wait_reports(2);
        assert_eq!(
            reports.len(),
            2,
            "配对 + 一条数据会话；命令不能另开会话：{reports:?}"
        );
        assert!(
            host.exec_polls.load(Ordering::SeqCst) > 0,
            "执行面轮询必须发生在同一条已认证会话上"
        );
        let _ = std::fs::remove_dir_all(&staging);
    }
}
