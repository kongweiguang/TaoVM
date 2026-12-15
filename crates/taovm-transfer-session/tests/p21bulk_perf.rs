// @author kongweiguang
//! P21/9.2 大文件手动性能验收（Windows 11，数据面库回环验收）。
//!
//! 本文件只新增独立手动验收，不修改生产代码。每个尺寸单独启动 worker 子进程，
//! 经现有 P12 真 TLS（`127.0.0.1` 随机端口）与 P13 文件数据面把合成源文件写入
//! 宿主隔离目录的临时目标挂载；发送前由现有 `hash_open_file` 流式 SHA-256，接收
//! 端边收边累加，提交后再用 `digest_file` 流式复算落盘文件并核对长度/摘要。
//!
//! 为什么不用孤儿扫描或自定义删除：每次运行只使用一个由 `tempfile::TempDir`
//! 新建的 `taovm-p21bulk-*` 目录，所有数据与 PowerShell 临时文件都在其中；驱动
//! 在成功和失败路径都显式调用 `TempDir::close()` 并报告失败路径。测试不扫描
//! 系统临时目录、不按 PID 猜测存活、不删除本次目录之外的任何对象，避免误删其他
//! 工作成果，也避免“标记先被删导致大文件残留无法回收”的复杂状态。
//!
//! 约束：
//! - 只在系统临时目录下由 TempDir 创建本次新根；worker 校验根路径是系统临时
//!   目录直接子目录且名称带专用前缀，拒绝链接/重解析点。
//! - 空间预检保守按数据量的 3 倍加 64 MiB 固定余量（覆盖源文件 + 接收暂存 +
//!   硬链接失败时的回退复制），并通过 PowerShell 内 P/Invoke
//!   `GetDiskFreeSpaceExW` 对隔离根所属真实卷查询，不按盘符推断挂载点。
//! - 所有外部子进程都有明确超时并在超时后终止：PowerShell 辅助查询、采样器
//!   握手/收尾、worker 整轮运行以及 P12 单帧/整轮期限。worker 进程内不再拉
//!   PowerShell 子进程；宿主监听线程随 worker 进程退出而终止，避免无界 join。
//! - 采样异常（非目标退出）以非零退出码失败，驱动要求采样器正常退出且统计
//!   完整，不把部分样本当成正常统计。
//! - 正式验收模式只接受默认 64 MiB / 1 GiB / 10 GiB 三档（1 GiB 作为斜率中间
//!   点）；`TAOVM_P21BULK_SIZES` 只进入显式 smoke 模式，输出明确标记，不能当作
//!   10 GiB 验收通过。实施者只运行小样本，10 GiB 由主控执行。
//! - 测试目录不使用 `unsafe`（架构门禁只允许生产白名单文件使用）；Win32 内存
//!   计数器由独立 PowerShell 读取 `.NET Process`（底层 `GetProcessMemoryInfo`）。

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::env;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use guest_protocol::application::{DataHandler, SessionDataContext};
use guest_protocol::capability::{Capability, CapabilityOffer};
use guest_protocol::crypto::RunSecret;
use guest_protocol::error::ProtocolResult;
use guest_protocol::guest::GuestClient;
use guest_protocol::host::HostAuthority;
use guest_protocol::identity::{Identity, IdentityRole};
use guest_protocol::pairing::{PairingPolicy, PairingToken};
use guest_protocol::secure_store::MemorySecureStore;
use guest_protocol::session::{ChannelPolicy, HeartbeatPolicy};
use serde::{Deserialize, Serialize};
use taovm_transfer::{
    Destination, Digest, FileName, MountAccess, MountId, MountRequest, RelativePath, ServiceConfig,
    TransferLimits, TransferService, UserConfirmation, digest_file, is_link_or_reparse,
};
use taovm_transfer_session::{GuestTransferSession, HostDataHandler, HostTransferState};
use uuid::Uuid;

const TEMP_PREFIX: &str = "taovm-p21bulk-";
const MIB: u64 = 1024 * 1024;
const GIB: u64 = 1024 * MIB;
const FORMAL_SIZES: [u64; 3] = [64 * MIB, GIB, 10 * GIB];
const MAX_ACCEPTANCE_BYTES: u64 = 10 * GIB;
const SPACE_MULTIPLIER: u64 = 3;
const SPACE_RESERVE_BYTES: u64 = 64 * MIB;
const MEMORY_GROWTH_TOLERANCE_BYTES: u64 = 16 * MIB;
const SYNTHETIC_BLOCK_BYTES: usize = 1024 * 1024;
const SEND_SLICE_CHUNKS: usize = 64;
const SOURCE_FILE_NAME: &str = "source.bin";
const DESTINATION_FILE_NAME: &str = "delivered.bin";
const POWERSHELL_HELPER_TIMEOUT: Duration = Duration::from_secs(60);
/// worker 等待驱动 stdin 放行信号的期限。
///
/// 采样器最多尝试 pwsh 7 与 powershell.exe 两组，每组 READY 最多 20 秒、
/// 失败终止回收最多 5 秒，合计最多 50 秒；取 60 秒覆盖最大重试窗口并留
/// 10 秒调度余量，避免慢或挂起的 pwsh 7 把 5.1 回退挤出 worker 启动期限。
const START_SIGNAL_TIMEOUT: Duration = Duration::from_secs(60);
const SAMPLER_READY_TIMEOUT: Duration = Duration::from_secs(20);
const SAMPLER_FINISH_TIMEOUT: Duration = Duration::from_secs(20);
const WORKER_GRACE: Duration = Duration::from_secs(30);
const FRAME_TIMEOUT: Duration = Duration::from_secs(600);
const CHILD_POLL_INTERVAL: Duration = Duration::from_millis(20);
const CHILD_KILL_WAIT: Duration = Duration::from_secs(5);

/// 正式验收或小样本冒烟模式。
///
/// 只有未设置 `TAOVM_P21BULK_SIZES` 时才是正式验收；环境变量只用于实施者小样本
/// 冒烟，输出带 `SMOKE_ONLY` 标记，不能被脚本误当作 10 GiB 验收通过。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RunMode {
    Formal,
    Smoke,
}

/// 手动性能验收的入口。
///
/// 标为 `#[ignore]` 是为了不进入常规测试/CI 队列：正式模式会跑 10 GiB 并写出
/// 约 30 GiB 峰值临时数据。默认正式模式依次跑 64 MiB、1 GiB 与 10 GiB。
#[test]
#[ignore = "manual P21/9.2 large-file acceptance; run explicitly with --ignored"]
fn p21bulk_large_file_manual_acceptance() {
    if let Err(error) = run_orchestrator() {
        panic!("P21 bulk acceptance failed: {error}");
    }
}

/// 由驱动进程拉起的 worker 子进程入口，不要直接在常规测试里运行。
///
/// 单独成测试的目的：`libtest` 可执行文件本身就能作为 worker，驱动通过
/// `current_exe()` 重新执行并只过滤本测试，不需要额外二进制目标或改清单。
#[test]
#[ignore = "worker process spawned only by p21bulk_large_file_manual_acceptance"]
fn p21bulk_worker_entry() {
    if let Err(error) = run_worker() {
        panic!("P21 bulk worker failed: {error}");
    }
}

/// 纯空间预检决策的单元测试。
///
/// 空间不足必须在创建数据文件前拒绝；这里只验证保守 3x 阈值、余量、边界与
/// 溢出保护，不写磁盘，随普通窄测运行。
#[test]
fn space_preflight_requires_three_copies_and_rejects_insufficient_space() {
    let required = required_space_bytes(10 * GIB).unwrap();
    assert_eq!(required, 30 * GIB + SPACE_RESERVE_BYTES);
    assert!(check_space_available(required, required - 1).is_err());
    assert!(check_space_available(required, required).is_ok());
    assert!(required_space_bytes(u64::MAX).is_err());
}

/// 宿主侧处理请求的无正文诊断计数。
///
/// 只记录请求类别、耗时、回复类别和稳定错误码（白名单字符且长度受限），
/// 绝不记录应用负载、文件内容、路径或凭据；10 GiB 逐块请求不保留历史列表，
/// 只保留计数、最大耗时和最近/提交请求摘要，避免诊断本身放大内存。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct HostRequestDiagnostics {
    total_requests: u64,
    offer_requests: u64,
    chunk_requests: u64,
    finish_requests: u64,
    other_requests: u64,
    max_handler_us: u64,
    last_request_kind: String,
    last_handler_us: u64,
    last_reply_kind: String,
    last_reply_code: Option<String>,
    file_finish_seen: bool,
    file_finish_handler_us: u64,
    file_finish_reply_kind: String,
    file_finish_reply_code: Option<String>,
    file_finish_reply_ok: bool,
}

impl HostRequestDiagnostics {
    /// 记录一次数据请求的类别、耗时与回复摘要。
    ///
    /// 约束：输入只接受已知请求/回复类型与稳定错误码白名单；任何异常负载
    /// 归为 `other` 或 `None`，不保留正文，避免诊断输出敏感内容。
    fn record(
        &mut self,
        request_kind: &str,
        elapsed_us: u64,
        result: &ProtocolResult<Option<serde_json::Value>>,
    ) {
        self.total_requests = self.total_requests.saturating_add(1);
        match request_kind {
            "file_offer" => self.offer_requests = self.offer_requests.saturating_add(1),
            "file_chunk" => self.chunk_requests = self.chunk_requests.saturating_add(1),
            "file_finish" => self.finish_requests = self.finish_requests.saturating_add(1),
            _ => self.other_requests = self.other_requests.saturating_add(1),
        }
        self.max_handler_us = self.max_handler_us.max(elapsed_us);
        self.last_request_kind = request_kind.to_owned();
        self.last_handler_us = elapsed_us;
        let (reply_kind, reply_code, reply_ok) = match result {
            Ok(Some(value)) => {
                let kind = match value.get("type").and_then(serde_json::Value::as_str) {
                    Some("file_accept") => "file_accept",
                    Some("chunk_ack") => "chunk_ack",
                    Some("commit") => "commit",
                    Some("error") => "error",
                    _ => "other",
                };
                let code = stable_error_code(value.get("code"));
                (kind, code, kind != "error")
            }
            Ok(None) => ("none", None, true),
            Err(error) => ("protocol_error", Some(error.code().to_owned()), false),
        };
        self.last_reply_kind = reply_kind.to_owned();
        self.last_reply_code = reply_code.clone();
        if request_kind == "file_finish" {
            self.file_finish_seen = true;
            self.file_finish_handler_us = elapsed_us;
            self.file_finish_reply_kind = reply_kind.to_owned();
            self.file_finish_reply_code = reply_code;
            self.file_finish_reply_ok = reply_ok;
        }
    }
}

/// 将协议顶层请求类型折叠为白名单类别。
fn classify_host_request(payload: &serde_json::Value) -> &'static str {
    match payload.get("type").and_then(serde_json::Value::as_str) {
        Some("file_offer") => "file_offer",
        Some("file_chunk") => "file_chunk",
        Some("file_finish") => "file_finish",
        _ => "other",
    }
}

/// 只保留短小、字符受限的稳定错误码，拒绝任何疑似正文/路径文本。
fn stable_error_code(value: Option<&serde_json::Value>) -> Option<String> {
    let text = value.and_then(serde_json::Value::as_str)?;
    if text.len() <= 64
        && !text.is_empty()
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
    {
        Some(text.to_owned())
    } else {
        Some("other".to_owned())
    }
}

/// 目标提交证据：只记录是否存在、字节数与目标目录条目数，不含路径或正文。
#[derive(Debug, Clone, Serialize, Deserialize)]
struct TargetEvidence {
    target_present: bool,
    target_bytes: u64,
    destination_entry_count: u64,
    destination_only_expected_file: bool,
    verified_digest_hex: Option<String>,
}

/// worker 进程内一次传输的实测结果。
///
/// 时间字段使用微秒，吞吐按 `transfer_us` 换算 MiB/s；保留整体 `transfer_us`
/// 并新增 offer/chunks/finish 分段耗时、宿主处理摘要与目标提交证据。摘要字段
/// 同时保留 offer、提交回执与落盘复算值；结果不包含路径或文件内容。
#[derive(Debug, Clone, Serialize, Deserialize)]
struct WorkerResult {
    bytes: u64,
    chunk_bytes: u64,
    chunks: u64,
    offer_digest_hex: String,
    receipt_digest_hex: String,
    verified_digest_hex: String,
    verified_bytes: u64,
    generate_us: u64,
    setup_us: u64,
    hash_us: u64,
    offer_us: u64,
    chunk_phase_us: u64,
    finish_us: u64,
    transfer_us: u64,
    close_us: u64,
    verify_us: u64,
    total_measured_us: u64,
    throughput_mib_per_second: f64,
    host: HostRequestDiagnostics,
    target: TargetEvidence,
}

/// worker 失败诊断落盘内容；父进程在工作进程异常退出时读取并输出。
///
/// 只含分段耗时、稳定错误码/说明、宿主处理摘要与目标提交证据，不含正文、
/// 文件路径或凭据；采样由父进程另行合并。
#[derive(Debug, Clone, Serialize, Deserialize)]
struct WorkerFailure {
    bytes: u64,
    chunk_bytes: u64,
    phase: String,
    error_code: String,
    error_detail: String,
    phase_elapsed_us: u64,
    total_elapsed_us: u64,
    offer_us: Option<u64>,
    chunk_phase_us: Option<u64>,
    finish_us: Option<u64>,
    chunks_sent: u64,
    expected_chunks: u64,
    host: HostRequestDiagnostics,
    target: TargetEvidence,
}

/// 父进程统一输出的失败报告，合并 worker 诊断与已完成的采样统计。
#[derive(Debug, Clone, Serialize)]
struct FailureReport {
    worker_failure: Option<WorkerFailure>,
    worker_error: String,
    sampler: Option<SamplerStats>,
    sampler_error: Option<String>,
    parent_wall_us: u64,
}

/// 父进程采样到的目标进程统计。
///
/// `peak_working_set_bytes` 是采样读到的 `PeakWorkingSet64` 最大值（Win32
/// `PeakWorkingSetSize`，本身是生命周期单调峰值）；`sampled_peak_private_commit_bytes`
/// 是周期读取 `PrivateMemorySize64`（`PrivateUsage`）的最大值。Win32 没有独立
/// 的峰值私有提交计数器，因此后者是采样上界，必须在文档中诚实标注。
#[derive(Debug, Clone, Serialize, Deserialize)]
struct SamplerStats {
    samples: u64,
    first_working_set_bytes: u64,
    first_private_commit_bytes: u64,
    peak_working_set_bytes: u64,
    sampled_peak_private_commit_bytes: u64,
    last_private_commit_bytes: u64,
    last_working_set_bytes: u64,
}

/// 成功通过 READY 握手的采样器及其本次尝试专属文件路径。
///
/// 每次 PowerShell 尝试使用独立文件组，收尾阶段必须读取本次成功组的
/// outcome/stderr，不能落回固定共享路径或上一次失败尝试的遗留文件。
struct SamplerProcess {
    child: Child,
    outcome_path: PathBuf,
    stderr_path: PathBuf,
}

/// 采样器 PowerShell 启动失败结果；携带所有尝试子进程是否已确认回收。
///
/// 为什么需要显式标记：若上一轮采样器无法回收，调用方必须保留本轮专属
/// TempDir 而不能在子进程可能仍写盘时删除目录。
struct SamplerStartFailure {
    error: String,
    children_reaped: bool,
}

/// 单个尺寸的合并报告：worker 计时/落盘校验 + 父进程采样与空间预检上下文。
#[derive(Debug, Clone, Serialize)]
struct RunReport {
    scope: &'static str,
    worker: WorkerResult,
    sampler: SamplerStats,
    parent_wall_us: u64,
    preflight_us: u64,
    required_space_bytes: u64,
    available_free_bytes: u64,
    smoke: bool,
}

/// 两个尺寸之间的内存增长对照。
#[derive(Debug, Clone, Serialize)]
struct PairComparison {
    small_bytes: u64,
    large_bytes: u64,
    small_peak_working_set_bytes: u64,
    large_peak_working_set_bytes: u64,
    peak_working_set_growth_bytes: i64,
    small_effective_peak_private_commit_bytes: u64,
    large_effective_peak_private_commit_bytes: u64,
    private_commit_growth_bytes: i64,
}

/// 全部尺寸的对照结果；正式模式含相邻档与首尾总增长检查。
#[derive(Debug, Clone, Serialize)]
struct GrowthComparison {
    tolerance_bytes: u64,
    pairs: Vec<PairComparison>,
    within_tolerance: bool,
}

/// 空间查询脚本返回的 JSON。
#[derive(Debug, Deserialize)]
struct SpaceInfo {
    available_free_bytes: u64,
}

/// 一次空间预检的决策结果。
#[derive(Debug, Clone, Copy)]
struct SpacePlan {
    required_space_bytes: u64,
    available_free_bytes: u64,
}

/// 包装生产 `HostDataHandler` 的测试侧诊断记录器。
///
/// 不改变处理行为，只在请求前后记录耗时与稳定回复类别/错误码，供 worker
/// 成功报告和失败报告取证；不读取文件内容也不保留请求负载。
struct RecordingDataHandler {
    inner: HostDataHandler,
    diagnostics: Arc<Mutex<HostRequestDiagnostics>>,
}

impl DataHandler for RecordingDataHandler {
    /// 透传会话打开，不改变数据面绑定与授权检查。
    fn on_open(&mut self, context: &SessionDataContext) -> ProtocolResult<()> {
        self.inner.on_open(context)
    }

    /// 透传请求处理并只记录白名单分类、耗时与稳定错误码。
    fn on_data(
        &mut self,
        payload: &serde_json::Value,
    ) -> ProtocolResult<Option<serde_json::Value>> {
        let request_kind = classify_host_request(payload);
        let started = Instant::now();
        let result = self.inner.on_data(payload);
        let elapsed = elapsed_us(started);
        self.diagnostics
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .record(request_kind, elapsed, &result);
        result
    }

    /// 透传会话关闭清理。
    fn on_close(&mut self) {
        self.inner.on_close();
    }
}

/// 在同一进程内回环 TLS 上运行宿主侧的 P12/P13 服务。
///
/// 只绑定 `127.0.0.1:0`，不打开外部网络；监听线程与数据线程在 worker 进程
/// 退出时由操作系统一并回收，worker 内不 join 线程，避免异常时无界阻塞。
/// 父进程通过整轮 worker 超时终止进程来约束这些线程的生命周期。
struct HostHarness {
    addr: SocketAddr,
    state: Arc<Mutex<HostTransferState>>,
    diagnostics: Arc<Mutex<HostRequestDiagnostics>>,
}

impl HostHarness {
    /// 启动回环宿主。
    ///
    /// 第一条连接承载配对，后续连接承载真 TLS 数据面会话；活动数据会话的
    /// 响应等待受协商心跳总期限约束（本验收为协议上限 5 分钟），10 分钟
    /// `frame_timeout` 不参与活动提交期限；整轮运行另由 worker 截止时间与父进程
    /// 超时共同约束。
    fn start(
        host_machine: Uuid,
        target: Uuid,
        secret: RunSecret,
        caps: CapabilityOffer,
        service: TransferService,
        token: PairingToken,
    ) -> Self {
        let authority = Arc::new(
            HostAuthority::open(
                host_machine,
                target,
                1,
                secret,
                Box::new(MemorySecureStore::new()),
                acceptance_p12_policy(),
            )
            .unwrap()
            .with_capabilities(caps)
            .unwrap(),
        );
        authority.arm_pairing(token).unwrap();
        let state = Arc::new(Mutex::new(HostTransferState::new(service)));
        let diagnostics = Arc::new(Mutex::new(HostRequestDiagnostics::default()));
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let thread_stop = Arc::clone(&stop);
        let thread_authority = Arc::clone(&authority);
        let thread_state = Arc::clone(&state);
        let thread_diagnostics = Arc::clone(&diagnostics);
        thread::spawn(move || {
            let mut first = true;
            while !thread_stop.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((tcp, _peer)) => {
                        if first {
                            first = false;
                            let _ = thread_authority.serve(tcp, Arc::clone(&thread_stop));
                        } else {
                            let authority = Arc::clone(&thread_authority);
                            let state = Arc::clone(&thread_state);
                            let diagnostics = Arc::clone(&thread_diagnostics);
                            let stop = Arc::clone(&thread_stop);
                            thread::spawn(move || {
                                let mut handler = RecordingDataHandler {
                                    inner: HostDataHandler::new(state),
                                    diagnostics,
                                };
                                let _ = authority.serve_with_data(tcp, stop, &mut handler);
                            });
                        }
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            addr,
            state,
            diagnostics,
        }
    }

    /// 聚焦当前来宾，满足宿主数据面的焦点绑定前置条件。
    fn focus(&self, target: Uuid) -> Result<(), String> {
        self.state
            .lock()
            .unwrap()
            .service_mut()
            .set_focus(target)
            .map_err(|error| format!("set host focus: {}", error.code()))?;
        Ok(())
    }

    /// 返回宿主诊断共享句柄，供 worker 成功/失败报告读取快照。
    fn diagnostics(&self) -> Arc<Mutex<HostRequestDiagnostics>> {
        Arc::clone(&self.diagnostics)
    }
}

/// 已配对来宾客户端及其独立数据面服务。
struct GuestFixture {
    client: GuestClient,
    service: TransferService,
}

impl GuestFixture {
    /// 用一次性配对码建立来宾身份并配对到回环宿主。
    ///
    /// 使用内存 secret store，配对凭据不落盘；`target` 是本次运行唯一的来宾
    /// 机器 UUID，宿主挂载与 P13 grant 都绑定它。
    fn pair(
        addr: SocketAddr,
        target: Uuid,
        secret: RunSecret,
        caps: CapabilityOffer,
        service: TransferService,
        token: &PairingToken,
    ) -> Self {
        let identity = Identity::generate(IdentityRole::Guest, target).unwrap();
        let mut client = GuestClient::new(
            identity,
            Box::new(MemorySecureStore::new()),
            addr,
            acceptance_p12_policy(),
        )
        .unwrap()
        .with_run_secret(secret);
        client.set_capabilities(caps).unwrap();
        client.pair(token).unwrap();
        Self { client, service }
    }

    /// 打开一条新的 P12 数据连接和对应的 P13 会话。
    fn open_data(&mut self) -> GuestTransferSession {
        let p12 = self.client.open_session().unwrap();
        GuestTransferSession::open(p12, &mut self.service).unwrap()
    }
}

/// 手工验收专用 P12 策略。
///
/// 活动会话的请求/响应等待上限由协商心跳总期限决定，不是 `frame_timeout`；
/// 协议允许的 heartbeat timeout 上限是 300_000ms（5 分钟），这里取上限以覆盖
/// 10 GiB 提交 `sync_all` 的等待，超过 5 分钟会按端到端心跳期限失败。
/// `frame_timeout`（10 分钟）仅用于握手/首帧等非活动阶段，不能当作活动提交期限。
fn acceptance_p12_policy() -> ChannelPolicy {
    ChannelPolicy {
        heartbeat: HeartbeatPolicy::from_millis(5_000, 300_000).unwrap(),
        handshake_timeout: Duration::from_secs(30),
        frame_timeout: FRAME_TIMEOUT,
        pairing: PairingPolicy::default(),
        max_concurrent_connections: 4,
    }
}

/// 只协商文件传输所需的可选能力。
///
/// 本次验收不涉及文本/图片剪贴板；不声明无关能力可以保持线缆行为只覆盖
/// `file_transfer`，同时仍走完整 P12 能力交集与 P13 会话绑定。
fn file_transfer_caps() -> CapabilityOffer {
    CapabilityOffer::implemented().with_optional(&[Capability::FileTransfer])
}

/// 验收专用资源上限：只放大单文件硬上限到 10 GiB，其余沿用默认值。
///
/// 为什么只动 `max_file_bytes`：64 MiB、1 GiB 与 10 GiB 必须走同一条 16 KiB
/// 分块、摘要与缓冲路径；默认分块大小与恢复/附件上限保持生产默认。
fn acceptance_limits() -> TransferLimits {
    TransferLimits {
        max_file_bytes: MAX_ACCEPTANCE_BYTES,
        ..TransferLimits::default()
    }
}

/// 在已授权服务上登记一个显式用户批准的挂载。
///
/// 挂载仍经过请求、一次性确认、消费批准的完整流程，不退化成测试后门；
/// 只读写目录由调用方显式指定（源只读、目标读写）。
fn add_mount(
    service: &mut TransferService,
    root: &Path,
    remote: Uuid,
    access: MountAccess,
) -> Result<MountId, String> {
    let request = MountRequest::new(root.to_path_buf(), remote).with_access(access);
    let request_id = service
        .request_mount(request)
        .map_err(|error| format!("request mount: {}", error.code()))?;
    let approval = service
        .confirm_mount(request_id, UserConfirmation::approve(request_id))
        .map_err(|error| format!("confirm mount: {}", error.code()))?;
    service
        .add_mount(approval)
        .map_err(|error| format!("add mount: {}", error.code()))
}

/// 解析正式尺寸或 smoke 环境变量。
///
/// 未设置 `TAOVM_P21BULK_SIZES` 时是正式验收，固定 64 MiB / 1 GiB / 10 GiB；
/// 设置后只进入 smoke 模式，要求逗号分隔、正整数、互不重复且不超过 10 GiB。
/// 这样小样本不会伪装成正式验收，重复/零/超限值也会在创建目录前被拒绝。
fn parse_run_sizes() -> Result<(RunMode, Vec<u64>), String> {
    match env::var("TAOVM_P21BULK_SIZES") {
        Err(env::VarError::NotPresent) => Ok((RunMode::Formal, FORMAL_SIZES.to_vec())),
        Err(env::VarError::NotUnicode(_)) => {
            Err("TAOVM_P21BULK_SIZES is not valid Unicode".to_owned())
        }
        Ok(raw) => {
            if raw.trim().is_empty() {
                return Err("TAOVM_P21BULK_SIZES must not be empty when set".to_owned());
            }
            let mut sizes = Vec::new();
            for part in raw.split(',') {
                let trimmed = part.trim();
                if trimmed.is_empty() {
                    return Err("TAOVM_P21BULK_SIZES contains an empty entry".to_owned());
                }
                let size = trimmed
                    .parse::<u64>()
                    .map_err(|_| format!("invalid byte count in TAOVM_P21BULK_SIZES: {trimmed}"))?;
                validate_acceptance_size(size)?;
                if sizes.contains(&size) {
                    return Err(format!(
                        "TAOVM_P21BULK_SIZES must not contain duplicate size {size}"
                    ));
                }
                sizes.push(size);
            }
            Ok((RunMode::Smoke, sizes))
        }
    }
}

/// 校验一个验收尺寸是否在数据面允许的支持范围内。
fn validate_acceptance_size(bytes: u64) -> Result<(), String> {
    if bytes == 0 || bytes > MAX_ACCEPTANCE_BYTES {
        return Err(format!(
            "P21 bulk acceptance size must be 1..={MAX_ACCEPTANCE_BYTES} bytes, got {bytes}"
        ));
    }
    Ok(())
}

/// 将路径转为 UTF-8 文本以传给子进程环境变量/PowerShell。
///
/// 为什么失败就拒绝：若路径含非 UTF-8 编码，传给子进程会改变实际路径，可能
/// 让测试写到隔离根之外；Windows 临时目录通常是可表示路径，拒绝比降级安全。
fn path_to_utf8(path: &Path) -> Result<&str, String> {
    path.to_str()
        .ok_or_else(|| "isolated temp path is not valid UTF-8".to_owned())
}

/// 计算空间预检阈值：数据量的 3 倍再加固定余量。
///
/// 为什么固定按 3x 而不是按硬链接探测结果降到 2x：生产提交在硬链接失败时会
/// 回退排他复制，瞬间同时存在源文件、接收暂存与目标三份；杀软/文件系统策略
/// 或瞬时错误都可能在提交时触发回退，不能在预检阶段假设一定走硬链接。
fn required_space_bytes(bytes: u64) -> Result<u64, String> {
    bytes
        .checked_mul(SPACE_MULTIPLIER)
        .and_then(|product| product.checked_add(SPACE_RESERVE_BYTES))
        .ok_or_else(|| "space requirement overflowed u64".to_owned())
}

/// 判断可用空间是否达到预检阈值；不足时返回可供报告的原因。
fn check_space_available(required: u64, available: u64) -> Result<(), String> {
    if available < required {
        return Err(format!(
            "insufficient free space: required {required} bytes, available {available} bytes"
        ));
    }
    Ok(())
}

/// 查询隔离根所属真实卷的可用空间（字节）。
///
/// 通过 PowerShell 内联 C# P/Invoke 调用 Win32 `GetDiskFreeSpaceExW`，它按
/// 目录路径解析实际卷（可正确处理目录联接与卷挂载点），避免 `GetPathRoot`
/// 查到外层盘符。脚本把 JSON 显式写成 UTF-8 无 BOM 文件而不是依赖控制台
/// 重定向编码，Windows PowerShell 5.1 回退也能稳定解析；PowerShell 的
/// TEMP/TMP 指向隔离根内 `ps_temp`，Add-Type 临时文件也留在本次目录。
fn available_space_bytes(root: &Path, ps_temp: &Path) -> Result<u64, String> {
    let root_text = path_to_utf8(root)?;
    let ps_text = path_to_utf8(ps_temp)?;
    let output_path = ps_temp.join(format!("space-{}.json", Uuid::new_v4()));
    let output_text = path_to_utf8(&output_path)?.to_owned();
    run_powershell(
        AVAILABLE_SPACE_SCRIPT,
        &[
            ("TAOVM_P21BULK_SPACE_PATH", root_text),
            ("TAOVM_P21BULK_SPACE_OUT", output_text.as_str()),
            ("TEMP", ps_text),
            ("TMP", ps_text),
        ],
        ps_temp,
        POWERSHELL_HELPER_TIMEOUT,
    )?;
    let text = fs::read_to_string(&output_path).map_err(|error| {
        format!("read available-space result failed after PowerShell success: {error}")
    })?;
    let info: SpaceInfo = serde_json::from_str(text.trim_start_matches('\u{feff}').trim())
        .map_err(|error| format!("available-space JSON parse failed: {error}"))?;
    Ok(info.available_free_bytes)
}

/// 在开始生成数据前执行真实卷空间查询与阈值拒绝。
///
/// 驱动在拉起 worker 前调用一次；不足时直接失败，不创建合成源/目标文件。
fn ensure_space_for_run(root: &Path, bytes: u64, ps_temp: &Path) -> Result<SpacePlan, String> {
    let required_space_bytes_value = required_space_bytes(bytes)?;
    let available_free_bytes = available_space_bytes(root, ps_temp)?;
    check_space_available(required_space_bytes_value, available_free_bytes)?;
    Ok(SpacePlan {
        required_space_bytes: required_space_bytes_value,
        available_free_bytes,
    })
}

/// 校验一个路径确实是真实目录（不跟随符号链接/重解析点），可按需创建。
fn ensure_real_directory(path: &Path, create: bool) -> Result<(), String> {
    if create {
        match fs::create_dir(path) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(format!("create isolated directory failed: {error}")),
        }
    }
    let metadata = fs::symlink_metadata(path)
        .map_err(|error| format!("isolated directory metadata failed: {error}"))?;
    if !metadata.is_dir() || is_link_or_reparse(&metadata) {
        return Err("isolated path is not a real directory".to_owned());
    }
    Ok(())
}

/// 确认本次 TempDir 根目录是系统临时目录的直接子目录且名称带专用前缀。
///
/// 这是写入边界的硬约束：worker 只接受这样的根目录，即使环境变量被误传，
/// 也不会把大文件写到仓库、用户目录或任意指定路径；只校验本次传入根，不扫描
/// 或触碰任何其他目录。
fn ensure_root_under_system_temp(root: &Path) -> Result<(), String> {
    let metadata = fs::symlink_metadata(root)
        .map_err(|error| format!("isolated root metadata failed: {error}"))?;
    if !metadata.is_dir() || is_link_or_reparse(&metadata) {
        return Err("isolated root is not a real directory".to_owned());
    }
    let name = root
        .file_name()
        .and_then(|value| value.to_str())
        .ok_or_else(|| "isolated root name is not UTF-8".to_owned())?;
    if !name.starts_with(TEMP_PREFIX) {
        return Err("isolated root name lacks taovm-p21bulk- prefix".to_owned());
    }
    let parent = root
        .parent()
        .ok_or_else(|| "isolated root has no parent".to_owned())?;
    let parent_canon = fs::canonicalize(parent)
        .map_err(|error| format!("canonicalize isolated parent failed: {error}"))?;
    let temp_canon = fs::canonicalize(env::temp_dir())
        .map_err(|error| format!("canonicalize system temp failed: {error}"))?;
    if parent_canon != temp_canon {
        return Err("isolated root is not a direct child of system temp".to_owned());
    }
    Ok(())
}

/// 打开（或清空）隔离根内的日志文件。
///
/// 根目录由本次 TempDir 独占且新建，日志只写在该目录内；截断模式让
/// PowerShell 可执行文件回退重试时复用同一路径。返回的句柄直接作为子进程
/// stdout/stderr，避免管道写满导致父子互相等待。
fn open_log_file(path: &Path) -> Result<fs::File, String> {
    OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(path)
        .map_err(|error| format!("open isolated log file failed: {error}"))
}

/// 读取隔离根内的日志文本；读不到时返回空串用于错误上下文。
///
/// PowerShell 5.1 重定向 stderr/stdout 可能使用 UTF-16LE，不能直接按严格
/// UTF-8 读取导致诊断为空；这里显式识别 UTF-16 BOM 并解码，其他内容按 UTF-8
/// 有损解码，仅用于错误上下文，不参与 JSON 结果解析。
fn read_log(path: &Path) -> String {
    let bytes = fs::read(path).unwrap_or_default();
    if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        let words: Vec<u16> = rest
            .chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .collect();
        return String::from_utf16_lossy(&words);
    }
    if let Some(rest) = bytes.strip_prefix(&[0xFE, 0xFF]) {
        let words: Vec<u16> = rest
            .chunks_exact(2)
            .map(|pair| u16::from_be_bytes([pair[0], pair[1]]))
            .collect();
        return String::from_utf16_lossy(&words);
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

/// 给单个子进程设置统一 PowerShell 参数和隔离环境后启动。
///
/// 使用 `-NoLogo -NoProfile -NonInteractive -Command`，关闭遥测/更新检查，
/// stdin 为空并重定向 stdout/stderr 到隔离根内文件；不产生管道阻塞，也不写
/// 隔离根之外。调用方必须用带超时的等待并回收子进程。
fn spawn_powershell_with_logs(
    exe: &str,
    script: &str,
    envs: &[(&str, &str)],
    stdout_path: &Path,
    stderr_path: &Path,
) -> io::Result<Child> {
    let stdout = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(stdout_path)?;
    let stderr = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(stderr_path)?;
    let mut command = Command::new(exe);
    command
        .arg("-NoLogo")
        .arg("-NoProfile")
        .arg("-NonInteractive")
        .arg("-Command")
        .arg(script)
        .env("POWERSHELL_TELEMETRY_OPTOUT", "1")
        .env("POWERSHELL_UPDATECHECK", "Off")
        .env("DOTNET_CLI_TELEMETRY_OPTOUT", "1")
        .env("DOTNET_NOLOGO", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::from(stdout))
        .stderr(Stdio::from(stderr));
    for (key, value) in envs {
        command.env(key, value);
    }
    command.spawn()
}

/// 终止并在有限窗口内回收一个子进程，失败时返回明确原因。
///
/// 先确认是否已退出，避免对已结束进程误报 kill 失败；真正 kill 后继续用
/// `try_wait` 轮询而不是无界 `wait`，防止异常句柄/系统调用把测试挂死。
fn kill_and_reap(child: &mut Child) -> Result<(), String> {
    match child.try_wait() {
        Ok(Some(_)) => return Ok(()),
        Ok(None) => {}
        Err(error) => return Err(format!("inspect child before kill failed: {error}")),
    }
    let kill_error = child.kill().err();
    let kill_deadline = Instant::now() + CHILD_KILL_WAIT;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return Ok(()),
            Ok(None) if Instant::now() < kill_deadline => {
                thread::sleep(CHILD_POLL_INTERVAL);
            }
            Ok(None) => {
                return Err(match kill_error {
                    Some(error) => format!("child still running after kill: {error}"),
                    None => "child still running after kill".to_owned(),
                });
            }
            Err(error) => return Err(format!("reap after kill failed: {error}")),
        }
    }
}

/// 等待子进程到期限；超时或等待异常都先终止并尝试回收，绝不无界阻塞。
///
/// 先 `try_wait` 轮询避免 `wait` 卡死；超时/异常调用 `kill_and_reap`，即使
/// 回收窗口再次超时也返回带原因的失败给上层，不伪造成功或留下存活子进程。
fn wait_for_child(child: &mut Child, timeout: Duration, label: &str) -> Result<ExitStatus, String> {
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok(status),
            Ok(None) => {}
            Err(error) => {
                let cleanup = kill_and_reap(child);
                return Err(format!(
                    "{label} wait failed: {error}; kill cleanup: {}",
                    cleanup.err().unwrap_or_else(|| "ok".to_owned())
                ));
            }
        }
        if Instant::now() >= deadline {
            let cleanup = kill_and_reap(child);
            return Err(match cleanup {
                Ok(()) => format!("{label} timed out after {timeout:?}"),
                Err(error) => format!("{label} timed out after {timeout:?}; {error}"),
            });
        }
        thread::sleep(CHILD_POLL_INTERVAL);
    }
}

/// 确认子进程已退出并可被 reap；未确认时在有限窗口内 kill 并重试。
///
/// 返回值只在 `try_wait` 明确报告已退出时成功；超时仍未退出或等待失败都
/// 返回错误，调用方据此保留本轮隔离目录而不是在子进程仍写盘时删除。
fn confirm_child_reaped(child: &mut Child) -> Result<(), String> {
    match child.try_wait() {
        Ok(Some(_)) => return Ok(()),
        Ok(None) => {}
        Err(error) => return Err(format!("inspect child failed: {error}")),
    }
    let kill_error = child.kill().err();
    let deadline = Instant::now() + CHILD_KILL_WAIT;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return Ok(()),
            Ok(None) if Instant::now() < deadline => {
                thread::sleep(CHILD_POLL_INTERVAL);
            }
            Ok(None) => {
                return Err(match kill_error {
                    Some(error) => format!("child still running after kill: {error}"),
                    None => "child still running after kill".to_owned(),
                });
            }
            Err(error) => return Err(format!("reap after kill failed: {error}")),
        }
    }
}

/// 在失败路径关闭 worker stdin 并确认 worker 与采样器都已回收。
///
/// 为什么集中处理：任何握手、放行、超时或采样失败都不能留下仍在写盘的子进程；
/// 先关闭 stdin 让等待放行的 worker 退出，再对两者做有界 kill/确认。仅当两者
/// 都明确退出/reap 时返回 true，否则调用方必须保留本轮专属目录。
fn abort_children(worker: &mut Child, sampler: &mut Child) -> bool {
    drop(worker.stdin.take());
    let worker_reaped = confirm_child_reaped(worker).is_ok();
    let sampler_reaped = confirm_child_reaped(sampler).is_ok();
    worker_reaped && sampler_reaped
}

/// 运行一次性 PowerShell 查询并读取隔离日志。
///
/// 优先 Windows PowerShell 7.x（`pwsh`）；若其无法启动、超时或非零退出，再
/// 尝试 Windows PowerShell 5.1（`powershell.exe`），两者都失败返回包含各自
/// 原因的明确错误。每次尝试都有独立超时并终止子进程；结果文件由脚本显式按
/// UTF-8 写出，不依赖 shell 控制台编码。
fn run_powershell(
    script: &str,
    envs: &[(&str, &str)],
    ps_temp: &Path,
    timeout: Duration,
) -> Result<String, String> {
    let invocation = Uuid::new_v4();
    let stdout_path = ps_temp.join(format!("ps-{invocation}.stdout.log"));
    let stderr_path = ps_temp.join(format!("ps-{invocation}.stderr.log"));
    let mut errors = Vec::new();
    for exe in ["pwsh", "powershell.exe"] {
        let mut child =
            match spawn_powershell_with_logs(exe, script, envs, &stdout_path, &stderr_path) {
                Ok(child) => child,
                Err(error) => {
                    errors.push(format!("{exe}: spawn failed: {error}"));
                    continue;
                }
            };
        match wait_for_child(&mut child, timeout, exe) {
            Ok(status) => {
                let stdout = read_log(&stdout_path);
                let stderr = read_log(&stderr_path);
                if status.success() {
                    return Ok(stdout.trim_start_matches('\u{feff}').trim().to_owned());
                }
                errors.push(format!("{exe} exited {status}: {}", stderr.trim()));
            }
            Err(error) => errors.push(format!("{exe}: {error}")),
        }
    }
    Err(format!(
        "PowerShell helper failed (pwsh 7 preferred, fell back to powershell.exe): {}",
        errors.join("; ")
    ))
}

/// 针对 worker PID 启动独立采样 PowerShell 子进程并完成 READY 握手。
///
/// 为什么每次尝试都生成完全独立的 READY/结果/日志文件组：若 pwsh 7 超时后
/// 遗留了 READY，复用路径会让 5.1 尝试被旧信号立即放行，破坏“首点基线完成
/// 后才放行 worker”的前提。每次失败先终止并回收该组子进程，只有确认回收成功
/// 才启动下一组，确保同一时间只运行一组采样器；若回收失败直接拒绝并发重试。
/// 优先 Windows PowerShell 7.x（`pwsh`）；无法启动、提前退出或握手超时才
/// 回退 Windows PowerShell 5.1（`powershell.exe`）；两者都失败返回合并错误。
/// 单次握手期限 20 秒、失败回收上限 5 秒，两次尝试最多约 50 秒，由 worker
/// 60 秒启动放行期限覆盖。
fn start_sampler(
    worker_pid: u32,
    root: &Path,
    ps_temp: &Path,
    timeout: Duration,
) -> Result<SamplerProcess, SamplerStartFailure> {
    let pid_text = worker_pid.to_string();
    let ps_text = path_to_utf8(ps_temp).map_err(|error| SamplerStartFailure {
        error,
        children_reaped: true,
    })?;
    let mut errors = Vec::new();
    for (attempt_index, exe) in ["pwsh", "powershell.exe"].into_iter().enumerate() {
        let group = format!("sampler-attempt-{attempt_index}-{}", Uuid::new_v4());
        let ready_path = root.join(format!("{group}.ready"));
        let outcome_path = root.join(format!("{group}.json"));
        let stdout_path = root.join(format!("{group}.stdout.log"));
        let stderr_path = root.join(format!("{group}.stderr.log"));
        let ready_text = path_to_utf8(&ready_path)
            .map_err(|error| SamplerStartFailure {
                error,
                children_reaped: true,
            })?
            .to_owned();
        let outcome_text = path_to_utf8(&outcome_path)
            .map_err(|error| SamplerStartFailure {
                error,
                children_reaped: true,
            })?
            .to_owned();
        let envs = [
            ("TAOVM_P21BULK_TARGET_PID", pid_text.as_str()),
            ("TAOVM_P21BULK_SAMPLER_READY", ready_text.as_str()),
            ("TAOVM_P21BULK_SAMPLER_OUT", outcome_text.as_str()),
            ("TEMP", ps_text),
            ("TMP", ps_text),
        ];
        let mut child = match spawn_powershell_with_logs(
            exe,
            SAMPLER_SCRIPT,
            &envs,
            &stdout_path,
            &stderr_path,
        ) {
            Ok(child) => child,
            Err(error) => {
                errors.push(format!("{exe}: spawn failed: {error}"));
                continue;
            }
        };
        match wait_for_sampler_ready(&mut child, &ready_path, timeout) {
            Ok(()) => {
                return Ok(SamplerProcess {
                    child,
                    outcome_path,
                    stderr_path,
                });
            }
            Err(error) => {
                let stderr = read_log(&stderr_path);
                match kill_and_reap(&mut child) {
                    Ok(()) => errors.push(format!("{exe}: {error}; stderr={}", stderr.trim())),
                    Err(reap_error) => {
                        errors.push(format!(
                            "{exe}: {error}; stderr={}; reap={reap_error}",
                            stderr.trim()
                        ));
                        return Err(SamplerStartFailure {
                            error: format!(
                                "sampler PowerShell failed and prior attempt could not be reaped; refusing concurrent retry: {}",
                                errors.join("; ")
                            ),
                            children_reaped: false,
                        });
                    }
                }
            }
        }
    }
    Err(SamplerStartFailure {
        error: format!(
            "sampler PowerShell failed (pwsh 7 preferred, fell back to powershell.exe): {}",
            errors.join("; ")
        ),
        children_reaped: true,
    })
}

/// 轮询等待本次采样器尝试完成首点采样并写出本组专属 READY 文件。
///
/// 等待有明确期限；若采样器提前异常退出或超时，返回具体错误由 `start_sampler`
/// 终止并尝试下一个 PowerShell；不无限等待握手，也不读取其他尝试的文件。
fn wait_for_sampler_ready(
    sampler: &mut Child,
    ready_path: &Path,
    timeout: Duration,
) -> Result<(), String> {
    let deadline = Instant::now() + timeout;
    loop {
        match sampler.try_wait() {
            Ok(Some(status)) => {
                return Err(format!("sampler exited before READY ({status})"));
            }
            Ok(None) => {}
            Err(error) => return Err(format!("sampler wait failed before READY: {error}")),
        }
        if let Ok(text) = fs::read_to_string(ready_path)
            && text.trim() == "ready"
        {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(format!("sampler did not become ready within {timeout:?}"));
        }
        thread::sleep(CHILD_POLL_INTERVAL);
    }
}

/// 读取并严格校验采样器正常退出后写出的统计 JSON。
///
/// 除结构解析外还验证样本数与各计数器非零/峰值不小于首尾值，避免空样本或
/// 不完整输出被当成有效内存数据参与通过判定。
fn parse_sampler_stats(path: &Path) -> Result<SamplerStats, String> {
    let text =
        fs::read_to_string(path).map_err(|error| format!("read sampler result failed: {error}"))?;
    let stats: SamplerStats = serde_json::from_str(text.trim_start_matches('\u{feff}').trim())
        .map_err(|error| format!("parse sampler result failed: {error}"))?;
    if stats.samples == 0 {
        return Err("sampler recorded no samples".to_owned());
    }
    if stats.first_working_set_bytes == 0
        || stats.first_private_commit_bytes == 0
        || stats.peak_working_set_bytes == 0
        || stats.sampled_peak_private_commit_bytes == 0
        || stats.last_private_commit_bytes == 0
        || stats.last_working_set_bytes == 0
    {
        return Err("sampler counters contain missing/zero values".to_owned());
    }
    if stats.peak_working_set_bytes < stats.first_working_set_bytes
        || stats.peak_working_set_bytes < stats.last_working_set_bytes
    {
        return Err("sampler peak working set is smaller than first/last".to_owned());
    }
    if stats.sampled_peak_private_commit_bytes < stats.first_private_commit_bytes
        || stats.sampled_peak_private_commit_bytes < stats.last_private_commit_bytes
    {
        return Err("sampler peak private commit is smaller than first/last".to_owned());
    }
    Ok(stats)
}

/// 生成确定性的合成源文件，内存占用固定为一个 1 MiB 块。
///
/// 为什么用固定块模板加每块 8 字节块头：10 GiB 在未优化测试构建里逐字节
/// PRNG 会消耗大量 CPU；模板加块头仍保证内容可重复、各块可区分，并把生成
/// 时间/内存压到常数；每块写前检查截止时间，避免生成阶段无限拖延。
fn generate_synthetic_file(path: &Path, bytes: u64, deadline: Instant) -> Result<(), String> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|error| format!("create synthetic source failed: {error}"))?;
    let mut block = vec![0u8; SYNTHETIC_BLOCK_BYTES];
    let mut state = 0x243f_6a88_85a3_08d3u64;
    for word in block.chunks_exact_mut(8) {
        state = splitmix_next(state);
        word.copy_from_slice(&state.to_le_bytes());
    }
    let mut remaining = bytes;
    let mut block_index = 0u64;
    while remaining > 0 {
        if Instant::now() >= deadline {
            return Err("worker deadline exceeded while generating source".to_owned());
        }
        let chunk = remaining.min(block.len() as u64) as usize;
        let header = block_index
            .wrapping_mul(0x9e37_79b9_7f4a_7c15)
            .wrapping_add(0xa5a5_5a5a_f0f0_0f0f)
            .to_le_bytes();
        block[..8].copy_from_slice(&header);
        file.write_all(&block[..chunk])
            .map_err(|error| format!("write synthetic source failed: {error}"))?;
        remaining -= chunk as u64;
        block_index = block_index.wrapping_add(1);
    }
    Ok(())
}

/// 一步 SplitMix64 混合函数。
///
/// 只用于构造可重复的合成块头/块内容；常量固定，不依赖系统随机源或网络。
fn splitmix_next(state: u64) -> u64 {
    let mut value = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
    value = (value ^ (value >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    value = (value ^ (value >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    value ^ (value >> 31)
}

/// 返回目标目录的已落盘文件名列表（排序后必须是单个预期文件）。
///
/// 核对目标目录只出现预期交付文件，防止额外临时/备份文件被误当成成功产物。
fn delivered_entries(destination_root: &Path) -> Result<Vec<String>, String> {
    let mut names = Vec::new();
    for entry in fs::read_dir(destination_root)
        .map_err(|error| format!("read destination root failed: {error}"))?
    {
        let entry = entry.map_err(|error| format!("read destination entry failed: {error}"))?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| "destination entry name is not UTF-8".to_owned())?;
        names.push(name);
    }
    names.sort();
    Ok(names)
}

/// 采集目标提交证据：只读取元数据与目标目录条目，不读取文件正文。
///
/// 成功路径会附带落盘复算摘要；失败路径只记录当时目标是否存在、大小与
/// 目录条目，供判断超时时宿主是否已提交，避免输出路径或内容。
fn collect_target_evidence(
    destination_path: &Path,
    destination_root: &Path,
    verified_digest: Option<&Digest>,
) -> TargetEvidence {
    let (target_present, target_bytes) = match fs::symlink_metadata(destination_path) {
        Ok(metadata) if metadata.is_file() && !is_link_or_reparse(&metadata) => {
            (true, metadata.len())
        }
        Ok(metadata) => (
            false,
            if metadata.is_file() {
                metadata.len()
            } else {
                0
            },
        ),
        Err(_) => (false, 0),
    };
    let (destination_entry_count, destination_only_expected_file) =
        match delivered_entries(destination_root) {
            Ok(entries) => {
                let count = entries.len() as u64;
                (count, entries == vec![DESTINATION_FILE_NAME.to_owned()])
            }
            Err(_) => (0, false),
        };
    TargetEvidence {
        target_present,
        target_bytes,
        destination_entry_count,
        destination_only_expected_file,
        verified_digest_hex: verified_digest.map(Digest::to_hex),
    }
}

/// worker 阶段进度与失败诊断状态。
///
/// 在正常路径记录 offer/chunks/finish 分段耗时与宿主请求摘要；在任意错误
/// 路径保留当前阶段、阶段耗时、已发送分块数与目标快照，供失败报告落盘。
struct WorkerProgress {
    bytes: u64,
    chunk_bytes: u64,
    phase: &'static str,
    phase_started: Instant,
    measured_start: Instant,
    offer_us: Option<u64>,
    chunk_phase_us: Option<u64>,
    finish_us: Option<u64>,
    chunks_sent: u64,
    expected_chunks: u64,
    host: Option<Arc<Mutex<HostRequestDiagnostics>>>,
    destination_path: PathBuf,
    destination_root: PathBuf,
}

impl WorkerProgress {
    /// 创建进度记录；初始阶段为 init，路径只留在进程内用于失败快照。
    fn new(
        bytes: u64,
        chunk_bytes: u64,
        destination_path: PathBuf,
        destination_root: PathBuf,
    ) -> Self {
        let now = Instant::now();
        Self {
            bytes,
            chunk_bytes,
            phase: "init",
            phase_started: now,
            measured_start: now,
            offer_us: None,
            chunk_phase_us: None,
            finish_us: None,
            chunks_sent: 0,
            expected_chunks: 0,
            host: None,
            destination_path,
            destination_root,
        }
    }

    /// 进入新阶段并重置阶段计时起点。
    fn begin_phase(&mut self, phase: &'static str) {
        self.phase = phase;
        self.phase_started = Instant::now();
    }

    /// 返回宿主请求诊断的无正文快照；尚未建立宿主时返回全零默认值。
    fn host_snapshot(&self) -> HostRequestDiagnostics {
        self.host
            .as_ref()
            .map(|diagnostics| {
                diagnostics
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .clone()
            })
            .unwrap_or_default()
    }

    /// 根据当前状态构造失败报告，并在失败时刻采集目标提交证据。
    fn failure(&self, error: &str) -> WorkerFailure {
        let error_code = error
            .split_once(": ")
            .and_then(|(_, rest)| rest.split_whitespace().next())
            .map(str::to_owned)
            .unwrap_or_else(|| {
                if error.starts_with("worker deadline") {
                    "worker_deadline".to_owned()
                } else {
                    "error".to_owned()
                }
            });
        WorkerFailure {
            bytes: self.bytes,
            chunk_bytes: self.chunk_bytes,
            phase: self.phase.to_owned(),
            error_code,
            error_detail: error.to_owned(),
            phase_elapsed_us: elapsed_us(self.phase_started),
            total_elapsed_us: elapsed_us(self.measured_start),
            offer_us: self.offer_us,
            chunk_phase_us: self.chunk_phase_us,
            finish_us: self.finish_us,
            chunks_sent: self.chunks_sent,
            expected_chunks: self.expected_chunks,
            host: self.host_snapshot(),
            target: collect_target_evidence(&self.destination_path, &self.destination_root, None),
        }
    }
}

/// 将 JSON 值排他写入指定隔离根文件。
///
/// 使用 `create_new` 防止覆盖已有结果/失败报告；文件只位于本次 TempDir 根内。
fn write_json_file(path: &Path, value: &impl Serialize) -> Result<(), String> {
    let encoded = serde_json::to_vec(value)
        .map_err(|error| format!("serialize diagnostic file failed: {error}"))?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|error| format!("create diagnostic file failed: {error}"))?;
    file.write_all(&encoded)
        .and_then(|_| file.flush())
        .map_err(|error| format!("write diagnostic file failed: {error}"))
}

/// 父进程尝试读取 worker 失败报告；缺失或损坏时返回 None，不掩盖原始退出错误。
fn read_worker_failure(root: &Path) -> Option<WorkerFailure> {
    let text = fs::read_to_string(root.join("failure.json")).ok()?;
    serde_json::from_str(text.trim()).ok()
}

/// 将 `Instant` 到当前的耗时转成微秒，饱和到 u64。
fn elapsed_us(start: Instant) -> u64 {
    start.elapsed().as_micros().min(u128::from(u64::MAX)) as u64
}

/// 以 MiB/s 计算吞吐；计时为零时返回 0 而不是除零/NaN。
fn throughput_mib_per_second(bytes: u64, elapsed_us: u64) -> f64 {
    if elapsed_us == 0 {
        return 0.0;
    }
    let bytes_per_second = bytes as f64 * 1_000_000.0 / elapsed_us as f64;
    bytes_per_second / MIB as f64
}

/// 计算整轮 worker 的运行期限。
///
/// 下限 2 MiB/s 吞吐折算（10 GiB 约 85 分钟），并设最小 120 秒（覆盖小样本
/// 启动/落盘抖动）与最大 6 小时上限；它是显式有限期限，超时由 worker 检查
/// 与父进程 kill 双重兜底，不再存在无限挂起路径。
fn run_timeout_for_size(bytes: u64) -> Duration {
    let secs = bytes.div_ceil(2 * MIB).clamp(120, 6 * 3600);
    Duration::from_secs(secs)
}

/// 有界等待驱动的 stdin 放行信号。
///
/// 为什么用读取线程 + 通道超时：标准库的同步 stdin 读取不能直接设超时；
/// worker 在独立子进程中运行，超时返回错误后进程退出会回收该辅助线程。正常
/// 驱动路径在 READY 后立即写 `go`，直接运行 worker 且 stdin 保持打开也会在
/// 期限后明确失败，不会无限等待。
fn read_start_signal(timeout: Duration) -> Result<String, String> {
    let (sender, receiver) = std::sync::mpsc::channel();
    thread::spawn(move || {
        let mut line = String::new();
        let result = io::stdin().read_line(&mut line).map(|_| line);
        let _ = sender.send(result);
    });
    match receiver.recv_timeout(timeout) {
        Ok(Ok(line)) => Ok(line),
        Ok(Err(error)) => Err(format!("worker failed reading start signal: {error}")),
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => Err(format!(
            "worker timed out waiting for start signal after {timeout:?}"
        )),
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
            Err("worker start signal reader disconnected".to_owned())
        }
    }
}

/// worker 子进程主体：生成合成数据、走真实 TLS 分块传输、核对落盘摘要并写结果。
///
/// 该函数在独立进程中运行，所有数据位于父进程 TempDir 根内；启动期限在
/// stdin 放行前建立，放行等待上限 60 秒，覆盖采样器两组尝试的最坏耗时
/// （20 秒握手 + 5 秒回收，两组共 50 秒）并留调度余量，直接运行入口也有界。
/// 放行后再校验根目录，避免误写任意目录；worker 内不启动 PowerShell 子进程，
/// 所有阶段与分块循环都检查同一整轮截止时间。
fn run_worker() -> Result<(), String> {
    if env::consts::OS != "windows" {
        return Err("P21 bulk library loopback baseline requires Windows 11".to_owned());
    }
    let root = PathBuf::from(
        env::var("TAOVM_P21BULK_WORKER_ROOT")
            .map_err(|_| "TAOVM_P21BULK_WORKER_ROOT is required for worker".to_owned())?,
    );
    let bytes = env::var("TAOVM_P21BULK_WORKER_BYTES")
        .map_err(|_| "TAOVM_P21BULK_WORKER_BYTES is required for worker".to_owned())?
        .parse::<u64>()
        .map_err(|_| "TAOVM_P21BULK_WORKER_BYTES is not a valid byte count".to_owned())?;
    validate_acceptance_size(bytes)?;
    let deadline = Instant::now() + run_timeout_for_size(bytes);
    let start_timeout =
        START_SIGNAL_TIMEOUT.min(deadline.saturating_duration_since(Instant::now()));
    let go = read_start_signal(start_timeout)?;
    if go.trim().is_empty() {
        return Err("driver closed worker stdin before releasing the run".to_owned());
    }
    ensure_root_under_system_temp(&root)?;

    let source_root = root.join("source_root");
    let destination_root = root.join("destination_root");
    let guest_staging = root.join("guest_staging");
    let host_staging = root.join("host_staging");
    for directory in [
        &source_root,
        &destination_root,
        &guest_staging,
        &host_staging,
    ] {
        ensure_real_directory(directory, true)?;
    }
    let limits = acceptance_limits();
    limits
        .validate()
        .map_err(|error| format!("acceptance limits invalid: {}", error.code()))?;
    let measured_start = Instant::now();
    let source_path = source_root.join(SOURCE_FILE_NAME);
    let destination_path = destination_root.join(DESTINATION_FILE_NAME);
    let mut progress = WorkerProgress::new(
        bytes,
        limits.chunk_bytes as u64,
        destination_path.clone(),
        destination_root.clone(),
    );
    progress.measured_start = measured_start;
    let outcome: Result<WorkerResult, String> = (|| {
        progress.begin_phase("generate");
        let generate_start = Instant::now();
        generate_synthetic_file(&source_path, bytes, deadline)?;
        let generate_us = elapsed_us(generate_start);
        if Instant::now() >= deadline {
            return Err("worker deadline exceeded after generation".to_owned());
        }

        progress.begin_phase("setup");
        let setup_start = Instant::now();
        let host_machine = Uuid::new_v4();
        let guest_machine = Uuid::new_v4();
        let secret =
            RunSecret::generate().map_err(|error| format!("run secret: {}", error.code()))?;
        let token =
            PairingToken::generate().map_err(|error| format!("pairing token: {}", error.code()))?;
        let mut host_service = TransferService::new(ServiceConfig {
            staging_root: host_staging.clone(),
            limits: limits.clone(),
        })
        .map_err(|error| format!("host transfer service: {}", error.code()))?;
        let host_mount = add_mount(
            &mut host_service,
            &destination_root,
            guest_machine,
            MountAccess::ReadWrite,
        )?;
        let harness = HostHarness::start(
            host_machine,
            guest_machine,
            secret.clone(),
            file_transfer_caps(),
            host_service,
            token.clone(),
        );
        progress.host = Some(harness.diagnostics());
        harness.focus(guest_machine)?;
        let mut guest_service = TransferService::new(ServiceConfig {
            staging_root: guest_staging.clone(),
            limits: limits.clone(),
        })
        .map_err(|error| format!("guest transfer service: {}", error.code()))?;
        let guest_mount = add_mount(
            &mut guest_service,
            &source_root,
            host_machine,
            MountAccess::ReadOnly,
        )?;
        let mut guest = GuestFixture::pair(
            harness.addr,
            guest_machine,
            secret,
            file_transfer_caps(),
            guest_service,
            &token,
        );
        let mut session = guest.open_data();
        let setup_us = elapsed_us(setup_start);
        if Instant::now() >= deadline {
            return Err("worker deadline exceeded during setup".to_owned());
        }

        progress.begin_phase("hash");
        let hash_start = Instant::now();
        let source_relative = RelativePath::parse(SOURCE_FILE_NAME)
            .map_err(|error| format!("parse source path: {}", error.code()))?;
        let destination_relative = RelativePath::parse(DESTINATION_FILE_NAME)
            .map_err(|error| format!("parse destination path: {}", error.code()))?;
        let destination_name = FileName::parse(DESTINATION_FILE_NAME)
            .map_err(|error| format!("parse destination name: {}", error.code()))?;
        let offer = session
            .begin_file(
                &mut guest.service,
                guest_mount,
                source_relative,
                Destination::Mount {
                    mount_id: host_mount,
                    path: destination_relative,
                },
                destination_name,
            )
            .map_err(|error| format!("begin file send: {}", error.code()))?;
        let hash_us = elapsed_us(hash_start);
        if offer.byte_len != bytes {
            return Err(format!(
                "offer size mismatch: offered {} bytes, expected {bytes}",
                offer.byte_len
            ));
        }
        if offer.chunk_bytes != limits.chunk_bytes {
            return Err(format!(
                "offer chunk size mismatch: {} != {}",
                offer.chunk_bytes, limits.chunk_bytes
            ));
        }
        let expected_chunks = offer.chunk_count();
        let offer_digest = offer.digest;
        progress.expected_chunks = expected_chunks;
        progress.chunk_bytes = offer.chunk_bytes as u64;
        if Instant::now() >= deadline {
            return Err("worker deadline exceeded after source hashing".to_owned());
        }

        let transfer_start = Instant::now();
        progress.begin_phase("offer");
        let offer_started = Instant::now();
        if let Err(error) = session.offer_file(offer.clone()) {
            progress.offer_us = Some(elapsed_us(offer_started));
            return Err(format!("offer file: {}", error.code()));
        }
        let offer_us = elapsed_us(offer_started);
        progress.offer_us = Some(offer_us);
        progress.begin_phase("chunks");
        let chunk_started = Instant::now();
        let mut sent_chunks = 0u64;
        while sent_chunks < expected_chunks {
            if Instant::now() >= deadline {
                return Err("worker deadline exceeded during transfer".to_owned());
            }
            let remaining = expected_chunks - sent_chunks;
            let slice = remaining.min(SEND_SLICE_CHUNKS as u64) as usize;
            let sent = match session.send_chunks(&mut guest.service, offer.transfer_id, Some(slice))
            {
                Ok(sent) => sent as u64,
                Err(error) => {
                    progress.chunks_sent = sent_chunks;
                    progress.chunk_phase_us = Some(elapsed_us(chunk_started));
                    return Err(format!("send chunks: {}", error.code()));
                }
            };
            if sent == 0 {
                break;
            }
            sent_chunks = sent_chunks.saturating_add(sent);
            progress.chunks_sent = sent_chunks;
            if sent_chunks > expected_chunks {
                progress.chunk_phase_us = Some(elapsed_us(chunk_started));
                return Err(format!(
                    "chunk count overflow: sent {sent_chunks}, expected {expected_chunks}"
                ));
            }
        }
        let chunk_phase_us = elapsed_us(chunk_started);
        progress.chunk_phase_us = Some(chunk_phase_us);
        progress.begin_phase("finish");
        let finish_started = Instant::now();
        let receipt = match session.finish_file(&mut guest.service, offer.transfer_id) {
            Ok(receipt) => receipt,
            Err(error) => {
                progress.finish_us = Some(elapsed_us(finish_started));
                return Err(format!("finish file: {} ({error})", error.code()));
            }
        };
        let finish_us = elapsed_us(finish_started);
        progress.finish_us = Some(finish_us);
        let transfer_us = elapsed_us(transfer_start);
        if sent_chunks != expected_chunks {
            return Err(format!(
                "chunk count mismatch: sent {sent_chunks}, expected {expected_chunks}"
            ));
        }
        if receipt.byte_len != bytes || !receipt.digest.equals(&offer_digest) {
            return Err("commit receipt size/digest does not match offer".to_owned());
        }
        if Instant::now() >= deadline {
            return Err("worker deadline exceeded after transfer".to_owned());
        }

        progress.begin_phase("close");
        let close_start = Instant::now();
        session
            .close(&mut guest.service)
            .map_err(|error| format!("close guest session: {}", error.code()))?;
        let close_us = elapsed_us(close_start);

        progress.begin_phase("verify");
        let verify_start = Instant::now();
        let (verified_bytes, verified_digest) = digest_file(&destination_path)
            .map_err(|error| format!("verify delivered digest: {}", error.code()))?;
        let verify_us = elapsed_us(verify_start);
        if verified_bytes != bytes {
            return Err(format!(
                "delivered file size mismatch: {verified_bytes}, expected {bytes}"
            ));
        }
        if !verified_digest.equals(&offer_digest) || !verified_digest.equals(&receipt.digest) {
            return Err("delivered file digest does not match offer/receipt".to_owned());
        }
        if Instant::now() >= deadline {
            return Err("worker deadline exceeded after verification".to_owned());
        }
        progress.begin_phase("complete");
        let total_measured_us = elapsed_us(measured_start);

        let delivered = delivered_entries(&destination_root)?;
        if delivered != vec![DESTINATION_FILE_NAME.to_owned()] {
            return Err(format!(
                "destination root contains unexpected entries: {delivered:?}"
            ));
        }
        let host = progress.host_snapshot();
        let target =
            collect_target_evidence(&destination_path, &destination_root, Some(&verified_digest));
        Ok(WorkerResult {
            bytes,
            chunk_bytes: offer.chunk_bytes as u64,
            chunks: sent_chunks,
            offer_digest_hex: offer_digest.to_hex(),
            receipt_digest_hex: receipt.digest.to_hex(),
            verified_digest_hex: verified_digest.to_hex(),
            verified_bytes,
            generate_us,
            setup_us,
            hash_us,
            offer_us,
            chunk_phase_us,
            finish_us,
            transfer_us,
            close_us,
            verify_us,
            total_measured_us,
            throughput_mib_per_second: throughput_mib_per_second(bytes, transfer_us),
            host,
            target,
        })
    })();
    match outcome {
        Ok(result) => {
            write_json_file(&root.join("result.json"), &result)?;
            Ok(())
        }
        Err(error) => {
            let failure = progress.failure(&error);
            match write_json_file(&root.join("failure.json"), &failure) {
                Ok(()) => Err(error),
                Err(report_error) => Err(format!(
                    "{error}; write failure report failed: {report_error}"
                )),
            }
        }
    }
}

/// 校验 worker 写出的结果与本次驱动请求一致。
///
/// 驱动不信任子进程只返回“成功”：重新核对尺寸、默认 16 KiB 分块数、
/// offer/回执/落盘三份摘要一致与落盘字节数；任何不一致都让测试失败，避免
/// 把损坏或配置漂移汇总成通过。
fn validate_worker_result(result: &WorkerResult, size: u64) -> Result<(), String> {
    if result.bytes != size || result.verified_bytes != size {
        return Err(format!(
            "worker result size mismatch: bytes={}, verified={}, expected={size}",
            result.bytes, result.verified_bytes
        ));
    }
    let expected_chunk = TransferLimits::default().chunk_bytes as u64;
    if result.chunk_bytes != expected_chunk {
        return Err(format!(
            "worker chunk size {} != default {expected_chunk}",
            result.chunk_bytes
        ));
    }
    let expected_chunks = size.div_ceil(result.chunk_bytes);
    if result.chunks != expected_chunks {
        return Err(format!(
            "worker chunk count {} != {expected_chunks}",
            result.chunks
        ));
    }
    let digest = Digest::from_hex(&result.verified_digest_hex)
        .map_err(|error| format!("invalid verified digest hex: {}", error.code()))?;
    if digest.to_hex() != result.verified_digest_hex
        || result.offer_digest_hex != result.verified_digest_hex
        || result.receipt_digest_hex != result.verified_digest_hex
    {
        return Err("worker offer/receipt/verified digests differ".to_owned());
    }
    if !result.host.file_finish_seen
        || !result.host.file_finish_reply_ok
        || result.host.file_finish_reply_kind != "commit"
    {
        return Err(
            "worker host diagnostics do not show a successful FileFinish commit reply".to_owned(),
        );
    }
    if !result.target.target_present
        || result.target.target_bytes != size
        || !result.target.destination_only_expected_file
        || result.target.verified_digest_hex.as_deref() != Some(result.verified_digest_hex.as_str())
    {
        return Err("worker target evidence does not confirm committed file".to_owned());
    }
    Ok(())
}

/// 取报告的有效工作集峰值（采样读到的 `PeakWorkingSet64` 最大值）。
fn effective_peak_working_set(report: &RunReport) -> u64 {
    report.sampler.peak_working_set_bytes
}

/// 取报告的有效私有提交峰值（采样最大值与最后值较大者）。
fn effective_peak_private_commit(report: &RunReport) -> u64 {
    report
        .sampler
        .sampled_peak_private_commit_bytes
        .max(report.sampler.last_private_commit_bytes)
}

/// 构造两个尺寸之间的增长对照，供相邻档与首尾总增长复用。
fn compare_pair(small: &RunReport, large: &RunReport) -> PairComparison {
    let small_peak_ws = effective_peak_working_set(small);
    let large_peak_ws = effective_peak_working_set(large);
    let small_private = effective_peak_private_commit(small);
    let large_private = effective_peak_private_commit(large);
    PairComparison {
        small_bytes: small.worker.bytes,
        large_bytes: large.worker.bytes,
        small_peak_working_set_bytes: small_peak_ws,
        large_peak_working_set_bytes: large_peak_ws,
        peak_working_set_growth_bytes: (large_peak_ws as i64).saturating_sub(small_peak_ws as i64),
        small_effective_peak_private_commit_bytes: small_private,
        large_effective_peak_private_commit_bytes: large_private,
        private_commit_growth_bytes: (large_private as i64).saturating_sub(small_private as i64),
    }
}

/// 对照全部尺寸的峰值内存，覆盖相邻档与最小到最大的总增长。
///
/// 正式模式 64 MiB / 1 GiB / 10 GiB 会检查 64M→1G、1G→10G 与 64M→10G，
/// 16 MiB 固定容差比按比例放大的阈值更严格；若每块/每次读取累积内存，中间档
/// 与首尾检查都会超过容差。只有 smoke 单尺寸时不做增长断言，且明确标注为非
/// 正式验收。
fn compare_reports(reports: &[RunReport]) -> GrowthComparison {
    let mut sorted: Vec<&RunReport> = reports.iter().collect();
    sorted.sort_by_key(|report| report.worker.bytes);
    let mut pairs = Vec::new();
    for window in sorted.windows(2) {
        pairs.push(compare_pair(window[0], window[1]));
    }
    if sorted.len() >= 3
        && let (Some(first), Some(last)) = (sorted.first(), sorted.last())
    {
        pairs.push(compare_pair(first, last));
    }
    let tolerance = MEMORY_GROWTH_TOLERANCE_BYTES as i64;
    let within_tolerance = pairs.iter().all(|pair| {
        pair.peak_working_set_growth_bytes <= tolerance
            && pair.private_commit_growth_bytes <= tolerance
    });
    GrowthComparison {
        tolerance_bytes: MEMORY_GROWTH_TOLERANCE_BYTES,
        pairs,
        within_tolerance,
    }
}

/// 驱动进程主体：顺序跑各尺寸、各自独立子进程并汇总结果。
///
/// 正式模式固定三档并输出 `P21BULK_LIBRARY_LOOPBACK_BASELINE_OK`，明确标注
/// 仅为库回环基线而非真实产品验收；环境变量覆盖只进入 smoke，输出
/// `P21BULK_SMOKE_ONLY`，不能当作 10 GiB 或产品验收通过。每次运行先做空间
/// 预检，再创建本次独立 TempDir/worker/sampler，结束后显式关闭 TempDir 并
/// 检查清理错误。
fn run_orchestrator() -> Result<(), String> {
    if env::consts::OS != "windows" {
        return Err("P21 bulk library loopback baseline requires Windows 11".to_owned());
    }
    let (mode, sizes) = parse_run_sizes()?;
    println!(
        "P21BULK_MODE {}",
        if mode == RunMode::Formal {
            "library_loopback_baseline"
        } else {
            "smoke"
        }
    );
    let mut reports = Vec::new();
    for size in sizes {
        let report = run_one_size(size, mode == RunMode::Smoke)?;
        let json = serde_json::to_string(&report)
            .map_err(|error| format!("serialize run report failed: {error}"))?;
        println!("P21BULK_RESULT {json}");
        reports.push(report);
    }

    if reports.len() >= 2 {
        let comparison = compare_reports(&reports);
        let json = serde_json::to_string(&comparison)
            .map_err(|error| format!("serialize comparison failed: {error}"))?;
        let prefix = if mode == RunMode::Formal {
            "P21BULK_LIBRARY_LOOPBACK_COMPARISON"
        } else {
            "P21BULK_SMOKE_COMPARISON"
        };
        println!("{prefix} {json}");
        if !comparison.within_tolerance {
            return Err(format!(
                "memory growth exceeded {} bytes tolerance across {:?}",
                MEMORY_GROWTH_TOLERANCE_BYTES, comparison.pairs
            ));
        }
    } else {
        println!("P21BULK_SMOKE single_size_no_growth_assertion");
    }

    if mode == RunMode::Formal {
        println!("P21BULK_LIBRARY_LOOPBACK_BASELINE_OK not_product_acceptance");
    } else {
        println!("P21BULK_SMOKE_ONLY not_10GiB_acceptance");
    }
    Ok(())
}

/// 运行单个尺寸：创建本次 TempDir、预检、拉起/等待/终止子进程、校验并显式清理。
///
/// 每次运行独占一个 `TempDir` 根、一个 worker 与一个采样器；所有日志/结果/
/// 数据都在该根内。显式 `close()` 覆盖成功和失败路径，清理失败时把隔离根路径
/// 写入错误便于定位；不做任何系统临时目录扫描或其他目录回收。
fn run_one_size(size: u64, smoke: bool) -> Result<RunReport, String> {
    validate_acceptance_size(size)?;
    let workspace = tempfile::Builder::new()
        .prefix(TEMP_PREFIX)
        .tempdir()
        .map_err(|error| format!("create isolated temp dir failed: {error}"))?;
    let root = workspace.path().to_path_buf();
    let mut children_reaped = true;
    let outcome = run_size_in_root(&root, size, smoke, &mut children_reaped);
    if !children_reaped {
        // 子进程回收未确认时不能调用 TempDir::close/Drop 删除本轮目录；用
        // mem::forget 阻止自动清理并把本轮专属路径写入错误，绝不触碰其他目录。
        let preserved = root.display().to_string();
        std::mem::forget(workspace);
        let detail = match &outcome {
            Ok(_) => "child reclamation unconfirmed".to_owned(),
            Err(error) => error.clone(),
        };
        return Err(format!(
            "{detail}; refusing isolated-root cleanup because child reclamation is unconfirmed; preserved root {preserved}"
        ));
    }
    let close_result = workspace.close();
    match (outcome, close_result) {
        (Ok(report), Ok(())) => Ok(report),
        (Ok(_), Err(error)) => Err(format!(
            "cleanup isolated root {} failed: {error}",
            root.display()
        )),
        (Err(error), Ok(())) => Err(error),
        (Err(error), Err(close_error)) => Err(format!(
            "{error}; cleanup isolated root {} failed: {close_error}",
            root.display()
        )),
    }
}

/// 在单个本次临时根内执行预检、worker/采样器生命周期与结果校验。
///
/// 所有错误路径都先有界终止 worker 与采样器；只有确认两者都已回收时才允许
/// 调用方关闭根目录。`children_reaped` 在任一子进程回收未确认时置为 false，
/// 调用方据此保留本轮专属目录；不会把超时/采样失败包装成成功。
fn run_size_in_root(
    root: &Path,
    size: u64,
    smoke: bool,
    children_reaped: &mut bool,
) -> Result<RunReport, String> {
    ensure_root_under_system_temp(root)?;
    let ps_temp = root.join("ps_temp");
    ensure_real_directory(&ps_temp, true)?;
    let preflight_start = Instant::now();
    let space_plan = ensure_space_for_run(root, size, &ps_temp)?;
    let preflight_us = elapsed_us(preflight_start);

    let exe = env::current_exe()
        .map_err(|error| format!("resolve current test executable failed: {error}"))?;
    let root_text = path_to_utf8(root)?.to_owned();
    let bytes_text = size.to_string();
    let worker_stdout_path = root.join("worker.stdout.log");
    let worker_stderr_path = root.join("worker.stderr.log");
    let worker_stdout = open_log_file(&worker_stdout_path)?;
    let worker_stderr = open_log_file(&worker_stderr_path)?;
    let mut worker = Command::new(&exe)
        .args([
            "--exact",
            "p21bulk_worker_entry",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("TAOVM_P21BULK_WORKER_ROOT", &root_text)
        .env("TAOVM_P21BULK_WORKER_BYTES", &bytes_text)
        .stdin(Stdio::piped())
        .stdout(Stdio::from(worker_stdout))
        .stderr(Stdio::from(worker_stderr))
        .spawn()
        .map_err(|error| format!("spawn worker failed: {error}"))?;

    let mut sampler = match start_sampler(worker.id(), root, &ps_temp, SAMPLER_READY_TIMEOUT) {
        Ok(sampler) => sampler,
        Err(failure) => {
            drop(worker.stdin.take());
            if confirm_child_reaped(&mut worker).is_err() || !failure.children_reaped {
                *children_reaped = false;
            }
            return Err(failure.error);
        }
    };

    let run_started = Instant::now();
    let worker_timeout = run_timeout_for_size(size) + WORKER_GRACE;
    let release_result = match worker.stdin.as_mut() {
        Some(stdin) => stdin.write_all(b"go\n").and_then(|_| stdin.flush()),
        None => Err(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "worker stdin pipe missing",
        )),
    };
    drop(worker.stdin.take());
    if let Err(error) = release_result {
        if !abort_children(&mut worker, &mut sampler.child) {
            *children_reaped = false;
        }
        return Err(format!("release worker failed: {error}"));
    }
    let worker_status = match wait_for_child(&mut worker, worker_timeout, "worker") {
        Ok(status) => status,
        Err(error) => {
            let worker_reaped = confirm_child_reaped(&mut worker).is_ok();
            let sampler_reaped = confirm_child_reaped(&mut sampler.child).is_ok();
            if !worker_reaped || !sampler_reaped {
                *children_reaped = false;
            }
            return Err(error);
        }
    };
    let parent_wall_us = elapsed_us(run_started);
    let sampler_status = match wait_for_child(&mut sampler.child, SAMPLER_FINISH_TIMEOUT, "sampler")
    {
        Ok(status) => status,
        Err(error) => {
            if confirm_child_reaped(&mut sampler.child).is_err() {
                *children_reaped = false;
            }
            return Err(format!(
                "{error}; sampler stderr: {}",
                read_log(&sampler.stderr_path).trim()
            ));
        }
    };
    let sampler_result = if sampler_status.success() {
        parse_sampler_stats(&sampler.outcome_path)
    } else {
        Err(format!(
            "sampler exited {sampler_status}: stderr={}",
            read_log(&sampler.stderr_path).trim()
        ))
    };
    if !worker_status.success() {
        let worker_error = format!(
            "worker exited {worker_status}: stderr={} stdout={}",
            read_log(&worker_stderr_path).trim(),
            read_log(&worker_stdout_path).trim()
        );
        let sampler = match &sampler_result {
            Ok(stats) => Some(stats.clone()),
            Err(_) => None,
        };
        let sampler_error = sampler_result.err();
        let failure_report = FailureReport {
            worker_failure: read_worker_failure(root),
            worker_error: worker_error.clone(),
            sampler,
            sampler_error,
            parent_wall_us,
        };
        if let Ok(json) = serde_json::to_string(&failure_report) {
            println!("P21BULK_FAILURE {json}");
        }
        return Err(worker_error);
    }
    let sampler_stats = sampler_result?;
    let result_text = fs::read_to_string(root.join("result.json"))
        .map_err(|error| format!("read worker result failed: {error}"))?;
    let worker_result: WorkerResult = serde_json::from_str(&result_text)
        .map_err(|error| format!("parse worker result failed: {error}"))?;
    validate_worker_result(&worker_result, size)?;
    Ok(RunReport {
        scope: "library_loopback_worker_process",
        worker: worker_result,
        sampler: sampler_stats,
        parent_wall_us,
        preflight_us,
        required_space_bytes: space_plan.required_space_bytes,
        available_free_bytes: space_plan.available_free_bytes,
        smoke,
    })
}

/// 查询真实卷可用空间的 PowerShell 脚本。
///
/// 内联 C# 通过 `GetDiskFreeSpaceExW` 按目录解析实际卷，覆盖目录联接/卷挂载点；
/// 路径经环境变量传入避免拼接转义。结果 JSON 显式按 UTF-8 无 BOM 写入文件，
/// 不依赖 PowerShell 5.1/7 的控制台重定向编码；其他临时文件由调用方把
/// TEMP/TMP 指向本次根。
const AVAILABLE_SPACE_SCRIPT: &str = r#"
$ErrorActionPreference = 'Stop'
$utf8 = [System.Text.UTF8Encoding]::new($false)
$source = 'using System; using System.Runtime.InteropServices; public static class TaovmP21BulkSpaceNative { [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool GetDiskFreeSpaceExW(string path, out ulong freeForCaller, out ulong totalBytes, out ulong totalFreeBytes); public static ulong AvailableFreeBytes(string path) { ulong freeForCaller; ulong totalBytes; ulong totalFreeBytes; if (!GetDiskFreeSpaceExW(path, out freeForCaller, out totalBytes, out totalFreeBytes)) { throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error()); } return freeForCaller; } }'
Add-Type -TypeDefinition $source
$path = $env:TAOVM_P21BULK_SPACE_PATH
$available = [TaovmP21BulkSpaceNative]::AvailableFreeBytes($path)
$json = [pscustomobject]@{ available_free_bytes = [int64]$available } | ConvertTo-Json -Compress
[System.IO.File]::WriteAllText($env:TAOVM_P21BULK_SPACE_OUT, $json, $utf8)
"#;

/// 连续采样目标进程内存的 PowerShell 脚本。
///
/// 先取首点样本并写 READY 文件，再每约 20ms 读取 `WorkingSet64`、
/// `PeakWorkingSet64` 与 `PrivateMemorySize64`；目标正常退出时写结果 JSON 并以
/// 0 退出。采样异常（进程仍存活却读不到计数器）会写 stderr 并以非零退出，
/// 驱动不会把异常部分样本当成正常统计。采样器不启动其他子进程。
const SAMPLER_SCRIPT: &str = r#"
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$WarningPreference = 'SilentlyContinue'
$targetId = [int]$env:TAOVM_P21BULK_TARGET_PID
$readyPath = $env:TAOVM_P21BULK_SAMPLER_READY
$outPath = $env:TAOVM_P21BULK_SAMPLER_OUT
$utf8 = [System.Text.UTF8Encoding]::new($false)
try {
    $p = [System.Diagnostics.Process]::GetProcessById($targetId)
    if ($p.HasExited) { throw 'target exited before baseline sample' }
    $p.Refresh()
    $firstWs = [int64]$p.WorkingSet64
    $firstCommit = [int64]$p.PrivateMemorySize64
    $peakWs = [int64]$p.PeakWorkingSet64
    $peakCommit = $firstCommit
    $lastWs = $firstWs
    $lastCommit = $firstCommit
    $samples = [int64]1
    if ($firstWs -le 0 -or $firstCommit -le 0 -or $peakWs -le 0) {
        throw 'invalid baseline memory counters'
    }
    [System.IO.File]::WriteAllText($readyPath, 'ready', $utf8)
    while ($true) {
        Start-Sleep -Milliseconds 20
        try {
            if ($p.HasExited) { break }
            $p.Refresh()
            if ($p.HasExited) { break }
            $ws = [int64]$p.WorkingSet64
            $wsPeak = [int64]$p.PeakWorkingSet64
            $commit = [int64]$p.PrivateMemorySize64
            if ($ws -le 0 -or $commit -le 0 -or $wsPeak -le 0) {
                if ($p.HasExited) { break }
                throw 'invalid memory counter while target alive'
            }
            if ($wsPeak -gt $peakWs) { $peakWs = $wsPeak }
            if ($commit -gt $peakCommit) { $peakCommit = $commit }
            $lastWs = $ws
            $lastCommit = $commit
            $samples = [int64]($samples + 1)
        } catch {
            if ($p.HasExited) { break }
            throw
        }
    }
    $json = [pscustomobject]@{
        samples = $samples
        first_working_set_bytes = $firstWs
        first_private_commit_bytes = $firstCommit
        peak_working_set_bytes = $peakWs
        sampled_peak_private_commit_bytes = $peakCommit
        last_private_commit_bytes = $lastCommit
        last_working_set_bytes = $lastWs
    } | ConvertTo-Json -Compress
    [System.IO.File]::WriteAllText($outPath, $json, $utf8)
    exit 0
} catch {
    [Console]::Error.WriteLine($_.Exception.Message)
    exit 2
}
"#;
