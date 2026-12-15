// @author kongweiguang
//!
//! 首次接入：真实 IPSW 摘要、只读预检、恢复目录创建与后续会话入口。
//!
//! 顺序不能交换：
//! 1. 先读 P04 目录，确认授权针对同一台机器且 recovery 尚不存在；
//! 2. 现场流式重算 IPSW SHA-256，并与 P04 镜像绑定逐字节比较；
//! 3. 只在真实摘要已提供后运行 P09 预检，要求介质执行门禁全部成立；
//! 4. 现场复核受信运行时副本，再调用 `Orchestrator::prepare` 创建 recovery。
//!
//! 这样即使调用方伪造了“已验证摘要”，预检仍会发现它与 P04 绑定不一致；
//! 即使运行时目录里放了同名程序，缺少副本标记/批准条目/全量闸门也会在写入
//! recovery 之前被拒绝。

use crate::authorization::InstallAuthorization;
use crate::cancel::InstallCancelToken;
use crate::error::{Result, blocked, map_image};
use crate::trust::{RuntimeTrust, TrustedRuntime, ensure_record_matches, verify_trusted_runtime};
use std::path::{Path, PathBuf};
use std::sync::{
    Arc,
    atomic::{AtomicU8, Ordering},
};
use taovm_images::{HashOptions, NoopProgress, ProgressSink, hash_file};
use taovm_restore::fsx::absolutize;
use taovm_restore::layout::RecoveryLayout;
use taovm_restore::preflight::{
    CatalogTrustEvidence, HostFacts, PreflightPolicy, PreflightReport, PreflightRequest,
    run_preflight,
};
#[cfg(test)]
use taovm_restore::preflight::{ReviewedSource, run_preflight_with_reviewed_sources};
use taovm_restore::runtime::PREVIEW3_BUILD;
use taovm_restore::space::{SpaceStatus, check_space};
use taovm_restore::state::{AcceleratorPolicy, InstallRecord, MediaReceipt, NextAction, Stage};
use taovm_restore::{ErrorCode, Gates, Orchestrator};
use uuid::Uuid;

/// 预检策略与批准来源。生产入口使用默认值；测试只能在隔离临时根里缩小
/// IPSW/空间阈值，不会改变真实哈希与批准校验。
#[derive(Debug, Clone)]
pub struct PrepareOptions {
    policy: PreflightPolicy,
    trust: RuntimeTrust,
    /// 初始恢复目录要持久化的加速器策略；默认 WHPX，TCG 只能由显式验收入口选择。
    accelerator_policy: AcceleratorPolicy,
    /// 只用于隔离测试/嵌入调用方自带的来源表；生产默认 `None`，始终使用产品
    /// 内置的 Apple 参考记录，调用方无法通过请求数据扩展可信来源。
    #[cfg(test)]
    reviewed_sources: Option<Vec<ReviewedSource>>,
}

impl PrepareOptions {
    /// 隔离测试专用构造：可缩小 IPSW/空间阈值并使用合成的批准条目。
    /// 该入口只在 `cfg(test)` 下存在；生产调用方只能使用 `Default`，不能
    /// 注入自定义 approval 或空间覆盖值。
    #[cfg(test)]
    pub(crate) fn for_tests(policy: PreflightPolicy, trust: RuntimeTrust) -> Self {
        Self {
            policy,
            trust,
            accelerator_policy: AcceleratorPolicy::Whpx,
            reviewed_sources: None,
        }
    }

    /// 为合成来源测试附加一张精确的摘要/URL 参考表。本入口只在 `cfg(test)`
    /// 下存在，避免产品代码通过请求数据放宽 PF-045 的官方来源配对。
    #[cfg(test)]
    pub(crate) fn with_reviewed_sources(mut self, sources: Vec<ReviewedSource>) -> Self {
        self.reviewed_sources = Some(sources);
        self
    }

    /// 生产使用内置参考记录；测试可传入自己的精确配对表。两条路径都要求
    /// digest 与 URL 同时命中，不存在“只放宽一半”的入口。
    fn run_preflight(&self, request: &PreflightRequest) -> Result<PreflightReport> {
        #[cfg(test)]
        if let Some(sources) = self.reviewed_sources.as_deref() {
            return run_preflight_with_reviewed_sources(request, None, sources);
        }
        run_preflight(request, None)
    }

    /// 判断一个摘要/URL 是否属于可信来源表。生产只用编译进产品的 Apple
    /// 参考记录；`cfg(test)` 才可能使用夹具附带的小表。
    fn reviewed_pair_matches(&self, sha256: &str, source_url: &str) -> bool {
        #[cfg(test)]
        if let Some(sources) = self.reviewed_sources.as_deref() {
            return sources.iter().any(|source| {
                source.sha256.eq_ignore_ascii_case(sha256) && source.source_url == source_url
            });
        }
        taovm_images::APPLE_REFERENCES.iter().any(|reference| {
            reference.sha256.eq_ignore_ascii_case(sha256) && reference.source_url == source_url
        })
    }
}

impl Default for PrepareOptions {
    /// 生产默认：preview.3 阈值 + 产品内置批准条目。
    fn default() -> Self {
        Self {
            policy: PreflightPolicy::default(),
            trust: RuntimeTrust::preview3(),
            accelerator_policy: AcceleratorPolicy::Whpx,
            #[cfg(test)]
            reviewed_sources: None,
        }
    }
}

impl PrepareOptions {
    /// 显式启用隔离验收用的 TCG 兼容策略。只影响新恢复目录写入的持久化策略；
    /// 不跳过 WHPX/运行时/介质门禁，也不接受任何 QEMU 参数。
    pub fn with_tcg_compatibility(mut self) -> Self {
        self.accelerator_policy = AcceleratorPolicy::TcgCompatibility;
        self
    }
}

/// 一次新机准备请求。`expected_build` 故意不在这里：它必须来自 P04 绑定与
/// IPSW 内部 BuildManifest，而不是调用方随手填的字符串。
#[derive(Debug, Clone)]
pub struct PrepareRequest {
    pub authorization: InstallAuthorization,
    pub machine_dir: PathBuf,
    pub runtime_dir: PathBuf,
    pub ipsw_path: PathBuf,
    pub host: HostFacts,
    /// 镜像库当前引用的实时可信证据。历史绑定不能代替它；生产由 Manager
    /// 从目录行读取，测试使用与 ReviewedSource 精确配对的合成值。
    pub catalog_trust: CatalogTrustEvidence,
    pub options: PrepareOptions,
}

/// 准备成功的证据。`preflight` 保留全部 PF-* 检查，Manager 可以原样展示阻断原因。
#[derive(Debug, Clone)]
pub struct PrepareReport {
    pub machine_id: Uuid,
    pub display_name: String,
    pub ipsw_sha256: String,
    pub ipsw_bytes: u64,
    pub runtime: TrustedRuntime,
    pub gates: Gates,
    pub preflight: PreflightReport,
}

impl PrepareReport {
    /// 稳定 JSON 投影。只读证据，不含用户凭据；绝对路径仅在内部报告中出现。
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "machine_id": self.machine_id.hyphenated().to_string(),
            "display_name": self.display_name,
            "ipsw_sha256": self.ipsw_sha256,
            "ipsw_bytes": self.ipsw_bytes,
            "runtime": self.runtime.to_json(),
            "gates": serde_json::to_value(&self.gates).unwrap_or(serde_json::Value::Null),
            "preflight": serde_json::to_value(&self.preflight).unwrap_or(serde_json::Value::Null),
        })
    }
}

/// 重开恢复目录后的只读摘要；不生成 permit，也不启动进程。
#[derive(Debug, Clone)]
pub struct OpenReport {
    pub machine_id: Uuid,
    pub stage: Stage,
    pub media_ready: bool,
    pub next_action: NextAction,
}

/// 已准备/已打开的安装会话。持有 recovery OS 锁，直到 drop 或进程退出。
#[derive(Debug)]
pub struct PreparedInstall {
    orchestrator: Orchestrator,
    authorization: InstallAuthorization,
    trusted: TrustedRuntime,
    host: Option<HostFacts>,
    catalog_trust: CatalogTrustEvidence,
    options: PrepareOptions,
    /// 宿主回环端口探测。默认使用真实系统探测；隔离测试注入假实现，
    /// 这样“端口冲突 → 拒绝启动”的分支不需要在测试里打开套接字。
    port_probe: Arc<dyn taovm_restore::network::LoopbackPortProbe>,
    /// 当前正在监督的阶段，供 Manager 的轻量进度回调读取。使用原子量是因为
    /// 回调在 `drive_until_settled` 借用 `&mut PreparedInstall` 时不能再次借用。
    observed_phase: Arc<AtomicU8>,
}

impl PreparedInstall {
    /// 创建全新 recovery。所有前置事实都在写入前复核；`Orchestrator::prepare`
    /// 只负责在暂存目录构建并发布，不再接受未验证的输入。
    pub fn prepare(request: PrepareRequest) -> Result<(Self, PrepareReport)> {
        let machine_dir = absolutize(&request.machine_dir)?;
        let layout = RecoveryLayout::open(&machine_dir)?;
        request.authorization.ensure_machine(layout.machine_id())?;
        layout.require_fresh()?;
        // 当前适配器只会生成 NAT user 网络。别的模式必须在写入 recovery 之前
        // 明确拒绝：装完才发现“配置是桥接、实际跑 NAT”比拒绝更难排查，
        // 也会让用户在错误地址上找虚拟机。
        let attachment = layout.p04().network().attachment().clone();
        if !attachment.supports_loopback_forwarding() {
            return Err(blocked(
                ErrorCode::Unsupported,
                format!(
                    "当前安装适配器只支持 NAT 网络，机器配置为{}",
                    attachment.describe()
                ),
                "把网络模式改为 NAT 后再开始准备；桥接/仅主机/断开在后续阶段实现后再提供入口",
            ));
        }

        let binding = layout.p04().record.image.clone().ok_or_else(|| {
            blocked(
                ErrorCode::IpswBindingMissing,
                "P04 machine has no image binding",
                "bind a verified macOS ARM64 IPSW in the machine configuration first",
            )
        })?;
        if !binding.product_build.eq_ignore_ascii_case(PREVIEW3_BUILD) {
            return Err(blocked(
                ErrorCode::IpswBuildMismatch,
                format!(
                    "P04 image build {:?} is not the preview.3 build {:?}",
                    binding.product_build, PREVIEW3_BUILD
                ),
                "select the matching IPSW in P07/P04; the adapter does not rewrite build identity",
            ));
        }

        // 受信副本必须在 recovery 写入之前成立；否则失败会留下一个无法启动的 recovery。
        // 保留原始绝对路径给信任检查，确保“传入的是链接”不会被 canonicalize 掩盖。
        let runtime_input = absolutize(&request.runtime_dir)?;
        let trusted =
            verify_trusted_runtime(&runtime_input, &request.options.trust, layout.data_root())?;
        let runtime_dir = trusted.root.clone();

        let ipsw_path = absolutize(&request.ipsw_path)?;
        let cancel = InstallCancelToken::new();
        let mut progress = NoopProgress;
        let (ipsw_bytes, ipsw_sha256) = hash_ipsw(&ipsw_path, &cancel, &mut progress)?;
        if ipsw_bytes != binding.size_bytes
            || !ipsw_sha256.eq_ignore_ascii_case(&binding.content_sha256)
        {
            return Err(blocked(
                ErrorCode::IpswHashMismatch,
                format!(
                    "fresh IPSW digest {} ({} bytes) does not match the P04 binding {} ({} bytes)",
                    ipsw_sha256, ipsw_bytes, binding.content_sha256, binding.size_bytes
                ),
                "re-import or re-bind the IPSW; never edit the binding to match another file",
            ));
        }

        let policy = request.options.policy.clone();
        let preflight_request = PreflightRequest {
            machine_dir: machine_dir.clone(),
            runtime_dir: runtime_dir.clone(),
            ipsw_path: ipsw_path.clone(),
            expected_build: PREVIEW3_BUILD.to_string(),
            development_restore: request.authorization.mode().development_restore(),
            verified_ipsw_sha256: Some(ipsw_sha256.clone()),
            media_authorization: request.authorization.media(),
            host: request.host.clone(),
            catalog_trust: request.catalog_trust.clone(),
            policy,
        };
        let report = request.options.run_preflight(&preflight_request)?;
        if report.machine_id != layout.machine_id() {
            return Err(blocked(
                ErrorCode::P04MachineMismatch,
                "preflight report machine id does not match the P04 directory",
                "rerun preflight from the original machine directory",
            ));
        }
        ensure_preflight_gates(&report, &trusted)?;

        let orchestrator = Orchestrator::prepare_with_accelerator_policy(
            &report,
            &preflight_request,
            request.options.accelerator_policy,
        )?;
        let prepared = Self {
            orchestrator,
            authorization: request.authorization,
            trusted: trusted.clone(),
            host: Some(request.host),
            catalog_trust: request.catalog_trust,
            options: request.options,
            port_probe: Arc::new(crate::ports::SystemLoopbackProbe),
            observed_phase: Arc::new(AtomicU8::new(0)),
        };
        let prepare_report = PrepareReport {
            machine_id: report.machine_id,
            display_name: report.p04.display_name.clone(),
            ipsw_sha256,
            ipsw_bytes,
            runtime: trusted,
            gates: report.gates.clone(),
            preflight: report,
        };
        Ok((prepared, prepare_report))
    }

    /// 重新打开已有 recovery。需要再次提供显式授权；不会因为磁盘上存在状态就
    /// 认为用户仍同意继续写盘。运行时、机器目录与 P04 投影都会重新复核。
    pub fn open(
        machine_dir: &Path,
        authorization: InstallAuthorization,
        options: PrepareOptions,
        host: Option<HostFacts>,
        catalog_trust: CatalogTrustEvidence,
    ) -> Result<(Self, OpenReport)> {
        let machine_dir = absolutize(machine_dir)?;
        let orchestrator = Orchestrator::open(&machine_dir)?;
        let record = orchestrator.record().clone();
        authorization.ensure_machine(record.machine_id)?;
        authorization.ensure_mode(&record)?;
        let layout = RecoveryLayout::open(&machine_dir)?;
        let trusted = verify_trusted_runtime(
            &record.source.runtime_dir,
            &options.trust,
            layout.data_root(),
        )?;
        ensure_record_matches(&machine_dir, &record, &trusted)?;
        let next_action = orchestrator.next_action()?;
        let report = OpenReport {
            machine_id: record.machine_id,
            stage: record.stage,
            media_ready: record.media.is_some(),
            next_action,
        };
        Ok((
            Self {
                orchestrator,
                authorization,
                trusted,
                host,
                catalog_trust,
                options,
                port_probe: Arc::new(crate::ports::SystemLoopbackProbe),
                observed_phase: Arc::new(AtomicU8::new(0)),
            },
            report,
        ))
    }

    /// 当前持久化状态；只读。
    pub fn record(&self) -> &InstallRecord {
        self.orchestrator.record()
    }

    /// 受控 recovery 布局。
    pub fn layout(&self) -> &RecoveryLayout {
        self.orchestrator.layout()
    }

    /// 候选下一步；不生成 permit。
    pub fn next_action(&self) -> Result<NextAction> {
        self.orchestrator.next_action()
    }

    /// 只有已验证的单次重试授权才可恢复固件终态；编排器持锁核对旧修订并保存历史。
    pub fn rearm_post_install_firmware_retry(
        &mut self,
        retry: &crate::authorization::RetryAuthorization,
        revision: u64,
        now: taovm_restore::time::Timestamp,
    ) -> Result<()> {
        self.ensure_authorized_for_phase(retry.phase())?;
        retry.ensure(self.record())?;
        self.orchestrator.rearm_post_install_firmware_retry(
            retry.machine_id(),
            retry.phase(),
            retry.expected_attempt(),
            revision,
            now,
        )
    }

    /// 本次会话使用的显式授权。
    pub fn authorization(&self) -> &InstallAuthorization {
        &self.authorization
    }

    /// 本次现场复核得到的运行时证据。
    pub fn trusted_runtime(&self) -> &TrustedRuntime {
        &self.trusted
    }

    /// 已记录的介质回执；尚未制作介质时为 `None`。
    pub fn media_receipt(&self) -> Option<&MediaReceipt> {
        self.record().media.as_ref()
    }

    /// 本次会话的宿主探测事实；`open` 允许暂缺，启动前必须补齐。
    pub(crate) fn host_facts(&self) -> Option<&HostFacts> {
        self.host.as_ref()
    }

    /// 用临执行前的新探测结果替换会话里的宿主事实。管理器在介质制作完成后、
    /// 真正启动 QEMU 前重新探测内存/WHPX/分区，避免把数小时前的值当作当前值。
    pub fn update_host_facts(&mut self, host: HostFacts) {
        self.host = Some(host);
    }

    /// 合成夹具调整卷空间以测试阶段门禁；生产策略不能由请求覆盖。
    #[cfg(test)]
    pub(crate) fn replace_space_policy(&mut self, space: taovm_restore::space::SpacePolicy) {
        self.options.policy.space = space;
    }

    /// 当前阶段的只读观察点。`run_phase` 在持久化 launch 前更新；Manager 的
    /// 串口/进度回调只读这个原子量，不借用会话本身。
    pub fn phase_watch(&self) -> Arc<AtomicU8> {
        self.observed_phase.clone()
    }

    /// 由监督循环设置当前阶段；取值见 [`crate::ObservedPhase`]。
    pub(crate) fn set_observed_phase(&self, phase: crate::ObservedPhase) {
        self.observed_phase.store(phase as u8, Ordering::Relaxed);
    }

    /// 启动前重新复核运行时副本与机器锁，返回最新证据。每次 spawn 前调用，
    /// 防止 prepare 之后有人向副本目录追加 DLL 或替换清单。
    pub(crate) fn refresh_trust(&mut self) -> Result<()> {
        let trusted = verify_trusted_runtime(
            &self.record().source.runtime_dir,
            &self.options.trust,
            self.layout().data_root(),
        )?;
        ensure_record_matches(self.layout().machine_dir(), self.record(), &trusted)?;
        self.trusted = trusted;
        Ok(())
    }

    /// 启动前预留本次阶段需要的宿主回环端口。
    ///
    /// 为什么在这里重新读一遍 P04 投影：会话可能已打开很久，期间用户可以在配置里
    /// 改端口。`P04Binding::read` + `verify_unchanged` 要求投影与采纳时逐字节一致，
    /// 所以这里既能拿到“本次启动真正要执行的计划”，也不会把未重新采纳的新配置
    /// 静默当成已生效；不一致时直接报 `p04_revision_changed`。
    ///
    /// 预留使用**进程级共用账本**：安装路径与正常运行路径共用同一个端口空间，
    /// 各自一份账本会让两边都探测成功、再各自让 QEMU 抢同一端口。返回的租约必须
    /// 活到本阶段结束（含失败与异常退出），不能只做一次探测。
    pub(crate) fn reserve_forward_ports(
        &self,
        phase: taovm_restore::command::LaunchPhase,
    ) -> Result<crate::ports::PortLease> {
        let layout = RecoveryLayout::open(self.layout().machine_dir())?;
        layout.p04().verify_unchanged(&self.record().p04)?;
        crate::ports::PortReservations::shared().reserve_as(
            crate::ports::ReservationRole::Install,
            self.layout().machine_id(),
            self.record()
                .restore
                .as_ref()
                .map_or(0, |restore| u64::from(restore.attempt)),
            layout.p04().network(),
            phase,
            self.port_probe.as_ref(),
        )
    }

    /// 启动前核对宿主 WHPX 与内存事实；空间在介质核验后、发放许可前检查，
    /// 避免为计算抵扣重复读取安装盘。`HostFacts` 不是用户授权。
    pub(crate) fn ensure_launch_host(&self) -> Result<()> {
        let host = self.host.as_ref().ok_or_else(|| {
            blocked(
                ErrorCode::HostUnverified,
                "no host facts were supplied for this launch",
                "run the host probe and pass its result; the adapter will not assume WHPX or memory",
            )
        })?;
        // 启动门禁只看本次探测的明确事实：API present=true、临时空分区自检通过
        // 且句柄成功释放。P09b 的静态可选功能冲突不单独否决，但也不能用
        // “未测/未知”代替动态证据。
        let whpx_confirmed = host.whpx_api_present == Some(true)
            && host.whpx_partition_passed == Some(true)
            && host.whpx_partition_released;
        if !whpx_confirmed {
            return Err(blocked(
                ErrorCode::WhpxUnavailable,
                "WHPX is not confirmed ready (API present and released temporary partition are required)",
                "run the explicit host preflight again and enable Windows Hypervisor Platform if needed; the adapter will not launch blind",
            ));
        }
        // 物理可用与可用提交都必须明确覆盖“来宾内存 + 余量”；只测到其中一项
        // 不能证明另一项也足够，未知值一律阻断启动。
        let physical = host.physical_available_mib.ok_or_else(|| {
            blocked(
                ErrorCode::HostUnverified,
                "host physical available memory is unknown",
                "re-run the host probe; do not infer free memory from the machine configuration",
            )
        })?;
        let commit = host.commit_available_mib.ok_or_else(|| {
            blocked(
                ErrorCode::HostUnverified,
                "host available commit is unknown",
                "re-run the host probe; do not infer commit headroom from the machine configuration",
            )
        })?;
        let required = self
            .record()
            .resources
            .memory_mib
            .saturating_add(self.options.policy.host_memory_margin_mib);
        if physical < required || commit < required {
            return Err(blocked(
                ErrorCode::MemoryUnsupported,
                format!(
                    "host has {physical} MiB physical / {commit} MiB available commit, but this machine needs {required} MiB including margin"
                ),
                "close other workloads or reduce the guest memory in P04; do not overcommit",
            ));
        }
        Ok(())
    }

    /// 把已确认策略交给介质校验事务；生产调用方无法以此覆盖真实剩余空间。
    pub(crate) fn launch_space_policy(&self) -> taovm_restore::space::SpacePolicy {
        self.options.policy.space.clone()
    }

    /// 介质制作前再次确认 IPSW 仍是 P04 绑定的那一份。状态里的摘要只是上次
    /// 读取的结果，不能替代现场文件身份。
    pub(crate) fn ensure_ipsw_current(
        &self,
        cancel: &InstallCancelToken,
        progress: &mut dyn ProgressSink,
    ) -> Result<()> {
        let record = self.record();
        let expected = record.image.verified_content_sha256.as_ref().ok_or_else(|| {
            blocked(
                ErrorCode::IpswHashMismatch,
                "install record has no verified IPSW digest",
                "recreate the recovery with the current adapter; do not edit restore-state.json",
            )
        })?;
        let (bytes, digest) = hash_ipsw(&record.source.ipsw_path, cancel, progress)?;
        if bytes != record.image.bytes || !digest.eq_ignore_ascii_case(expected) {
            return Err(blocked(
                ErrorCode::IpswHashMismatch,
                format!(
                    "IPSW changed after preparation: now {} bytes / {}, expected {} bytes / {}",
                    bytes, digest, record.image.bytes, expected
                ),
                "restore the original IPSW or create a new machine; media must never be built from a changed file",
            ));
        }
        Ok(())
    }

    /// 介质制作前的完整实时门禁（恢复目录已存在，不能重跑会检查“目录尚不
    /// 存在”的整份预检）：重新核对实际摘要与 P04 绑定、镜像库实时来源的
    /// 摘要/URL 精确配对、本次会话的受信运行时、宿主 WHPX/内存/空间与三项
    /// 用户授权。任何一项不成立都不运行 `stela-dev`。
    pub(crate) fn ensure_media_gates(&self) -> Result<()> {
        let record = self.record();
        let binding = record.p04.image.as_ref().ok_or_else(|| {
            blocked(
                ErrorCode::IpswBindingMissing,
                "install record has no P04 image binding",
                "rebind the verified IPSW in the machine configuration; do not edit restore-state.json",
            )
        })?;
        let verified = record.image.verified_content_sha256.clone().ok_or_else(|| {
            blocked(
                ErrorCode::IpswHashMismatch,
                "install record has no verified IPSW digest",
                "recreate the recovery with the current adapter; do not edit restore-state.json",
            )
        })?;
        if !verified.eq_ignore_ascii_case(&binding.content_sha256)
            || record.image.bytes != binding.size_bytes
        {
            return Err(blocked(
                ErrorCode::IpswHashMismatch,
                "verified IPSW digest/size no longer match the P04 binding",
                "restore the original IPSW or create a new machine; never edit the binding",
            ));
        }
        if !record
            .image
            .product_build
            .eq_ignore_ascii_case(&record.resources.expected_build)
            || !record.image.is_arm64_only()
        {
            return Err(blocked(
                ErrorCode::IpswBuildMismatch,
                "IPSW build/architecture no longer matches the prepared plan",
                "create a new recovery from the matching macOS ARM64 IPSW",
            ));
        }
        if !self.authorization.media().all_confirmed() {
            return Err(blocked(
                ErrorCode::MediaAuthorizationRequired,
                "Apple terms, network/signing use and trusted source are not all confirmed",
                "ask the user to confirm all three items in the product UI; never synthesize consent",
            ));
        }
        // 实时来源不是历史绑定：必须是镜像库当前摘要 + 官方 URL 的精确配对。
        let live = &self.catalog_trust;
        let live_digest = live
            .content_sha256
            .as_deref()
            .is_some_and(|value| value.eq_ignore_ascii_case(&binding.content_sha256));
        let live_url = live
            .source_url
            .as_deref()
            .filter(|url| url.starts_with("https://"));
        let pair_ok = live_digest
            && live.trust == "verified_reference"
            && live_url.is_some_and(|url| {
                self.options
                    .reviewed_pair_matches(&binding.content_sha256, url)
            });
        if !pair_ok {
            return Err(blocked(
                ErrorCode::MediaAuthorizationRequired,
                format!(
                    "image catalog live source is not the reviewed Apple digest/URL pair (trust={}, digest_matches={})",
                    live.trust, live_digest
                ),
                "re-verify the image in the image library against the built-in Apple record; a pasted digest or different URL is not official evidence",
            ));
        }
        // 宿主事实必须是本次探测：WHPX API + 已释放临时分区、物理可用与可用
        // 提交都覆盖“来宾内存 + 余量”、数据根空间不 Fail。未知值一律阻断。
        let host = self.host.as_ref().ok_or_else(|| {
            blocked(
                ErrorCode::HostUnverified,
                "no host facts were supplied for media creation",
                "run the explicit host preflight again; the adapter will not assume WHPX or memory",
            )
        })?;
        if host.whpx_api_present != Some(true)
            || host.whpx_partition_passed != Some(true)
            || !host.whpx_partition_released
        {
            return Err(blocked(
                ErrorCode::WhpxUnavailable,
                "WHPX API and a released temporary partition are required before media creation",
                "re-run the explicit preflight and enable Windows Hypervisor Platform if needed",
            ));
        }
        let required = record
            .resources
            .memory_mib
            .saturating_add(self.options.policy.host_memory_margin_mib);
        let (Some(physical), Some(commit)) =
            (host.physical_available_mib, host.commit_available_mib)
        else {
            return Err(blocked(
                ErrorCode::HostUnverified,
                "host physical available memory or available commit is unknown",
                "re-run the host probe; do not infer free memory from the machine configuration",
            ));
        };
        if physical < required || commit < required {
            return Err(blocked(
                ErrorCode::MemoryUnsupported,
                format!(
                    "host has {physical} MiB physical / {commit} MiB available commit, but this machine needs {required} MiB including margin"
                ),
                "close other workloads or reduce the guest memory in P04; do not overcommit",
            ));
        }
        let space = check_space(self.layout().data_root(), &self.options.policy.space)?;
        if space.status == SpaceStatus::Fail {
            return Err(blocked(
                ErrorCode::DiskSpaceInsufficient,
                format!(
                    "data root has only {:.1} GiB free; the hard minimum is {:.1} GiB",
                    space.free_bytes as f64 / (1024.0 * 1024.0 * 1024.0),
                    space.min_free_bytes as f64 / (1024.0 * 1024.0 * 1024.0)
                ),
                "free space or choose another data root; the adapter will not delete user data",
            ));
        }
        Ok(())
    }

    /// 把编排器借给介质制作/监督模块；同 crate 内的窄接口，不暴露给调用方。
    pub(crate) fn orchestrator_mut(&mut self) -> &mut Orchestrator {
        &mut self.orchestrator
    }

    /// 启动模式与记录模式必须一致；再次校验，防止调用方在长会话中换授权。
    pub(crate) fn ensure_authorized_for_phase(
        &self,
        phase: taovm_restore::command::LaunchPhase,
    ) -> Result<()> {
        self.authorization
            .ensure_machine(self.record().machine_id)?;
        self.authorization.ensure_mode(self.record())?;
        self.authorization.ensure_phase(phase)
    }
}

/// 把 P09 的门禁映射成“能开始准备目录”或“明确阻断”。媒体执行授权、官方
/// 来源配对与 WHPX 临时分区在 `ensure_media_gates` 中单独复核；此处只要求
/// prepare 门禁、实际摘要重算与运行时一致，避免把“目录已准备”误写成
/// “已获用户授权安装”。
fn ensure_preflight_gates(report: &PreflightReport, trusted: &TrustedRuntime) -> Result<()> {
    if report.has_failure() {
        let first = report
            .gates
            .blocking
            .first()
            .cloned()
            .unwrap_or_else(|| "unknown preflight failure".to_string());
        return Err(blocked(
            ErrorCode::InvalidInput,
            format!("preflight has blocking checks: {first}"),
            "resolve every PF-* failure and rerun preparation",
        ));
    }
    if !report.gates.prepare_allowed {
        return Err(blocked(
            ErrorCode::InvalidInput,
            "preflight gates do not allow preparation",
            "resolve the PF-* blockers; do not create recovery from an incomplete report",
        ));
    }
    if report.gates.digest_recheck_required {
        return Err(blocked(
            ErrorCode::IpswHashMismatch,
            "preflight still requires a fresh IPSW digest",
            "stream the IPSW again before creating recovery",
        ));
    }
    // 准备目录不等于制作介质/启动：三项用户授权、官方来源配对、WHPX 临时
    // 分区与宿主空间在介质执行前单独复核。此处只要求 prepare 门禁成立，
    // 避免把“目录已准备”误写成“已授权安装”。
    let runtime = report.runtime.as_ref().ok_or_else(|| {
        blocked(
            ErrorCode::RuntimeManifestMissing,
            "preflight report has no verified runtime identity",
            "re-import and verify the runtime before preparing",
        )
    })?;
    if !runtime
        .manifest_sha256
        .eq_ignore_ascii_case(&trusted.manifest_sha256)
    {
        return Err(blocked(
            ErrorCode::RuntimeManifestMismatch,
            "preflight runtime manifest differs from the execution-gate runtime",
            "use the same verified copy for preflight and execution",
        ));
    }
    Ok(())
}

/// 流式哈希 IPSW，支持取消。返回字节数与十六进制摘要；不使用文件名或调用方
/// 提供的摘要作为结果。
fn hash_ipsw(
    path: &Path,
    cancel: &InstallCancelToken,
    progress: &mut dyn ProgressSink,
) -> Result<(u64, String)> {
    let options = HashOptions {
        cancel: cancel.images(),
        ..HashOptions::default()
    };
    let report =
        hash_file(path, &options, progress).map_err(|error| map_image("hash IPSW", error))?;
    Ok((report.bytes_hashed, report.digest.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use taovm_restore::preflight::{Check, CheckStatus};
    use taovm_restore::time::Timestamp;

    fn empty_report(gates: Gates) -> PreflightReport {
        PreflightReport {
            schema_version: 1,
            generated_at: Timestamp::from_unix_ms(0),
            machine_id: Uuid::new_v4(),
            overall: CheckStatus::Pass,
            checks: Vec::<Check>::new(),
            gates,
            p04: taovm_restore::p04::P04BindingRecord {
                machine_id: Uuid::new_v4(),
                revision: 1,
                display_name: "test".to_owned(),
                cpus: 8,
                memory_mib: 16 * 1024,
                disk_gib: 100,
                guest_family: "macos".to_owned(),
                guest_arch: "aarch64".to_owned(),
                marker_sha256: "0".repeat(64),
                projection_sha256: "0".repeat(64),
                operations_empty: true,
                image: None,
            },
            layout: taovm_restore::preflight::RecoveryLayoutReport {
                data_root: PathBuf::from("C:/data"),
                machine_dir: PathBuf::from("C:/data/machines/x"),
                recovery_dir: PathBuf::from("C:/data/machines/x/recovery"),
                install_dir: PathBuf::from("C:/data/machines/x/recovery/install"),
                serial_log: PathBuf::from("C:/data/machines/x/recovery/serial.log"),
            },
            authorization: taovm_restore::preflight::MediaAuthorization::default(),
            runtime: None,
            image: None,
            space: None,
            commands: None,
        }
    }

    /// 生产默认选项必须固定空间阈值与 preview3 批准条目，不能被调用方替换。
    #[test]
    fn default_options_pin_production_policy() {
        let options = PrepareOptions::default();
        assert_eq!(
            options.policy.ipsw_min_bytes,
            PreflightPolicy::default().ipsw_min_bytes
        );
        assert_eq!(
            options.policy.space.min_free_bytes,
            taovm_restore::space::SpacePolicy::default().min_free_bytes
        );
        assert!(options.policy.space.free_override.is_none());
        assert_eq!(options.trust.policy().runtimes.len(), 1);
        assert_eq!(
            options.trust.policy().runtimes[0].manifest_sha256,
            taovm_stambha::preview3::PREVIEW3_MANIFEST_SHA256
        );
        assert_eq!(
            options.accelerator_policy,
            AcceleratorPolicy::Whpx,
            "default preparation must remain WHPX"
        );
    }

    /// 准备目录与媒体执行是两道独立门禁：prepare 只要求 prepare 门禁、实际
    /// 摘要与运行时一致，不能因为“用户尚未确认 Apple 条款”就阻止创建只读
    /// 恢复目录；相反，prepare 通过也不能代表已授权制作介质。
    #[test]
    fn prepare_gate_is_separate_from_media_execution() {
        let gates = Gates {
            prepare_allowed: true,
            digest_recheck_required: false,
            media_plan_ready: true,
            media_execution_allowed: false,
            source_trust_ok: false,
            launch_prerequisites_met: false,
            blocking: Vec::new(),
        };
        let runtime = TrustedRuntime {
            root: PathBuf::from("C:/data/runtimes/stambha/x"),
            manifest_sha256: "a".repeat(64),
            manifest: {
                let content = format!(
                    "{{\"commit\":\"test\",\"sha256\":{{\"a\":\"{}\"}}}}",
                    taovm_stambha::sha256::hash_bytes(b"x")
                );
                taovm_stambha::manifest::Manifest::parse(
                    content.as_bytes(),
                    taovm_stambha::sha256::hash_bytes(content.as_bytes()),
                )
                .expect("test manifest")
            },
            kind: "stambha-hosted".to_owned(),
            commit: "stambha-arm64-preview.3".to_owned(),
            api: "0.1.0".to_owned(),
            engine_sha256: "b".repeat(64),
            firmware: taovm_stambha::manifest::FirmwareHashes {
                edk2_code: "c".repeat(64),
                edk2_vars: "d".repeat(64),
                stambha_efi: "e".repeat(64),
            },
            approved_commit: "stambha-arm64-preview.3".to_owned(),
            verified_files: 1,
            verified_bytes: 1,
        };
        let mut report = empty_report(gates);
        report.runtime = Some(taovm_restore::runtime::RuntimeIdentity {
            kind: "stambha-hosted".to_owned(),
            commit: "stambha-arm64-preview.3".to_owned(),
            full_commit: None,
            api: "0.1.0".to_owned(),
            manifest_sha256: runtime.manifest_sha256.clone(),
            qemu_version: None,
            channel: None,
            origin: None,
            publisher: None,
            capabilities: Vec::new(),
            files: std::collections::BTreeMap::new(),
            full_manifest_verified: true,
            manifest_file_count: None,
            manifest_hash_count: 0,
        });
        // prepare 门禁通过即可创建目录；媒体执行仍然关闭。
        ensure_preflight_gates(&report, &runtime).expect("prepare-only gates");

        // 实际摘要未重算时仍拒绝，避免用历史摘要写 recovery。
        let mut stale = report.clone();
        stale.gates.digest_recheck_required = true;
        let error = ensure_preflight_gates(&stale, &runtime).expect_err("stale digest");
        assert_eq!(error.code(), ErrorCode::IpswHashMismatch);

        // prepare 门禁本身不成立时拒绝。
        let mut blocked = report.clone();
        blocked.gates.prepare_allowed = false;
        let error = ensure_preflight_gates(&blocked, &runtime).expect_err("prepare gate");
        assert_eq!(error.code(), ErrorCode::InvalidInput);

        // 预检运行时与执行闸门运行时不一致时拒绝。
        let mut other = report.clone();
        other.runtime.as_mut().expect("runtime").manifest_sha256 = "f".repeat(64);
        let error = ensure_preflight_gates(&other, &runtime).expect_err("runtime mismatch");
        assert_eq!(error.code(), ErrorCode::RuntimeManifestMismatch);
    }
}
