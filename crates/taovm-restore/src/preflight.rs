// @author kongweiguang
//!
//! 只读预检报告。
//!
//! P09 读取 P04 marker/两个投影核对归属/身份/资源，再复用 P07 `taovm-images`
//! 从 IPSW 内部 BuildManifest 识别平台、版本、Build、架构与机型。版本/Build/架构
//! 绝不来自文件名；全文件 SHA-256 由主控/P04 镜像库提供，P09 不重复全量哈希。
//! WHPX 临时分区自检由宿主适配器在显式预检前执行；本库只接收事实，不创建分区。
//!
//! 预检不代表用户接受任何条款。P09 不传 accept 标志、不写 license 元数据；
//! `media_execution_allowed` 只由外层显式授权 + P04 可信镜像摘要共同决定。

use crate::command::{
    BOOT_PLAN_TIMEOUT_MS, MEDIA_PREPARE_TIMEOUT_MS, MediaPaths, ProcessCommand,
    RuntimeCommandPaths, build_boot_plan_command, build_media_prepare_command,
};
use crate::error::Result;
use crate::fsx::{absolutize, is_within, validate_sha256_hex};
use crate::image::{IpswIdentity, IpswPolicy, probe_ipsw};
use crate::layout::RecoveryLayout;
use crate::p04::{P04BindingRecord, P04ImageBindingRecord};
use crate::runtime::{PREVIEW3_BUILD, RuntimeIdentity, RuntimePolicy, load_and_verify};
use crate::space::{SpacePolicy, SpaceReport, SpaceStatus, check_space, gib};
use crate::state::{ResourcePlan, SourcePaths};
use crate::time::Timestamp;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use uuid::Uuid;

/// 预检报告 schema。
pub const PREFLIGHT_SCHEMA_VERSION: u32 = 1;

/// 检查项状态。`Unverified` 与 `Warn` 都会让总体状态变成非 Pass。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    Pass,
    Warn,
    Fail,
    Unverified,
}

impl CheckStatus {
    /// 总体状态取最严重值；Fail > Warn > Unverified > Pass。
    fn rank(self) -> u8 {
        match self {
            Self::Pass => 0,
            Self::Unverified => 1,
            Self::Warn => 2,
            Self::Fail => 3,
        }
    }
}

/// 单项检查。`evidence` 是可复核事实，不包含凭据或整段日志。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Check {
    pub id: String,
    pub status: CheckStatus,
    pub summary: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evidence: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
}

/// Windows 可选功能状态。与 WHPX API 结论分开报告，因为静态元数据与实际
/// API 返回值可能不一致；冲突时必须保留双方证据，不能替用户挑一个。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostFeatureState {
    Enabled,
    Disabled,
    Absent,
    Unknown,
}

/// 宿主事实由 P06/P08 提供。未知值保持 None，预检会标成 Unverified。
///
/// 物理可用内存与提交余量必须分开：Windows 可能因为提交上限拒绝分配，即使
/// 物理内存看起来足够。WHPX 的 API 结论与可选功能状态也分开，冲突时不假定
/// 安装可启动。本结构不依赖 `taovm-host`，适配层负责映射。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostFacts {
    /// 当前可用物理内存（MiB）。
    pub physical_available_mib: Option<u64>,
    /// 系统提交上限（MiB）。
    pub commit_limit_mib: Option<u64>,
    /// 当前可用提交（MiB）。
    pub commit_available_mib: Option<u64>,
    /// WHvGetCapability(HypervisorPresent) 的实际结论。
    pub whpx_api_present: Option<bool>,
    /// Win32_OptionalFeature HypervisorPlatform 状态。
    pub whpx_feature: Option<HostFeatureState>,
    /// Dynamic evidence from P09's explicit preflight: a temporary empty WHPX
    /// partition was created, configured, and successfully deleted.
    /// `None` means not executed or unavailable; `false` is a real failed cycle.
    pub whpx_partition_passed: Option<bool>,
    /// Whether the temporary partition handle was explicitly deleted (delete
    /// HRESULT zero). A false value can never count as dynamic evidence.
    pub whpx_partition_released: bool,
    /// HRESULT/written/release detail for the check row; no credentials.
    pub whpx_partition_detail: Option<String>,
    /// 证据冲突、API 错误或探测失败原因；原样显示，不翻译成结论。
    pub note: Option<String>,
    pub source: String,
}

impl Default for HostFacts {
    /// 默认不编造宿主事实；调用方必须显式提供来源。
    fn default() -> Self {
        Self {
            physical_available_mib: None,
            commit_limit_mib: None,
            commit_available_mib: None,
            whpx_api_present: None,
            whpx_feature: None,
            whpx_partition_passed: None,
            whpx_partition_released: false,
            whpx_partition_detail: None,
            note: None,
            source: "not provided".to_string(),
        }
    }
}

/// 镜像库的实时可信证据。
///
/// P04 机器记录里的 `trust` 是绑定时的历史快照，不能单独证明当前文件；预检用
/// 这份实时证据决定媒体执行门，并在报告中同时保留历史值。`content_sha256`
/// 必须是镜像库当前引用行的摘要，只有与机器绑定摘要相同才可能被视为同一内容。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogTrustEvidence {
    /// `unverified` / `trusted_digest` / `verified_reference`。
    pub trust: String,
    /// 镜像库当前引用的全文件 SHA-256。
    pub content_sha256: Option<String>,
    /// 内置参考记录提供官方 HTTPS 地址时才非空。
    pub source_url: Option<String>,
    /// 证据来源说明，例如“镜像库目录行”。
    pub source: String,
}

impl Default for CatalogTrustEvidence {
    /// 未提供实时证据时保持未验证；不把空字符串当成可信状态。
    fn default() -> Self {
        Self {
            trust: "unverified".to_string(),
            content_sha256: None,
            source_url: None,
            source: "not provided".to_string(),
        }
    }
}

/// 外层授权事实。产品入口不提供任何开关；只有 P04/UI/主控在用户明确确认后
/// 传入 true。P09 不自行推断、不代替用户确认。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaAuthorization {
    pub user_confirmed_terms: bool,
    pub network_confirmed: bool,
    pub trusted_source_confirmed: bool,
}

impl MediaAuthorization {
    /// 三项都由外层确认才允许标记“可实际执行”；只读准备不需要它。
    pub const fn all_confirmed(self) -> bool {
        self.user_confirmed_terms && self.network_confirmed && self.trusted_source_confirmed
    }
}

/// 预检策略。资源来自 P04，策略只控制阈值/哈希范围。
#[derive(Debug, Clone)]
pub struct PreflightPolicy {
    pub runtime: RuntimePolicy,
    pub ipsw_min_bytes: u64,
    pub space: SpacePolicy,
    pub min_cpus: u32,
    pub max_cpus: u32,
    pub recommended_cpus: u32,
    pub min_memory_mib: u64,
    pub max_memory_mib: u64,
    pub recommended_memory_mib: u64,
    pub host_memory_margin_mib: u64,
}

impl Default for PreflightPolicy {
    /// 12 GiB 是 IPSW 安装最低内存，16 GiB/8 vCPU 是上游推荐配置。
    fn default() -> Self {
        Self {
            runtime: RuntimePolicy::default(),
            ipsw_min_bytes: crate::image::DEFAULT_MIN_IPSW_BYTES,
            space: SpacePolicy::default(),
            min_cpus: 1,
            max_cpus: 64,
            recommended_cpus: 8,
            min_memory_mib: 12 * 1024,
            max_memory_mib: 256 * 1024,
            recommended_memory_mib: 16 * 1024,
            host_memory_margin_mib: 2 * 1024,
        }
    }
}

/// 一次预检请求。机器目录必须是 P04 已创建且带标记的目录。
#[derive(Debug, Clone)]
pub struct PreflightRequest {
    pub machine_dir: PathBuf,
    pub runtime_dir: PathBuf,
    pub ipsw_path: PathBuf,
    pub expected_build: String,
    pub development_restore: bool,
    /// 主控/P04 镜像库提供的全文件 SHA-256；P09 不重复全量哈希。
    pub verified_ipsw_sha256: Option<String>,
    /// 外层用户/主控授权；产品入口永远不设置。
    pub media_authorization: MediaAuthorization,
    pub host: HostFacts,
    /// 镜像库实时可信证据；默认未提供，历史绑定不能代替它。
    pub catalog_trust: CatalogTrustEvidence,
    pub policy: PreflightPolicy,
}

impl PreflightRequest {
    /// 所有路径规范为绝对路径；否则子进程会按自己的 cwd 解析相对路径。
    pub fn normalized(&self) -> Result<Self> {
        let mut request = self.clone();
        request.machine_dir = absolutize(&self.machine_dir)?;
        request.runtime_dir = absolutize(&self.runtime_dir)?;
        request.ipsw_path = absolutize(&self.ipsw_path)?;
        Ok(request)
    }
}

/// 报告中的 recovery 布局事实。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryLayoutReport {
    pub data_root: PathBuf,
    pub machine_dir: PathBuf,
    pub recovery_dir: PathBuf,
    pub install_dir: PathBuf,
    pub serial_log: PathBuf,
}

/// 预检阶段可生成的命令预览。QEMU 启动由 P08 执行。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreflightCommands {
    pub media_prepare: ProcessCommand,
    pub boot_plan_restore: ProcessCommand,
    pub boot_plan_first_boot: ProcessCommand,
    pub boot_plan_setup_assistant: ProcessCommand,
    pub media_prepare_timeout_ms: u64,
    pub boot_plan_timeout_ms: u64,
}

/// 门禁结果：只读准备、摘要重算提示、介质实际执行与 P08 启动前置分开。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Gates {
    /// Safe to start `prepare`; the caller must first supply a freshly computed
    /// IPSW SHA-256 when `digest_recheck_required` is true.
    pub prepare_allowed: bool,
    /// The current report used only the catalog's historical digest. `prepare`
    /// must stream the IPSW again and supply the actual digest before creating
    /// recovery; a report with this flag cannot pass `StateStore::prepare`.
    pub digest_recheck_required: bool,
    pub media_plan_ready: bool,
    pub media_execution_allowed: bool,
    /// The live catalog row is the exact reviewed digest/URL pair for the bound
    /// digest. This is the same fact PF-045 reports; the UI must not derive a
    /// weaker claim from a historical value.
    pub source_trust_ok: bool,
    pub launch_prerequisites_met: bool,
    pub blocking: Vec<String>,
}

/// 预检报告。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreflightReport {
    pub schema_version: u32,
    pub generated_at: Timestamp,
    pub machine_id: Uuid,
    pub overall: CheckStatus,
    pub checks: Vec<Check>,
    pub gates: Gates,
    pub p04: P04BindingRecord,
    pub layout: RecoveryLayoutReport,
    pub authorization: MediaAuthorization,
    pub runtime: Option<RuntimeIdentity>,
    pub image: Option<IpswIdentity>,
    pub space: Option<SpaceReport>,
    pub commands: Option<PreflightCommands>,
}

impl PreflightReport {
    /// 是否没有任何 Fail；Warn/Unverified 仍会出现在报告中。
    pub fn has_failure(&self) -> bool {
        self.checks
            .iter()
            .any(|check| check.status == CheckStatus::Fail)
    }

    /// 生成 SourcePaths，供 prepare 使用；机器目录由 RecoveryLayout 提供。
    pub fn source_paths(&self, request: &PreflightRequest) -> SourcePaths {
        SourcePaths {
            runtime_dir: request.runtime_dir.clone(),
            ipsw_path: request.ipsw_path.clone(),
        }
    }

    /// 资源来自 P04 投影，恢复模式/build 由请求显式指定。
    pub fn resource_plan(&self, request: &PreflightRequest) -> ResourcePlan {
        ResourcePlan {
            cpus: self.p04.cpus,
            memory_mib: self.p04.memory_mib,
            disk_gib: self.p04.disk_gib,
            expected_build: request.expected_build.clone(),
            development_restore: request.development_restore,
        }
    }
}

/// 一次 IPSW 评估的布尔结果，供 gate 计算；检查文本仍逐项写入报告。
#[derive(Debug, Clone, Copy, Default)]
struct IpswEvaluation {
    metadata_ok: bool,
    binding_ok: bool,
    digest_ok: bool,
    trust_ok: bool,
}

/// One reviewed source pair: the built-in full-file digest and its official URL.
///
/// P09 never accepts a URL merely because it starts with `https://`. The pair
/// must be the exact combination shipped in the product's reviewed table; the
/// manager supplies its catalog evidence, but the final check happens here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReviewedSource {
    pub sha256: String,
    pub source_url: String,
}

/// 执行只读预检。P04 目录/标记/投影不合法时直接返回结构化错误；
/// 其余检查失败放进报告，便于一次看到全部阻断原因。
pub fn run_preflight(
    request: &PreflightRequest,
    progress: Option<&mut (dyn FnMut(u64, u64) + '_)>,
) -> Result<PreflightReport> {
    // Production always validates against the reviewed records compiled into
    // the product. The `_with_reviewed_sources` form exists for isolated tests
    // and embedding callers that own their own table.
    let sources = taovm_images::APPLE_REFERENCES
        .iter()
        .map(|reference| ReviewedSource {
            sha256: reference.sha256.to_owned(),
            source_url: reference.source_url.to_owned(),
        })
        .collect::<Vec<_>>();
    run_preflight_with_reviewed_sources(request, progress, &sources)
}

/// Preflight with an explicit reviewed source table.
///
/// The table is separate from [`PreflightRequest`] so untrusted request data can
/// never extend the set of accepted official sources.
pub fn run_preflight_with_reviewed_sources(
    request: &PreflightRequest,
    _progress: Option<&mut (dyn FnMut(u64, u64) + '_)>,
    reviewed_sources: &[ReviewedSource],
) -> Result<PreflightReport> {
    let normalized = request.normalized()?;
    let request = &normalized;
    let layout = RecoveryLayout::open(&request.machine_dir)?;
    let p04 = layout.p04().record.clone();
    let now = Timestamp::now();
    let mut checks = Vec::new();

    checks.push(Check {
        id: "PF-001".to_string(),
        status: CheckStatus::Pass,
        summary: format!(
            "P04 machine marker/projections verified: {} revision {}",
            p04.display_name, p04.revision
        ),
        evidence: Some(format!(
            "marker_sha256={} projection_sha256={}",
            p04.marker_sha256, p04.projection_sha256
        )),
        remediation: None,
    });
    check_p04_state(&layout, &mut checks);
    check_paths(request, &layout, &mut checks);
    check_resources(&p04, &request.policy, &mut checks);
    let host_eval = check_host(request, &p04, &mut checks);

    let runtime_result = load_and_verify(&request.runtime_dir, &request.policy.runtime);
    let mut runtime_identity = None;
    match &runtime_result {
        Ok(probe) => {
            runtime_identity = Some(probe.identity.clone());
            checks.push(Check {
                id: "PF-030".to_string(),
                status: CheckStatus::Pass,
                summary: format!(
                    "runtime {} API {} manifest verified",
                    probe.identity.kind, probe.identity.api
                ),
                evidence: Some(format!(
                    "manifest_sha256={} critical_files={} full_manifest_verified={}",
                    probe.manifest_sha256,
                    probe.identity.files.len(),
                    probe.identity.full_manifest_verified
                )),
                remediation: None,
            });
            checks.push(Check {
                id: "PF-031".to_string(),
                status: CheckStatus::Pass,
                summary: format!(
                    "{} critical runtime files match manifest hashes",
                    probe.identity.files.len()
                ),
                evidence: Some(
                    probe
                        .identity
                        .files
                        .iter()
                        .map(|(relative, identity)| format!("{relative}={}", identity.sha256))
                        .collect::<Vec<_>>()
                        .join("; "),
                ),
                remediation: None,
            });
            for note in &probe.notes {
                checks.push(Check {
                    id: "PF-033".to_string(),
                    status: CheckStatus::Warn,
                    summary: note.clone(),
                    evidence: None,
                    remediation: Some(
                        "verify the runtime archive source; do not edit manifest to match"
                            .to_string(),
                    ),
                });
            }
        }
        Err(error) => checks.push(Check {
            id: "PF-030".to_string(),
            status: CheckStatus::Fail,
            summary: error.diagnostic.message.clone(),
            evidence: Some(format!("code={}", error.code().as_str())),
            remediation: error.diagnostic.remediation.clone(),
        }),
    }

    let ipsw_result = probe_ipsw(
        &request.ipsw_path,
        &IpswPolicy {
            min_bytes: request.policy.ipsw_min_bytes,
        },
    );
    let mut image_identity = None;
    let mut image_eval = IpswEvaluation::default();
    match &ipsw_result {
        Ok(identity) => {
            image_identity = Some(identity.clone());
            image_eval = evaluate_ipsw(identity, &p04, request, reviewed_sources, &mut checks);
            if let Some(image) = &mut image_identity {
                image.verified_content_sha256 = request.verified_ipsw_sha256.clone();
            }
        }
        Err(error) => {
            checks.push(Check {
                id: "PF-040".to_string(),
                status: CheckStatus::Fail,
                summary: error.diagnostic.message.clone(),
                evidence: Some(format!("code={}", error.code().as_str())),
                remediation: error.diagnostic.remediation.clone(),
            });
            checks.push(Check {
                id: "PF-070".to_string(),
                status: CheckStatus::Fail,
                summary: "cannot determine the internal macOS build: BuildManifest is unreadable"
                    .to_string(),
                evidence: None,
                remediation: Some(
                    "use P07 to inspect the IPSW and fix the container/manifest before install"
                        .to_string(),
                ),
            });
        }
    }

    let space = check_space(layout.data_root(), &request.policy.space)?;
    checks.push(Check {
        id: "PF-050".to_string(),
        status: match space.status {
            SpaceStatus::Pass => CheckStatus::Pass,
            SpaceStatus::Warn => CheckStatus::Warn,
            SpaceStatus::Fail => CheckStatus::Fail,
        },
        summary: format!(
            "{:.1} GiB free; minimum {:.1} GiB, recommended {:.1} GiB",
            gib(space.free_bytes),
            gib(space.min_free_bytes),
            gib(space.recommended_free_bytes)
        ),
        evidence: Some(format!(
            "checked={} source={:?} headroom_after_min={} bytes",
            space.checked_path.display(),
            space.source,
            space.headroom_after_min_bytes
        )),
        remediation: Some(
            "choose a data root on a volume with at least 86 GiB free; do not auto-delete user data"
                .to_string(),
        ),
    });

    // 标准恢复只做环境性说明，不把历史 AMRError 53 当成所有环境的必然结果，
    // 也不建议用户改用开发恢复。
    if !request.development_restore {
        checks.push(Check {
            id: "PF-014".to_string(),
            status: CheckStatus::Unverified,
            summary: "standard restore outcome depends on Apple signing/FDR and the environment; a historical AMRError 53 in one setup is not a universal result"
                .to_string(),
            evidence: None,
            remediation: Some(
                "record the actual serial log; do not claim Apple rejects every virtual device, and do not auto-switch restore mode"
                    .to_string(),
            ),
        });
    }

    let mut commands = None;
    if runtime_result.is_ok() {
        match build_command_preview(request, &layout) {
            Ok(preview) => {
                checks.push(Check {
                    id: "PF-060".to_string(),
                    status: CheckStatus::Pass,
                    summary: "media and boot-plan commands are fully specified argv vectors"
                        .to_string(),
                    evidence: Some(format!(
                        "media_fingerprint={} boot_plan_fingerprint={}",
                        preview.media_prepare.fingerprint(),
                        preview.boot_plan_restore.fingerprint()
                    )),
                    remediation: None,
                });
                commands = Some(preview);
            }
            Err(error) => checks.push(Check {
                id: "PF-060".to_string(),
                status: CheckStatus::Fail,
                summary: error.diagnostic.message.clone(),
                evidence: Some(format!("code={}", error.code().as_str())),
                remediation: error.diagnostic.remediation.clone(),
            }),
        }
    }

    let overall = checks
        .iter()
        .map(|check| check.status)
        .max_by_key(|status| status.rank())
        .unwrap_or(CheckStatus::Pass);
    let blocking = checks
        .iter()
        .filter(|check| matches!(check.status, CheckStatus::Fail | CheckStatus::Unverified))
        .map(|check| format!("{}: {}", check.id, check.summary))
        .collect::<Vec<_>>();
    let hard_failure = checks.iter().any(|check| check.status == CheckStatus::Fail);
    let runtime_ok = runtime_identity.is_some();
    let identity_ok = image_eval.metadata_ok && image_eval.binding_ok;
    // Digest verification is deliberately separate: a read-only preflight may
    // show the catalog's historical value, but prepare must re-read the file and
    // supply the actual digest before recovery is created.
    let digest_recheck_required = !image_eval.digest_ok;
    let prepare_allowed = !hard_failure && p04.operations_empty && identity_ok;
    let media_plan_ready = prepare_allowed && runtime_ok;
    let media_execution_allowed = media_plan_ready
        && image_eval.digest_ok
        && image_eval.trust_ok
        && host_eval.whpx_ok
        && request.media_authorization.all_confirmed();
    let launch_prerequisites_met = media_plan_ready
        && image_eval.digest_ok
        && host_eval.memory_ok
        && host_eval.whpx_ok
        && space.status != SpaceStatus::Fail;
    Ok(PreflightReport {
        schema_version: PREFLIGHT_SCHEMA_VERSION,
        generated_at: now,
        machine_id: p04.machine_id,
        overall,
        checks,
        gates: Gates {
            prepare_allowed,
            digest_recheck_required,
            media_plan_ready,
            media_execution_allowed,
            source_trust_ok: image_eval.trust_ok,
            launch_prerequisites_met,
            blocking,
        },
        p04,
        layout: RecoveryLayoutReport {
            data_root: layout.data_root().to_path_buf(),
            machine_dir: layout.machine_dir().to_path_buf(),
            recovery_dir: layout.recovery_dir().to_path_buf(),
            install_dir: layout.install_dir(),
            serial_log: layout.serial_log(),
        },
        authorization: request.media_authorization,
        runtime: runtime_identity,
        image: image_identity,
        space: Some(space),
        commands,
    })
}

/// 评估 P07 内部清单、P04 绑定与调用方摘要是否一致。任何未知/矛盾都不返回 true。
fn evaluate_ipsw(
    identity: &IpswIdentity,
    p04: &P04BindingRecord,
    request: &PreflightRequest,
    reviewed_sources: &[ReviewedSource],
    checks: &mut Vec<Check>,
) -> IpswEvaluation {
    let mut evaluation = IpswEvaluation::default();
    checks.push(Check {
        id: "PF-040".to_string(),
        status: CheckStatus::Pass,
        summary: format!(
            "P07 read internal BuildManifest: {} {} bytes",
            identity.display_name, identity.bytes
        ),
        evidence: Some(format!(
            "path={} manifest_sha256={} manifest_bytes={} entries={}",
            identity.path.display(),
            identity.manifest_sha256,
            identity.manifest_bytes,
            identity.archive_entries
        )),
        remediation: None,
    });
    checks.push(Check {
        id: "PF-041".to_string(),
        status: CheckStatus::Pass,
        summary: format!(
            "BuildManifest internal identity: platform={} version={} build={} architectures={:?}",
            identity.platform,
            identity.product_version,
            identity.product_build,
            identity.architectures
        ),
        evidence: Some(format!(
            "manifest_entry={} models={}",
            identity.manifest_entry,
            identity.models.len()
        )),
        remediation: None,
    });

    let binding = p04.image.as_ref();
    if let Some(binding) = binding {
        let binding_error = validate_image_binding(binding);
        if let Some(error) = binding_error {
            checks.push(Check {
                id: "PF-006".to_string(),
                status: CheckStatus::Fail,
                summary: error,
                evidence: Some(format!("reference_id={}", binding.reference_id)),
                remediation: Some(
                    "rebind a valid P04 image whose binding has a 64-hex digest and arm64 architecture"
                        .to_string(),
                ),
            });
        } else {
            checks.push(Check {
                id: "PF-006".to_string(),
                status: CheckStatus::Pass,
                summary: format!(
                    "P04 image binding present: {} (trust={})",
                    binding.display_name, binding.trust
                ),
                evidence: Some(format!(
                    "reference_id={} content_sha256={} size={}",
                    binding.reference_id, binding.content_sha256, binding.size_bytes
                )),
                remediation: None,
            });
            let metadata_matches = binding.family == "macos"
                && binding.platform == "macOS"
                && binding.product_version == identity.product_version
                && binding.product_build == identity.product_build
                && binding.architectures == identity.architectures
                && binding.size_bytes == identity.bytes
                && identity.is_arm64_only();
            evaluation.binding_ok = metadata_matches;
            checks.push(Check {
                id: "PF-042".to_string(),
                status: if metadata_matches {
                    CheckStatus::Pass
                } else {
                    CheckStatus::Fail
                },
                summary: format!(
                    "P04 binding vs BuildManifest: family={} platform={} version={} build={} arch={:?} size={}",
                    binding.family,
                    binding.platform,
                    binding.product_version,
                    binding.product_build,
                    binding.architectures,
                    binding.size_bytes
                ),
                evidence: Some(format!(
                    "manifest platform={} version={} build={} arch={:?} size={}",
                    identity.platform,
                    identity.product_version,
                    identity.product_build,
                    identity.architectures,
                    identity.bytes
                )),
                remediation: Some(
                    "rebind the IPSW that P04 recorded, or create a new P04 machine; do not edit the binding to match another file"
                        .to_string(),
                ),
            });

            let digest_status = match &request.verified_ipsw_sha256 {
                None => CheckStatus::Unverified,
                Some(value) => {
                    if validate_sha256_hex(value, "verified IPSW sha256").is_err()
                        || !value.eq_ignore_ascii_case(&binding.content_sha256)
                    {
                        CheckStatus::Fail
                    } else {
                        evaluation.digest_ok = true;
                        CheckStatus::Pass
                    }
                }
            };
            checks.push(Check {
                id: "PF-044".to_string(),
                status: digest_status,
                summary: match digest_status {
                    CheckStatus::Pass => {
                        "caller-verified IPSW sha256 matches the P04 binding".to_string()
                    }
                    CheckStatus::Unverified => {
                        "caller-verified IPSW sha256 was not supplied; P09 does not re-hash 25 GB"
                            .to_string()
                    }
                    _ => "caller-verified IPSW sha256 does not match the P04 binding".to_string(),
                },
                evidence: Some(format!(
                    "binding_sha256={} supplied={}",
                    binding.content_sha256,
                    request
                        .verified_ipsw_sha256
                        .as_deref()
                        .unwrap_or("not supplied")
                )),
                remediation: Some(
                    "main control/P04 catalog must provide the verified full-file digest; never trust the file name"
                        .to_string(),
                ),
            });

            // 历史绑定里的 trust 是创建时的快照；只有镜像库当前行与绑定摘要一致，
            // 且当前行确实命中内置 Apple 参考记录，才允许当作实时来源证据。任意
            // 期望摘要（trusted_digest/verified_digest）不算官方来源。
            let live = &request.catalog_trust;
            let live_digest_matches = live.content_sha256.as_deref().is_some_and(|value| {
                validate_sha256_hex(value, "catalog content_sha256").is_ok()
                    && value.eq_ignore_ascii_case(&binding.content_sha256)
            });
            let live_source_url = live
                .source_url
                .as_deref()
                .filter(|url| url.starts_with("https://"));
            let live_verified = live.trust == "verified_reference"
                && live_digest_matches
                && live_source_url.is_some_and(|url| {
                    // Exact digest/URL pair from the reviewed table. A new HTTPS
                    // string, or the right digest with a different URL, is not
                    // source evidence.
                    reviewed_sources.iter().any(|source| {
                        source.sha256.eq_ignore_ascii_case(&binding.content_sha256)
                            && source.source_url == url
                    })
                });
            let historical_claim = binding.trust == "verified_reference";
            let (status, summary) = if live_verified {
                evaluation.trust_ok = true;
                (
                    CheckStatus::Pass,
                    "image catalog live row matches the reviewed Apple reference for the bound digest"
                        .to_string(),
                )
            } else if historical_claim || live.trust == "verified_reference" {
                // Either the machine remembers an official match or the catalog
                // claims one, but the other piece of evidence is missing or
                // describes different content. Surface both and keep the media
                // gate closed; do not let a historical value authorize bytes.
                (
                    CheckStatus::Warn,
                    format!(
                        "historical binding trust={} / live catalog trust={} / live digest matches={}",
                        binding.trust, live.trust, live_digest_matches
                    ),
                )
            } else {
                (
                    CheckStatus::Unverified,
                    format!(
                        "historical binding trust={} / live catalog trust={}; no reviewed Apple reference evidence",
                        binding.trust, live.trust
                    ),
                )
            };
            checks.push(Check {
                id: "PF-045".to_string(),
                status,
                summary,
                evidence: Some(format!(
                    "historical_trust={} live_trust={} live_sha256={} live_source={} reference_url={}",
                    binding.trust,
                    live.trust,
                    live.content_sha256.as_deref().unwrap_or("not provided"),
                    live.source,
                    live_source_url.unwrap_or("not provided")
                )),
                remediation: Some(
                    "re-verify the image in the image library so the live catalog row is compared with the built-in Apple record; a pasted expected digest or an edited historical value is not an official source"
                        .to_string(),
                ),
            });
        }
    } else {
        checks.push(Check {
            id: "PF-006".to_string(),
            status: CheckStatus::Fail,
            summary: "P04 machine has no image binding".to_string(),
            evidence: None,
            remediation: Some(
                "bind a verified IPSW in P04 before preparing an install; P09 will not guess the image"
                    .to_string(),
            ),
        });
        checks.push(Check {
            id: "PF-042".to_string(),
            status: CheckStatus::Fail,
            summary: "cannot compare BuildManifest with a missing P04 image binding".to_string(),
            evidence: None,
            remediation: None,
        });
    }

    evaluation.metadata_ok = identity.platform == "macOS"
        && identity.is_arm64_only()
        && identity.warnings.is_empty()
        && !identity.product_version.is_empty()
        && !identity.product_build.is_empty();
    checks.push(Check {
        id: "PF-046".to_string(),
        status: if identity.warnings.is_empty() {
            CheckStatus::Pass
        } else {
            CheckStatus::Fail
        },
        summary: if identity.warnings.is_empty() {
            "BuildManifest has no identity/architecture contradictions".to_string()
        } else {
            format!("BuildManifest warnings: {}", identity.warnings.join("; "))
        },
        evidence: None,
        remediation: Some(
            "reject mixed/unknown architecture or inconsistent build manifests; do not guess"
                .to_string(),
        ),
    });

    let build_ok = identity.product_build == PREVIEW3_BUILD
        && identity
            .product_build
            .eq_ignore_ascii_case(&request.expected_build)
        && p04
            .image
            .as_ref()
            .is_some_and(|binding| binding.product_build == identity.product_build);
    checks.push(Check {
        id: "PF-070".to_string(),
        status: if build_ok {
            CheckStatus::Pass
        } else {
            CheckStatus::Fail
        },
        summary: format!(
            "internal BuildManifest build={:?}; expected={:?}; preview.3={:?}",
            identity.product_build, request.expected_build, PREVIEW3_BUILD
        ),
        evidence: None,
        remediation: Some(
            "select the matching macOS 27.2.1 (26B131) IPSW; the file name is irrelevant"
                .to_string(),
        ),
    });
    evaluation
}

/// 校验 P04 ImageBinding 的基本形状；不读取 catalog，也不信任路径。
fn validate_image_binding(binding: &P04ImageBindingRecord) -> Option<String> {
    if binding.reference_id <= 0 {
        return Some("P04 image reference_id is invalid".to_string());
    }
    if validate_sha256_hex(&binding.content_sha256, "P04 image content_sha256").is_err() {
        return Some("P04 image content_sha256 is not 64 hex characters".to_string());
    }
    if binding.family != "macos"
        || binding.architectures.len() != 1
        || binding.architectures[0] != "arm64"
    {
        return Some("P04 image is not macOS arm64".to_string());
    }
    if binding.product_version.trim().is_empty()
        || binding.product_build.trim().is_empty()
        || binding.display_name.trim().is_empty()
    {
        return Some("P04 image identity fields are empty".to_string());
    }
    if binding.size_bytes == 0 {
        return Some("P04 image size is zero".to_string());
    }
    if binding.trust != "unverified"
        && binding.trust != "trusted_digest"
        && binding.trust != "verified_digest"
        && binding.trust != "verified_reference"
    {
        return Some(format!(
            "P04 image trust {:?} is not recognised",
            binding.trust
        ));
    }
    None
}

/// P04 任务/恢复目录状态：必须是全新未安装机器，不能覆盖已有 recovery。
fn check_p04_state(layout: &RecoveryLayout, checks: &mut Vec<Check>) {
    checks.push(Check {
        id: "PF-004".to_string(),
        status: if layout.p04().record.operations_empty {
            CheckStatus::Pass
        } else {
            CheckStatus::Fail
        },
        summary: if layout.p04().record.operations_empty {
            "P04 machine has no pending operations".to_string()
        } else {
            "P04 machine already has operations; not a fresh uninstalled machine".to_string()
        },
        evidence: None,
        remediation: Some(
            "finish/clear the existing operation or create a new P04 machine; P09 must not overwrite it"
                .to_string(),
        ),
    });
    let recovery_exists = layout.recovery_dir().exists();
    checks.push(Check {
        id: "PF-005".to_string(),
        status: if recovery_exists {
            CheckStatus::Fail
        } else {
            CheckStatus::Pass
        },
        summary: if recovery_exists {
            "P09 recovery directory already exists; its prepared mode and stage can be read from 概览 → 已有恢复准备"
                .to_string()
        } else {
            "P09 recovery directory is absent".to_string()
        },
        evidence: Some(layout.recovery_dir().display().to_string()),
        remediation: if recovery_exists {
            Some(
                "open the existing preparation in 概览 → 已有恢复准备; do not re-run prepare or delete/overwrite the directory"
                    .to_string(),
            )
        } else {
            None
        },
    });
    checks.push(Check {
        id: "PF-051".to_string(),
        status: if layout.install_dir().exists() {
            CheckStatus::Fail
        } else {
            CheckStatus::Pass
        },
        summary: if layout.install_dir().exists() {
            "media install directory already exists".to_string()
        } else {
            "media install directory is absent and will be created by stela-dev".to_string()
        },
        evidence: Some(layout.install_dir().display().to_string()),
        remediation: if layout.install_dir().exists() {
            Some("choose a new P04 machine; media directories are never reused".to_string())
        } else {
            None
        },
    });
}

/// 检查源路径与 P04 机器目录/runtime/IPSW 不重叠。
fn check_paths(request: &PreflightRequest, layout: &RecoveryLayout, checks: &mut Vec<Check>) {
    let machine = layout.machine_dir();
    let ipsw_inside_machine = is_within(machine, &request.ipsw_path);
    let runtime_inside_machine = is_within(machine, &request.runtime_dir);
    let machine_inside_runtime = is_within(&request.runtime_dir, machine);
    let disjoint = !ipsw_inside_machine && !runtime_inside_machine && !machine_inside_runtime;
    checks.push(Check {
        id: "PF-003".to_string(),
        status: if disjoint {
            CheckStatus::Pass
        } else {
            CheckStatus::Fail
        },
        summary: if disjoint {
            "IPSW/runtime and the P04 machine directory are disjoint".to_string()
        } else {
            "IPSW, runtime, or machine directory overlaps a writable/read-only root".to_string()
        },
        evidence: Some(format!(
            "machine={} ipsw={} runtime={}",
            machine.display(),
            request.ipsw_path.display(),
            request.runtime_dir.display()
        )),
        remediation: if disjoint {
            None
        } else {
            Some("choose read-only sources outside the P04 machine directory".to_string())
        },
    });
}

/// 检查 P04 资源配置；低于推荐只告警，低于硬性下限阻断。
fn check_resources(p04: &P04BindingRecord, policy: &PreflightPolicy, checks: &mut Vec<Check>) {
    let cpu_ok = (policy.min_cpus..=policy.max_cpus).contains(&p04.cpus);
    checks.push(Check {
        id: "PF-020".to_string(),
        status: if !cpu_ok {
            CheckStatus::Fail
        } else if p04.cpus < policy.recommended_cpus {
            CheckStatus::Warn
        } else {
            CheckStatus::Pass
        },
        summary: format!(
            "P04 vCPU={} (min {}, recommended {})",
            p04.cpus, policy.min_cpus, policy.recommended_cpus
        ),
        evidence: Some(format!("P04 revision={}", p04.revision)),
        remediation: None,
    });
    let memory_ok = (policy.min_memory_mib..=policy.max_memory_mib).contains(&p04.memory_mib);
    checks.push(Check {
        id: "PF-021".to_string(),
        status: if !memory_ok {
            CheckStatus::Fail
        } else if p04.memory_mib < policy.recommended_memory_mib {
            CheckStatus::Warn
        } else {
            CheckStatus::Pass
        },
        summary: format!(
            "P04 memory={} MiB (min {}, recommended {})",
            p04.memory_mib, policy.min_memory_mib, policy.recommended_memory_mib
        ),
        evidence: Some(format!("disk={} GiB", p04.disk_gib)),
        remediation: if memory_ok {
            None
        } else {
            Some("update the P04 machine config to at least 12 GiB before install".to_string())
        },
    });
}

/// 宿主检查结果，供门禁计算；检查文本仍逐项写入报告。
#[derive(Debug, Clone, Copy, Default)]
struct HostEvaluation {
    /// 物理可用与可用提交都已测量且都覆盖 VM + 余量。
    memory_ok: bool,
    /// WHPX API 明确报告 hypervisor 存在，且可选功能明确启用。
    whpx_ok: bool,
}

/// 检查宿主内存、WHPX API 与 Windows 可选功能；未知值不伪造为 Pass。
///
/// 三项事实分开成行：物理可用与提交余量可能给出不同结论，WHPX 的 API 结果与
/// 可选功能状态也可能冲突。冲突只报告风险和处理方式，不修改系统设置、不假定
/// 安装可启动。
fn check_host(
    request: &PreflightRequest,
    p04: &P04BindingRecord,
    checks: &mut Vec<Check>,
) -> HostEvaluation {
    let host = &request.host;
    let required = p04
        .memory_mib
        .saturating_add(request.policy.host_memory_margin_mib);
    let physical = host.physical_available_mib;
    let commit_available = host.commit_available_mib;
    let commit_limit = host.commit_limit_mib;
    let physical_enough = physical.is_some_and(|value| value >= required);
    let commit_enough = commit_available.is_some_and(|value| value >= required);
    let memory_ok = physical_enough && commit_enough;

    let memory_evidence = format!(
        "physical_available_mib={} commit_available_mib={} commit_limit_mib={} source={}",
        physical.map_or_else(|| "not provided".to_string(), |v| v.to_string()),
        commit_available.map_or_else(|| "not provided".to_string(), |v| v.to_string()),
        commit_limit.map_or_else(|| "not provided".to_string(), |v| v.to_string()),
        host.source
    );
    let memory_status = match (physical, commit_available) {
        (Some(physical), Some(commit)) if physical >= required && commit >= required => {
            CheckStatus::Pass
        }
        (Some(_), Some(_)) => CheckStatus::Fail,
        // One measured value below the requirement is already a hard failure;
        // the other can only add evidence, not rescue the allocation.
        (Some(physical), None) if physical < required => CheckStatus::Fail,
        (None, Some(commit)) if commit < required => CheckStatus::Fail,
        (None, None) => CheckStatus::Unverified,
        _ => CheckStatus::Warn,
    };
    let memory_summary = match (physical, commit_available) {
        (Some(physical), Some(commit)) if memory_ok => format!(
            "host physical {physical} MiB and available commit {commit} MiB{} cover P04 VM {} MiB + {} MiB margin",
            commit_limit.map_or(String::new(), |limit| format!(
                " (commit limit {limit} MiB)"
            )),
            p04.memory_mib,
            request.policy.host_memory_margin_mib
        ),
        (Some(physical), Some(commit)) => format!(
            "host physical {physical} MiB / available commit {commit} MiB{} is below P04 VM {} MiB + {} MiB margin",
            commit_limit.map_or(String::new(), |limit| format!(
                " (commit limit {limit} MiB)"
            )),
            p04.memory_mib,
            request.policy.host_memory_margin_mib
        ),
        (Some(physical), None) => format!(
            "host physical {physical} MiB measured, but available commit was not measured; allocation is not assumed available"
        ),
        (None, Some(commit)) => format!(
            "available commit {commit} MiB{} measured, but physical available memory was not measured; allocation is not assumed available",
            commit_limit.map_or(String::new(), |limit| format!(
                " (commit limit {limit} MiB)"
            ))
        ),
        (None, None) => "host physical memory and available commit were not provided".to_string(),
    };
    checks.push(Check {
        id: "PF-022".to_string(),
        status: memory_status,
        summary: memory_summary,
        evidence: Some(memory_evidence),
        remediation: Some(
            "close other VMs, lower the P04 machine memory, or free commit charge; TaoVM does not change Windows settings or auto-delete data"
                .to_string(),
        ),
    });

    let api_present = host.whpx_api_present;
    let api_status = match api_present {
        Some(true) => CheckStatus::Pass,
        Some(false) => CheckStatus::Fail,
        None => CheckStatus::Unverified,
    };
    checks.push(Check {
        id: "PF-023".to_string(),
        status: api_status,
        summary: match api_present {
            Some(true) => "WHPX API (WHvGetCapability HypervisorPresent) reports the hypervisor present".to_string(),
            Some(false) => "WHPX API reports the hypervisor is not present".to_string(),
            None => "WHPX API readiness was not measured".to_string(),
        },
        evidence: Some(format!("source={}", host.source)),
        remediation: Some(
            "enable Windows Hypervisor Platform in Windows features and reboot when required; TaoVM does not change system settings"
                .to_string(),
        ),
    });

    let feature = host.whpx_feature;
    let (feature_status, feature_summary) = match feature {
        Some(HostFeatureState::Enabled) => (
            CheckStatus::Pass,
            "Windows optional feature HypervisorPlatform is enabled".to_string(),
        ),
        Some(HostFeatureState::Disabled | HostFeatureState::Absent)
            if api_present == Some(true) =>
        {
            (
                CheckStatus::Warn,
                "evidence conflict: the optional feature disagrees with the API; static metadata only, see the dynamic partition self-check".to_string(),
            )
        }
        Some(HostFeatureState::Disabled) => (
            CheckStatus::Fail,
            "Windows optional feature HypervisorPlatform is disabled".to_string(),
        ),
        Some(HostFeatureState::Absent) => (
            CheckStatus::Fail,
            "Windows optional feature HypervisorPlatform is absent".to_string(),
        ),
        Some(HostFeatureState::Unknown) | None => (
            CheckStatus::Unverified,
            "Windows optional feature HypervisorPlatform state was not measured".to_string(),
        ),
    };
    checks.push(Check {
        id: "PF-024".to_string(),
        status: feature_status,
        summary: feature_summary,
        evidence: Some(format!(
            "optional_feature={} api_present={} source={} note={}",
            feature.map_or("not provided", |state| match state {
                HostFeatureState::Enabled => "enabled",
                HostFeatureState::Disabled => "disabled",
                HostFeatureState::Absent => "absent",
                HostFeatureState::Unknown => "unknown",
            }),
            api_present.map_or_else(|| "not provided".to_string(), |v| v.to_string()),
            host.source,
            host.note.as_deref().unwrap_or("none")
        )),
        remediation: Some(
            "if the dynamic partition self-check fails, verify the feature in Windows optional features and reboot; static metadata is reported, not silently resolved"
                .to_string(),
        ),
    });

    // The dynamic gate. A parsed script result that did not create, configure,
    // set up and delete the partition is a Fail; missing/unavailable evidence is
    // Unverified. Neither opens the launch gate, and `release=false` can never
    // pass even if the script reported success.
    let partition_ok = host.whpx_partition_passed == Some(true) && host.whpx_partition_released;
    let partition_detail = host
        .whpx_partition_detail
        .as_deref()
        .unwrap_or("not provided");
    let (partition_status, partition_summary) = match host.whpx_partition_passed {
        Some(true) if host.whpx_partition_released => (
            CheckStatus::Pass,
            "WHPX temporary empty partition created, configured and deleted (dynamic evidence)"
                .to_string(),
        ),
        Some(_) => (
            // A failed cycle must be visible but must not remove the separate
            // read-only directory-preparation eligibility; launch and actual
            // media execution still require this gate to pass.
            CheckStatus::Warn,
            format!("WHPX temporary partition self-check did not pass: {partition_detail}"),
        ),
        None => (
            CheckStatus::Unverified,
            format!(
                "WHPX temporary partition self-check was not executed or was unavailable: {partition_detail}"
            ),
        ),
    };
    checks.push(Check {
        id: "PF-025".to_string(),
        status: partition_status,
        summary: partition_summary,
        evidence: Some(format!(
            "passed={} released={} detail={}",
            host.whpx_partition_passed
                .map_or_else(|| "not provided".to_string(), |v| v.to_string()),
            host.whpx_partition_released,
            partition_detail
        )),
        remediation: Some(
            "retry the explicit preflight; if it still fails, verify the Windows Hypervisor Platform feature and the fixed System32 DLL. The launch gate stays closed; TaoVM does not change system settings"
                .to_string(),
        ),
    });

    HostEvaluation {
        memory_ok,
        // Static optional-feature metadata is displayed but does not decide the
        // dynamic gate: the API and a fully released temporary partition do.
        whpx_ok: api_present == Some(true) && partition_ok,
    }
}

/// 构造命令预览；只检查运行时程序存在，不要求生成介质已存在，也不执行命令。
fn build_command_preview(
    request: &PreflightRequest,
    layout: &RecoveryLayout,
) -> Result<PreflightCommands> {
    let runtime = RuntimeCommandPaths::new(&request.runtime_dir);
    let media_prepare = build_media_prepare_command(
        layout,
        &runtime,
        &request.ipsw_path,
        request.development_restore,
    )?;
    let expected_media = MediaPaths {
        installer_raw: layout.install_dir().join("installer.raw"),
        system_raw: layout.install_dir().join("system.raw"),
        installed_boot: layout.install_dir().join("installed-boot"),
    };
    let boot_plan_restore = build_boot_plan_command(
        layout,
        &runtime,
        layout.p04().record.cpus,
        layout.p04().record.memory_mib,
        crate::command::LaunchPhase::Restore,
        &expected_media,
    )?;
    let boot_plan_first_boot = build_boot_plan_command(
        layout,
        &runtime,
        layout.p04().record.cpus,
        layout.p04().record.memory_mib,
        crate::command::LaunchPhase::FirstBoot,
        &expected_media,
    )?;
    let boot_plan_setup_assistant = build_boot_plan_command(
        layout,
        &runtime,
        layout.p04().record.cpus,
        layout.p04().record.memory_mib,
        crate::command::LaunchPhase::SetupAssistant,
        &expected_media,
    )?;
    Ok(PreflightCommands {
        media_prepare,
        boot_plan_restore,
        boot_plan_first_boot,
        boot_plan_setup_assistant,
        media_prepare_timeout_ms: MEDIA_PREPARE_TIMEOUT_MS,
        boot_plan_timeout_ms: BOOT_PLAN_TIMEOUT_MS,
    })
}
