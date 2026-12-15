// @author kongweiguang
//! 图片剪贴板同步的准入、去环与生命周期协调。
//!
//! 图片与文本共用同一个“窄端点 + 生命周期取消 + 基线不回放”模型，但图片是
//! 二进制附件：先在协调器里按有界 PNG 规则校验，再交给数据面的文件传输面
//! 分块提交，最后才发剪贴板引用。这样无效/超大/展开放大的图片不会进入暂存或
//! 系统剪贴板；取消与断线也只清理自己的会话状态与暂存。
//!
//! 与 [`crate::textsync::TextSync`] 保持两个独立协调器：图片默认关闭、能力
//! 单独协商、权限查询独立（未验证平台不得因为文本就绪而声称图片可用），任一
//! 方向或类型策略变化都不会影响仍在工作的文本路径。

use std::collections::BTreeSet;
use std::fmt;
use std::sync::{Arc, MutexGuard};

use taovm_transfer::{
    AppliedClipboard, AttachmentKind, ClipboardContent, ClipboardOffer, ClipboardPolicy,
    ClipboardReceipt, ClipboardSink, Digest, EndpointIdentity, FileName, FileOffer, ImageMime,
    PngError, RejectReason, Role, SendOutcome, SessionGrant, SessionId, SinkError, TransferError,
    TransferLimits, TransferService, validate_png,
};
use uuid::Uuid;

use crate::textsync::{
    ClipboardReadiness, SessionLockProbe, SessionLockState, SharedTextClipboard, SuppressionReason,
    TextClipboardIo, TextSyncBlocker, TextSyncError, TextSyncStatus,
};

/// 图片协调器的错误类型与文本共用稳定原因码；保留别名方便调用方按领域命名。
pub type ImageSyncError = TextSyncError;
/// 图片协调器状态与文本状态同形；界面可复用同一套 blocker 文案。
pub type ImageSyncStatus = TextSyncStatus;

/// 发生读取/校验/发送失败时保留的短状态，避免每个 tick 重读/重编码同一
/// 失败内容。只存稳定原因码与可选无内容变化标记，不存图片字节或摘要。
#[derive(Debug, Clone, Copy)]
struct LocalImageFailure {
    /// 失败时观察到的剪贴板变化标记；`None` 表示适配器不提供标记。
    marker: Option<u64>,
    /// 内容级永久拒绝（同内容不会变好）；有标记时可阻断到剪贴板变化。
    permanent: bool,
    /// 无标记或瞬时失败时的剩余跳过轮数；避免每 tick 重试。
    skip_polls: u8,
}

/// 无变化标记的永久内容拒绝退避轮数；有标记的适配器不受此值影响。
const LOCAL_IMAGE_PERMANENT_BACKOFF_POLLS: u8 = 50;
/// 瞬时失败（忙/权限/适配器竞态）退避轮数；保留重试但限制频率。
const LOCAL_IMAGE_TRANSIENT_BACKOFF_POLLS: u8 = 5;

/// 本地图片单次读取的统一结果；基线/轮询共用同一读取与像素摘要路径。
enum LocalImageRead {
    /// 变化标记未变或处于失败退避中，未触碰剪贴板。
    Skipped,
    /// 剪贴板当前没有图片。
    Empty,
    /// 已读取、校验并计算稳定像素摘要的图片。
    Image {
        bytes: Vec<u8>,
        digest: Digest,
        /// 读取前后一致的变化标记；若读取期间标记变化或无标记则为 None。
        marker: Option<u64>,
        recovered: bool,
    },
}

/// 图片同步绑定；字段私有，只接受认证会话事实。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageSyncBinding {
    session_id: Uuid,
    local: EndpointIdentity,
    peer: EndpointIdentity,
    role: Role,
}

impl ImageSyncBinding {
    /// 绑定的 P12 会话标识。
    pub fn session_id(&self) -> Uuid {
        self.session_id
    }

    /// 本端身份。
    pub fn local(&self) -> EndpointIdentity {
        self.local
    }

    /// 对端身份。
    pub fn peer(&self) -> EndpointIdentity {
        self.peer
    }

    /// 本端角色。
    pub fn role(&self) -> Role {
        self.role
    }
}

/// 图片剪贴板协调器。
///
/// 不拥有 [`TransferService`]：会话校验、附件暂存、长度、pending 与回执仍由
/// 数据面负责，本层只处理图片格式/权限/方向/焦点/基线/去重/生命周期取消。
pub struct ImageSync {
    clipboard: SharedTextClipboard,
    policy: ClipboardPolicy,
    limits: TransferLimits,
    binding: Option<ImageSyncBinding>,
    focused: bool,
    locked: bool,
    suspended: bool,
    /// 已发出、等待对端剪贴板回执的 content id。
    pending: BTreeSet<Uuid>,
    /// 已准入、正在传输附件的 transfer id；提交后转换为 pending content id。
    pending_transfers: BTreeSet<Uuid>,
    last_sent_digest: Option<Digest>,
    last_applied_digest: Option<Digest>,
    last_seen_local_digest: Option<Digest>,
    baseline_pending: bool,
    caller_lock_evidence: bool,
    lock_probe: Option<Arc<dyn SessionLockProbe>>,
    applied: u64,
    suppressed: u64,
    cancelled: u64,
    last_rejection: Option<&'static str>,
    /// 最近一次失败观测；阻止同一失败内容每隔一个 tick 重读/重编码。
    local_failure: Option<LocalImageFailure>,
    /// 最近一次成功读取时的剪贴板变化标记；只用于跳过未变化的读取。
    last_read_marker: Option<u64>,
}

impl ImageSync {
    /// 创建图片协调器；默认未聚焦且按锁定处理，和文本协调器保持同一安全基线。
    pub fn new(
        clipboard: SharedTextClipboard,
        policy: ClipboardPolicy,
        limits: TransferLimits,
    ) -> Result<Self, TextSyncError> {
        limits.validate()?;
        Ok(Self {
            clipboard,
            policy,
            limits,
            binding: None,
            focused: false,
            locked: true,
            suspended: false,
            pending: BTreeSet::new(),
            pending_transfers: BTreeSet::new(),
            last_sent_digest: None,
            last_applied_digest: None,
            last_seen_local_digest: None,
            baseline_pending: true,
            caller_lock_evidence: false,
            lock_probe: None,
            applied: 0,
            suppressed: 0,
            cancelled: 0,
            last_rejection: None,
            local_failure: None,
            last_read_marker: None,
        })
    }

    /// 注入系统锁屏查询；每次实际读写前重新查询。
    pub fn with_lock_probe(mut self, probe: Arc<dyn SessionLockProbe>) -> Self {
        self.lock_probe = Some(probe);
        self
    }

    /// 允许合成适配器验收以调用方作为会话权威；产品路径不得依赖它。
    pub fn with_caller_lock_evidence(mut self) -> Self {
        self.caller_lock_evidence = true;
        self
    }

    /// 只有明确解锁证据才允许触碰系统剪贴板。
    fn unlock_proven(&self) -> bool {
        match self.lock_probe.as_ref() {
            Some(probe) => probe.state() == SessionLockState::Unlocked,
            None => self.caller_lock_evidence,
        }
    }

    /// 当前绑定。
    pub fn binding(&self) -> Option<&ImageSyncBinding> {
        self.binding.as_ref()
    }

    /// 读取执行动作时使用的策略方向，供状态展示。
    pub fn direction(&self) -> taovm_transfer::ClipboardDirection {
        self.policy.direction
    }

    /// 当前图片适配器就绪状态；每次查询都重新读取适配器。
    pub fn clipboard_readiness(&self) -> ClipboardReadiness {
        self.clipboard().image_readiness()
    }

    /// 锁定共享适配器；poisoning 只可能来自外部 panic，恢复以避免死锁。
    fn clipboard(&self) -> MutexGuard<'_, Box<dyn TextClipboardIo>> {
        self.clipboard
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// 绑定已认证会话；必须协商 `clipboard_image` 能力。
    ///
    /// 与文本协调器不同，换绑时同时丢弃待确认列表与回环摘要，不让上一会话
    /// 的图片或摘要进入新会话。
    pub fn bind(&mut self, grant: &SessionGrant) -> Result<(), TextSyncError> {
        grant.validate()?;
        if !grant.has_capability(taovm_transfer::CAPABILITY_CLIPBOARD_IMAGE) {
            return Err(TextSyncError::NotReady(TextSyncBlocker::CapabilityMissing));
        }
        if self
            .binding
            .as_ref()
            .is_some_and(|binding| binding.session_id == grant.session_id)
        {
            return Ok(());
        }
        self.binding = Some(ImageSyncBinding {
            session_id: grant.session_id,
            local: grant.local,
            peer: grant.peer,
            role: grant.role,
        });
        self.pending.clear();
        self.pending_transfers.clear();
        self.last_sent_digest = None;
        self.last_applied_digest = None;
        self.last_rejection = None;
        self.local_failure = None;
        self.last_read_marker = None;
        self.baseline_pending = true;
        if !self.locked {
            let _ = self.prime_local();
        }
        Ok(())
    }

    /// 解绑并清空跟踪；不会触碰系统剪贴板。
    pub fn unbind(&mut self) {
        self.binding = None;
        self.pending.clear();
        self.pending_transfers.clear();
        self.last_sent_digest = None;
        self.last_applied_digest = None;
        self.last_seen_local_digest = None;
        self.baseline_pending = true;
        self.last_rejection = None;
        self.local_failure = None;
        self.last_read_marker = None;
    }

    /// 报告宿主窗口焦点；失焦立即取消待确认图片，重新聚焦只取基线。
    pub fn set_focus(
        &mut self,
        service: &mut TransferService,
        focused: bool,
    ) -> Result<usize, TextSyncError> {
        let lost = self.focused && !focused && self.binding.as_ref().is_some_and(is_host);
        let gained = !self.focused && focused;
        self.focused = focused;
        if gained {
            self.baseline_pending = true;
            self.last_read_marker = None;
            if self.binding.is_some() && !self.locked {
                let _ = self.prime_local();
            }
        }
        if lost {
            self.cancel_all(service)
        } else {
            Ok(0)
        }
    }

    /// 报告暂停/恢复；暂停取消滞留图片，恢复不回放暂停期间复制的内容。
    pub fn set_suspended(
        &mut self,
        service: &mut TransferService,
        suspended: bool,
    ) -> Result<usize, TextSyncError> {
        let entered = suspended && !self.suspended;
        let left = !suspended && self.suspended;
        self.suspended = suspended;
        if left {
            self.baseline_pending = true;
            self.last_read_marker = None;
            if self.binding.is_some() && !self.locked {
                let _ = self.prime_local();
            }
        }
        if entered {
            self.cancel_all(service)
        } else {
            Ok(0)
        }
    }

    /// 观察无内容变化标记；仅查询适配器计数/系统序号，不读图片正文。
    fn observe_local_marker(&self) -> Option<u64> {
        self.clipboard().image_change_marker()
    }

    /// 当前剪贴板是否应跳过读取：相同失败标记/退避中或上次成功读取后
    /// 剪贴板未变化时直接返回 None。
    fn skip_local_read(&mut self, marker: Option<u64>) -> bool {
        if let Some(failure) = self.local_failure.as_mut() {
            if failure.permanent && failure.marker.is_some() && marker == failure.marker {
                return true;
            }
            if failure.marker.is_some() && marker.is_some() && marker != failure.marker {
                self.local_failure = None;
                self.last_rejection = None;
            } else if failure.skip_polls > 0 {
                failure.skip_polls -= 1;
                return true;
            } else {
                // 退避结束重新读取前清掉旧失败提示；若本次仍失败会重新记录。
                self.local_failure = None;
                self.last_rejection = None;
            }
        }
        marker.is_some() && self.last_read_marker == marker
    }

    /// 记录一次本地读取/校验/摘要失败；永久拒绝保留到剪贴板变化，瞬时
    /// 失败按退避轮数限流，均写稳定原因码供状态展示。
    fn record_local_failure(&mut self, error: &TextSyncError, marker: Option<u64>) {
        let permanent = !error.is_transient();
        self.last_rejection = Some(error.code());
        self.last_read_marker = None;
        self.local_failure = Some(LocalImageFailure {
            marker,
            permanent,
            skip_polls: if permanent {
                LOCAL_IMAGE_PERMANENT_BACKOFF_POLLS
            } else {
                LOCAL_IMAGE_TRANSIENT_BACKOFF_POLLS
            },
        });
    }

    /// 读取并计算本地图片的统一观测：校验、像素摘要与前后标记判断只在
    /// 这里实现，基线/轮询及所有适配器（有/无标记）共用，避免摘要口径漂移。
    fn read_local_image(&mut self) -> Result<LocalImageRead, TextSyncError> {
        let marker_before = self.observe_local_marker();
        if self.skip_local_read(marker_before) {
            return Ok(LocalImageRead::Skipped);
        }
        let current = self.clipboard().read_image();
        let bytes = match current {
            Ok(Some(bytes)) => bytes,
            Ok(None) => {
                if self.local_failure.take().is_some() {
                    self.last_rejection = None;
                }
                self.last_read_marker = self.stable_marker(marker_before);
                self.last_seen_local_digest = None;
                return Ok(LocalImageRead::Empty);
            }
            Err(error) => {
                let error = map_local_adapter_error(error.reason());
                self.record_local_failure(&error, marker_before);
                return Err(error);
            }
        };
        if let Err(error) = validate_png(&bytes, self.limits.max_clipboard_image_bytes) {
            let error = map_png_error(error);
            self.record_local_failure(&error, marker_before);
            return Err(error);
        }
        let digest = match self.digest_image(&bytes) {
            Ok(digest) => digest,
            Err(error) => {
                self.record_local_failure(&error, marker_before);
                return Err(error);
            }
        };
        let recovered = self.local_failure.take().is_some();
        let marker = self.stable_marker(marker_before);
        self.last_read_marker = marker;
        Ok(LocalImageRead::Image {
            bytes,
            digest,
            marker,
            recovered,
        })
    }

    /// 只有读取前后变化标记一致才缓存该标记；延迟渲染等读取期变化返回
    /// None 让下一轮重读一次，不能把未读的新内容误当作已读。
    fn stable_marker(&self, before: Option<u64>) -> Option<u64> {
        let after = self.observe_local_marker();
        if before == after { before } else { None }
    }

    /// 把当前系统剪贴板图片记为基线，不产生发送；历史图片不会被补发。
    pub fn prime_local(&mut self) -> Result<(), TextSyncError> {
        if !self.unlock_proven() {
            return Err(TextSyncError::NotReady(TextSyncBlocker::Locked));
        }
        // 图片未开启或当前角色只接收时不读取本地剪贴板；解锁/聚焦等生命
        // 周期事件也不能触碰一个从未获准发送的方向。
        if self.binding.as_ref().is_none_or(|binding| {
            !self.policy.allow_images || !self.policy.allows_send(binding.role)
        }) {
            return Ok(());
        }
        match self.read_local_image()? {
            LocalImageRead::Skipped => Ok(()),
            LocalImageRead::Empty => {
                self.last_seen_local_digest = None;
                self.last_rejection = None;
                self.baseline_pending = false;
                Ok(())
            }
            LocalImageRead::Image { digest, .. } => {
                // 基线必须与轮询使用同一适配器像素摘要；否则 Windows 对
                // 原始 PNG 字节与重编码像素摘要不同，会把历史图误判成新图。
                self.last_seen_local_digest = Some(digest);
                self.last_rejection = None;
                self.baseline_pending = false;
                Ok(())
            }
        }
    }

    /// 读取系统剪贴板图片并在真正变化时排入有界的图片附件传输。
    ///
    /// 未绑定、未开启图片、方向关闭、未聚焦/锁屏/暂停或适配器未就绪时不读取
    /// 系统剪贴板；首次解锁/聚焦/暂停恢复后的第一份图片只作基线。
    pub fn poll_local(
        &mut self,
        service: &mut TransferService,
    ) -> Result<Option<FileOffer>, TextSyncError> {
        let Some(binding) = self.binding.as_ref() else {
            return Ok(None);
        };
        // 方向/开关在 refresh 之前先做纯本地判断：只接收方向不能为了轮询去
        // 读系统剪贴板或触发解锁基线读取；这也不是需要上报的内容级错误。
        if !self.policy.allow_images || !self.policy.allows_send(binding.role) {
            return Ok(None);
        }
        self.refresh(service)?;
        if self.blocker().is_some() {
            return Ok(None);
        }
        let _ = self.refresh_lock(service)?;
        if self.locked {
            return Ok(None);
        }
        let (bytes, digest, marker, recovering) = match self.read_local_image()? {
            LocalImageRead::Skipped => return Ok(None),
            LocalImageRead::Empty => {
                self.last_seen_local_digest = None;
                self.last_rejection = None;
                return Ok(None);
            }
            LocalImageRead::Image {
                bytes,
                digest,
                marker,
                recovered,
            } => (bytes, digest, marker, recovered),
        };
        let unchanged = self.last_seen_local_digest == Some(digest);
        let previous = self.last_seen_local_digest;
        self.last_seen_local_digest = Some(digest);
        if recovering || !unchanged {
            self.last_rejection = None;
        }
        if self.baseline_pending {
            self.baseline_pending = false;
            self.last_rejection = None;
            return Ok(None);
        }
        if unchanged {
            return Ok(None);
        }
        match self.queue_image_with_digest(service, bytes, "clipboard.png", false, digest) {
            Ok(offer) => Ok(Some(offer)),
            Err(TextSyncError::Suppressed(_)) => Ok(None),
            Err(error) => {
                if error.is_transient() && !local_image_rejection_preserves_baseline(&error) {
                    // 瞬时忙/适配器竞态：恢复旧基线等待下一轮；同时记录退避，
                    // 防止同一失败内容每个 tick 重读重编码。
                    self.last_seen_local_digest = previous;
                    self.last_read_marker = None;
                    self.local_failure = Some(LocalImageFailure {
                        marker,
                        permanent: false,
                        skip_polls: LOCAL_IMAGE_TRANSIENT_BACKOFF_POLLS,
                    });
                } else {
                    // 锁屏/失焦/权限/策略等拒绝：保留当前摘要作为负基线，
                    // 恢复后同一份历史图片不会被自动补发；剪贴板变化标记与
                    // 摘要同时阻止下一 tick 重复读取。
                    self.last_rejection = Some(error.code());
                    self.last_read_marker = marker;
                }
                Err(error)
            }
        }
    }

    /// 读取适配器提供的稳定图片摘要；Windows 上是解码后的 RGBA 摘要。
    fn digest_image(&self, bytes: &[u8]) -> Result<Digest, TextSyncError> {
        self.clipboard()
            .image_digest(bytes)
            .map_err(|error| map_local_adapter_error(error.reason()))
    }

    /// 本端自动发送在准入后因瞬时忙/适配器错误失败时恢复摘要基线，并按
    /// 退避轮数限流重试；不用于锁屏/失焦等应作为历史基线保留的拒绝。
    pub fn on_local_send_failed(&mut self) {
        self.last_seen_local_digest = None;
        self.last_sent_digest = None;
        self.last_read_marker = None;
        let marker = self.observe_local_marker();
        self.local_failure = Some(LocalImageFailure {
            marker,
            permanent: false,
            skip_polls: LOCAL_IMAGE_TRANSIENT_BACKOFF_POLLS,
        });
    }

    /// 记录一次非瞬时本地发送拒绝原因码；保持当前摘要基线与读取标记，
    /// 以免同一内容重复发送或重复读取。
    pub fn note_local_rejection(&mut self, code: &'static str) {
        self.last_rejection = Some(code);
    }

    /// 在接收附件 offer/分块/提交前做图片准入；调用方必须先完成认证身份校验。
    ///
    /// 只检查状态与策略，不读剪贴板内容；锁屏/暂停/权限缺失/失焦都返回
    /// 稳定错误，使附件不会在接收端落盘或继续分块。
    pub fn precheck_attachment(
        &mut self,
        service: &mut TransferService,
        session: SessionId,
    ) -> Result<(), TextSyncError> {
        let Some(binding) = self.binding.clone() else {
            return Err(TextSyncError::NotReady(TextSyncBlocker::NotBound));
        };
        if binding.session_id != session.as_uuid() {
            return Err(TextSyncError::StaleSession {
                reason: "session does not match the image binding",
            });
        }
        self.refresh(service)?;
        if self.locked {
            return Err(TextSyncError::NotReady(TextSyncBlocker::Locked));
        }
        if self.suspended {
            return Err(TextSyncError::NotReady(TextSyncBlocker::Suspended));
        }
        if !self.policy.allow_images {
            return Err(TextSyncError::NotReady(TextSyncBlocker::ImagesDisabled));
        }
        if !self.policy.allows_receive(binding.role) {
            return Err(TextSyncError::DirectionDisabled);
        }
        if binding.role == Role::Host && !self.focused {
            return Err(TextSyncError::NotReady(TextSyncBlocker::Unfocused));
        }
        match self.clipboard_readiness() {
            ClipboardReadiness::Ready => {}
            ClipboardReadiness::PermissionRequired => {
                return Err(TextSyncError::NotReady(TextSyncBlocker::PermissionRequired));
            }
            ClipboardReadiness::Busy => {
                return Err(TextSyncError::NotReady(TextSyncBlocker::Busy));
            }
            ClipboardReadiness::AdapterUnavailable => {
                return Err(TextSyncError::NotReady(TextSyncBlocker::AdapterUnavailable));
            }
        }
        if !self.unlock_proven() {
            return Err(TextSyncError::NotReady(TextSyncBlocker::Locked));
        }
        Ok(())
    }

    /// 校验并准入一份图片，创建待传输的附件 offer。
    ///
    /// 顺序：先做绑定/策略/上限/PNG 校验等纯本地检查，再刷新锁屏与权限；这样
    /// 注定被拒绝的图片不会因为解锁转换触发一次剪贴板读取。显式发送只跳过
    /// 回环/重复窗口，其他准入与上限全部保留。
    pub fn queue_image(
        &mut self,
        service: &mut TransferService,
        bytes: Vec<u8>,
        name: &str,
        explicit: bool,
    ) -> Result<FileOffer, TextSyncError> {
        let Some(binding) = self.binding.as_ref() else {
            return Err(TextSyncError::NotReady(TextSyncBlocker::NotBound));
        };
        let role = binding.role;
        if !self.policy.allow_images {
            return Err(TextSyncError::NotReady(TextSyncBlocker::ImagesDisabled));
        }
        if !self.policy.allows_send(role) {
            return Err(TextSyncError::DirectionDisabled);
        }
        let limit = self.limits.max_clipboard_image_bytes;
        if bytes.len() as u64 > limit {
            return Err(TextSyncError::LimitExceeded {
                limit: "clipboard_image_bytes",
            });
        }
        validate_png(&bytes, limit).map_err(map_png_error)?;
        let digest = self.digest_image(&bytes)?;
        self.queue_image_with_digest(service, bytes, name, explicit, digest)
    }

    /// 已校验并已计算稳定摘要的图片准入；只差刷新、去环与创建附件传输。
    fn queue_image_with_digest(
        &mut self,
        service: &mut TransferService,
        bytes: Vec<u8>,
        name: &str,
        explicit: bool,
        digest: Digest,
    ) -> Result<FileOffer, TextSyncError> {
        let Some(binding) = self.binding.as_ref() else {
            return Err(TextSyncError::NotReady(TextSyncBlocker::NotBound));
        };
        let role = binding.role;
        let session = SessionId::new(binding.session_id)?;
        if !self.policy.allow_images {
            return Err(TextSyncError::NotReady(TextSyncBlocker::ImagesDisabled));
        }
        if !self.policy.allows_send(role) {
            return Err(TextSyncError::DirectionDisabled);
        }
        let name = FileName::parse(name)?;
        self.refresh(service)?;
        if let Some(blocker) = self.blocker() {
            return Err(TextSyncError::NotReady(blocker));
        }
        if !explicit {
            if self
                .last_applied_digest
                .is_some_and(|applied| applied == digest)
            {
                self.suppressed = self.suppressed.saturating_add(1);
                return Err(TextSyncError::Suppressed(SuppressionReason::Echo));
            }
            if self.last_sent_digest.is_some_and(|sent| sent == digest) {
                self.suppressed = self.suppressed.saturating_add(1);
                return Err(TextSyncError::Suppressed(SuppressionReason::Duplicate));
            }
        }
        if self
            .last_applied_digest
            .is_some_and(|applied| applied != digest)
        {
            self.last_applied_digest = None;
        }
        let offer = service.begin_attachment_send(session, AttachmentKind::Image, name, bytes)?;
        self.pending_transfers.insert(offer.transfer_id);
        self.last_sent_digest = Some(digest);
        self.last_seen_local_digest = Some(digest);
        Ok(offer)
    }

    /// 附件提交后生成剪贴板 offer 时调用：把待传输条目标记为待回执。
    pub fn on_offer_created(&mut self, offer: &ClipboardOffer) {
        let transfer_id = match &offer.content {
            ClipboardContent::Image { attachment, .. } => Some(attachment.transfer_id),
            _ => None,
        };
        if let Some(transfer_id) = transfer_id {
            self.pending_transfers.remove(&transfer_id);
        }
        self.pending.insert(offer.content_id);
    }

    /// 附件传输在提交前失败/取消时移除待传输条目。
    pub fn on_transfer_cancelled(&mut self, transfer_id: Uuid) {
        self.pending_transfers.remove(&transfer_id);
    }

    /// 处理本端图片发送回执，移除 pending 跟踪。
    pub fn on_receipt(&mut self, outcome: &SendOutcome) {
        let content_id = match outcome {
            SendOutcome::Confirmed { content_id, .. }
            | SendOutcome::Rejected { content_id, .. }
            | SendOutcome::Preempted { content_id }
            | SendOutcome::Cancelled { content_id }
            | SendOutcome::Discarded { content_id, .. } => *content_id,
        };
        self.pending.remove(&content_id);
    }

    /// 报告系统锁屏状态；无证据的解锁声明被拒绝且保持锁定。
    pub fn set_locked(
        &mut self,
        service: &mut TransferService,
        locked: bool,
    ) -> Result<usize, TextSyncError> {
        if !locked && !self.unlock_proven() {
            self.locked = true;
            return Err(TextSyncError::NotReady(TextSyncBlocker::Locked));
        }
        let entered = locked && !self.locked;
        let left = !locked && self.locked;
        self.locked = locked;
        self.last_read_marker = None;
        if left {
            self.baseline_pending = true;
            if self.binding.is_some() && !self.locked {
                let _ = self.prime_local();
            }
        }
        if entered {
            self.cancel_all(service)
        } else {
            Ok(0)
        }
    }

    /// 修改方向/图片开关；旧策略下的待确认内容全部取消。
    pub fn set_policy(
        &mut self,
        service: &mut TransferService,
        policy: ClipboardPolicy,
    ) -> Result<usize, TextSyncError> {
        if self.policy == policy {
            return Ok(0);
        }
        let cancelled = self.cancel_all(service)?;
        self.policy = policy;
        // 策略变化后旧摘要失去意义：重新等待一份基线，避免关闭/切换方向
        // 期间剪贴板里的历史图片在重新开启时被自动发送。
        self.last_sent_digest = None;
        self.last_applied_digest = None;
        self.last_seen_local_digest = None;
        self.baseline_pending = true;
        self.last_rejection = None;
        self.local_failure = None;
        self.last_read_marker = None;
        Ok(cancelled)
    }

    /// 新会话接管当前通道；取消旧待确认并解绑。
    pub fn takeover(
        &mut self,
        service: &mut TransferService,
        new_session: Uuid,
    ) -> Result<usize, TextSyncError> {
        if self
            .binding
            .as_ref()
            .is_none_or(|binding| binding.session_id == new_session)
        {
            return Ok(0);
        }
        let cancelled = self.cancel_all(service)?;
        self.binding = None;
        self.pending.clear();
        self.pending_transfers.clear();
        self.last_rejection = None;
        self.local_failure = None;
        self.last_read_marker = None;
        Ok(cancelled)
    }

    /// 授权撤销：绑定涉及该机器时取消并解绑。
    pub fn revoke(
        &mut self,
        service: &mut TransferService,
        machine: Uuid,
    ) -> Result<usize, TextSyncError> {
        let affected = self.binding.as_ref().is_some_and(|binding| {
            binding.local.machine == machine || binding.peer.machine == machine
        });
        if !affected {
            return Ok(0);
        }
        let cancelled = self.cancel_all(service)?;
        self.binding = None;
        self.pending.clear();
        self.pending_transfers.clear();
        self.last_rejection = None;
        Ok(cancelled)
    }

    /// 代次变化：绑定不在当前代次时取消并解绑。
    pub fn generation_changed(
        &mut self,
        service: &mut TransferService,
        generation: u64,
    ) -> Result<usize, TextSyncError> {
        let stale = self
            .binding
            .as_ref()
            .is_some_and(|binding| binding.local.generation.get() != generation);
        if !stale {
            return Ok(0);
        }
        let cancelled = self.cancel_all(service)?;
        self.binding = None;
        self.pending.clear();
        self.pending_transfers.clear();
        self.last_rejection = None;
        Ok(cancelled)
    }

    /// 根据图片权限/锁屏状态清理滞留图片；Busy 保留 pending 以便重试。
    pub fn refresh(&mut self, service: &mut TransferService) -> Result<usize, TextSyncError> {
        let mut cancelled = self.refresh_lock(service)?;
        if self.binding.is_none() {
            return Ok(cancelled);
        }
        let readiness = self.clipboard().image_readiness();
        match readiness {
            ClipboardReadiness::PermissionRequired | ClipboardReadiness::AdapterUnavailable => {
                cancelled = cancelled.saturating_add(self.cancel_all(service)?);
            }
            ClipboardReadiness::Ready | ClipboardReadiness::Busy => {}
        }
        Ok(cancelled)
    }

    /// 每次读写前重查锁屏；Locked/Unknown 立即取消 pending，Unlocked 只重基线。
    fn refresh_lock(&mut self, service: &mut TransferService) -> Result<usize, TextSyncError> {
        let Some(probe) = self.lock_probe.as_ref() else {
            return Ok(0);
        };
        let locked = probe.state().blocks_sync();
        if locked == self.locked {
            return Ok(0);
        }
        let entered = locked;
        self.locked = locked;
        self.last_read_marker = None;
        if entered {
            self.cancel_all(service)
        } else {
            self.baseline_pending = true;
            if self.binding.is_some() {
                let _ = self.prime_local();
            }
            Ok(0)
        }
    }

    /// 取消全部待确认图片（含尚未提交的附件传输）。
    pub fn cancel_all(&mut self, service: &mut TransferService) -> Result<usize, TextSyncError> {
        let Some(binding) = self.binding.as_ref() else {
            self.pending.clear();
            self.pending_transfers.clear();
            return Ok(0);
        };
        let session = SessionId::new(binding.session_id)?;
        let content_ids: Vec<Uuid> = self.pending.iter().copied().collect();
        let transfer_ids: Vec<Uuid> = self.pending_transfers.iter().copied().collect();
        let mut cancelled = 0usize;
        for content_id in content_ids {
            match service.cancel_clipboard(session, content_id) {
                Ok(_) => cancelled = cancelled.saturating_add(1),
                Err(TransferError::SessionClosed | TransferError::InvalidState { .. }) => {}
                Err(error) => return Err(error.into()),
            }
        }
        for transfer_id in transfer_ids {
            match service.cancel_file(session, transfer_id) {
                Ok(_) => cancelled = cancelled.saturating_add(1),
                Err(
                    TransferError::TransferNotFound { .. }
                    | TransferError::SessionClosed
                    | TransferError::InvalidState { .. },
                ) => {}
                Err(error) => return Err(error.into()),
            }
        }
        self.pending.clear();
        self.pending_transfers.clear();
        self.cancelled = self.cancelled.saturating_add(cancelled as u64);
        Ok(cancelled)
    }

    /// 取消单条已生成的图片剪贴板 pending。
    pub fn cancel(
        &mut self,
        service: &mut TransferService,
        content_id: Uuid,
    ) -> Result<SendOutcome, TextSyncError> {
        let Some(binding) = self.binding.as_ref() else {
            return Err(TextSyncError::NotReady(TextSyncBlocker::NotBound));
        };
        if !self.pending.contains(&content_id) {
            return Err(TransferError::InvalidState {
                reason: "image content is not pending",
            }
            .into());
        }
        let session = SessionId::new(binding.session_id)?;
        let outcome = service.cancel_clipboard(session, content_id)?;
        self.pending.remove(&content_id);
        self.cancelled = self.cancelled.saturating_add(1);
        Ok(outcome)
    }

    /// 接收对端图片并写入系统落点；先核对身份再检查策略/锁屏/权限/焦点。
    pub fn receive(
        &mut self,
        service: &mut TransferService,
        session: SessionId,
        offer: ClipboardOffer,
    ) -> Result<ClipboardReceipt, TextSyncError> {
        let Some(binding) = self.binding.clone() else {
            return Err(TextSyncError::NotReady(TextSyncBlocker::NotBound));
        };
        if binding.session_id != session.as_uuid() {
            return Err(TextSyncError::StaleSession {
                reason: "session does not match the image binding",
            });
        }
        if offer.session_id != binding.session_id
            || offer.origin != binding.peer
            || offer.target != binding.local
        {
            return Err(TextSyncError::StaleSession {
                reason: "offer does not belong to the bound peers",
            });
        }
        if offer.content.kind() != taovm_transfer::ClipboardKind::Image {
            return Ok(ClipboardReceipt::rejected(
                &offer,
                RejectReason::UnsupportedCapability,
            ));
        }
        self.refresh(service)?;
        if self.locked || self.suspended {
            return Ok(reject_image_offer(
                service,
                session,
                offer,
                RejectReason::PolicyDenied,
            ));
        }
        if !self.policy.allow_images {
            return Ok(reject_image_offer(
                service,
                session,
                offer,
                RejectReason::PolicyDenied,
            ));
        }
        match self.clipboard_readiness() {
            ClipboardReadiness::Ready => {}
            ClipboardReadiness::Busy => {
                return Ok(reject_image_offer(
                    service,
                    session,
                    offer,
                    RejectReason::SinkUnavailable,
                ));
            }
            ClipboardReadiness::PermissionRequired | ClipboardReadiness::AdapterUnavailable => {
                return Ok(reject_image_offer(
                    service,
                    session,
                    offer,
                    RejectReason::PolicyDenied,
                ));
            }
        }
        if binding.role == Role::Host && !self.focused {
            return Ok(reject_image_offer(
                service,
                session,
                offer,
                RejectReason::FocusLost,
            ));
        }
        if !self.policy.allows_receive(binding.role) {
            return Ok(reject_image_offer(
                service,
                session,
                offer,
                RejectReason::PolicyDenied,
            ));
        }
        let _ = self.refresh_lock(service)?;
        if self.locked || self.suspended || !self.unlock_proven() {
            return Ok(reject_image_offer(
                service,
                session,
                offer,
                RejectReason::PolicyDenied,
            ));
        }
        let attachment_id = match &offer.content {
            ClipboardContent::Image { attachment, .. } => Some(attachment.transfer_id),
            _ => None,
        };
        let mut sink = ImageOnlySink {
            clipboard: &self.clipboard,
            limit: self.limits.max_clipboard_image_bytes,
            applied_digest: None,
        };
        let result = service.receive_clipboard(session, offer.clone(), &mut sink);
        match result {
            Ok(receipt) => {
                if receipt.status == taovm_transfer::ReceiptStatus::Applied {
                    let digest = sink
                        .applied_digest
                        .unwrap_or_else(|| offer.content_digest());
                    self.last_applied_digest = Some(digest);
                    self.last_seen_local_digest = Some(digest);
                    self.last_rejection = None;
                    self.applied = self.applied.saturating_add(1);
                } else if let Some(transfer_id) = attachment_id {
                    // 策略/重复/落点拒绝也必须移除已提交附件，否则锁屏或
                    // 权限缺失期间反复发送会占满 64 MiB 暂存配额并卡死后续同步。
                    let _ = service.discard_clipboard_attachment(session, transfer_id);
                }
                Ok(receipt)
            }
            Err(error) => {
                if let Some(transfer_id) = attachment_id {
                    let _ = service.discard_clipboard_attachment(session, transfer_id);
                }
                Err(error.into())
            }
        }
    }

    /// 当前状态；每次读取前刷新权限/锁屏并清理失效 pending。
    pub fn status(&mut self, service: &mut TransferService) -> TextSyncStatus {
        let _ = self.refresh(service);
        let blocker = self.blocker();
        Self::status_from(self, blocker)
    }

    /// 纯只读状态：不刷新/不取消/不取基线/不探测平台剪贴板；未探测就绪时
    /// 保持 `ready=false` 并使用 `ReadOnlySnapshot`，避免虚假可用。
    pub fn status_read_only(&self) -> TextSyncStatus {
        let blocker = self.blocker_read_only();
        Self::status_from(self, blocker)
    }

    /// 共用状态组装，保持文本/图片只读与普通路径的计数和字段一致。
    fn status_from(&self, blocker: Option<TextSyncBlocker>) -> TextSyncStatus {
        TextSyncStatus {
            ready: blocker.is_none(),
            blocker,
            direction: self.policy.direction,
            session_id: self.binding.as_ref().map(|binding| binding.session_id),
            peer_machine: self.binding.as_ref().map(|binding| binding.peer.machine),
            generation: self
                .binding
                .as_ref()
                .map(|binding| binding.local.generation.get()),
            pending: self.pending.len() + self.pending_transfers.len(),
            applied: self.applied,
            suppressed: self.suppressed,
            cancelled: self.cancelled,
            last_error: self.last_rejection,
        }
    }

    /// 纯读取阻塞判断：只凭内存状态，不触碰平台剪贴板/锁屏探测。
    fn blocker_read_only(&self) -> Option<TextSyncBlocker> {
        let Some(binding) = &self.binding else {
            return Some(TextSyncBlocker::NotBound);
        };
        if self.locked {
            return Some(TextSyncBlocker::Locked);
        }
        if self.suspended {
            return Some(TextSyncBlocker::Suspended);
        }
        if binding.role == Role::Host && !self.focused {
            return Some(TextSyncBlocker::Unfocused);
        }
        if self.policy.direction == taovm_transfer::ClipboardDirection::Off {
            return Some(TextSyncBlocker::DirectionDisabled);
        }
        if !self.policy.allow_images {
            return Some(TextSyncBlocker::ImagesDisabled);
        }
        Some(TextSyncBlocker::ReadOnlySnapshot)
    }

    /// 未就绪原因；不修改状态，供发送前快速判断。
    fn blocker(&self) -> Option<TextSyncBlocker> {
        let Some(binding) = &self.binding else {
            return Some(TextSyncBlocker::NotBound);
        };
        if self.locked {
            return Some(TextSyncBlocker::Locked);
        }
        if !self.unlock_proven() {
            return Some(TextSyncBlocker::Locked);
        }
        if self.suspended {
            return Some(TextSyncBlocker::Suspended);
        }
        match self.clipboard_readiness() {
            ClipboardReadiness::Ready => {}
            ClipboardReadiness::PermissionRequired => {
                return Some(TextSyncBlocker::PermissionRequired);
            }
            ClipboardReadiness::Busy => return Some(TextSyncBlocker::Busy),
            ClipboardReadiness::AdapterUnavailable => {
                return Some(TextSyncBlocker::AdapterUnavailable);
            }
        }
        if binding.role == Role::Host && !self.focused {
            return Some(TextSyncBlocker::Unfocused);
        }
        if self.policy.direction == taovm_transfer::ClipboardDirection::Off {
            return Some(TextSyncBlocker::DirectionDisabled);
        }
        if !self.policy.allow_images {
            return Some(TextSyncBlocker::ImagesDisabled);
        }
        None
    }

    /// 已抑制数量，供验收事件使用。
    pub fn suppressed(&self) -> u64 {
        self.suppressed
    }
}

impl fmt::Debug for ImageSync {
    /// 不输出图片字节、文件名或摘要。
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ImageSync")
            .field("direction", &self.policy.direction)
            .field("allow_images", &self.policy.allow_images)
            .field("bound", &self.binding.is_some())
            .field("focused", &self.focused)
            .field("locked", &self.locked)
            .field("suspended", &self.suspended)
            .field("pending", &self.pending.len())
            .field("pending_transfers", &self.pending_transfers.len())
            .field("applied", &self.applied)
            .field("suppressed", &self.suppressed)
            .field("cancelled", &self.cancelled)
            .finish()
    }
}

/// 只接受有界 PNG 图片的落点包装。
struct ImageOnlySink<'a> {
    clipboard: &'a SharedTextClipboard,
    limit: u64,
    /// 写入成功后由适配器计算的稳定像素摘要；用于下一轮本地轮询的
    /// 回环/重复抑制，不依赖平台重新编码后的 PNG 字节。
    applied_digest: Option<Digest>,
}

impl ClipboardSink for ImageOnlySink<'_> {
    /// 图片再次校验 PNG 后写入适配器并记录稳定摘要；文本/文件明确拒绝。
    fn apply(&mut self, content: AppliedClipboard) -> Result<(), SinkError> {
        let AppliedClipboard::Image(image) = content else {
            return Err(SinkError::new("image_sync_accepts_image_only"));
        };
        if image.mime != ImageMime::Png {
            return Err(SinkError::new("clipboard_image_format_unsupported"));
        }
        validate_png(&image.bytes, self.limit).map_err(|error| SinkError::new(error.code()))?;
        let mut clipboard = self
            .clipboard
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let digest = clipboard
            .image_digest(&image.bytes)
            .map_err(|error| SinkError::new(error.reason()))?;
        clipboard.write_image(&image.bytes)?;
        drop(clipboard);
        self.applied_digest = Some(digest);
        Ok(())
    }
}

/// 拒绝图片并立即回收已提交附件暂存；回执只带稳定原因。
fn reject_image_offer(
    service: &mut TransferService,
    session: SessionId,
    offer: ClipboardOffer,
    reason: RejectReason,
) -> ClipboardReceipt {
    let receipt = ClipboardReceipt::rejected(&offer, reason);
    if let ClipboardContent::Image { attachment, .. } = &offer.content {
        let _ = service.discard_clipboard_attachment(session, attachment.transfer_id);
    }
    receipt
}

/// PNG 校验错误 → 图片同步稳定错误。
fn map_png_error(error: PngError) -> TextSyncError {
    match error {
        PngError::TooLarge => TextSyncError::LimitExceeded {
            limit: "clipboard_image_bytes",
        },
        PngError::Dimensions | PngError::Invalid => TextSyncError::InvalidImage,
    }
}

/// 平台适配器读取/摘要错误 → 同步错误：内容超限/尺寸/编码无效保留为
/// 内容级拒绝，其余保持适配器原因码（忙/权限等可退避重试）。
fn map_local_adapter_error(reason: &'static str) -> TextSyncError {
    match reason {
        "clipboard_image_limit_exceeded" => TextSyncError::LimitExceeded {
            limit: "clipboard_image_bytes",
        },
        "clipboard_image_dimensions"
        | "clipboard_image_invalid"
        | "clipboard_image_encode_failed"
        | "clipboard_image_conversion_failed" => TextSyncError::InvalidImage,
        other => TextSyncError::Adapter { reason: other },
    }
}

/// 哪些发送拒绝必须在自动轮询中作为“历史基线”保留而不重试同一份图片。
///
/// 锁屏/失焦/暂停/权限/适配器不可用期间复制的内容不应在恢复后补发到
/// 对端剪贴板；忙/网络时序错误仍可退避重试。
fn local_image_rejection_preserves_baseline(error: &TextSyncError) -> bool {
    matches!(
        error,
        TextSyncError::NotReady(
            TextSyncBlocker::Locked
                | TextSyncBlocker::Unfocused
                | TextSyncBlocker::Suspended
                | TextSyncBlocker::PermissionRequired
                | TextSyncBlocker::AdapterUnavailable
        )
    )
}

/// 绑定角色是否为宿主。
fn is_host(binding: &ImageSyncBinding) -> bool {
    binding.role == Role::Host
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::textsync::{InMemoryTextClipboard, shared_text_clipboard};
    use std::sync::Mutex;
    use taovm_transfer::{ClipboardDirection, Generation, ServiceConfig};
    use tempfile::TempDir;

    /// 构造结构完整的最小合成 PNG；只用于测试，不访问真实剪贴板。
    fn synthetic_png_wh(width: u32, height: u32) -> Vec<u8> {
        fn crc32(bytes: &[u8]) -> u32 {
            let mut crc = 0xffff_ffffu32;
            for byte in bytes {
                crc ^= u32::from(*byte);
                for _ in 0..8 {
                    crc = if crc & 1 != 0 {
                        0xedb8_8320 ^ (crc >> 1)
                    } else {
                        crc >> 1
                    };
                }
            }
            !crc
        }
        fn push_chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
            out.extend_from_slice(&(data.len() as u32).to_be_bytes());
            out.extend_from_slice(kind);
            out.extend_from_slice(data);
            let mut input = Vec::with_capacity(4 + data.len());
            input.extend_from_slice(kind);
            input.extend_from_slice(data);
            out.extend_from_slice(&crc32(&input).to_be_bytes());
        }
        let mut png = Vec::new();
        png.extend_from_slice(&taovm_transfer::PNG_SIGNATURE);
        let mut ihdr = Vec::new();
        ihdr.extend_from_slice(&width.to_be_bytes());
        ihdr.extend_from_slice(&height.to_be_bytes());
        ihdr.extend_from_slice(&[8, 6, 0, 0, 0]);
        push_chunk(&mut png, b"IHDR", &ihdr);
        push_chunk(
            &mut png,
            b"IDAT",
            &[0x78, 0x9c, 0x03, 0x00, 0x00, 0x00, 0x00, 0x01],
        );
        push_chunk(&mut png, b"IEND", &[]);
        png
    }

    fn synthetic_png() -> Vec<u8> {
        synthetic_png_wh(1, 1)
    }

    fn test_service(root: &std::path::Path) -> TransferService {
        TransferService::new(ServiceConfig {
            staging_root: root.to_path_buf(),
            limits: TransferLimits::default(),
        })
        .unwrap()
    }

    fn grant(role: Role) -> SessionGrant {
        let host = Uuid::from_u128(0x1000);
        let guest = Uuid::from_u128(0x2000);
        let (local, peer) = match role {
            Role::Host => (host, guest),
            Role::Guest => (guest, host),
        };
        SessionGrant {
            session_id: Uuid::from_u128(0x3000),
            local: EndpointIdentity {
                machine: local,
                generation: Generation::new(1).unwrap(),
            },
            peer: EndpointIdentity {
                machine: peer,
                generation: Generation::new(1).unwrap(),
            },
            role,
            protocol_major: taovm_transfer::SUPPORTED_PROTOCOL_MAJOR,
            capabilities: vec![
                taovm_transfer::CAPABILITY_CLIPBOARD_IMAGE.to_owned(),
                taovm_transfer::CAPABILITY_FILE_TRANSFER.to_owned(),
            ],
        }
    }

    fn policy(allow_images: bool) -> ClipboardPolicy {
        ClipboardPolicy {
            direction: ClipboardDirection::Both,
            allow_text: true,
            allow_images,
            allow_files: false,
        }
    }

    fn ready_sync(clipboard: &Arc<Mutex<InMemoryTextClipboard>>, allow_images: bool) -> ImageSync {
        ImageSync::new(
            shared_text_clipboard(Arc::clone(clipboard)),
            policy(allow_images),
            TransferLimits::default(),
        )
        .unwrap()
        .with_caller_lock_evidence()
    }

    /// 纯只读图片状态不刷新权限/锁屏、不取消 pending、不读取平台剪贴板。
    #[test]
    fn status_read_only_never_touches_clipboard_or_refreshes() {
        let root = TempDir::new().unwrap();
        let mut service = test_service(root.path());
        let clipboard = Arc::new(Mutex::new(InMemoryTextClipboard::ready()));
        clipboard.lock().unwrap().set_image(synthetic_png());
        let mut sync = ready_sync(&clipboard, true);
        let grant = grant(Role::Host);
        sync.bind(&grant).unwrap();
        sync.set_focus(&mut service, true).unwrap();
        sync.set_locked(&mut service, false).unwrap();
        clipboard.lock().unwrap().clear();
        let status = sync.status_read_only();
        assert!(!status.ready);
        assert_eq!(status.blocker, Some(TextSyncBlocker::ReadOnlySnapshot));
        assert_eq!(clipboard.lock().unwrap().image_reads(), 0);
        assert_eq!(clipboard.lock().unwrap().image_writes(), 0);
    }

    /// 图片默认关闭：即使协商了能力，未开启图片策略时状态 blocker 明确且不碰剪贴板。
    #[test]
    fn images_disabled_is_default_and_never_touches_clipboard() {
        let root = TempDir::new().unwrap();
        let mut service = test_service(root.path());
        let clipboard = Arc::new(Mutex::new(InMemoryTextClipboard::ready()));
        clipboard.lock().unwrap().set_image(synthetic_png());
        let mut sync = ready_sync(&clipboard, false);
        let grant = grant(Role::Host);
        sync.bind(&grant).unwrap();
        sync.set_focus(&mut service, true).unwrap();
        sync.set_locked(&mut service, false).unwrap();
        let status = sync.status(&mut service);
        assert!(!status.ready);
        assert_eq!(status.blocker, Some(TextSyncBlocker::ImagesDisabled));
        assert!(matches!(
            sync.queue_image(&mut service, synthetic_png(), "a.png", true),
            Err(TextSyncError::NotReady(TextSyncBlocker::ImagesDisabled))
        ));
        // 图片关闭时解锁也不读取剪贴板。
        assert_eq!(clipboard.lock().unwrap().image_reads(), 0);
        assert_eq!(clipboard.lock().unwrap().image_writes(), 0);
    }

    /// 未证实解锁/权限缺失不读取也不写入，状态不能假装就绪。
    #[test]
    fn unproven_unlock_and_permission_never_read_or_write_images() {
        let root = TempDir::new().unwrap();
        let mut service = test_service(root.path());
        let clipboard = Arc::new(Mutex::new(InMemoryTextClipboard::new(
            ClipboardReadiness::PermissionRequired,
        )));
        clipboard.lock().unwrap().set_image(synthetic_png());
        let mut sync = ImageSync::new(
            shared_text_clipboard(Arc::clone(&clipboard)),
            policy(true),
            TransferLimits::default(),
        )
        .unwrap();
        sync.bind(&grant(Role::Guest)).unwrap();
        assert!(matches!(
            sync.set_locked(&mut service, false),
            Err(TextSyncError::NotReady(TextSyncBlocker::Locked))
        ));
        assert!(sync.poll_local(&mut service).unwrap().is_none());
        assert_eq!(clipboard.lock().unwrap().image_reads(), 0);
        assert_eq!(clipboard.lock().unwrap().image_writes(), 0);
        assert!(matches!(
            sync.queue_image(&mut service, synthetic_png(), "a.png", true),
            Err(TextSyncError::NotReady(TextSyncBlocker::Locked))
        ));
    }

    /// 历史图片只作基线；只有解锁/绑定后新变化的图片才会被准入。
    #[test]
    fn history_is_baseline_and_only_new_images_are_admitted() {
        let root = TempDir::new().unwrap();
        let mut service = test_service(root.path());
        let peer = Uuid::from_u128(0x2000);
        service.set_focus(peer).unwrap();
        let session = service
            .open_session(grant(Role::Host), taovm_transfer::SessionOptions::default())
            .unwrap();
        service.bind_focus(session).unwrap();
        service.set_clipboard_policy(session, policy(true)).unwrap();
        let clipboard = Arc::new(Mutex::new(InMemoryTextClipboard::ready()));
        let old = synthetic_png();
        clipboard.lock().unwrap().set_image(old);
        let mut sync = ready_sync(&clipboard, true);
        sync.bind(&grant(Role::Host)).unwrap();
        sync.set_focus(&mut service, true).unwrap();
        sync.set_locked(&mut service, false).unwrap();
        assert!(sync.poll_local(&mut service).unwrap().is_none());
        assert!(sync.status(&mut service).ready);

        // 同一份旧图片不会被当成新事件；换一张尺寸不同的合法 PNG 才准入。
        let new = synthetic_png_wh(2, 1);
        clipboard.lock().unwrap().set_image(new.clone());
        let offer = sync.poll_local(&mut service).unwrap().expect("new image");
        assert_eq!(
            offer.destination,
            taovm_transfer::Destination::Clipboard {
                attachment: AttachmentKind::Image,
            }
        );
        assert_eq!(sync.status(&mut service).pending, 1);
        let before = sync.suppressed();
        // 同一份内容再次读取不会重复构造传输；先恢复基线模拟“重复摘要”。
        clipboard.lock().unwrap().set_image(new);
        assert!(sync.poll_local(&mut service).unwrap().is_none());
        assert_eq!(sync.suppressed(), before);
        let cancelled = sync.cancel_all(&mut service).unwrap();
        assert!(cancelled >= 1);
        assert_eq!(sync.status(&mut service).pending, 0);
    }

    /// 图片字节必须是有界 PNG：非法/超限内容在创建传输前拒绝。
    #[test]
    fn invalid_or_oversized_images_are_rejected_before_staging() {
        let root = TempDir::new().unwrap();
        let mut service = test_service(root.path());
        let clipboard = Arc::new(Mutex::new(InMemoryTextClipboard::ready()));
        let mut sync = ready_sync(&clipboard, true);
        sync.bind(&grant(Role::Guest)).unwrap();
        sync.set_locked(&mut service, false).unwrap();
        assert!(matches!(
            sync.queue_image(&mut service, b"not-png".to_vec(), "bad.png", true),
            Err(TextSyncError::InvalidImage)
        ));
        let mut huge = synthetic_png();
        huge.extend_from_slice(&[0u8; 64]);
        assert!(matches!(
            sync.queue_image(&mut service, huge, "bad.png", true),
            Err(TextSyncError::InvalidImage)
        ));
        let png = synthetic_png();
        assert!(!png.is_empty());
    }

    /// 超限/损坏图片被拒绝一次后，同一剪贴板变化标记下不再重复读取或
    /// 重编码；只有出现新的复制事件后才重新尝试。
    #[test]
    fn rejected_local_image_is_not_reread_until_clipboard_changes() {
        let root = TempDir::new().unwrap();
        let mut service = test_service(root.path());
        let fact = grant(Role::Guest);
        let session = service
            .open_session(fact.clone(), taovm_transfer::SessionOptions::default())
            .unwrap();
        service.set_clipboard_policy(session, policy(true)).unwrap();
        let clipboard = Arc::new(Mutex::new(InMemoryTextClipboard::ready()));
        let mut sync = ready_sync(&clipboard, true);
        sync.bind(&fact).unwrap();
        sync.set_focus(&mut service, true).unwrap();
        sync.set_locked(&mut service, false).unwrap();
        let baseline_reads = clipboard.lock().unwrap().image_reads();

        clipboard
            .lock()
            .unwrap()
            .set_image(synthetic_png_wh(8193, 1));
        let error = sync.poll_local(&mut service).unwrap_err();
        assert_eq!(error.code(), "invalid_content");
        assert_eq!(clipboard.lock().unwrap().image_reads(), baseline_reads + 1);
        assert_eq!(
            sync.status(&mut service).last_error,
            Some("invalid_content")
        );
        for _ in 0..8 {
            assert!(sync.poll_local(&mut service).unwrap().is_none());
        }
        assert_eq!(
            clipboard.lock().unwrap().image_reads(),
            baseline_reads + 1,
            "same clipboard content must not be read/re-encoded every tick"
        );
        assert_eq!(
            sync.status(&mut service).last_error,
            Some("invalid_content")
        );

        clipboard.lock().unwrap().set_image(synthetic_png_wh(2, 1));
        let offer = sync
            .poll_local(&mut service)
            .unwrap()
            .expect("new copy event after rejection must be retried");
        assert_eq!(
            offer.destination,
            taovm_transfer::Destination::Clipboard {
                attachment: AttachmentKind::Image,
            }
        );
        assert_eq!(clipboard.lock().unwrap().image_reads(), baseline_reads + 2);
        assert_eq!(sync.status(&mut service).last_error, None);
    }

    /// 平台读取阶段的上限拒绝只报告一次；瞬时忙错误按退避限流而不是每
    /// tick 重读，新复制事件可立即重新尝试。
    #[test]
    fn local_image_read_failures_are_rate_limited_and_new_copy_recovers() {
        let root = TempDir::new().unwrap();
        let mut service = test_service(root.path());
        let fact = grant(Role::Guest);
        let session = service
            .open_session(fact.clone(), taovm_transfer::SessionOptions::default())
            .unwrap();
        service.set_clipboard_policy(session, policy(true)).unwrap();
        let clipboard = Arc::new(Mutex::new(InMemoryTextClipboard::ready()));
        let mut sync = ready_sync(&clipboard, true);
        sync.bind(&fact).unwrap();
        sync.set_focus(&mut service, true).unwrap();
        sync.set_locked(&mut service, false).unwrap();
        let baseline_reads = clipboard.lock().unwrap().image_reads();

        clipboard.lock().unwrap().set_image(synthetic_png_wh(3, 1));
        clipboard
            .lock()
            .unwrap()
            .fail_next_image_read("clipboard_image_limit_exceeded");
        let error = sync.poll_local(&mut service).unwrap_err();
        assert_eq!(error.code(), "limit_exceeded");
        assert_eq!(clipboard.lock().unwrap().image_reads(), baseline_reads + 1);
        assert_eq!(sync.status(&mut service).last_error, Some("limit_exceeded"));
        for _ in 0..10 {
            assert!(sync.poll_local(&mut service).unwrap().is_none());
        }
        assert_eq!(
            clipboard.lock().unwrap().image_reads(),
            baseline_reads + 1,
            "permanent limit rejection must not reread the same clipboard image"
        );

        clipboard.lock().unwrap().set_image(synthetic_png_wh(4, 1));
        clipboard
            .lock()
            .unwrap()
            .fail_next_image_read("clipboard_busy");
        let error = sync.poll_local(&mut service).unwrap_err();
        assert_eq!(error.code(), "clipboard_busy");
        assert_eq!(clipboard.lock().unwrap().image_reads(), baseline_reads + 2);
        for _ in 0..5 {
            assert!(sync.poll_local(&mut service).unwrap().is_none());
        }
        assert_eq!(
            clipboard.lock().unwrap().image_reads(),
            baseline_reads + 2,
            "transient failure must be throttled during backoff"
        );
        let offer = sync
            .poll_local(&mut service)
            .unwrap()
            .expect("retry after bounded backoff must succeed");
        assert_eq!(
            offer.destination,
            taovm_transfer::Destination::Clipboard {
                attachment: AttachmentKind::Image,
            }
        );
        assert_eq!(clipboard.lock().unwrap().image_reads(), baseline_reads + 3);
        assert_eq!(sync.status(&mut service).last_error, None);
    }

    /// 基线与轮询必须共用适配器像素摘要；无标记适配器、读取期间标记推进
    /// （延迟渲染）都不得把历史图片在解锁/聚焦后补发，新复制仍可准入。
    #[test]
    fn baseline_and_poll_share_pixel_digest_for_marker_variants() {
        let root = TempDir::new().unwrap();
        for role in [Role::Guest, Role::Host] {
            for (no_marker, delayed_render) in [(true, false), (false, true)] {
                let dir = TempDir::new_in(root.path()).unwrap();
                let mut service = test_service(dir.path());
                let fact = grant(role);
                if role == Role::Host {
                    service.set_focus(Uuid::from_u128(0x2000)).unwrap();
                }
                let session = service
                    .open_session(fact.clone(), taovm_transfer::SessionOptions::default())
                    .unwrap();
                if role == Role::Host {
                    service.bind_focus(session).unwrap();
                }
                service.set_clipboard_policy(session, policy(true)).unwrap();
                let clipboard = Arc::new(Mutex::new(InMemoryTextClipboard::ready()));
                {
                    let mut clipboard = clipboard.lock().unwrap();
                    clipboard.use_distinct_pixel_digest();
                    clipboard.set_image(synthetic_png_wh(4, 3));
                    if no_marker {
                        clipboard.disable_image_change_marker();
                    }
                    if delayed_render {
                        clipboard.bump_marker_on_next_image_read();
                    }
                }
                let mut sync = ready_sync(&clipboard, true);
                sync.bind(&fact).unwrap();
                sync.set_focus(&mut service, true).unwrap();
                // 解锁触发 prime_local 基读取；像素摘要口径与轮询一致。
                sync.set_locked(&mut service, false).unwrap();
                assert!(
                    sync.poll_local(&mut service).unwrap().is_none(),
                    "historical baseline must not replay (role={role:?}, no_marker={no_marker}, delayed={delayed_render})"
                );
                assert_eq!(sync.status(&mut service).pending, 0);

                // 之后的新复制事件仍能被识别并准入，不退化为永久停滞。
                clipboard.lock().unwrap().set_image(synthetic_png_wh(5, 3));
                let offer = sync
                    .poll_local(&mut service)
                    .unwrap()
                    .expect("new copy after baseline must be admitted");
                assert_eq!(
                    offer.destination,
                    taovm_transfer::Destination::Clipboard {
                        attachment: AttachmentKind::Image,
                    }
                );
                let _ = sync.cancel_all(&mut service);
            }
        }
    }

    /// 旧会话/别的机器的图片 offer 在触碰适配器前返回拒绝，不读取也不写入。
    #[test]
    fn stale_image_offer_never_touches_the_adapter() {
        let root = TempDir::new().unwrap();
        let mut service = test_service(root.path());
        let clipboard = Arc::new(Mutex::new(InMemoryTextClipboard::ready()));
        let mut sync = ready_sync(&clipboard, true);
        sync.bind(&grant(Role::Guest)).unwrap();
        let offer = ClipboardOffer {
            session_id: Uuid::from_u128(0x9999),
            content_id: Uuid::new_v4(),
            origin: grant(Role::Host).local,
            target: grant(Role::Guest).local,
            content: ClipboardContent::Image {
                mime: ImageMime::Png,
                attachment: taovm_transfer::AttachmentRef {
                    transfer_id: Uuid::new_v4(),
                    name: FileName::parse("a.png").unwrap(),
                    byte_len: 1,
                    digest: Digest::of_bytes(&[1]),
                },
            },
        };
        let error = sync
            .receive(
                &mut service,
                SessionId::new(Uuid::from_u128(0x3000)).unwrap(),
                offer,
            )
            .unwrap_err();
        assert_eq!(error.code(), "stale_session");
        assert_eq!(clipboard.lock().unwrap().image_reads(), 0);
        assert_eq!(clipboard.lock().unwrap().image_writes(), 0);
    }

    /// Debug 不得输出图片字节或文件名。
    #[test]
    fn debug_never_prints_image_bytes_or_name() {
        let clipboard = Arc::new(Mutex::new(InMemoryTextClipboard::ready()));
        let sync = ready_sync(&clipboard, true);
        let rendered = format!("{sync:?}");
        assert!(!rendered.contains("PNG"));
        assert!(!rendered.contains("clipboard.png"));
    }

    /// 递归统计测试目录内普通文件数量；验证拒绝后暂存已删除。
    fn count_files(path: &std::path::Path) -> usize {
        let Ok(entries) = std::fs::read_dir(path) else {
            return 0;
        };
        let mut total = 0usize;
        for entry in entries.flatten() {
            let Ok(file_type) = entry.file_type() else {
                continue;
            };
            if file_type.is_dir() {
                total += count_files(&entry.path());
            } else if file_type.is_file() {
                total += 1;
            }
        }
        total
    }

    /// 用同一套合成附件分块流程提交图片并返回剪贴板 offer。
    fn stage_image_offer(
        sender: &mut TransferService,
        sender_session: SessionId,
        receiver: &mut TransferService,
        receiver_session: SessionId,
        bytes: Vec<u8>,
    ) -> ClipboardOffer {
        let offer = sender
            .begin_attachment_send(
                sender_session,
                AttachmentKind::Image,
                FileName::parse("same.png").unwrap(),
                bytes,
            )
            .unwrap();
        receiver
            .validate_file_offer(receiver_session, &offer)
            .unwrap();
        receiver
            .accept_file(receiver_session, offer.clone())
            .unwrap();
        while let Some(chunk) = sender
            .next_chunk(sender_session, offer.transfer_id)
            .unwrap()
        {
            receiver.receive_chunk(receiver_session, chunk).unwrap();
        }
        sender
            .finish_send(sender_session, offer.transfer_id)
            .unwrap();
        let receipt = receiver
            .finish_file(receiver_session, offer.transfer_id)
            .unwrap();
        sender.confirm_commit(sender_session, receipt).unwrap();
        sender
            .send_image(sender_session, offer.transfer_id)
            .unwrap()
    }

    /// 只接收方向：解锁与本地轮询都不读取系统剪贴板，也不报内容级错误。
    #[test]
    fn receive_only_directions_never_read_local_clipboard_on_poll() {
        let root = TempDir::new().unwrap();
        for (index, (role, direction)) in [
            (Role::Guest, ClipboardDirection::HostToGuest),
            (Role::Host, ClipboardDirection::GuestToHost),
        ]
        .into_iter()
        .enumerate()
        {
            let dir = TempDir::new_in(root.path()).unwrap();
            let mut service = test_service(dir.path());
            let fact = grant(role);
            if role == Role::Host {
                service.set_focus(Uuid::from_u128(0x2000)).unwrap();
            }
            let session = service
                .open_session(fact.clone(), taovm_transfer::SessionOptions::default())
                .unwrap();
            if role == Role::Host {
                service.bind_focus(session).unwrap();
            }
            let receive_policy = ClipboardPolicy {
                direction,
                allow_text: true,
                allow_images: true,
                allow_files: false,
            };
            service
                .set_clipboard_policy(session, receive_policy.clone())
                .unwrap();
            let clipboard = Arc::new(Mutex::new(InMemoryTextClipboard::ready()));
            clipboard
                .lock()
                .unwrap()
                .set_image(synthetic_png_wh(index as u32 + 1, 1));
            let mut sync = ImageSync::new(
                shared_text_clipboard(Arc::clone(&clipboard)),
                receive_policy,
                TransferLimits::default(),
            )
            .unwrap()
            .with_caller_lock_evidence();
            sync.bind(&fact).unwrap();
            sync.set_focus(&mut service, true).unwrap();
            sync.set_locked(&mut service, false).unwrap();
            assert_eq!(clipboard.lock().unwrap().image_reads(), 0);
            assert!(sync.status(&mut service).ready);
            clipboard.lock().unwrap().set_image(synthetic_png_wh(7, 1));
            assert!(sync.poll_local(&mut service).unwrap().is_none());
            assert_eq!(clipboard.lock().unwrap().image_reads(), 0);
            assert!(matches!(
                sync.queue_image(&mut service, synthetic_png(), "a.png", true),
                Err(TextSyncError::DirectionDisabled)
            ));
            let _ = service.close_session(session);
        }
    }

    /// 被锁屏拒绝的图片附件必须立即删除暂存并释放配额；重复拒绝后解锁仍可接收。
    #[test]
    fn rejected_image_offer_discards_attachment_and_frees_quota() {
        let host_root = TempDir::new().unwrap();
        let guest_root = TempDir::new().unwrap();
        let limits = TransferLimits {
            max_clipboard_staging_entries: 1,
            max_clipboard_staging_bytes: 1024 * 1024,
            ..TransferLimits::default()
        };
        let mut host_service = TransferService::new(ServiceConfig {
            staging_root: host_root.path().to_path_buf(),
            limits,
        })
        .unwrap();
        let mut guest_service = test_service(guest_root.path());
        let host_grant = grant(Role::Host);
        let guest_grant = grant(Role::Guest);
        host_service.set_focus(Uuid::from_u128(0x2000)).unwrap();
        let host_session = host_service
            .open_session(
                host_grant.clone(),
                taovm_transfer::SessionOptions::default(),
            )
            .unwrap();
        host_service.bind_focus(host_session).unwrap();
        let guest_session = guest_service
            .open_session(
                guest_grant.clone(),
                taovm_transfer::SessionOptions::default(),
            )
            .unwrap();
        host_service
            .set_clipboard_policy(host_session, policy(true))
            .unwrap();
        guest_service
            .set_clipboard_policy(guest_session, policy(true))
            .unwrap();
        let clipboard = Arc::new(Mutex::new(InMemoryTextClipboard::ready()));
        let mut sync = ready_sync(&clipboard, true);
        sync.bind(&host_grant).unwrap();
        sync.set_focus(&mut host_service, true).unwrap();
        sync.set_locked(&mut host_service, false).unwrap();
        sync.set_locked(&mut host_service, true).unwrap();

        let png = synthetic_png_wh(2, 2);
        for _ in 0..2 {
            let offer = stage_image_offer(
                &mut guest_service,
                guest_session,
                &mut host_service,
                host_session,
                png.clone(),
            );
            let receipt = sync
                .receive(&mut host_service, host_session, offer)
                .unwrap();
            assert_eq!(receipt.status.reason(), Some(RejectReason::PolicyDenied));
            assert_eq!(count_files(host_root.path()), 0);
            assert_eq!(sync.status(&mut host_service).pending, 0);
        }
        assert_eq!(clipboard.lock().unwrap().image_writes(), 0);

        sync.set_locked(&mut host_service, false).unwrap();
        let offer = stage_image_offer(
            &mut guest_service,
            guest_session,
            &mut host_service,
            host_session,
            png.clone(),
        );
        let receipt = sync
            .receive(&mut host_service, host_session, offer)
            .unwrap();
        assert_eq!(receipt.status, taovm_transfer::ReceiptStatus::Applied);
        assert_eq!(clipboard.lock().unwrap().last_image(), Some(png.as_slice()));
        assert_eq!(count_files(host_root.path()), 0);
    }

    /// 合成重编码适配器：写回一张附加辅助块的等价 PNG（字节不同、像素相同）。
    #[derive(Clone)]
    struct ReencodingClipboard(Arc<Mutex<ReencodingInner>>);

    struct ReencodingInner {
        image: Option<Vec<u8>>,
        writes: usize,
        reads: usize,
    }

    impl ReencodingClipboard {
        /// 创建空的合成重编码适配器。
        fn new() -> Self {
            Self(Arc::new(Mutex::new(ReencodingInner {
                image: None,
                writes: 0,
                reads: 0,
            })))
        }

        /// 读取当前写入的（重编码后）PNG 字节。
        fn stored(&self) -> Option<Vec<u8>> {
            self.0.lock().unwrap().image.clone()
        }

        /// 图片成功写入次数。
        fn writes(&self) -> usize {
            self.0.lock().unwrap().writes
        }

        /// 图片读取次数。
        fn reads(&self) -> usize {
            self.0.lock().unwrap().reads
        }
    }

    /// 测试用 PNG 块 CRC32。
    fn crc32_for_test(bytes: &[u8]) -> u32 {
        let mut crc = 0xffff_ffffu32;
        for byte in bytes {
            crc ^= u32::from(*byte);
            for _ in 0..8 {
                crc = if crc & 1 != 0 {
                    0xedb8_8320 ^ (crc >> 1)
                } else {
                    crc >> 1
                };
            }
        }
        !crc
    }

    /// 构造一个完整的合成 PNG 块（含长度/类型/CRC）。
    fn png_chunk(kind: &[u8; 4], data: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(12 + data.len());
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        out.extend_from_slice(kind);
        out.extend_from_slice(data);
        let mut input = Vec::with_capacity(4 + data.len());
        input.extend_from_slice(kind);
        input.extend_from_slice(data);
        out.extend_from_slice(&crc32_for_test(&input).to_be_bytes());
        out
    }

    /// 在 IDAT 前插入一个合法辅助块，得到字节不同但像素相同的 PNG。
    fn reencode_png(png: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&png[..8]);
        let mut cursor = 8usize;
        while cursor + 12 <= png.len() {
            let length = u32::from_be_bytes([
                png[cursor],
                png[cursor + 1],
                png[cursor + 2],
                png[cursor + 3],
            ]) as usize;
            let kind = [
                png[cursor + 4],
                png[cursor + 5],
                png[cursor + 6],
                png[cursor + 7],
            ];
            if &kind == b"IDAT" {
                out.extend_from_slice(&png_chunk(b"tEXt", b"taovm\0synthetic"));
            }
            let end = cursor + 12 + length;
            out.extend_from_slice(&png[cursor..end]);
            cursor = end;
        }
        out
    }

    /// 仿真像素级摘要：忽略辅助块，只哈希 IHDR 与 IDAT 的块类型和数据。
    fn canonical_digest(png: &[u8]) -> Digest {
        let mut canonical = Vec::new();
        let mut cursor = 8usize;
        while cursor + 12 <= png.len() {
            let length = u32::from_be_bytes([
                png[cursor],
                png[cursor + 1],
                png[cursor + 2],
                png[cursor + 3],
            ]) as usize;
            let end = cursor + 12 + length;
            let kind = &png[cursor + 4..cursor + 8];
            if kind == b"IHDR" || kind == b"IDAT" {
                canonical.extend_from_slice(kind);
                canonical.extend_from_slice(&png[cursor + 8..cursor + 8 + length]);
            }
            cursor = end;
        }
        Digest::of_bytes(&canonical)
    }

    impl TextClipboardIo for ReencodingClipboard {
        fn write_text(&mut self, _text: &str) -> Result<(), SinkError> {
            Ok(())
        }

        fn read_text(&mut self) -> Result<Option<String>, SinkError> {
            Ok(None)
        }

        fn write_image(&mut self, png: &[u8]) -> Result<(), SinkError> {
            validate_png(png, TransferLimits::default().max_clipboard_image_bytes)
                .map_err(|error| SinkError::new(error.code()))?;
            let mut state = self.0.lock().unwrap();
            state.image = Some(reencode_png(png));
            state.writes = state.writes.saturating_add(1);
            Ok(())
        }

        fn read_image(&mut self) -> Result<Option<Vec<u8>>, SinkError> {
            let mut state = self.0.lock().unwrap();
            state.reads = state.reads.saturating_add(1);
            Ok(state.image.clone())
        }

        fn readiness(&self) -> ClipboardReadiness {
            ClipboardReadiness::Ready
        }

        fn image_readiness(&self) -> ClipboardReadiness {
            ClipboardReadiness::Ready
        }

        fn image_digest(&self, png: &[u8]) -> Result<Digest, SinkError> {
            Ok(canonical_digest(png))
        }
    }

    /// 接收后系统适配器重编码 PNG：同一像素的回写不应被当成新图片再次发送。
    #[test]
    fn reencoded_received_image_is_suppressed_as_echo() {
        let host_root = TempDir::new().unwrap();
        let guest_root = TempDir::new().unwrap();
        let mut host_service = test_service(host_root.path());
        let mut guest_service = test_service(guest_root.path());
        let host_grant = grant(Role::Host);
        let guest_grant = grant(Role::Guest);
        host_service.set_focus(Uuid::from_u128(0x2000)).unwrap();
        let host_session = host_service
            .open_session(
                host_grant.clone(),
                taovm_transfer::SessionOptions::default(),
            )
            .unwrap();
        host_service.bind_focus(host_session).unwrap();
        let guest_session = guest_service
            .open_session(
                guest_grant.clone(),
                taovm_transfer::SessionOptions::default(),
            )
            .unwrap();
        host_service
            .set_clipboard_policy(host_session, policy(true))
            .unwrap();
        guest_service
            .set_clipboard_policy(guest_session, policy(true))
            .unwrap();
        let original = synthetic_png_wh(3, 2);
        let offer = stage_image_offer(
            &mut host_service,
            host_session,
            &mut guest_service,
            guest_session,
            original.clone(),
        );
        let codec = ReencodingClipboard::new();
        let shared = shared_text_clipboard(codec.clone());
        let mut sync = ImageSync::new(shared, policy(true), TransferLimits::default())
            .unwrap()
            .with_caller_lock_evidence();
        sync.bind(&guest_grant).unwrap();
        sync.set_focus(&mut guest_service, true).unwrap();
        sync.set_locked(&mut guest_service, false).unwrap();
        let reads_after_unlock = codec.reads();
        let receipt = sync
            .receive(&mut guest_service, guest_session, offer)
            .unwrap();
        assert_eq!(receipt.status, taovm_transfer::ReceiptStatus::Applied);
        let stored = codec.stored().expect("adapter stored reencoded png");
        assert_ne!(stored, original, "adapter must re-encode the png bytes");
        assert_eq!(codec.writes(), 1);
        let reads_before_poll = codec.reads();
        let echoed = sync.poll_local(&mut guest_service).unwrap();
        assert!(
            echoed.is_none(),
            "re-encoded same pixels must be suppressed as echo, not re-sent"
        );
        assert_eq!(codec.reads(), reads_before_poll + 1);
        assert_eq!(codec.writes(), 1);
        assert_eq!(sync.status(&mut guest_service).pending, 0);
        let _ = reads_after_unlock;
    }
}
