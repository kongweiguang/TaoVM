// @author kongweiguang

//! 用户拖放上传的视图状态与通用面板（宿主 → 已认证来宾下载目录）。
//!
//! 这一层只做三件事：把 `ExternalPaths` 交给应用层专用拖放口预检、在用户
//! 确认后开始/轮询/取消作业、把真实进度与拒绝原因渲染成极简面板。它不自行
//! 读取或哈希宿主文件，不申请持久共享，也不复用 AI 控制通道的授权或策略；
//! 所有授权与目标拒绝都在应用/规则层完成。响应按代次丢弃，切换目标机器后
//! 旧机器的迟到结果不会覆盖新页面。

use std::sync::Arc;
use std::time::Duration;

use ::gpui::{
    AnyElement, AppContext as _, Context, ExternalPaths, IntoElement, ParentElement as _,
    SharedString, Styled as _, div, px,
};
use gpui_kit::component::{
    ActiveTheme as _, Disableable as _, Sizable as _, StyledExt as _,
    button::{Button, ButtonVariants as _},
    h_flex, v_flex,
};
use taovm_application::{
    GuestDropPhase, GuestDropPreview, GuestDropProgress, ServiceError, WorkbenchBackend,
    guest_drop_message,
};
use taovm_domain::MachineId;

/// 交付给后端清理的释放方式；只做同步、幂等的内存/状态收尾。
#[derive(Clone, Copy, PartialEq, Eq)]
enum DropCleanupMode {
    /// Queued 预览或已终态摘要：仅 dismiss，释放授权/回收摘要。
    ReleaseOnly,
    /// 正在传输/可能等待提交回执：先 cancel，终态后 dismiss；提交未决时
    /// 保留有界无授权终态摘要，绝不伪装成已清理。
    CancelThenDismiss,
}

/// 拖放作业的统一资源拥有者。
///
/// 为什么由 Drop 收尾：代理窗口被快照清理/代次重建等程序化路径直接
/// `remove_window` 时不会经过任何按钮回调；只有把后端清理绑定到视图字段的
/// 析构才能保证作业不随窗口消失而继续写来宾。Drop 内只调用同步、幂等的
/// 后端入口，重复调用安全；析构本身不依赖 GPUI executor，退出时也能跑完。
struct DropCleanupOwner {
    backend: Arc<dyn WorkbenchBackend>,
    machine: MachineId,
    job_id: String,
    mode: DropCleanupMode,
    fired: bool,
}

/// 幂等单次收尾闸：第一次调用置位并执行动作，后续调用/重复 Drop 直接忽略。
///
/// 为什么抽出来：按钮关闭、平台关闭钩子、程序化 remove_window 的视图析构
/// 与退出清理可能同帧多次到达；清理动作必须可重复触发但只实际执行一次。
pub(crate) fn run_cleanup_once(fired: &mut bool, action: impl FnOnce()) {
    if *fired {
        return;
    }
    *fired = true;
    action();
}

impl Drop for DropCleanupOwner {
    /// 视图销毁/owner 被替换时执行幂等收尾。
    fn drop(&mut self) {
        let backend = self.backend.clone();
        let machine = self.machine;
        let job_id = self.job_id.clone();
        let mode = self.mode;
        run_cleanup_once(&mut self.fired, move || {
            if mode == DropCleanupMode::CancelThenDismiss {
                if let Ok(progress) = backend.guest_drop_cancel(machine, &job_id) {
                    if matches!(
                        progress.phase,
                        GuestDropPhase::Completed
                            | GuestDropPhase::Cancelled
                            | GuestDropPhase::Failed
                    ) {
                        let _ = backend.guest_drop_dismiss(machine, &job_id);
                    }
                } else {
                    // 后端已不存在/已清理：dismiss 幂等处理，不阻断窗口销毁。
                    let _ = backend.guest_drop_dismiss(machine, &job_id);
                }
            } else {
                let _ = backend.guest_drop_dismiss(machine, &job_id);
            }
        });
    }
}

/// 拖放面板的单一次投放状态；只在视图内存在，不持久化任何路径或授权。
#[derive(Default)]
pub(crate) struct GuestDropUi {
    machine: Option<MachineId>,
    machine_name: String,
    preview: Option<GuestDropPreview>,
    progress: Option<GuestDropProgress>,
    error: Option<String>,
    busy: bool,
    generation: u64,
    poll_running: bool,
    /// 当前作业的统一清理拥有者；随视图析构自动幂等收尾。
    cleanup: Option<DropCleanupOwner>,
}

impl GuestDropUi {
    /// 视图是否有需要渲染的拖放面板。
    pub(crate) fn has_panel(&self) -> bool {
        self.preview.is_some() || self.progress.is_some() || self.error.is_some()
    }

    /// 绑定/更新当前作业拥有者；同一作业只更新释放方式，换作业时先析构
    /// 旧 owner 以同步收尾旧授权/摘要。
    fn attach_cleanup(
        &mut self,
        backend: Arc<dyn WorkbenchBackend>,
        machine: MachineId,
        job_id: String,
        mode: DropCleanupMode,
    ) {
        if let Some(owner) = self.cleanup.as_mut()
            && owner.machine == machine
            && owner.job_id == job_id
        {
            owner.mode = mode;
            return;
        }
        self.cleanup = Some(DropCleanupOwner {
            backend,
            machine,
            job_id,
            mode,
            fired: false,
        });
    }

    /// 按当前作业更新释放方式；没有 owner 时保持现状（由显式路径处理）。
    fn set_cleanup_mode(&mut self, job_id: &str, mode: DropCleanupMode) {
        if let Some(owner) = self.cleanup.as_mut()
            && owner.job_id == job_id
        {
            owner.mode = mode;
        }
    }

    /// 丢弃当前面板并递增代次，使所有在途预检/确认/轮询结果失效；旧 owner
    /// 析构同步释放旧作业或终态摘要。
    pub(crate) fn reset(&mut self) {
        self.generation = self.generation.wrapping_add(1);
        self.preview = None;
        self.progress = None;
        self.error = None;
        self.busy = false;
        self.poll_running = false;
        self.machine = None;
        self.machine_name.clear();
        self.cleanup = None;
    }

    /// 当前是否处于“等待确认或正在发送”的占用状态。
    fn active(&self) -> bool {
        self.preview.is_some()
            || self.progress.as_ref().is_some_and(|progress| {
                matches!(
                    progress.phase,
                    GuestDropPhase::Running | GuestDropPhase::Queued
                )
            })
    }
}

/// 视图接入拖放面板所需的最小接口；桌面向导、应用代理窗口和工作台共用同一
/// 套状态机，避免每个窗口各写一份可能漂移的取消/代次逻辑。
pub(crate) trait GuestDropHost: 'static + Sized {
    /// 取得本视图的拖放面板状态。
    fn guest_drop_ui(&mut self) -> &mut GuestDropUi;

    /// 视图持有的后端（已装配应用层用例）。
    fn guest_drop_backend(&self) -> Arc<dyn WorkbenchBackend>;

    /// 本次投放目标机器与展示名；没有选中/未就绪时返回 None。
    fn guest_drop_machine(&self) -> Option<(MachineId, String)>;

    /// 通知本视图重绘。
    fn guest_drop_notify(&mut self, cx: &mut Context<Self>);
}

/// 把应用层错误整理成面板文案：保留中文说明与可执行提示，不折叠成“失败”。
fn error_text(error: &ServiceError) -> String {
    match error.hint() {
        Some(hint) if !hint.is_empty() => format!("{}（{}）", error.message(), hint),
        _ => error.message().to_owned(),
    }
}

/// 预览摘要：用于纯逻辑测试与无障碍标签，明确显示目标机器、目录与计数。
pub(crate) fn drop_preview_summary(preview: &GuestDropPreview) -> String {
    format!(
        "拖放到「{}」的来宾{}：{} 个文件可发送，{} 个已拒绝",
        preview.machine_name,
        preview.directory_label,
        preview.files.len(),
        preview.rejected.len()
    )
}

/// 进度/终态的一行说明；只使用真实字段，不把未完成显示为成功。
pub(crate) fn drop_progress_line(progress: &GuestDropProgress) -> String {
    match progress.phase {
        GuestDropPhase::Queued => format!(
            "等待发送到「{}」的来宾{}：0/{}",
            progress.machine_name, progress.directory_label, progress.total_files
        ),
        GuestDropPhase::Running => {
            let file = progress.current_file.as_deref().unwrap_or("…");
            let percent = progress
                .current_bytes_sent
                .min(progress.current_bytes_total)
                .saturating_mul(100)
                .checked_div(progress.current_bytes_total)
                .unwrap_or(0) as u32;
            format!(
                "正在发送到「{}」的来宾{}：{}/{} · {}（{}%）",
                progress.machine_name,
                progress.directory_label,
                progress.completed_files,
                progress.total_files,
                file,
                percent
            )
        }
        GuestDropPhase::Completed => format!(
            "已发送到「{}」的来宾{}：{}/{} 个文件已提交并核对摘要",
            progress.machine_name,
            progress.directory_label,
            progress.completed_files,
            progress.total_files
        ),
        GuestDropPhase::Cancelled => {
            if progress.completed_files > 0 {
                format!(
                    "已取消发送到「{}」的来宾{}：已提交 {}/{} 个文件，其余未发送；未提交暂存已清理",
                    progress.machine_name,
                    progress.directory_label,
                    progress.completed_files,
                    progress.total_files
                )
            } else {
                format!(
                    "已取消发送到「{}」的来宾{}；未提交暂存已清理",
                    progress.machine_name, progress.directory_label
                )
            }
        }
        GuestDropPhase::Failed => {
            let reason = progress
                .message
                .clone()
                .or_else(|| progress.error.as_deref().map(guest_drop_message))
                .unwrap_or_else(|| "传输失败".to_owned());
            let prefix = if progress.completed_files > 0 {
                format!(
                    "已提交 {}/{} 个文件；",
                    progress.completed_files, progress.total_files
                )
            } else {
                String::new()
            };
            match progress.failed_file.as_deref() {
                Some(file) => format!("{prefix}发送「{file}」失败：{reason}"),
                None => format!("{prefix}发送失败：{reason}"),
            }
        }
    }
}

/// 处理一次外部文件拖放：先清理旧终态面板，再异步预检并等待用户确认。
///
/// 悬浮与预检都不创建传输；已有未完成任务时拒绝新投放，避免多批文件在
/// 同一会话队列里相互覆盖或取消错对象。
pub(crate) fn handle_external_paths<T: GuestDropHost>(
    this: &mut T,
    paths: &ExternalPaths,
    cx: &mut Context<T>,
) {
    let Some((machine, machine_name)) = this.guest_drop_machine() else {
        let ui = this.guest_drop_ui();
        ui.error = Some("先选择一台虚拟机，再把本地普通文件拖入窗口".to_owned());
        this.guest_drop_notify(cx);
        return;
    };
    let raw_paths: Vec<String> = paths
        .paths()
        .iter()
        .map(|path| path.to_string_lossy().into_owned())
        .collect();
    if raw_paths.is_empty() {
        return;
    }
    let backend = this.guest_drop_backend();
    let previous_terminal = {
        let ui = this.guest_drop_ui();
        if ui.active() || ui.busy {
            ui.error = Some("已有拖放上传任务，请先确认或取消当前任务".to_owned());
            this.guest_drop_notify(cx);
            return;
        }
        let previous = ui
            .progress
            .as_ref()
            .filter(|progress| {
                !matches!(
                    progress.phase,
                    GuestDropPhase::Running | GuestDropPhase::Queued
                )
            })
            .map(|progress| (progress.machine_id, progress.job_id.clone()));
        ui.reset();
        ui.machine = Some(machine);
        ui.machine_name = machine_name;
        ui.busy = true;
        previous
    };
    if let Some((old_machine, old_job)) = previous_terminal {
        let cleanup = backend.clone();
        cx.background_spawn(async move {
            let _ = cleanup.guest_drop_dismiss(old_machine, &old_job);
        })
        .detach();
    }
    let generation = this.guest_drop_ui().generation;
    let prepare_backend = backend.clone();
    let cleanup_backend = backend;
    let owner_backend = cleanup_backend.clone();
    cx.spawn(async move |weak, cx| {
        let result = cx
            .background_spawn(async move { prepare_backend.guest_drop_prepare(machine, raw_paths) })
            .await;
        // 预检响应到达时视图可能已切机/关闭：只要后端建立了 Queued 作业
        // 就必须显式释放，不能因为 UI 代次过期而留下授权与作业条目。
        let created = match &result {
            Ok(preview) => Some((preview.machine_id, preview.job_id.clone())),
            Err(_) => None,
        };
        let accepted = weak
            .update(cx, |this, cx| {
                let ui = this.guest_drop_ui();
                if ui.generation != generation {
                    return false;
                }
                ui.busy = false;
                match result {
                    Ok(preview) => {
                        ui.error = None;
                        ui.attach_cleanup(
                            owner_backend.clone(),
                            preview.machine_id,
                            preview.job_id.clone(),
                            DropCleanupMode::ReleaseOnly,
                        );
                        ui.preview = Some(preview);
                    }
                    Err(error) => {
                        ui.preview = None;
                        ui.progress = None;
                        ui.error = Some(error_text(&error));
                    }
                }
                this.guest_drop_notify(cx);
                true
            })
            .unwrap_or(false);
        if !accepted && let Some((preview_machine, preview_job)) = created {
            let _ = cx
                .background_spawn(async move {
                    cleanup_backend.guest_drop_dismiss(preview_machine, &preview_job)
                })
                .await;
        }
    })
    .detach();
}

/// 用户确认后开始发送，并启动有界间隔的进度轮询；取消按钮与轮询可同时使用。
pub(crate) fn confirm_drop<T: GuestDropHost>(this: &mut T, cx: &mut Context<T>) {
    let Some(preview) = this.guest_drop_ui().preview.clone() else {
        return;
    };
    if preview.files.is_empty() {
        return;
    }
    let machine = preview.machine_id;
    let job_id = preview.job_id.clone();
    let generation = this.guest_drop_ui().generation;
    let backend = this.guest_drop_backend();
    {
        let ui = this.guest_drop_ui();
        ui.attach_cleanup(
            backend.clone(),
            machine,
            job_id.clone(),
            DropCleanupMode::CancelThenDismiss,
        );
        ui.preview = None;
        ui.error = None;
        ui.busy = true;
        ui.poll_running = true;
        ui.progress = Some(GuestDropProgress {
            job_id: job_id.clone(),
            machine_id: machine,
            machine_name: preview.machine_name.clone(),
            directory_label: preview.directory_label.clone(),
            phase: GuestDropPhase::Queued,
            total_files: preview.files.len(),
            completed_files: 0,
            current_file: preview.files.first().map(|file| file.name.clone()),
            current_bytes_sent: 0,
            current_bytes_total: preview.files.first().map(|file| file.byte_len).unwrap_or(0),
            failed_file: None,
            error: None,
            message: None,
            cancelled: false,
        });
    }
    let confirm_backend = backend.clone();
    let cleanup_backend = backend.clone();
    let confirm_job = job_id.clone();
    let ui_job = job_id.clone();
    let cleanup_job = job_id.clone();
    cx.spawn(async move |weak, cx| {
        let result = cx
            .background_spawn(
                async move { confirm_backend.guest_drop_confirm(machine, &confirm_job) },
            )
            .await;
        let failed = result.is_err();
        let _ = weak.update(cx, |this, cx| {
            let ui = this.guest_drop_ui();
            if ui.generation != generation {
                return;
            }
            ui.busy = false;
            match result {
                Ok(progress) => {
                    let running = matches!(
                        progress.phase,
                        GuestDropPhase::Running | GuestDropPhase::Queued
                    );
                    ui.poll_running = running;
                    ui.set_cleanup_mode(
                        &ui_job,
                        if running {
                            DropCleanupMode::CancelThenDismiss
                        } else {
                            DropCleanupMode::ReleaseOnly
                        },
                    );
                    ui.progress = Some(progress);
                    ui.error = None;
                }
                Err(error) => {
                    ui.poll_running = false;
                    ui.set_cleanup_mode(&ui_job, DropCleanupMode::ReleaseOnly);
                    ui.progress = None;
                    ui.error = Some(error_text(&error));
                }
            }
            this.guest_drop_notify(cx);
        });
        if failed {
            // 确认失败时后端作业可能仍处于 Queued（例如另一窗口正在运行）；
            // 错误面板没有 progress/job_id，必须在这里释放授权并删除作业。
            let _ = cx
                .background_spawn(async move {
                    cleanup_backend.guest_drop_dismiss(machine, &cleanup_job)
                })
                .await;
        }
    })
    .detach();
    spawn_poll(this, cx, machine, job_id.clone(), generation, backend);
}

/// 进度轮询循环：每 120ms 读一次真实状态，终态或代次变化立即停止。
///
/// 轮询在后台执行器调用后端；UI 线程只更新面板。若用户切换机器或关闭面板，
/// 代次不匹配使旧响应被丢弃，不会把上一台机器的进度画到新目标上。
fn spawn_poll<T: GuestDropHost>(
    this: &mut T,
    cx: &mut Context<T>,
    machine: MachineId,
    job_id: String,
    generation: u64,
    backend: Arc<dyn WorkbenchBackend>,
) {
    let _ = this;
    cx.spawn(async move |weak, cx| {
        loop {
            cx.background_executor()
                .timer(Duration::from_millis(120))
                .await;
            let should_poll = match weak.update(cx, |this, _| {
                let ui = this.guest_drop_ui();
                if ui.generation != generation {
                    return false;
                }
                ui.progress.as_ref().is_some_and(|progress| {
                    progress.job_id == job_id
                        && matches!(
                            progress.phase,
                            GuestDropPhase::Running | GuestDropPhase::Queued
                        )
                })
            }) {
                Ok(value) => value,
                Err(_) => break,
            };
            if !should_poll {
                break;
            }
            let request = backend.clone();
            let poll_job = job_id.clone();
            let result = cx
                .background_spawn(async move { request.guest_drop_progress(machine, &poll_job) })
                .await;
            let keep_going = match weak.update(cx, |this, cx| {
                let ui = this.guest_drop_ui();
                if ui.generation != generation {
                    return false;
                }
                match result {
                    Ok(progress) => {
                        let running = matches!(
                            progress.phase,
                            GuestDropPhase::Running | GuestDropPhase::Queued
                        );
                        ui.set_cleanup_mode(
                            &job_id,
                            if running {
                                DropCleanupMode::CancelThenDismiss
                            } else {
                                DropCleanupMode::ReleaseOnly
                            },
                        );
                        ui.progress = Some(progress);
                        ui.error = None;
                        ui.poll_running = running;
                        this.guest_drop_notify(cx);
                        running
                    }
                    Err(error) => {
                        ui.set_cleanup_mode(&job_id, DropCleanupMode::ReleaseOnly);
                        ui.progress = None;
                        ui.error = Some(error_text(&error));
                        ui.poll_running = false;
                        this.guest_drop_notify(cx);
                        false
                    }
                }
            }) {
                Ok(value) => value,
                Err(_) => break,
            };
            if !keep_going {
                break;
            }
        }
    })
    .detach();
}

/// 取消当前投放：未确认预览直接释放授权；运行中作业请求后端取消并等待
/// 终态轮询收敛；同时保留目标机器标识，绝不改投到当前选中的其它机器。
pub(crate) fn cancel_drop<T: GuestDropHost>(this: &mut T, cx: &mut Context<T>) {
    let (machine, job_id, active, preview_only) = {
        let ui = this.guest_drop_ui();
        if let Some(preview) = ui.preview.take() {
            ui.error = None;
            ui.busy = false;
            (preview.machine_id, preview.job_id, false, true)
        } else if let Some(progress) = ui.progress.clone() {
            if matches!(
                progress.phase,
                GuestDropPhase::Running | GuestDropPhase::Queued
            ) {
                (progress.machine_id, progress.job_id, true, false)
            } else {
                (progress.machine_id, progress.job_id, false, false)
            }
        } else {
            ui.error = None;
            this.guest_drop_notify(cx);
            return;
        }
    };
    if !preview_only && !active {
        // 终态卡片上的“关闭”等价于取消路径里的清理：释放条目并收起面板。
        dismiss_drop(this, cx);
        return;
    }
    let backend = this.guest_drop_backend();
    let generation = this.guest_drop_ui().generation;
    if preview_only {
        cx.spawn(async move |weak, cx| {
            let _ = cx
                .background_spawn(async move { backend.guest_drop_dismiss(machine, &job_id) })
                .await;
            let _ = weak.update(cx, |this, cx| {
                let ui = this.guest_drop_ui();
                if ui.generation != generation {
                    return;
                }
                ui.error = None;
                ui.preview = None;
                ui.progress = None;
                ui.poll_running = false;
                this.guest_drop_notify(cx);
            });
        })
        .detach();
        return;
    }
    {
        let ui = this.guest_drop_ui();
        ui.busy = true;
    }
    cx.spawn(async move |weak, cx| {
        let request_job = job_id.clone();
        let result = cx
            .background_spawn(async move { backend.guest_drop_cancel(machine, &request_job) })
            .await;
        let _ = weak.update(cx, |this, cx| {
            let ui = this.guest_drop_ui();
            if ui.generation != generation {
                return;
            }
            ui.busy = false;
            match result {
                Ok(progress) => {
                    let running = matches!(
                        progress.phase,
                        GuestDropPhase::Running | GuestDropPhase::Queued
                    );
                    ui.poll_running = running;
                    ui.set_cleanup_mode(
                        &job_id,
                        if running {
                            DropCleanupMode::CancelThenDismiss
                        } else {
                            DropCleanupMode::ReleaseOnly
                        },
                    );
                    ui.progress = Some(progress);
                    ui.error = None;
                }
                Err(error) => {
                    ui.poll_running = false;
                    ui.set_cleanup_mode(&job_id, DropCleanupMode::ReleaseOnly);
                    ui.error = Some(error_text(&error));
                }
            }
            this.guest_drop_notify(cx);
        });
    })
    .detach();
}

/// 窗口关闭时释放本窗口持有的拖放作业：预览直接 dismiss，运行中发取消并
/// 尝试关闭条目；生成后台任务执行，不因视图析构而把后端作业留到配额上限。
///
/// 预检尚未返回的请求由预检回调在发现代次失效/视图销毁后 dismiss；服务端
/// 另有未确认预览 TTL 与作业上限兜底。
///
/// 注意：取消若发生在 FileFinish 已发出之后，后端会等待来宾提交回执而不
/// 立即删除传输，避免把可能已提交的文件谎报为已清理。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DropExitPlan {
    /// 未确认预览或终态面板：直接释放/删除后端条目。
    Dismiss { machine: MachineId, job_id: String },
    /// 正在运行的作业：先取消再尝试删除条目。
    CancelThenDismiss { machine: MachineId, job_id: String },
}

/// 纯函数推导退出清理动作，供视图关闭回调与回归测试共用。
///
/// 优先级：预览（Queued 授权）必须先释放；否则按运行态决定是否取消。
fn exit_plan(ui: &GuestDropUi) -> Option<DropExitPlan> {
    if let Some(preview) = ui.preview.as_ref() {
        return Some(DropExitPlan::Dismiss {
            machine: preview.machine_id,
            job_id: preview.job_id.clone(),
        });
    }
    let progress = ui.progress.as_ref()?;
    if matches!(
        progress.phase,
        GuestDropPhase::Running | GuestDropPhase::Queued
    ) {
        Some(DropExitPlan::CancelThenDismiss {
            machine: progress.machine_id,
            job_id: progress.job_id.clone(),
        })
    } else {
        Some(DropExitPlan::Dismiss {
            machine: progress.machine_id,
            job_id: progress.job_id.clone(),
        })
    }
}

pub(crate) fn release_on_exit<T: GuestDropHost>(this: &mut T, cx: &mut Context<T>) {
    let plan = exit_plan(this.guest_drop_ui());
    // 正常情况下作业由统一资源拥有者 Drop 同步收尾；仅旧测试/未绑定 owner
    // 的面板用 exit_plan 构造一次性 owner，仍走同一幂等清理路径。
    let fallback_backend = if this.guest_drop_ui().cleanup.is_none() && plan.is_some() {
        Some(this.guest_drop_backend())
    } else {
        None
    };
    {
        let ui = this.guest_drop_ui();
        ui.generation = ui.generation.wrapping_add(1);
        ui.preview = None;
        ui.progress = None;
        ui.error = None;
        ui.busy = false;
        ui.poll_running = false;
        ui.machine = None;
        ui.machine_name.clear();
        // 析构统一拥有者：同步 cancel/dismiss，重复调用安全。
        ui.cleanup = None;
    }
    if let (Some(plan), Some(backend)) = (plan, fallback_backend) {
        let owner = match plan {
            DropExitPlan::Dismiss { machine, job_id } => DropCleanupOwner {
                backend,
                machine,
                job_id,
                mode: DropCleanupMode::ReleaseOnly,
                fired: false,
            },
            DropExitPlan::CancelThenDismiss { machine, job_id } => DropCleanupOwner {
                backend,
                machine,
                job_id,
                mode: DropCleanupMode::CancelThenDismiss,
                fired: false,
            },
        };
        drop(owner);
    }
    let _ = cx;
}

/// 关闭终态/错误面板；若当前是运行中任务则走取消，不能把仍在发送的传输
/// 从界面上简单藏掉。
pub(crate) fn dismiss_drop<T: GuestDropHost>(this: &mut T, cx: &mut Context<T>) {
    let terminal: Option<(MachineId, String)> = {
        let ui = this.guest_drop_ui();
        if ui.active() || ui.busy {
            None
        } else if let Some(progress) = ui.progress.clone() {
            Some((progress.machine_id, progress.job_id))
        } else {
            ui.preview = None;
            ui.progress = None;
            ui.error = None;
            ui.machine = None;
            ui.machine_name.clear();
            ui.poll_running = false;
            None
        }
    };
    let Some((machine, job_id)) = terminal else {
        if this.guest_drop_ui().active() || this.guest_drop_ui().busy {
            cancel_drop(this, cx);
        } else {
            this.guest_drop_notify(cx);
        }
        return;
    };
    let generation = this.guest_drop_ui().generation;
    let backend = this.guest_drop_backend();
    {
        let ui = this.guest_drop_ui();
        ui.preview = None;
        ui.progress = None;
        ui.error = None;
        ui.machine = None;
        ui.machine_name.clear();
        ui.poll_running = false;
    }
    cx.spawn(async move |weak, cx| {
        let _ = cx
            .background_spawn(async move { backend.guest_drop_dismiss(machine, &job_id) })
            .await;
        let _ = weak.update(cx, |this, cx| {
            if this.guest_drop_ui().generation == generation {
                this.guest_drop_notify(cx);
            }
        });
    })
    .detach();
}

/// 机器选择变化时解绑旧目标：未确认预览释放授权，运行中作业发取消请求并
/// 让迟到响应按代次失效。这样切换/多虚拟机时不会把文件写到新选中的机器。
pub(crate) fn detach_on_machine_change<T: GuestDropHost>(
    this: &mut T,
    selected: Option<MachineId>,
    cx: &mut Context<T>,
) {
    let previous_machine = this.guest_drop_ui().machine;
    if previous_machine.is_none() || previous_machine == selected {
        return;
    }
    let busy_or_active = {
        let ui = this.guest_drop_ui();
        ui.busy || ui.active() || ui.progress.is_some()
    };
    if busy_or_active {
        // 对预览/运行中作业先取消；cancel_drop 内部会按旧 machine/job_id 请求，
        // 不读取当前选择，因此目标不会漂移。
        cancel_drop(this, cx);
    }
    {
        let ui = this.guest_drop_ui();
        ui.generation = ui.generation.wrapping_add(1);
        ui.preview = None;
        ui.progress = None;
        ui.error = None;
        ui.busy = false;
        ui.poll_running = false;
        ui.machine = None;
        ui.machine_name.clear();
        // 切机立即析构旧作业拥有者，不把旧目标授权留到视图销毁。
        ui.cleanup = None;
    }
    this.guest_drop_notify(cx);
}

/// 渲染极简拖放面板：确认、进度/取消与拒绝/失败原因都在同一块卡片内。
pub(crate) fn render_guest_drop_panel<T: GuestDropHost>(
    ui: &GuestDropUi,
    cx: &mut Context<T>,
) -> Option<AnyElement> {
    if !ui.has_panel() {
        return None;
    }
    let mut panel = v_flex()
        .mx_3()
        .my_2()
        .p_3()
        .gap_2()
        .rounded(px(8.))
        .border_1()
        .border_color(cx.theme().border)
        .bg(cx.theme().sidebar)
        .text_size(px(12.));
    if let Some(preview) = ui.preview.clone() {
        panel = panel
            .child(
                div()
                    .font_semibold()
                    .child(super::interop::drop_target_line(
                        &preview.machine_name,
                        &preview.directory_label,
                    )),
            )
            .child(
                div()
                    .text_color(cx.theme().muted_foreground)
                    .child(drop_preview_summary(&preview)),
            );
        for file in &preview.files {
            panel = panel.child(
                div()
                    .text_color(cx.theme().foreground)
                    .child(format!("• {}（{} 字节）", file.name, file.byte_len)),
            );
        }
        for rejected in &preview.rejected {
            panel = panel.child(div().text_color(cx.theme().danger).child(
                super::interop::drop_rejected_line(&rejected.name, &rejected.message),
            ));
        }
        panel = panel.child(
            h_flex()
                .gap_2()
                .child(
                    Button::new(SharedString::from("guest-drop-confirm"))
                        .primary()
                        .small()
                        .label("发送")
                        .disabled(preview.files.is_empty() || ui.busy)
                        .on_click(cx.listener(|this, _, _, cx| confirm_drop(this, cx))),
                )
                .child(
                    Button::new(SharedString::from("guest-drop-cancel"))
                        .secondary()
                        .small()
                        .label("取消")
                        .disabled(ui.busy)
                        .on_click(cx.listener(|this, _, _, cx| cancel_drop(this, cx))),
                ),
        );
    }
    if let Some(progress) = ui.progress.clone() {
        let running = matches!(
            progress.phase,
            GuestDropPhase::Running | GuestDropPhase::Queued
        );
        panel = panel
            .child(
                div()
                    .font_semibold()
                    .child(super::interop::drop_target_line(
                        &progress.machine_name,
                        &progress.directory_label,
                    )),
            )
            .child(div().child(drop_progress_line(&progress)));
        if running {
            panel = panel.child(
                Button::new(SharedString::from("guest-drop-running-cancel"))
                    .secondary()
                    .small()
                    .label("取消")
                    .disabled(ui.busy)
                    .on_click(cx.listener(|this, _, _, cx| cancel_drop(this, cx))),
            );
        } else {
            panel = panel.child(
                Button::new(SharedString::from("guest-drop-close"))
                    .secondary()
                    .small()
                    .label("关闭")
                    .on_click(cx.listener(|this, _, _, cx| dismiss_drop(this, cx))),
            );
        }
    }
    if let Some(error) = ui.error.clone() {
        panel = panel
            .child(div().text_color(cx.theme().danger).child(error))
            .child(
                Button::new(SharedString::from("guest-drop-error-close"))
                    .secondary()
                    .small()
                    .label("关闭")
                    .on_click(cx.listener(|this, _, _, cx| {
                        if this.guest_drop_ui().active() {
                            cancel_drop(this, cx);
                        } else {
                            dismiss_drop(this, cx);
                        }
                    })),
            );
    }
    Some(panel.into_any_element())
}

#[cfg(test)]
mod tests {
    use super::*;
    use taovm_application::{GuestDropFile, GuestDropRejected};

    fn machine() -> MachineId {
        MachineId::new_v4()
    }

    /// 预览摘要必须同时说明目标机器/目录、可发送与拒绝数量，不能在目标上含糊。
    #[test]
    fn preview_summary_names_machine_directory_and_counts() {
        let preview = GuestDropPreview {
            job_id: "job".to_owned(),
            machine_id: machine(),
            machine_name: "Ubuntu 测试机".to_owned(),
            directory_label: "下载目录".to_owned(),
            files: vec![GuestDropFile {
                name: "中文 名称.txt".to_owned(),
                byte_len: 12,
            }],
            rejected: vec![GuestDropRejected {
                name: "文件夹".to_owned(),
                code: "drop_directory".to_owned(),
                message: guest_drop_message("drop_directory"),
            }],
            total_bytes: 12,
        };
        let summary = drop_preview_summary(&preview);
        assert!(summary.contains("Ubuntu 测试机"));
        assert!(summary.contains("下载目录"));
        assert!(summary.contains("1 个文件可发送"));
        assert!(summary.contains("1 个已拒绝"));
    }

    /// 同名失败必须给出“不覆盖”的中文原因，不把已取消显示成成功。
    #[test]
    fn progress_lines_report_failure_cancel_and_success_truthfully() {
        let machine = machine();
        let base = GuestDropProgress {
            job_id: "job".to_owned(),
            machine_id: machine,
            machine_name: "测试机".to_owned(),
            directory_label: "下载目录".to_owned(),
            phase: GuestDropPhase::Failed,
            total_files: 1,
            completed_files: 0,
            current_file: None,
            current_bytes_sent: 0,
            current_bytes_total: 0,
            failed_file: Some("dup.txt".to_owned()),
            error: Some("already_exists".to_owned()),
            message: Some(guest_drop_message("already_exists")),
            cancelled: false,
        };
        let failed = drop_progress_line(&base);
        assert!(failed.contains("dup.txt"));
        assert!(failed.contains("已有同名文件"));
        assert!(failed.contains("不覆盖"));

        let mut cancelled = base.clone();
        cancelled.phase = GuestDropPhase::Cancelled;
        cancelled.cancelled = true;
        cancelled.error = None;
        cancelled.message = None;
        let line = drop_progress_line(&cancelled);
        assert!(line.contains("已取消"));
        assert!(!line.contains("已提交"));

        let mut completed = base;
        completed.phase = GuestDropPhase::Completed;
        completed.completed_files = 1;
        completed.failed_file = None;
        completed.error = None;
        completed.message = None;
        let line = drop_progress_line(&completed);
        assert!(line.contains("1/1"));
        assert!(line.contains("核对摘要"));
    }

    /// 面板重置必须推进代次，使旧机器的迟到响应无法写回新目标。
    #[test]
    fn reset_advances_generation_and_clears_target() {
        let mut ui = GuestDropUi {
            machine: Some(machine()),
            machine_name: "旧机器".to_owned(),
            error: Some("旧错误".to_owned()),
            ..Default::default()
        };
        let generation = ui.generation;
        ui.reset();
        assert_eq!(ui.generation, generation.wrapping_add(1));
        assert!(ui.machine.is_none());
        assert!(ui.machine_name.is_empty());
        assert!(!ui.has_panel());
    }

    /// 取消但已有文件提交时必须显示真实完成前缀，不能写成全部取消并清理。
    #[test]
    fn cancelled_progress_reports_committed_prefix() {
        let progress = GuestDropProgress {
            job_id: "job".to_owned(),
            machine_id: machine(),
            machine_name: "测试机".to_owned(),
            directory_label: "下载目录".to_owned(),
            phase: GuestDropPhase::Cancelled,
            total_files: 2,
            completed_files: 1,
            current_file: None,
            current_bytes_sent: 0,
            current_bytes_total: 0,
            failed_file: None,
            error: None,
            message: None,
            cancelled: true,
        };
        let line = drop_progress_line(&progress);
        assert!(line.contains("已提交 1/2"), "{line}");
        assert!(line.contains("其余未发送"), "{line}");
    }

    /// 失败分支也必须显示已提交前缀；部分提交后断线不能让用户误以为全未写入。
    #[test]
    fn failed_progress_reports_committed_prefix() {
        let progress = GuestDropProgress {
            job_id: "job".to_owned(),
            machine_id: machine(),
            machine_name: "测试机".to_owned(),
            directory_label: "下载目录".to_owned(),
            phase: GuestDropPhase::Failed,
            total_files: 2,
            completed_files: 1,
            current_file: None,
            current_bytes_sent: 0,
            current_bytes_total: 0,
            failed_file: Some("tail.bin".to_owned()),
            error: Some("session_closed_partial".to_owned()),
            message: Some(guest_drop_message("session_closed_partial")),
            cancelled: true,
        };
        let line = drop_progress_line(&progress);
        assert!(line.contains("已提交 1/2"), "{line}");
        assert!(line.contains("tail.bin"), "{line}");
        assert!(line.contains("已断开"), "{line}");
    }

    /// 退出清理计划：未确认预览必须 dismiss；运行中必须取消后关闭；终态只关闭。
    #[test]
    fn exit_plan_releases_preview_and_cancels_running_jobs() {
        let machine = machine();
        let preview_ui = GuestDropUi {
            preview: Some(GuestDropPreview {
                job_id: "preview".to_owned(),
                machine_id: machine,
                machine_name: "测试机".to_owned(),
                directory_label: "下载目录".to_owned(),
                files: vec![],
                rejected: vec![],
                total_bytes: 0,
            }),
            ..Default::default()
        };
        assert_eq!(
            exit_plan(&preview_ui),
            Some(DropExitPlan::Dismiss {
                machine,
                job_id: "preview".to_owned(),
            })
        );
        let running_progress = GuestDropProgress {
            job_id: "running".to_owned(),
            machine_id: machine,
            machine_name: "测试机".to_owned(),
            directory_label: "下载目录".to_owned(),
            phase: GuestDropPhase::Running,
            total_files: 1,
            completed_files: 0,
            current_file: None,
            current_bytes_sent: 0,
            current_bytes_total: 0,
            failed_file: None,
            error: None,
            message: None,
            cancelled: false,
        };
        let running_ui = GuestDropUi {
            progress: Some(running_progress.clone()),
            ..Default::default()
        };
        assert_eq!(
            exit_plan(&running_ui),
            Some(DropExitPlan::CancelThenDismiss {
                machine,
                job_id: "running".to_owned(),
            })
        );
        let done_ui = GuestDropUi {
            progress: Some(GuestDropProgress {
                phase: GuestDropPhase::Completed,
                job_id: "done".to_owned(),
                ..running_progress
            }),
            ..Default::default()
        };
        assert_eq!(
            exit_plan(&done_ui),
            Some(DropExitPlan::Dismiss {
                machine,
                job_id: "done".to_owned(),
            })
        );
    }

    /// 统一资源拥有者的幂等闸：重复触发只执行一次收尾动作。
    #[test]
    fn cleanup_once_runs_only_first_time() {
        let mut fired = false;
        let calls = std::rc::Rc::new(std::cell::Cell::new(0usize));
        let first = calls.clone();
        run_cleanup_once(&mut fired, move || first.set(first.get() + 1));
        let second = calls.clone();
        run_cleanup_once(&mut fired, move || second.set(second.get() + 1));
        assert_eq!(calls.get(), 1);
        assert!(fired);
    }

    /// 取消的稳定原因码都要有明确中文说明，不允许只显示裸码。
    #[test]
    fn drop_messages_cover_rejections_and_target_requirements() {
        for code in [
            "drop_directory",
            "drop_link_or_reparse",
            "drop_no_download_mount",
            "drop_download_mount_read_only",
            "already_exists",
            "session_closed",
        ] {
            let message = guest_drop_message(code);
            assert!(
                !message.contains("（"),
                "{code} fell back to raw code: {message}"
            );
        }
    }
}
