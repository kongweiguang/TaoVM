// @author kongweiguang
//!
//! 共享目录页（P14e）：宿主授权、配置候选与来宾文件服务状态。
//!
//! 设计原因与约束：
//! - 页面只读应用快照；“检查目录”只登记一次待确认请求，“确认允许”才是授权。
//!   配置里的路径永远不会因为被保存而自动获得访问权。
//! - 写权限必须通过单独的“允许读写”选择，默认只读；撤销在已监听通道上立即
//!   同步，同步失败会显示错误而不是假称已生效。
//! - 选目录使用 GPUI 的安全异步选择器，只回填可见路径，不授权、不访问文件内容；
//!   也保留手动输入。不创建监听，也不声称 macOS 本地挂载已经实现。

use ::gpui::{
    AnyElement, AppContext as _, Context, Entity, IntoElement, ParentElement as _,
    PathPromptOptions, Styled as _, Window, div, px,
};
use gpui_kit::component::{
    ActiveTheme as _, Disableable as _, Sizable as _, StyledExt as _,
    button::{Button, ButtonVariants as _},
    h_flex,
    input::{Input, InputState},
    v_flex,
};
use gpui_kit::prelude::FluentBuilder as _;
use taovm_application::{
    ServiceError, SharedFolderApprovalView, SharedFolderEntryState, SharedFolderEntryView,
    SharedFolderView,
};
use taovm_domain::{Machine, MachineId};

use super::Workbench;
use crate::components;
use crate::error::UiError;
use crate::model::{KeyedLoadState, LoadState};

/// 共享页的取景器。只保存本页状态，不持有目录或文件句柄。
#[derive(Default)]
pub(super) struct SharesPanel {
    machine: Option<MachineId>,
    view: Option<SharedFolderView>,
    /// Settled keyed request state; a failed read never refetches per frame.
    load: KeyedLoadState<String, SharedFolderView>,
    loading: bool,
    error: Option<UiError>,
    path: Option<Entity<InputState>>,
    label: Option<Entity<InputState>>,
    allow_write: bool,
    /// Only the explicit add flow reveals the two-step form/confirmation.
    adding: bool,
    preview: Option<SharedFolderApprovalView>,
    /// 确认成功后清空表单；清空需要 `&mut Window`，只能在渲染路径做。
    clear_inputs: bool,
    /// 选择器结果需要等待下一次渲染才能写入 InputState；这里只暂存路径。
    picked_path: Option<String>,
    /// 选择器代次；切换机器、取消、确认或撤销都会推进，迟到结果直接丢弃。
    picker_generation: u64,
    generation: u64,
}

impl SharesPanel {
    /// 切换机器时丢弃上一台的事实；授权和候选不能跨机器显示。
    fn select_machine(&mut self, id: MachineId) {
        if self.machine == Some(id) {
            return;
        }
        self.machine = Some(id);
        self.view = None;
        self.load.reset();
        self.error = None;
        self.preview = None;
        self.loading = false;
        self.allow_write = false;
        self.adding = false;
        self.clear_inputs = true;
        self.invalidate_picker();
        self.generation = self.generation.wrapping_add(1);
    }

    /// 丢弃任何在途选择器结果；不触碰已授权台账。
    fn invalidate_picker(&mut self) {
        self.picked_path = None;
        self.picker_generation = self.picker_generation.wrapping_add(1);
    }

    /// 机器事实指纹：状态、修订、候选数量和 Tools 开关变化后必须重读。
    fn key_for(machine: &Machine) -> String {
        format!(
            "{:?}|{}|{}|{}",
            machine.state(),
            machine.revision(),
            machine.spec().shares.len(),
            machine.spec().guest_tools,
        )
    }

    /// 开始一次异步动作；旧结果按代数丢弃。
    fn begin(&mut self) -> u64 {
        self.generation = self.generation.wrapping_add(1);
        self.loading = true;
        self.error = None;
        self.generation
    }

    /// 代数仍匹配时才接受结果。
    fn accepts(&self, generation: u64) -> bool {
        self.generation == generation
    }

    /// 异步结果必须同时属于当前机器与当前代次；切换机器或发起新动作后，
    /// 迟到结果只能丢弃，不能把上一台机器/上一代的状态写回页面。
    fn accepts_for(&self, machine: MachineId, generation: u64) -> bool {
        self.machine == Some(machine) && self.accepts(generation)
    }

    /// Store a successful mutation in both the display cache and keyed state.
    /// Action errors deliberately do not turn a healthy read into a Failed load.
    fn set_view(&mut self, view: SharedFolderView) {
        self.view = Some(view.clone());
        if let Some(key) = self.load.key.clone() {
            self.load.finish_ok(key, view);
        }
    }

    /// 统一写回视图/错误结果；只有身份与代次仍匹配时才改变 loading/view/error。
    fn apply_view_result(
        &mut self,
        machine: MachineId,
        generation: u64,
        result: Result<SharedFolderView, ServiceError>,
    ) -> bool {
        if !self.accepts_for(machine, generation) {
            return false;
        }
        self.loading = false;
        match result {
            Ok(view) => self.set_view(view),
            Err(error) => self.error = Some(error.into()),
        }
        true
    }
}

/// 下一步提示：只给当前可执行的下一步，不重复未授权/能力边界说明。
fn share_next_step(view: &SharedFolderView) -> String {
    let active = view
        .folders
        .iter()
        .filter(|entry| matches!(entry.state, SharedFolderEntryState::Active))
        .count();
    let stale = view.folders.len().saturating_sub(active);
    if !view.guest_tools {
        return "TaoVM Tools 已关闭；打开后才能使用共享目录。".to_owned();
    }
    if active == 0 && stale == 0 {
        return "还没有共享目录。添加并确认后，来宾才能通过 TaoVM Tools 访问。".to_owned();
    }
    if stale > 0 && active == 0 {
        return "有目录需要重新确认；确认前不会开放访问。".to_owned();
    }
    if !view.machine_running {
        return "启动虚拟机并连接后，来宾可在 TaoVM Tools 中访问。".to_owned();
    }
    "来宾连接后可在 TaoVM Tools 中访问；撤销会立即生效。".to_owned()
}

/// 完整路径展示：在分隔符后插入零宽空格，长路径可在确认卡内换行而不截断。
fn wrapped_path_for_display(path: &str) -> String {
    let mut out = String::with_capacity(path.len() + 8);
    for ch in path.chars() {
        out.push(ch);
        if ch == '\\' || ch == '/' {
            out.push('\u{200B}');
        }
    }
    out
}

/// 默认标签：取路径最后一段；只用于预填，用户仍可修改。
fn default_label(path: &str) -> String {
    let trimmed = path.trim_end_matches(['\\', '/']);
    let name = trimmed
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or("共享目录")
        .trim();
    if name.is_empty() {
        "共享目录".to_owned()
    } else {
        name.to_owned()
    }
}

impl Workbench {
    /// 进入统一互通页的共享文件夹区时创建输入并读取一次台账。
    /// 渲染路径不确认、不撤销；请求闸门防止每帧重复读取。
    pub(super) fn ensure_shares_status(
        &mut self,
        machine: &Machine,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.shares.select_machine(machine.id());
        if self.shares.clear_inputs {
            if let Some(input) = self.shares.path.as_ref() {
                input.update(cx, |state, cx| state.set_value("", window, cx));
            }
            if let Some(input) = self.shares.label.as_ref() {
                input.update(cx, |state, cx| state.set_value("", window, cx));
            }
            self.shares.clear_inputs = false;
        }
        if self.shares.path.is_none() {
            let path =
                cx.new(|cx| InputState::new(window, cx).placeholder("宿主目录，例如 D:\\Projects"));
            self.shares.path = Some(path);
        }
        if self.shares.label.is_none() {
            let label =
                cx.new(|cx| InputState::new(window, cx).placeholder("来宾端名称，例如 Projects"));
            self.shares.label = Some(label);
        }
        if let Some(path) = self.shares.picked_path.take() {
            if let Some(input) = self.shares.path.as_ref() {
                input.update(cx, |state, cx| state.set_value(path.clone(), window, cx));
            }
            let label_empty = self
                .shares
                .label
                .as_ref()
                .is_some_and(|input| input.read(cx).value().trim().is_empty());
            if label_empty && let Some(input) = self.shares.label.as_ref() {
                let label = default_label(&path);
                input.update(cx, |state, cx| state.set_value(label, window, cx));
            }
        }
        let key = SharesPanel::key_for(machine);
        // Failed is a settled state. Only a new machine fingerprint or an
        // explicit retry may reopen the request, never the render loop itself.
        if self.shares.load.should_fetch(&key) && !self.shares.loading {
            self.request_shares(machine.id(), key, cx);
        }
    }

    /// 读取共享目录快照；台账与候选都来自应用层。
    fn request_shares(&mut self, id: MachineId, key: String, cx: &mut Context<Self>) {
        let generation = self.shares.begin();
        if self.shares.load.key.as_deref() == Some(key.as_str())
            && matches!(&self.shares.load.state, LoadState::Ready(_))
        {
            self.shares.load.begin_refresh(key.clone());
        } else {
            self.shares.load.begin_fetch(key.clone());
        }
        let backend = self.backend.clone();
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn(async move { backend.shared_folders(id) })
                .await;
            let _ = this.update(cx, |this, cx| {
                if !this.shares.accepts_for(id, generation) {
                    return;
                }
                this.shares.loading = false;
                match result {
                    Ok(view) => {
                        this.shares.view = Some(view.clone());
                        this.shares.load.finish_ok(key, view);
                        this.shares.error = None;
                    }
                    Err(error) => {
                        let error = UiError::from(error);
                        this.shares.load.finish_err(key, error.clone());
                        this.shares.error = Some(error);
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    /// Explicit refresh/retry path; unlike ensure_shares_status this may
    /// reopen a settled Failed value for the same key.
    fn refresh_shares(&mut self, cx: &mut Context<Self>) {
        let Some(id) = self.shares.machine else {
            return;
        };
        if self.shares.loading {
            return;
        }
        let key = self
            .selected_machine()
            .map(|machine| SharesPanel::key_for(&machine))
            .or_else(|| self.shares.load.key.clone());
        if let Some(key) = key {
            self.request_shares(id, key, cx);
            cx.notify();
        }
    }

    /// 检查目录并登记待确认请求；此时尚未授权。
    fn prepare_share(&mut self, cx: &mut Context<Self>) {
        self.shares.adding = true;
        let Some(id) = self.shares.machine else {
            return;
        };
        let Some(path_input) = self.shares.path.as_ref() else {
            return;
        };
        let path = path_input.read(cx).value().trim().to_owned();
        if path.is_empty() {
            self.shares.error = Some(UiError::new(
                "TAOVM_SHARE_PATH_REQUIRED",
                "请输入宿主目录路径",
                Some("路径只在本机校验；不会上传或写入目录内容"),
            ));
            return;
        }
        let label = self
            .shares
            .label
            .as_ref()
            .map(|input| input.read(cx).value().trim().to_owned())
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| default_label(&path));
        // 失败时保留原确认卡：服务端的一次性请求没有消失，界面也不能把它
        // 当作已释放；成功时再替换为新的预览。
        let generation = self.shares.begin();
        let backend = self.backend.clone();
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn(async move { backend.share_prepare(id, &path, &label) })
                .await;
            let _ = this.update(cx, |this, cx| {
                if !this.shares.accepts_for(id, generation) {
                    return;
                }
                this.shares.loading = false;
                match result {
                    Ok(preview) => {
                        this.shares.preview = Some(preview);
                        this.shares.allow_write = false;
                    }
                    Err(error) => this.shares.error = Some(error.into()),
                }
                cx.notify();
            });
        })
        .detach();
    }

    /// 打开 GPUI 的本地目录选择器，只把结果回填到可见路径输入。
    ///
    /// 选择器不产生授权：用户仍须点“检查目录”并二次确认。结果绑定机器和
    /// 选择器代次；切换机器、取消、确认或撤销后到达的迟到结果直接丢弃。
    fn pick_share_directory(&mut self, cx: &mut Context<Self>) {
        let Some(id) = self.shares.machine else {
            return;
        };
        self.shares.invalidate_picker();
        let generation = self.shares.picker_generation;
        let receiver = cx.prompt_for_paths(PathPromptOptions {
            files: false,
            directories: true,
            multiple: false,
            prompt: Some("选择要共享的宿主目录".into()),
        });
        cx.spawn(async move |this, cx| {
            let picked = receiver.await;
            let _ = this.update(cx, |this, cx| {
                if this.shares.machine != Some(id) || this.shares.picker_generation != generation {
                    return;
                }
                match picked {
                    Ok(Ok(Some(paths))) => {
                        if let Some(path) = paths.first() {
                            this.shares.picked_path = Some(path.to_string_lossy().into_owned());
                            this.shares.error = None;
                        }
                    }
                    // 用户取消是正常动作：不改变路径，也不产生任何授权。
                    Ok(Ok(None)) => {}
                    Ok(Err(error)) => {
                        this.shares.error = Some(UiError::new(
                            "share_picker_failed",
                            format!("无法打开目录选择器：{error}"),
                            Some("可以直接输入宿主目录绝对路径"),
                        ));
                    }
                    Err(_) => {}
                }
                cx.notify();
            });
        })
        .detach();
    }

    /// 用户第二次确认：保存授权并同步运行中的通道。
    fn confirm_share(&mut self, cx: &mut Context<Self>) {
        let Some(id) = self.shares.machine else {
            return;
        };
        let Some(preview) = self.shares.preview.clone() else {
            return;
        };
        let allow_write = self.shares.allow_write;
        self.shares.invalidate_picker();
        let generation = self.shares.begin();
        let backend = self.backend.clone();
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn(async move {
                    backend.share_confirm(id, &preview.request_id, allow_write)
                })
                .await;
            let _ = this.update(cx, |this, cx| {
                if !this.shares.accepts_for(id, generation) {
                    return;
                }
                this.shares.loading = false;
                match result {
                    Ok(view) => {
                        this.shares.set_view(view);
                        this.shares.preview = None;
                        this.shares.adding = false;
                        // The authoritative list may include changed candidates;
                        // revalidate once rather than waiting for another edit.
                        this.shares.load.mark_stale();
                        this.shares.clear_inputs = true;
                    }
                    Err(error) => this.shares.error = Some(error.into()),
                }
                cx.notify();
            });
        })
        .detach();
    }

    /// 取消待确认请求；服务端的一次性请求随之失效。
    fn decline_share(&mut self, cx: &mut Context<Self>) {
        self.shares.adding = false;
        self.shares.invalidate_picker();
        let Some(id) = self.shares.machine else {
            self.shares.preview = None;
            return;
        };
        let Some(request_id) = self
            .shares
            .preview
            .as_ref()
            .map(|preview| preview.request_id.clone())
        else {
            self.shares.preview = None;
            return;
        };
        self.shares.preview = None;
        let generation = self.shares.begin();
        let backend = self.backend.clone();
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn(async move { backend.share_decline(id, &request_id) })
                .await;
            let _ = this.update(cx, |this, cx| {
                if this.shares.apply_view_result(id, generation, result) {
                    cx.notify();
                }
            });
        })
        .detach();
    }

    /// 撤销共享；运行中的通道必须立即失去目录。
    fn revoke_share(&mut self, share_id: String, cx: &mut Context<Self>) {
        self.shares.invalidate_picker();
        let Some(id) = self.shares.machine else {
            return;
        };
        let generation = self.shares.begin();
        let backend = self.backend.clone();
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn(async move { backend.share_revoke(id, &share_id) })
                .await;
            let _ = this.update(cx, |this, cx| {
                if this.shares.apply_view_result(id, generation, result) {
                    cx.notify();
                }
            });
        })
        .detach();
    }

    /// 对身份恢复的历史记录再次确认。
    fn revalidate_share(&mut self, share_id: String, cx: &mut Context<Self>) {
        let Some(id) = self.shares.machine else {
            return;
        };
        let generation = self.shares.begin();
        let backend = self.backend.clone();
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn(async move { backend.share_revalidate(id, &share_id) })
                .await;
            let _ = this.update(cx, |this, cx| {
                if this.shares.apply_view_result(id, generation, result) {
                    cx.notify();
                }
            });
        })
        .detach();
    }

    /// 渲染共享目录页。空状态、阻断与下一步都来自应用快照。
    pub(super) fn render_shares(&self, _machine: &Machine, cx: &mut Context<Self>) -> AnyElement {
        let view = self.shares.view.clone();
        let error = self.shares.error.clone();
        let loading = self.shares.loading;
        let failed = matches!(&self.shares.load.state, LoadState::Failed(_));
        let adding = self.shares.adding;
        let confirming = self.shares.preview.is_some();
        let active = view.as_ref().map_or(0, |view| {
            view.folders
                .iter()
                .filter(|entry| matches!(entry.state, SharedFolderEntryState::Active))
                .count()
        });
        let mut page = v_flex().w_full().gap_3();
        page = page.child(
            h_flex()
                .w_full()
                .items_center()
                .justify_between()
                .gap_3()
                .child(
                    h_flex()
                        .min_w_0()
                        .items_center()
                        .gap_2()
                        .child(components::status_dot(if active > 0 {
                            cx.theme().success
                        } else {
                            cx.theme().muted_foreground
                        }))
                        .child(
                            div()
                                .text_size(px(components::TEXT_CONTROL))
                                .font_medium()
                                .child(format!("已授权 {active} 个")),
                        )
                        .child(
                            div()
                                .text_size(px(components::TEXT_CAPTION))
                                .text_color(cx.theme().muted_foreground)
                                .child("默认只读"),
                        ),
                )
                .child(
                    h_flex()
                        .gap_2()
                        .child(
                            Button::new("shares-refresh")
                                .ghost()
                                .small()
                                .label(if loading {
                                    "正在读取…"
                                } else if failed {
                                    "重试"
                                } else {
                                    "刷新"
                                })
                                .disabled(loading)
                                .on_click(cx.listener(|this, _, _, cx| this.refresh_shares(cx))),
                        )
                        .when(!adding && !confirming, |this| {
                            this.child(
                                Button::new("shares-add")
                                    .secondary()
                                    .small()
                                    .label("+ 添加文件夹")
                                    .disabled(loading)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.shares.adding = true;
                                        cx.notify();
                                    })),
                            )
                        })
                        .when(adding && !confirming, |this| {
                            this.child(
                                Button::new("shares-cancel-add")
                                    .ghost()
                                    .small()
                                    .label("取消")
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.shares.adding = false;
                                        cx.notify();
                                    })),
                            )
                        }),
                ),
        );
        if let Some(error) = error {
            page = page.child(components::notice_panel(
                cx,
                "共享目录操作未完成",
                format!(
                    "{}{}",
                    error.message,
                    error
                        .hint
                        .map(|hint| format!("；{hint}"))
                        .unwrap_or_default()
                ),
            ));
        }
        if let Some(view) = view.as_ref()
            && let Some(diagnostic) = view.diagnostic.as_ref()
        {
            page = page.child(
                div()
                    .text_size(px(components::TEXT_CAPTION))
                    .text_color(cx.theme().warning)
                    .child(format!(
                        "{}{}",
                        diagnostic.message,
                        diagnostic
                            .hint
                            .as_ref()
                            .map(|hint| format!("；{hint}"))
                            .unwrap_or_default()
                    )),
            );
        }

        if let Some(preview) = self.shares.preview.clone() {
            page = page.child(self.render_share_confirmation(&preview, cx));
        } else if adding {
            page = page.child(self.render_share_add(cx, loading));
        }
        if let Some(view) = view.as_ref() {
            if !view.folders.is_empty() {
                page = page.child(self.render_share_list(view, cx, loading));
            } else if !adding && !confirming {
                page = page.child(
                    div()
                        .text_size(px(components::TEXT_CONTROL))
                        .text_color(cx.theme().muted_foreground)
                        .child(share_next_step(view)),
                );
            }
            if adding && !view.candidates.is_empty() {
                page = page.child(self.render_share_candidates(view, cx, loading));
            }
        }
        page.into_any_element()
    }

    /// 添加/检查区域的紧凑表单。
    fn render_share_add(&self, cx: &mut Context<Self>, loading: bool) -> AnyElement {
        let mut card =
            components::card(cx)
                .child(components::card_header(cx, "添加宿主目录"))
                .child(
                    v_flex()
                        .w_full()
                        .gap_2()
                        .px_4()
                        .pt_2()
                        .pb_4()
                        .child(
                            h_flex()
                                .w_full()
                                .gap_2()
                                .items_end()
                                .child(
                                    v_flex()
                                        .flex_1()
                                        .min_w_0()
                                        .gap_1()
                                        .child(
                                            div()
                                                .text_size(px(components::TEXT_CONTROL))
                                                .text_color(cx.theme().muted_foreground)
                                                .child("宿主目录"),
                                        )
                                        .child(
                                            self.shares
                                                .path
                                                .as_ref()
                                                .map(|input| {
                                                    Input::new(input)
                                                        .small()
                                                        .w_full()
                                                        .into_any_element()
                                                })
                                                .unwrap_or_else(|| {
                                                    div()
                                                        .text_size(px(12.))
                                                        .child("…")
                                                        .into_any_element()
                                                }),
                                        ),
                                )
                                .child(
                                    v_flex()
                                        .w(px(180.))
                                        .gap_1()
                                        .child(
                                            div()
                                                .text_size(px(components::TEXT_CONTROL))
                                                .text_color(cx.theme().muted_foreground)
                                                .child("来宾端名称"),
                                        )
                                        .child(
                                            self.shares
                                                .label
                                                .as_ref()
                                                .map(|input| {
                                                    Input::new(input)
                                                        .small()
                                                        .w_full()
                                                        .into_any_element()
                                                })
                                                .unwrap_or_else(|| {
                                                    div()
                                                        .text_size(px(12.))
                                                        .child("…")
                                                        .into_any_element()
                                                }),
                                        ),
                                ),
                        )
                        .child(
                            h_flex()
                                .w_full()
                                .items_center()
                                .justify_between()
                                .gap_3()
                                .child(
                                    div()
                                        .text_size(px(components::TEXT_CONTROL))
                                        .text_color(cx.theme().muted_foreground)
                                        .child("检查目录不等于授权；确认后才会生效。"),
                                )
                                .child(
                                    h_flex()
                                        .gap_2()
                                        .child(
                                            Button::new("shares-pick")
                                                .secondary()
                                                .small()
                                                .label("选择目录…")
                                                .disabled(loading)
                                                .on_click(cx.listener(|this, _, _, cx| {
                                                    this.pick_share_directory(cx)
                                                })),
                                        )
                                        .child(
                                            Button::new("shares-check")
                                                .primary()
                                                .small()
                                                .label(if loading {
                                                    "正在检查…"
                                                } else {
                                                    "检查目录"
                                                })
                                                .disabled(loading)
                                                .on_click(cx.listener(|this, _, _, cx| {
                                                    this.prepare_share(cx)
                                                })),
                                        ),
                                ),
                        ),
                );
        card = card.child(
            h_flex()
                .w_full()
                .flex_wrap()
                .items_center()
                .px_4()
                .pb_3()
                .gap_2()
                .child(
                    div()
                        .text_size(px(components::TEXT_CONTROL))
                        .text_color(cx.theme().muted_foreground)
                        .child("权限"),
                )
                .child(
                    Button::new("shares-readonly")
                        .small()
                        .compact()
                        .when(!self.shares.allow_write, |button| button.primary())
                        .when(self.shares.allow_write, |button| button.secondary())
                        .label("只读（默认）")
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.shares.allow_write = false;
                            cx.notify();
                        })),
                )
                .child(
                    Button::new("shares-readwrite")
                        .small()
                        .compact()
                        .when(self.shares.allow_write, |button| button.primary())
                        .when(!self.shares.allow_write, |button| button.secondary())
                        .label("允许来宾写入")
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.shares.allow_write = true;
                            cx.notify();
                        })),
                ),
        );
        card.into_any_element()
    }

    /// 第二次确认卡片：完整目录、目标、权限；确认按钮是唯一授权动作。
    fn render_share_confirmation(
        &self,
        preview: &SharedFolderApprovalView,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let card =
            components::card(cx)
                .child(components::card_header(cx, "确认允许访问"))
                .child(
                    v_flex()
                        .w_full()
                        .gap_2()
                        .px_4()
                        .pt_2()
                        .pb_4()
                        .child(
                            v_flex()
                                .w_full()
                                .gap_1()
                                .child(
                                    div()
                                        .text_size(px(components::TEXT_CONTROL))
                                        .text_color(cx.theme().muted_foreground)
                                        .child("宿主目录"),
                                )
                                .child(
                                    div()
                                        .w_full()
                                        .p_2()
                                        .rounded(px(7.))
                                        .bg(cx.theme().muted)
                                        .font_family(cx.theme().mono_font_family.clone())
                                        .text_size(px(components::TEXT_CONTROL))
                                        .child(wrapped_path_for_display(&preview.host_path)),
                                ),
                        )
                        .child(components::info_row(
                            cx,
                            "目标",
                            format!("TaoVM Tools · {}（不挂载）", preview.label),
                            false,
                        ))
                        .child(components::info_row(
                            cx,
                            "权限",
                            if self.shares.allow_write {
                                "读写：可新建文件，不覆盖同名文件"
                            } else {
                                "只读：可查看和取回文件"
                            },
                            false,
                        ))
                        .child(
                            h_flex()
                                .w_full()
                                .flex_wrap()
                                .items_center()
                                .gap_2()
                                .child(
                                    div()
                                        .text_size(px(components::TEXT_CONTROL))
                                        .text_color(cx.theme().muted_foreground)
                                        .child("选择权限"),
                                )
                                .child(
                                    Button::new("shares-confirm-readonly")
                                        .small()
                                        .compact()
                                        .when(!self.shares.allow_write, |button| button.primary())
                                        .when(self.shares.allow_write, |button| button.secondary())
                                        .label("只读（推荐）")
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.shares.allow_write = false;
                                            cx.notify();
                                        })),
                                )
                                .child(
                                    Button::new("shares-confirm-readwrite")
                                        .small()
                                        .compact()
                                        .when(self.shares.allow_write, |button| button.primary())
                                        .when(!self.shares.allow_write, |button| button.secondary())
                                        .label("允许来宾写入")
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.shares.allow_write = true;
                                            cx.notify();
                                        })),
                                ),
                        )
                        .child(
                            h_flex()
                                .w_full()
                                .flex_wrap()
                                .items_center()
                                .justify_between()
                                .gap_3()
                                .child(
                                    div()
                                        .text_size(px(components::TEXT_CONTROL))
                                        .text_color(cx.theme().muted_foreground)
                                        .child("目录被替换后会要求重新确认；确认前不会授权。"),
                                )
                                .child(
                                    h_flex()
                                        .gap_2()
                                        .child(
                                            Button::new("shares-confirm-cancel")
                                                .secondary()
                                                .small()
                                                .label("取消")
                                                .on_click(cx.listener(|this, _, _, cx| {
                                                    this.decline_share(cx)
                                                })),
                                        )
                                        .child(
                                            Button::new("shares-confirm-allow")
                                                .primary()
                                                .small()
                                                .label("确认允许")
                                                .on_click(cx.listener(|this, _, _, cx| {
                                                    this.confirm_share(cx)
                                                })),
                                        ),
                                ),
                        ),
                );
        card.into_any_element()
    }

    /// 已确认共享列表；每行都有真实撤销入口。
    fn render_share_list(
        &self,
        view: &SharedFolderView,
        cx: &mut Context<Self>,
        loading: bool,
    ) -> AnyElement {
        let mut card = components::card(cx).child(components::card_header(
            cx,
            format!("共享记录（{}）", view.folders.len()),
        ));
        if view.folders.is_empty() {
            card = card.child(
                div()
                    .px_4()
                    .pt_1()
                    .pb_4()
                    .text_size(px(12.))
                    .text_color(cx.theme().muted_foreground)
                    .child("暂无已授权目录"),
            );
            return card.into_any_element();
        }
        for entry in &view.folders {
            card = card.child(self.render_share_row(entry, cx, loading));
        }
        card.into_any_element()
    }

    /// 单行共享记录。
    fn render_share_row(
        &self,
        entry: &SharedFolderEntryView,
        cx: &mut Context<Self>,
        loading: bool,
    ) -> AnyElement {
        let active = matches!(entry.state, SharedFolderEntryState::Active);
        let mut row = v_flex()
            .w_full()
            .gap_1()
            .px_4()
            .py_2p5()
            .border_b_1()
            .border_color(cx.theme().border.alpha(0.55));
        row = row.child(
            h_flex()
                .w_full()
                .flex_wrap()
                .items_center()
                .justify_between()
                .gap_3()
                .child(
                    v_flex()
                        .min_w_0()
                        .gap_0p5()
                        .child(
                            h_flex()
                                .items_center()
                                .gap_2()
                                .child(
                                    div()
                                        .text_size(px(components::TEXT_CONTROL))
                                        .font_semibold()
                                        .child(entry.label.clone()),
                                )
                                .child(
                                    div()
                                        .px_1p5()
                                        .py_0p5()
                                        .rounded(px(9999.))
                                        .bg(if active {
                                            cx.theme().success.alpha(0.12)
                                        } else {
                                            cx.theme().muted
                                        })
                                        .text_color(if active {
                                            cx.theme().success
                                        } else {
                                            cx.theme().muted_foreground
                                        })
                                        .text_size(px(components::TEXT_CAPTION))
                                        .child(if active { "可用" } else { "需重新确认" }),
                                ),
                        )
                        .child(
                            div()
                                .text_size(px(components::TEXT_CAPTION))
                                .font_family(cx.theme().mono_font_family.clone())
                                .text_color(cx.theme().muted_foreground)
                                .child(entry.host_path.clone()),
                        ),
                )
                .child(
                    h_flex()
                        .gap_2()
                        .items_center()
                        .child(
                            div()
                                .text_size(px(components::TEXT_CONTROL))
                                .text_color(cx.theme().muted_foreground)
                                .child(entry.access.label()),
                        )
                        .when(!active, |this| {
                            this.child(
                                Button::new(format!("share-revalidate-{}", entry.share_id))
                                    .secondary()
                                    .small()
                                    .label("重新确认")
                                    .disabled(loading)
                                    .on_click(cx.listener({
                                        let share_id = entry.share_id.clone();
                                        move |this, _, _, cx| {
                                            this.revalidate_share(share_id.clone(), cx)
                                        }
                                    })),
                            )
                        })
                        .child(
                            Button::new(format!("share-revoke-{}", entry.share_id))
                                .secondary()
                                .small()
                                .label("撤销")
                                .disabled(loading)
                                .on_click(cx.listener({
                                    let share_id = entry.share_id.clone();
                                    move |this, _, _, cx| this.revoke_share(share_id.clone(), cx)
                                })),
                        ),
                ),
        );
        if let SharedFolderEntryState::NeedsReapproval { reason, next_step } = &entry.state {
            row = row.child(
                div()
                    .text_size(px(components::TEXT_CAPTION))
                    .text_color(cx.theme().warning)
                    .child(format!("{reason}：{next_step}")),
            );
        }
        row.into_any_element()
    }

    /// 配置候选：只提示，不提供“一键全部授权”；每个目录仍需单独确认。
    fn render_share_candidates(
        &self,
        view: &SharedFolderView,
        cx: &mut Context<Self>,
        loading: bool,
    ) -> AnyElement {
        let mut card = components::card(cx)
            .child(components::card_header(
                cx,
                format!("配置候选（{}）", view.candidates.len()),
            ))
            .child(
                div()
                    .px_4()
                    .pt_1()
                    .pb_2()
                    .text_size(px(components::TEXT_CONTROL))
                    .text_color(cx.theme().muted_foreground)
                    .child("配置里的目录还没有确认；填入后仍需检查并确认。"),
            );
        for candidate in &view.candidates {
            card = card.child(
                h_flex()
                    .w_full()
                    .items_center()
                    .justify_between()
                    .gap_3()
                    .px_4()
                    .py_2()
                    .border_t_1()
                    .border_color(cx.theme().border.alpha(0.55))
                    .child(
                        v_flex()
                            .min_w_0()
                            .gap_0p5()
                            .child(
                                div()
                                    .text_size(px(12.))
                                    .font_medium()
                                    .child(candidate.label.clone()),
                            )
                            .child(
                                div()
                                    .text_size(px(components::TEXT_CAPTION))
                                    .font_family(cx.theme().mono_font_family.clone())
                                    .text_color(cx.theme().muted_foreground)
                                    .child(candidate.host_path.clone()),
                            ),
                    )
                    .child(
                        Button::new(format!(
                            "share-candidate-{}-{}",
                            candidate.label, candidate.host_path
                        ))
                        .secondary()
                        .small()
                        .label("填入并检查")
                        .disabled(loading || self.shares.preview.is_some())
                        .on_click(cx.listener({
                            let host_path = candidate.host_path.clone();
                            let label = candidate.label.clone();
                            let write = candidate.requested_access
                                == taovm_application::SharedFolderAccess::ReadWrite;
                            move |this, _, window, cx| {
                                if let Some(input) = this.shares.path.as_ref() {
                                    input.update(cx, |state, cx| {
                                        state.set_value(host_path.clone(), window, cx)
                                    });
                                }
                                if let Some(input) = this.shares.label.as_ref() {
                                    input.update(cx, |state, cx| {
                                        state.set_value(label.clone(), window, cx)
                                    });
                                }
                                this.shares.allow_write = write;
                                this.prepare_share(cx);
                            }
                        })),
                    ),
            );
        }
        card.into_any_element()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn empty_view(machine: MachineId) -> SharedFolderView {
        SharedFolderView {
            machine: machine.to_string(),
            folders: Vec::new(),
            candidates: Vec::new(),
            machine_running: false,
            guest_tools: true,
            next_step: String::new(),
            diagnostic: None,
        }
    }

    /// 取消请求的迟到回调不能把上一台机器的视图写回当前机器。
    #[test]
    fn late_cancel_result_is_dropped_after_machine_switch() {
        let mut panel = SharesPanel::default();
        let first = MachineId::new_v4();
        let second = MachineId::new_v4();
        panel.select_machine(first);
        let cancel_generation = panel.begin();
        panel.select_machine(second);
        let current = empty_view(second);
        panel.view = Some(current.clone());
        assert!(!panel.apply_view_result(first, cancel_generation, Ok(empty_view(first))));
        assert_eq!(panel.view, Some(current));
        assert!(!panel.loading);
    }

    /// 同一机器上新动作已开始时，旧取消结果不能清 loading 或覆盖新视图。
    #[test]
    fn stale_generation_cancel_result_is_dropped() {
        let mut panel = SharesPanel::default();
        let machine = MachineId::new_v4();
        panel.select_machine(machine);
        let old_cancel = panel.begin();
        let newer_action = panel.begin();
        let current = empty_view(machine);
        panel.view = Some(current.clone());
        assert!(!panel.apply_view_result(machine, old_cancel, Ok(empty_view(machine))));
        assert!(
            panel.loading,
            "stale result must not clear a newer action's loading"
        );
        assert_eq!(panel.view, Some(current.clone()));
        assert!(panel.apply_view_result(machine, newer_action, Ok(current.clone())));
        assert!(!panel.loading);
        assert_eq!(panel.view, Some(current));
    }

    /// 切换机器必须推进选择器代次并清空待回填路径，迟到结果不能落到新机器。
    #[test]
    fn switching_machine_invalidates_picker_results() {
        let mut panel = SharesPanel::default();
        panel.select_machine(MachineId::new_v4());
        let generation = panel.picker_generation;
        panel.picked_path = Some(r"D:\Old".to_owned());
        panel.select_machine(MachineId::new_v4());
        assert!(panel.picker_generation > generation);
        assert!(panel.picked_path.is_none());
    }

    /// 标签只用于预填，不能把完整路径当名称显示；Windows 与 POSIX 分隔符都处理。
    #[test]
    fn default_label_uses_the_last_path_segment() {
        assert_eq!(default_label(r"D:\Projects\TaoVM"), "TaoVM");
        assert_eq!(default_label("/Users/me/Documents/"), "Documents");
        assert_eq!(default_label("   "), "共享目录");
    }

    /// 空状态只给一句可执行的下一步；能力边界用用户语言，不出现开发验收术语。
    #[test]
    fn empty_next_step_is_short_and_user_facing() {
        let view = SharedFolderView {
            machine: MachineId::new_v4().to_string(),
            folders: Vec::new(),
            candidates: Vec::new(),
            machine_running: false,
            guest_tools: true,
            next_step: String::new(),
            diagnostic: None,
        };
        let text = share_next_step(&view);
        assert!(text.contains("还没有共享目录"));
        assert!(text.contains("TaoVM Tools"));
        assert!(!text.contains("本阶段"));
        assert!(!text.contains("挂载"));
    }

    /// 确认卡显示完整路径：只插入不可见换行点，不丢分隔符或路径内容。
    #[test]
    fn wrapped_path_keeps_every_character() {
        let path = r"C:\Users\demo\Documents";
        let wrapped = wrapped_path_for_display(path);
        assert_eq!(wrapped.replace('\u{200B}', ""), path);
        assert!(wrapped.contains("\\\u{200B}"));
    }

    #[test]
    fn failed_shares_load_is_settled_until_explicit_retry() {
        let mut panel = SharesPanel::default();
        let key = "Stopped|1|0|true".to_owned();
        panel.load.begin_fetch(key.clone());
        assert!(!panel.load.should_fetch(&key));
        panel.load.finish_err(
            key.clone(),
            UiError::new("TAOVM_APP_STORAGE", "读取失败", Option::<String>::None),
        );
        assert!(matches!(&panel.load.state, LoadState::Failed(_)));
        assert!(
            !panel.load.should_fetch(&key),
            "failed initial load must not loop on render"
        );
        panel.load.mark_stale();
        assert!(panel.load.should_fetch(&key));
    }
}
