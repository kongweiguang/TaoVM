// @author kongweiguang

//! Settings category bodies and rows. Kept apart from window composition so
//! each category can be reviewed without the shell and navigation code.

use super::SettingsView;
use crate::{
    appearance::{self, AppearancePreference},
    components,
};
use ::gpui::{App, Context, IntoElement, ParentElement as _, SharedString, Styled as _, div, px};
use gpui_kit::component::{
    ActiveTheme as _, Disableable as _, IconName, Selectable as _, Sizable as _, StyledExt as _,
    button::{Button, ButtonVariants as _},
    h_flex, v_flex,
};
use gpui_kit::*;

impl SettingsView {
    pub(super) fn render_general(&self, cx: &mut Context<Self>) -> AnyElement {
        section(
            cx,
            "通用",
            "工作台启动与关闭时的行为。",
            vec![
                fact_row(cx, "语言", "简体中文", "当前构建只提供简体中文界面。"),
                fact_row(
                    cx,
                    "恢复上次选择",
                    "已启用",
                    "主窗口重新打开时会选中上次的虚拟机；记录不存在时回退到第一台。",
                ),
                fact_row(
                    cx,
                    "关闭主窗口",
                    "退出 TaoVM",
                    "主窗口关闭会退出进程；新建与设置窗口不会代替主窗口保活。",
                ),
                disabled_row(
                    cx,
                    "系统托盘",
                    "暂不可用",
                    "托盘图标、最小化到托盘与后台驻留没有实现。",
                ),
                disabled_row(
                    cx,
                    "启动页面",
                    "当前固定为虚拟机列表",
                    "上次页面恢复尚未实现；不会假装已经记住。",
                ),
            ],
        )
    }

    /// Appearance is the one fully implemented setting. Theme buttons write the
    /// global preference; the main workbench observer persists it.
    pub(super) fn render_appearance(&self, cx: &mut Context<Self>) -> AnyElement {
        let current = appearance::current(cx);
        let mut buttons = h_flex().gap_2();
        for preference in AppearancePreference::ALL {
            buttons = buttons.child(
                Button::new(format!("settings-theme-{}", preference.label()))
                    .small()
                    .compact()
                    .selected(current == preference)
                    .label(preference.label())
                    .on_click(move |_, _window, cx| {
                        appearance::set_preference(preference, cx);
                    }),
            );
        }
        v_flex()
            .w_full()
            .gap_4()
            .child(section_heading(
                cx,
                "外观",
                "浅色、深色和跟随系统共用一套语义令牌；深色不是浅色的反相。",
            ))
            .child(
                components::card(cx).child(
                    v_flex()
                        .p_4()
                        .gap_3()
                        .child(div().text_size(px(12.)).font_semibold().child("主题"))
                        .child(buttons)
                        .child(
                            div()
                                .text_size(px(11.5))
                                .text_color(cx.theme().muted_foreground)
                                .child(format!("当前：{}", current.label())),
                        ),
                ),
            )
            .child(
                components::card(cx).child(
                    v_flex()
                        .p_4()
                        .gap_2()
                        .child(
                            div()
                                .text_size(px(12.))
                                .font_semibold()
                                .child("可读性与动效"),
                        )
                        .child(
                            div()
                                .text_size(px(11.5))
                                .text_color(cx.theme().muted_foreground)
                                .child(
                                    "正文按 12–13px 渲染，辅助文字不小于 11.5px；\
                                     减少动画与界面密度设置暂不可用，不使用假开关。",
                                ),
                        ),
                ),
            )
            .into_any_element()
    }

    /// Defaults come from the domain. They are read-only until a real global
    /// default store exists.
    pub(super) fn render_defaults(&self, cx: &mut Context<Self>) -> AnyElement {
        section(
            cx,
            "默认配置",
            "新建向导使用的内置默认值；修改全局默认的存储暂不可用，当前只作为只读参考。",
            vec![
                fact_row(cx, "处理器", "4 核", "新建时可在向导中修改。"),
                fact_row(
                    cx,
                    "内存",
                    "8 GB（macOS 16 GB）",
                    "macOS ARM 的最小值由领域强制为 12 GB。",
                ),
                fact_row(cx, "磁盘", "64 GB", "只记录配置；当前不会创建虚拟磁盘。"),
                fact_row(
                    cx,
                    "网络",
                    "NAT",
                    "桥接必须选择具体网卡，且尚未验证实际连通。",
                ),
                disabled_row(
                    cx,
                    "保存为全局默认",
                    "暂不可用",
                    "全局默认需要独立持久化与冲突处理；当前不会覆盖新建向导的值。",
                ),
            ],
        )
    }

    /// Storage facts are real: the path was chosen by the entry point.
    pub(super) fn render_storage(&self, cx: &mut Context<Self>) -> AnyElement {
        section(
            cx,
            "存储",
            "这里显示本机数据目录和存储方式。",
            vec![
                fact_row_mono(
                    cx,
                    "数据目录",
                    self.data_root.clone(),
                    "来自启动参数或系统默认本地目录。",
                ),
                fact_row(
                    cx,
                    "本机数据",
                    "本机文件",
                    "打开时执行完整性检查；更高或更低格式版本会被拒绝。",
                ),
                fact_row(
                    cx,
                    "配置文件",
                    "由 TaoVM 自动维护",
                    "由本机数据生成；手工修改不会改变配置。",
                ),
                disabled_row(
                    cx,
                    "清理与迁移",
                    "当前没有入口",
                    "删除或迁移虚拟机需要显式确认与磁盘影响说明；当前版本不会自动清理。",
                ),
            ],
        )
    }

    /// Runtime status is a product limitation, not a settings toggle.
    pub(super) fn render_runtime(&self, cx: &mut Context<Self>) -> AnyElement {
        v_flex()
            .w_full()
            .gap_4()
            .child(section_heading(
                cx,
                "运行环境",
                "运行环境尚未配置；当前不能安装或启动系统。",
            ))
            .child(components::notice_panel(
                cx,
                "当前不可用",
                "配置运行环境后，才能安装系统、启动虚拟机并使用桌面、Tools 与资源监控。",
            ))
            .child(
                components::card(cx).child(
                    v_flex()
                        .p_4()
                        .gap_2()
                        .child(fact_row_inner(
                            cx,
                            "宿主",
                            self.host.label(),
                            "来自当前编译目标。",
                        ))
                        .child(fact_row_inner(
                            cx,
                            "硬件加速",
                            "未验证",
                            "暂不能检测；配置运行环境后显示。",
                        ))
                        .child(fact_row_inner(
                            cx,
                            "运行环境记录",
                            "尚未使用",
                            "新建机器还没有绑定运行环境；启动前会提示先配置。",
                        )),
                ),
            )
            .into_any_element()
    }

    /// Network defaults and limitations.
    pub(super) fn render_network(&self, cx: &mut Context<Self>) -> AnyElement {
        section(
            cx,
            "网络",
            "网络模式保存到每台机器的配置；实际连通与桥接组件验证暂不可用。",
            vec![
                fact_row(
                    cx,
                    "默认模式",
                    "NAT",
                    "新建向导可选择 NAT、桥接、仅主机或断开。",
                ),
                fact_row(
                    cx,
                    "桥接",
                    "未验证",
                    "必须选择具体网卡，且不会静默回退到 NAT。",
                ),
                disabled_row(cx, "端口转发", "尚未实现", "端口映射暂不可用。"),
                disabled_row(cx, "代理配置", "尚未实现", "全局代理不会伪造为已生效。"),
            ],
        )
    }

    /// Host interop is reported per capability, not as one fake status.
    pub(super) fn render_interop(&self, cx: &mut Context<Self>) -> AnyElement {
        section(
            cx,
            "宿主互通",
            "每项功能独立报告；没有 Tools 时，工作台仍可管理配置。",
            vec![
                disabled_row(cx, "TaoVM Tools", "暂不可用", "安装与配对暂不可用。"),
                disabled_row(
                    cx,
                    "剪贴板同步",
                    "暂不可用",
                    "配置可保存方向，但实际同步需要来宾会话。",
                ),
                disabled_row(
                    cx,
                    "共享文件夹",
                    "暂不可用",
                    "需要目录选择器、挂载与只读约束。",
                ),
                disabled_row(
                    cx,
                    "SSH / Kerminal",
                    "暂不可用",
                    "不会复制假连接命令或宣称登录可用。",
                ),
            ],
        )
    }

    /// Shortcuts live in About/menus; this category explains input behavior and
    /// does not repeat the key labels on a second surface.
    pub(super) fn render_input(&self, cx: &mut Context<Self>) -> AnyElement {
        section(
            cx,
            "输入与快捷键",
            "快捷键列表只在菜单与关于页出现一次；绑定编辑暂不可用。",
            vec![
                fact_row(
                    cx,
                    "快捷键参考",
                    "关于页",
                    "打开关于页查看当前实际注册的快捷键。",
                ),
                disabled_row(
                    cx,
                    "编辑快捷键",
                    "暂不可用",
                    "绑定编辑需要冲突检测与跨平台修饰键处理，当前不提供假输入框。",
                ),
                fact_row(
                    cx,
                    "输入法",
                    "交给系统",
                    "组合输入期间不触发单键快捷键；Esc 只结束组合。",
                ),
                disabled_row(
                    cx,
                    "释放组合键",
                    "暂不可用",
                    "来宾键鼠可用后才能验证释放与抢占行为。",
                ),
            ],
        )
    }

    /// MCP is not enabled in this build. Every control is disabled with a reason.
    pub(super) fn render_mcp(&self, cx: &mut Context<Self>) -> AnyElement {
        v_flex()
            .w_full()
            .gap_4()
            .child(section_heading(
                cx,
                "AI 与 MCP",
                "本地 MCP 服务、配对与工具调用属于后续版本；当前不显示已连接的假状态。",
            ))
            .child(components::notice_panel(
                cx,
                "MCP 未启用",
                "没有本地服务进程、握手或受信任客户端列表。状态栏显示“MCP 未启用”，\
                 不会显示绿色已连接。",
            ))
            .child(
                components::card(cx).child(
                    v_flex()
                        .p_4()
                        .gap_3()
                        .child(
                            h_flex()
                                .items_center()
                                .justify_between()
                                .child(div().text_size(px(12.)).font_semibold().child("本地服务"))
                                .child(
                                    div()
                                        .text_size(px(11.5))
                                        .text_color(cx.theme().muted_foreground)
                                        .child("暂不可用"),
                                ),
                        )
                        .child(
                            h_flex()
                                .gap_2()
                                .child(
                                    Button::new("mcp-enable")
                                        .secondary()
                                        .small()
                                        .label("启用本地 MCP")
                                        .disabled(true)
                                        .tooltip("本地 MCP 服务暂不可用"),
                                )
                                .child(
                                    Button::new("mcp-copy")
                                        .secondary()
                                        .small()
                                        .label("复制配置")
                                        .disabled(true)
                                        .tooltip("没有服务程序路径，不能生成配置"),
                                )
                                .child(
                                    Button::new("mcp-pair")
                                        .secondary()
                                        .small()
                                        .label("配对客户端")
                                        .disabled(true)
                                        .tooltip("启用服务后才能配对"),
                                ),
                        )
                        .child(
                            div()
                                .text_size(px(11.5))
                                .text_color(cx.theme().muted_foreground)
                                .child(
                                    "操作记录为空。长期授权、撤销授权与破坏性动作的单独确认\
                                     都要等服务与权限模型准备好后再提供。",
                                ),
                        ),
                ),
            )
            .into_any_element()
    }

    /// Privacy facts. No fake key-store toggle.
    pub(super) fn render_privacy(&self, cx: &mut Context<Self>) -> AnyElement {
        section(
            cx,
            "安全与隐私",
            "凭据、诊断包与操作记录必须来自实际功能；当前没有需要隐藏的凭据。",
            vec![
                disabled_row(
                    cx,
                    "系统密钥库",
                    "暂不可用",
                    "凭据存储会在需要时使用宿主密钥库。",
                ),
                fact_row(
                    cx,
                    "操作记录",
                    "空",
                    "没有 MCP 或来宾操作，因此没有可显示的历史。",
                ),
                disabled_row(cx, "清除授权", "没有授权可清除", "MCP 与 Tools 暂不可用。"),
                disabled_row(
                    cx,
                    "导出诊断包",
                    "暂不可用",
                    "当前诊断只包含存储计数与恢复提示。",
                ),
            ],
        )
    }

    /// Update checks are not implemented and must not spin forever.
    pub(super) fn render_updates(&self, cx: &mut Context<Self>) -> AnyElement {
        section(
            cx,
            "下载与更新",
            "当前版本只检查本地构建信息，不访问网络。",
            vec![
                fact_row(
                    cx,
                    "当前版本",
                    env!("CARGO_PKG_VERSION"),
                    "来自构建时的包版本。",
                ),
                disabled_row(cx, "检查更新", "暂不可用", "更新源、签名与回滚策略未配置。"),
                disabled_row(
                    cx,
                    "运行时更新",
                    "暂不可用",
                    "运行时包管理与校验属于后续版本。",
                ),
            ],
        )
    }

    /// Diagnostics exposes startup recovery findings without dumping paths or
    /// payloads. Full SQLite counts are available from the status bar.
    pub(super) fn render_diagnostics(&self, cx: &mut Context<Self>) -> AnyElement {
        let mut body = v_flex().w_full().gap_2();
        if self.notices.is_empty() {
            body = body.child(
                div()
                    .text_size(px(11.5))
                    .text_color(cx.theme().muted_foreground)
                    .child("启动恢复没有报告问题。"),
            );
        } else {
            for notice in &self.notices {
                body = body.child(
                    div()
                        .text_size(px(11.5))
                        .line_height(px(17.))
                        .text_color(cx.theme().muted_foreground)
                        .child(notice.clone()),
                );
            }
        }
        v_flex()
            .w_full()
            .gap_4()
            .child(section_heading(
                cx,
                "开发与诊断",
                "恢复报告只说明修复或跳过的事实；工作台不会自动删除用户目录。",
            ))
            .child(components::card(cx).child(v_flex().p_4().gap_2().child(body)))
            .child(
                div()
                    .text_size(px(11.5))
                    .text_color(cx.theme().muted_foreground)
                    .child("存储计数、日志模式与完整性检查请从主窗口状态栏的“诊断”打开。"),
            )
            .into_any_element()
    }

    /// About page. Version and host are real build facts.
    pub(super) fn render_about(&self, cx: &mut Context<Self>) -> AnyElement {
        v_flex()
            .w_full()
            .gap_4()
            .child(section_heading(cx, "关于", "本地优先的虚拟机工作台。"))
            .child(
                components::card(cx).child(
                    v_flex()
                        .p_4()
                        .gap_3()
                        .child(
                            h_flex()
                                .items_center()
                                .gap_3()
                                .child(components::themed_brand_mark(px(42.), cx))
                                .child(
                                    v_flex()
                                        .gap_1()
                                        .child(
                                            div().text_size(px(15.)).font_semibold().child("TaoVM"),
                                        )
                                        .child(
                                            div()
                                                .text_size(px(11.5))
                                                .text_color(cx.theme().muted_foreground)
                                                .child(format!(
                                                    "版本 {} · {}",
                                                    env!("CARGO_PKG_VERSION"),
                                                    self.host.label()
                                                )),
                                        ),
                                ),
                        )
                        .child(fact_row_inner(
                            cx,
                            "当前可用功能",
                            "配置存储与工作台",
                            "虚拟机运行、桌面、Tools、快照与 MCP 暂不可用。",
                        ))
                        .child(fact_row_inner(
                            cx,
                            "数据位置",
                            self.data_root.clone(),
                            "本机用户数据，不进入产品仓库。",
                        ))
                        .child(fact_row_inner(
                            cx,
                            "许可",
                            "尚未附发布许可",
                            "发布前需要补齐许可与第三方组件清单。",
                        )),
                ),
            )
            .into_any_element()
    }
}

fn section(
    cx: &App,
    title: &'static str,
    subtitle: &'static str,
    rows: Vec<AnyElement>,
) -> AnyElement {
    let card = components::card(cx).child(
        v_flex()
            .p_4()
            .gap_2()
            .child(
                v_flex()
                    .gap_1()
                    .child(div().text_size(px(13.)).font_semibold().child(title))
                    .child(
                        div()
                            .text_size(px(11.5))
                            .line_height(px(17.))
                            .text_color(cx.theme().muted_foreground)
                            .child(subtitle),
                    ),
            )
            .children(rows),
    );
    card.into_any_element()
}

/// Section heading without a card, for pages that compose their own cards.
fn section_heading(cx: &App, title: &'static str, subtitle: &'static str) -> impl IntoElement {
    v_flex()
        .gap_1()
        .child(div().text_size(px(18.)).font_semibold().child(title))
        .child(
            div()
                .text_size(px(11.5))
                .line_height(px(17.))
                .text_color(cx.theme().muted_foreground)
                .child(subtitle),
        )
}

/// Read-only fact row with no action.
fn fact_row(
    cx: &App,
    label: &'static str,
    value: impl Into<SharedString>,
    description: &'static str,
) -> AnyElement {
    fact_row_inner(cx, label, value, description).into_any_element()
}

/// Plain fact row used inside cards.
fn fact_row_inner(
    cx: &App,
    label: &'static str,
    value: impl Into<SharedString>,
    description: &'static str,
) -> Div {
    v_flex()
        .w_full()
        .gap_1()
        .py_2()
        .border_b_1()
        .border_color(cx.theme().border.alpha(0.55))
        .child(
            h_flex()
                .items_center()
                .justify_between()
                .gap_3()
                .child(div().text_size(px(12.)).font_medium().child(label))
                .child(
                    div()
                        .min_w_0()
                        .text_size(px(12.))
                        .text_color(cx.theme().foreground)
                        .child(value.into()),
                ),
        )
        .child(
            div()
                .text_size(px(11.5))
                .line_height(px(17.))
                .text_color(cx.theme().muted_foreground)
                .child(description),
        )
}

/// A row whose action is unavailable. The reason is visible, not hidden behind a
/// tooltip or an empty click.
fn disabled_row(
    cx: &App,
    label: &'static str,
    status: &'static str,
    reason: &'static str,
) -> AnyElement {
    v_flex()
        .w_full()
        .gap_1()
        .py_2()
        .border_b_1()
        .border_color(cx.theme().border.alpha(0.55))
        .child(
            h_flex()
                .items_center()
                .justify_between()
                .gap_3()
                .child(div().text_size(px(12.)).font_medium().child(label))
                .child(
                    div()
                        .px_2()
                        .py_0p5()
                        .rounded(px(9999.))
                        .bg(cx.theme().muted)
                        .text_size(px(11.5))
                        .text_color(cx.theme().muted_foreground)
                        .child(status),
                ),
        )
        .child(
            div()
                .text_size(px(11.5))
                .line_height(px(17.))
                .text_color(cx.theme().muted_foreground)
                .child(reason),
        )
        .into_any_element()
}

/// Mono fact row for paths.
fn fact_row_mono(
    cx: &App,
    label: &'static str,
    value: String,
    description: &'static str,
) -> AnyElement {
    let full = value;
    let short = truncate_path(&full, 64);
    let copy_value = full.clone();
    v_flex()
        .w_full()
        .gap_1()
        .py_2()
        .border_b_1()
        .border_color(cx.theme().border.alpha(0.55))
        .child(div().text_size(px(12.)).font_medium().child(label))
        .child(
            h_flex()
                .w_full()
                .items_center()
                .gap_2()
                .p_2()
                .rounded(px(6.))
                .bg(cx.theme().muted)
                .child(
                    div()
                        .id(format!("settings-path-{label}"))
                        .flex_1()
                        .min_w_0()
                        .truncate()
                        .aria_label(full.clone())
                        .text_size(px(11.5))
                        .font_family("Cascadia Mono")
                        .text_color(cx.theme().foreground)
                        .child(short),
                )
                .child(
                    components::icon_button(
                        format!("copy-path-{label}"),
                        IconName::Copy,
                        "复制完整路径",
                        full.clone(),
                    )
                    .on_click(move |_, _, cx| {
                        cx.write_to_clipboard(ClipboardItem::new_string(copy_value.clone()));
                    }),
                ),
        )
        .child(
            div()
                .text_size(px(11.5))
                .line_height(px(17.))
                .text_color(cx.theme().muted_foreground)
                .child(description),
        )
        .into_any_element()
}

/// Keep long paths readable without letting them widen the settings window; the
/// full value remains available through the copy button and accessible label.
fn truncate_path(value: &str, max_chars: usize) -> String {
    let chars: Vec<char> = value.chars().collect();
    if chars.len() <= max_chars {
        return value.to_owned();
    }
    let head: String = chars.iter().take(32).collect();
    let tail: String = chars.iter().skip(chars.len() - 16).collect();
    format!("{head}…{tail}")
}
