<!-- @author kongweiguang -->

# 对接：宿主快捷方式与 P19 MCP 应用入口

本文面向 P19 MCP/CLI 与桌面工作台的接入方。它只描述当前代码已经提供的接口语义。
P19d/P19e 已把控制操作目录里的应用工具（`app_list`/`app_launch`/`app_attach`/`window_list`/`window_focus`）
接到同一个 `WorkbenchBackend` 与同一管理器；P15 的客户端配对与长期授权直接覆盖这些操作，
不再逐次弹窗。宿主 `.lnk` 的冷启动与第二次启动交接仍必须由用户在工作台点击确认。
P19a/P19b 的“单飞 + 排队确认”依然有效；P19e 在交接点合并权威窗口身份，并按等待者计数取消，
因此视图不再依赖面板缓存，也能区分“共享请求”与“只属于自己”的撤销。

## 1. 双方职责

| 角色 | 职责 | 不做什么 |
|---|---|---|
| 工作台 `taovm-ui` | 用户显式点击导出/确认；显示错误与路径 | 不读文件、不判定并发、不直接启动应用 |
| 应用层 `taovm-application` | 严格校验描述文件、稳定 id、确认门禁、分组仍固定、能力/代次门禁 | 不写文件、不建窗口 |
| 管理器 `taovm-manager` | 固定 `shortcuts/` 目录写入、只读读取、单飞登记、注入机器代次 | 不采集、不注入输入 |
| P19 MCP | 将已授权的工具调用映射到同一 `WorkbenchBackend` 方法；返回稳定的受理/完成结果 | 不自建 `AppsRuntime`、不直接调用 `GuestAppsChannel`、不拼命令 |

P19 必须连接**同一个会话管理器**。如果未来 MCP 是独立进程，由会话管理器或本地受限 IPC 转发到
持有 `AppsRuntime` 的进程；两个进程各自打开同一数据根会让单飞只在本进程内有效，无法保证去重。

## 2. 前置条件

1. 数据根已由管理器打开，机器记录存在。
2. 激活需要该机器已绑定运行代次（`session_generation`），且目标能力行可用；隔离夹具是唯一
   例外（仅测试/调试构建，必须显式 `--data-dir`）。
3. 应用已固定在快捷方式对应的分组：`quick_launch` 对应快速启动，`detached_window` 对应单独打开。
4. 冷启动请求必须先经过用户确认；MCP 的授权由 P15/P19 的客户端配对与调用上下文提供，本层
   不接受“自报已授权”。

## 3. 快捷方式文件

固定文件名：`<数据根>/shortcuts/<label-slug>-<label-fingerprint>-<id>.taovm-shortcut.json`。
标签变化会生成新文件而不是覆盖旧文件；路由 `id` 仍由 machine + bundle + mode 决定。

```json
{
  "schema": "taovm.host-shortcut",
  "version": 1,
  "id": "1b9d6c0e6f0a4f3d",
  "machine": "0f0e4a7e-4f4e-4a5e-9a4d-3c2b1a0f9e8d",
  "bundle": "com.apple.Safari",
  "mode": "detached_window",
  "label": "Safari"
}
```

字段语义：

| 字段 | 必填 | 语义 |
|---|---|---|
| `schema` | 是 | 固定 `taovm.host-shortcut` |
| `version` | 是 | 当前 `1`；更高版本拒绝 |
| `id` | 是 | 由 machine + bundle + mode 计算的 16 位小写十六进制；不匹配拒绝 |
| `machine` | 是 | 产品机器 UUID，规范小写连字符形式 |
| `bundle` | 是 | macOS bundle id，反向域名安全字符集 |
| `mode` | 是 | `quick_launch` 或 `detached_window` |
| `label` | 是 | 展示名，1–96 字符，不允许控制字符 |

文件不允许其他字段。`command`、`args`、`path`、`url` 等未知字段会导致解析失败，而不是被忽略。
文件上限 16 KiB；链接、Windows 重解析点、非普通文件均拒绝。文件还必须直接位于
`<数据根>/shortcuts`：把描述文件复制到别处（或另一个数据根）后不再被读取。

安全边界：描述文件不是授权凭证。任何能写数据根或提供文件的本地用户都能复制/改写它，因此激活仍
要求用户确认、对应分组仍固定、机器代次与应用能力可用；MCP 的授权来自 P15 的客户端配对与调用
上下文，不来自文件内容。文件本身永远不含可执行内容。

## 4. 接口
以下名称是 `WorkbenchBackend` 的应用方法；P19 的 CLI/MCP 调用同一实现，而不是复制规则。

| 控制操作 | 共用用例 | 说明 |
|---|---|---|
| `app_list` | `apps_snapshot` / `apps_refresh` | 只读；可选 refresh 一次目录读取 |
| `app_launch` | `apps_launch` | 代次守卫 + 与磁贴相同的打开计划；需要宿主窗口时入队 |
| `app_attach` | `apps_attach` | 只附着已运行窗口；不会启动新进程 |
| `window_list` | `apps_snapshot` + `apps_host_window_records` | 只读；展示状态来自工作台回报 |
| `window_focus` | `apps_window_focus` | 只置前已有窗口；不新建 |
| 宿主快捷方式 | `apps_activate_shortcut` | 仍需用户在横幅里确认 |

它们共享同一 `AppsRuntime`、同一会话、同一单飞表与同一宿主窗口队列，因此不会各自启动一次，
也不会出现两个客户端各建一个窗口。

### 4.1 显式导出

```text
apps_export_shortcut(machine_id, bundle, mode) -> HostShortcutExport
HostShortcutExport { shortcut: HostShortcut, path: String, created: bool }
```

- 只有固定在该 mode 分组的应用可以导出。
- `created=false` 表示同名文件已存在且内容一致，**未覆盖**；内容不同返回 `TAOVM_APP_INVALID_STATE`，
  原文件保留。
- 导出不启动应用、不要求虚拟机运行、不采集画面。
- 界面只应响应用户点击；不得在启动或刷新流程自动导出。

### 4.2 读取

```text
apps_read_shortcut(path) -> HostShortcut
```

- 只在启动参数 `--open-shortcut <文件>` 或用户显式选择文件时调用。
- **归属与内容用同一条规则**：文件必须是 `<数据根>/shortcuts` 目录下的普通文件（不在该目录、
  或该数据根没有该目录、或是链接/重解析点，全部拒绝），随后才做 schema/version/id/machine/
  bundle/mode/label 与 16 KiB 上限检查。冷启动、第二次启动交接与 `.lnk` 导出都调用这同一条
  检查，因此任何阶段都不会把另一个数据根的描述文件读入或排队；该检查不会创建目录。
- 失败返回 `TAOVM_APP_INVALID_REQUEST`、`TAOVM_APP_NOT_FOUND` 或 `TAOVM_APP_STORAGE`，不得回退为
  默认应用或空路由。

### 4.3 激活

```text
apps_activate_shortcut(shortcut, dispatch) -> AppsOpenResult
ShortcutDispatch = PendingUserConfirmation | Confirmed
AppsOpenResult { step, notice, snapshot, deduplicated }
```

- `PendingUserConfirmation` 一律拒绝（`TAOVM_APP_INVALID_STATE`）。冷启动只排队；用户点击后才
  由工作台传 `Confirmed`。
- 激活前再次检查机器、分组、代次与能力；目录未读取时刷新一次，目录中没有该 bundle 则拒绝。
- `step` 为与磁贴相同的 `Focus` / `Attach` / `Activated`；`deduplicated=true` 表示与并发请求
  复用了同一 leader 结果。
- 关闭宿主窗口只保留来宾；再次激活走聚焦或重新附着，不会再次启动应用。

### 4.4 错误分支

| 稳定码/情形 | 含义 | 下一步 |
|---|---|---|
| `TAOVM_APP_INVALID_REQUEST` | 文件格式/字段/大小/链接不合法 | 重新从“管理应用”导出 |
| `TAOVM_APP_NOT_FOUND` | 机器、分组入口或目录中的应用不存在 | 检查机器记录、重新添加或重新导出 |
| `TAOVM_APP_INVALID_STATE` | 未确认、同名文件内容不同、状态不允许 | 用户确认；处理同名文件 |
| `TAOVM_APP_CAPABILITY_UNVERIFIED` | 助手/能力未就绪或虚拟机未运行 | 启动虚拟机、接入助手后重试 |
| `TAOVM_APP_STORAGE` | 读写数据根失败 | 检查数据目录权限与剩余空间 |

错误响应保留 `code`、`message`、`hint`；MCP 工具应把 `hint` 作为可执行的下一步返回，不能只返回
“失败”。

## 5. 调用顺序

```text
用户/MCP 读取已导出的文件
    → apps_read_shortcut(path)
    → 冷启动：工作台显示“快捷方式请求”横幅（不调用激活）
    → 用户点击“打开应用”
    → apps_activate_shortcut(shortcut, Confirmed)
    → 管理器注入 machine generation
    → 应用层：分组/代次/能力门禁 → 必要时刷新目录
    → 单飞 leader：open_inner（与磁贴同一启动计划）
    → 返回 step + snapshot（+ deduplicated）
    → 工作台聚焦/创建代理窗口；MCP 返回受理结果
```

注意区分“请求受理”和“业务完成”：返回 `Attach` 只表示窗口身份已附着，画面仍可能等待首帧；
不能把 `Attach` 描述成采集已成功或应用已渲染。

## 6. 并发与重连示例

```text
t0  MCP 请求打开 Safari（detached），工作台同时双击 Safari
t1  两者使用同一 (machine, generation, bundle, mode) 键
t2  一个成为 leader，调用适配器一次；另一个等待
t3  follower 得到相同 step/snapshot，deduplicated=true
t4  结果：至多一个来宾进程、一个主代理记录

t5  助手断线 → 窗口保留，状态 Reconnecting
t6  重连完成 → 再打开 Safari 走 Focus/Reattach
t7  启动计数仍为 1
```

## 7. Windows `.lnk`

- 仅 Windows 桌面入口实现；只在用户点击“导出快捷方式”并确认目录后调用。
- 目录来自 `IFileOpenDialog` 文件夹选择器；只接受已存在目录，拒绝链接/重解析点、非目录和用户桌面及其子目录。
- 目录选择器与 Shell Link 写入在专用 STA 线程执行；主窗口 HWND 作为 owner，选择器不会落到主窗口之后；
  非 STA 线程（`RPC_E_CHANGED_MODE`）或未注册 owner 直接拒绝。`export_link_async` 立即返回，worker
  完成后 callback 通知；UI 以异步通道等待，不占用 GPUI 执行器工作线程。
- 临时名先用不可预测的 UUIDv4 与 `create_new` 占位；发布优先硬链接，FAT32/exFAT/网络共享回退为
  不带替换标志的 `MoveFileExW`，目标已存在即失败。目标目录若可被其他主体写，路径式 COM 保存仍
  有 TOCTOU 残留。
- 目标为当前产品绝对 `.exe`，工作目录为 exe 父目录；参数固定为
  `--data-dir "<导出时的数据根绝对路径>" --open-shortcut "<描述文件绝对路径>"`。两段路径含引号或
  控制字符时拒绝，描述文件必须位于该数据根内。带根的意义：双击只会在导出它的数据根里排队，
  不会落到默认根（那里没有这台虚拟机）去失败。
- 用 `IShellLinkW`/`IPersistFile` 写唯一临时文件，再以 `hard_link` 发布；目标 `.lnk` 已存在时失败，
  不覆盖。无注册表、文件关联、脚本或 shell 命令。
- `.lnk` 是 Windows Shell 原生对象，双击不需要 TaoVM 文件关联。移动或改写描述文件会使后续激活
  失败；导出根被删除后双击会在打开管理器前报错，不创建空目录；产品 exe 移动/升级后旧 `.lnk`
  失效，需要重新导出（P21 安装包更新另行验收）。
- 受控测试在临时根创建 `.lnk` 并用同一 Shell Link API 回读目标、参数、工作目录；不启动目标。

## 8. 未实现与未验证

- 真实 macOS 应用助手、目录、窗口、帧、输入与 TCC 授权仍未验证；生产构建只能报告
  `adapter=unavailable`，不能把夹具当成真实来宾。
- 真实 Explorer 双击、目录选择器人工视觉验收、安装包快捷方式图标与产品移动后的重导出未验收。
- 工作台主线程消费链（事件唤醒 → 后台取走/交接复核 → `window.defer` → 建窗 →
  `apps_observe_host_window`/`apps_report_host_window`）已实现，并用管理器/控制层用例验证了队列、
  身份合并、快捷方式首次开窗、本地磁贴/对话框观察、多窗口、接管取消、断线换代与迟到回报；
  **真实 GUI 会话里的窗口出现、焦点与多窗口交错**未验收。带 GUI 的验收需主控在可见桌面上复跑。
- 快捷方式确认后的展示请求只入队等待真实回报，不预先写 `presented`；工作台在 GPUI 成功建窗
  （或真实失败）后带 `(machine_generation, session_generation)` 与可选请求号观察。管理器按会话戳
  与终态拒绝迟到观察，观察只结算未完成的 `Ensure`，不会把未置前的 `Focus` 结算为 `Presented`；
  焦点必须由工作台真正置前并回报 `Focused`。代理窗口每次应用权威快照都会更新自己的会话戳
  并通知工作台（未选中机器与首次选中的机器也会更新宿主条目并按新会话戳补报存活窗口）；
  宿主窗口关闭后清除当前会话展示记录，`window_list` 只匹配同机器、同代次、同会话、同窗口键
  且按最近更新排序的记录；没有当前会话真实回报时 `presentation` 仍为 `null`，不得由控制面填充。
  控制应用的代次从锁内检查到 open/attach 副作用再到宿主请求入队保持同一临界区一致（含
  真实助手会话戳；跟随者复用请求号；预留前清扫到期队列，detached launch/attach 满队列在适配器前拒绝且预留/释放严格对应，
  quick_launch（含已有代理）不登记宿主请求/不占槽位且直接 accepted/presentation=null，工作台本地磁贴/快捷方式按原始 mode 屏蔽一切宿主窗口动作（置前/新建/重附着/自动对话框），代次/取消校验先于队列满；launch 与仅附着 attach 分离单飞键），帧/输入/焦点/尺寸热路径共用内存权威代次缓存，
  生命周期失效在服务锁内执行且旧结果不能回填缓存，不逐帧或逐事件读库。
- 控制通道的真实外部进程验证只到“MCP stdio + 隔离夹具”：`app_launch` 在无工作台时停在
  `accepted`/`queued`；真实 Codex/Claude 客户端接入后的应用控制未验收。
- 跨客户端去重已在单一 manager 宿主内验证（两个已配对客户端并发、两个 MCP 进程）；它依赖
  “所有客户端连同一管理器”，不适用于两个管理器进程。单个客户端撤销只移除自己的等待并停止它自己创建且无人共享的未执行请求，
  全部撤销/用户接管则停止尚未执行的请求。
- 受信请求可为未选中的虚拟机在后台建窗，不切换机器选择、不抢焦点；只有显式 `window_focus`
  才置前（UI 单元用例覆盖 `Ensure`/`Focus` 的处置表）。真实 GPUI 下 `focus=false` 的窗口是否
  在所有 Windows 窗口管理器上都不抢焦点未验。
- 交接时机器列表/快照暂时读不到会重试 3 次（150/400/900 毫秒），用尽后结算失败；真实仓储
  读错误路径未在 GUI 下复跑。
- `app_close`/`window_capture`/`window_resize` 不在目录内：关闭代理窗口、单窗口采集与远程改尺寸
  仍由工作台或后续阶段提供。

## 9. 第二次启动交接（P19b）

当用户再次双击同一条 `.lnk` 而工作台已打开时：

```text
taovm.exe --data-dir "<根>" --open-shortcut "<描述文件>"
    -> Manager::open_with_apps 失败：is_instance_busy() = true
    -> taovm_control::deliver_shortcut_handoff(数据根, 描述文件)
         -> 读 control/channel.token（DPAPI）→ 推导管道名 → 连接
         -> ClientFrame::Handoff { v, client_nonce, channel_proof, path }
    -> 服务端：通道用户证明 → 路径形状 → 严格解析描述文件 → 入队（去重、上限 4）
    -> ServerFrame::HandoffAccepted { queued, message } → 关闭连接
    -> 第二次启动打印结果并退出（不建管理器、不建客户端身份）
    -> 管理器唤醒工作台一次（容量 1 的唤醒槽）→ 工作台取队首 → 同一条确认横幅
    -> 用户点“打开应用” → apps_activate_shortcut(Confirmed)
```

约束（接入方必须遵守）：

1. 交接帧只接受**一个绝对描述文件路径**（≤ 1024 字符、无控制字符），并在服务端重走
   `deny_unknown_fields` 严格解析；不得把路径解释成可执行文件、脚本、URL 或命令。
2. 交接不携带 `client_id`，不写配对记录，不受 AI 控制入口开关影响；它不能用于任何
   `ControlOp`，也不应被扩展成“先排队后自动执行”。
3. 队列有上限（4）并按路由 id 去重；超限返回可重试错误，不得丢掉已在队列里的请求。
4. 控制通道未启动时交接失败，第二次启动必须报错退出；不得回退到“自建第二个管理器”或
   “自行启动应用”。失败要可见：写 <根>/logs/launch.log（可写时）、保留 stderr，并弹出原生
   提示窗；显式 --data-dir 的受控运行只保留 stderr + 日志 + 非零退出码。
5. 待确认请求的**唯一**消费方是工作台横幅；“取走”语义保证确认只能发生一次。
6. 视图启动序列只能有一个入口：渲染路径与桌面入口都调用同一个 `Workbench::start`。若渲染先到就把
   “已启动”标记置真而不执行其余步骤，交接等待不会创建，请求虽入队却永远不会显示（本轮真实缺陷）。
7. 若该数据根只有无窗口的 `taovm-cli host` 在运行，请求仍会入队但不会被消费；第二次启动的
   提示必须说明这一点，不得声称“工作台已收到并会提示”。
8. 接入 MCP 需要的新应用工具已经在控制目录里（P19d）：`app_list`/`app_launch`/`app_attach`/
   `window_list`/`window_focus`。它们与交接帧是两条不同的路径：交接帧只把一条宿主快捷方式请求
   交给用户确认，不能调用任何 `ControlOp`；应用工具也不会自动确认一条待确认的快捷方式。
