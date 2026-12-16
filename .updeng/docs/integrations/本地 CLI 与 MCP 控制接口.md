<!-- @author kongweiguang -->

# 本地 CLI 与 MCP 控制接口（P15b · P16b · P21e · P19f）

macOS 的 `remote_login_status`、`remote_login_enable`、`remote_login_verify` 和
`remote_login_disable` 使用已配对 Tools，参数、状态边界与实机接入步骤见
[macOS Tools 与远程登录对接](macos-remote-login.md)。

面向外部接入方：只读本文件即可编写调用方，不需要读内部代码。文中区分**已在本次隔离副本内以合成单进程用例验证**与**未覆盖**（见第 11 节）。产品行为与授权规则见[本地控制与配对](../business/本地控制与配对.md)。

## 1. 双方职责

| 一方 | 负责 | 不负责 |
|---|---|---|
| 管理器宿主（桌面工作台；或 `taovm-cli host`） | 独占数据根、打开 SQLite、执行用例、配对/撤销/接管、关闭通道 | 不向调用方暴露任意命令或文件路径 |
| `taovm-cli` 客户端命令 | 组装参数、显示结果、按退出码报告 | 不打开数据库、不写 `machine.json`、不启动第二个管理器 |
| `taovm-mcp` | MCP stdio 协议适配、工具目录、参数校验、取消桥接 | 不自配对、不绕过授权、不直接读写存储 |
| 调用方（人/AI 客户端） | 运行命令或 MCP 客户端、在设置页确认配对 | 不能自行批准、不能撤销他人授权之外的边界 |

三者共用同一份 `WorkbenchBackend` 用例；不存在“CLI 自己一套、MCP 自己一套”的业务路径。

## 2. 前置条件

1. 本机构建产物：`taovm-desktop.exe`、`taovm-cli.exe`、`taovm-mcp.exe`（`cargo build -p taovm-desktop -p taovm-cli -p taovm-mcp`）。
2. 一个数据根。默认 `%LOCALAPPDATA%\TaoVM`；隔离联调必须显式 `--data-root <目录>`（仅 CLI/MCP 参数；桌面用 `--data-dir`），该目录由本次运行独占。
3. 启动管理器：优先直接打开桌面工作台；无界面环境用 `taovm-cli host --data-root <目录>`。**同一数据目录同一时间只允许一个管理器**（OS 实例锁）；第二个进程启动即失败并提示先关闭已有管理器，桌面已持有实例锁时 `host` 也会失败。
4. **AI 控制入口默认关闭**：桌面启动后不配对也不接受调用。用户在“设置 → AI 与 MCP”中点击“启用 AI 控制”才打开；`taovm-cli host` 模式在终端执行 `enable`。该状态不持久化，每次启动都重新关闭。`disable` 可随时关闭入口并请求取消在途请求（已配对授权保留）。
5. 通道只在本机：Windows 命名管道 `\.\pipe\taovm-control-<摘要>`，不监听任何 TCP 端口。通道名由“数据根规范化路径 + 当前用户的 DPAPI 通道令牌”派生；令牌位于 `<数据根>\control\channel.token`，客户端必须能解开它才能得到名称。每个管道实例显式要求 `PIPE_REJECT_REMOTE_CLIENTS`；非 `\\.\pipe\taovm-control-` 名称被显式拒绝。
6. **用户身份约束**：每次连接先提交 `channel_proof = HMAC-SHA256(通道令牌, 域 || client_id || client_nonce)`，服务端在发送 challenge 前验证。另一个 Windows 账户既无法解密令牌（也派生不出名称），也无法伪造该证明；即使枚举到名称，服务端会返回 `CHANNEL_USER_MISMATCH` 且不泄露入口状态。
7. DACL 仍是 Windows 为当前用户创建管道时的默认值（创建者、管理员、`SYSTEM`）。本阶段不写 `unsafe`、不构建自定义安全描述符，因此不宣称 DACL 已加固；可执行的用户约束是令牌 + 通道证明 + 默认 DACL + 用户批准。第二 Windows 账户的真实负向测试不在本轮验收内（见第 11 节）。
8. 关闭行为：请求关闭后立即停止接受并取消在途令牌，**不等待未结束的 accept 或管道读写**；桌面宿主最多等待 2 秒后脱离线程。`taovm-cli host` 的 stdin 结束（EOF）会主动请求关闭，不会留下“入口仍启用但无法撤销”的宿主。

## 3. 连接与消息约束

- 每行一个 JSON 对象（UTF-8，`\n` 结尾）。普通消息上限 **131072 字节**；超限由服务端在解析前拒绝并返回 `FRAME_TOO_LARGE` 后关闭连接。唯一的例外是截图类操作（`screen_capture` / `screen_region`）的应答：最终整条 JSON 应答帧（含外层 `t/n/ok/data`、元数据与换行）允许到 **6 MiB**（`MAX_CAPTURE_FRAME_BYTES`），请求方向与其它应答仍用 128 KiB。两个界限都来自操作目录，不来自负载。截图应答超限时整张拒绝并返回结构化 `SCREEN_CAPTURE_TOO_LARGE`，不会以断线收场，同一连接可继续下一次调用。
- 握手阶段每步限时 **10 秒**；认证后连接空闲 **300 秒** 关闭；单个请求服务端上限 **90 秒**；取消后的应答宽限 **2 秒**。
- 同时连接上限 **8**；长期配对客户端上限 **16**；等待用户批准的配对请求同一时间只有 **1 个**（第二个返回 `PAIRING_BUSY`）。
- 一连接同时只有一个请求。请求序号 `n` 从 1 开始逐次递增；重复或回退的序号返回 `BAD_FRAME` 并关闭连接（防重放）。
- 协议版本 `2`（新增 `hello.channel_proof`）；版本不一致在认证前返回 `PROTOCOL_MISMATCH`。

## 4. 认证与配对

### 4.1 身份

客户端首次运行即生成并保存：`client_id`（规范小写 UUID）、256 位随机密钥、显示名、类型（`cli`/`mcp`）。文件为 `<客户端目录>/identity.bin`，内容经 DPAPI 保护；密钥不出现在命令行、日志或明文配置中。首次生成在 `identity.lock` 的 OS 文件锁内完成（进程内互斥只是减少竞争），所以 MCP 服务与 `taovm-cli pair` 同时首次使用同一目录也只会产生一个 client_id。
**CLI 固定一份默认身份，MCP 每个客户端一份身份**：CLI 用 `%LOCALAPPDATA%\TaoVM\control\cli`；MCP 没有共享默认目录，`--client-label <名称>` 派生 `…\control\mcp\<名称摘要>`，或用 `--client-home` 直接指定。同一名称总是同一目录，不同名称是不同身份；一个已存在的身份文件不能被另一种类型复用（会报 `INVALID_REQUEST`），因此一次配对不会同时授权 CLI 与 MCP，也不会同时授权两个 MCP 客户端。**同一身份目录同一时间只允许一个 MCP 进程**（`instance.lock` 进程锁）：复制同一份配置启动第二个宿主会在启动时被拒绝并提示为它配置不同名称；配对 CLI 不取该锁，所以配对不受影响。配对 MCP 身份时必须使用与 MCP 配置相同的选择器：`taovm-cli pair --kind mcp --client-label <名称>`（显式目录时再加 `--client-home <同一目录>`）；未给名称也不给目录时服务拒绝启动。联调时 `--client-home` 可指向任何自建临时目录，但同一目录只能属于一种类型。

### 4.2 认证（每次连接）

```text
C → S  {"t":"hello","v":2,"client_id":"<uuid>","client_nonce":"<64 hex>","label":"…","kind":"cli|mcp","channel_proof":"<64 hex>"}
S → C  {"t":"challenge","server_nonce":"<64 hex>","protocol":2}
C → S  {"t":"auth","proof":"<64 hex>"}
S → C  {"t":"ready","client_id":"<uuid>"}
```

`channel_proof = HMAC-SHA256(channel_token, "taovm.control.channel.v1" || 0x00 || client_id || 0x00 || client_nonce)`。令牌不传输；服务端在发送 challenge 前验证，失败返回 `CHANNEL_USER_MISMATCH` 并关闭连接，不泄露入口是否启用。

`proof = HMAC-SHA256(secret, "taovm.control.auth.v1" || 0x00 || client_id || 0x00 || client_nonce || 0x00 || server_nonce)`。
`server_nonce` 每次连接重新生成，因此录制下来的 proof 不能重放。入口关闭时服务端在任何认证前返回 `BYE AI_CONTROL_STOPPED`（但通道证明先于入口检查）。未配对时服务端返回 `{"t":"unpaired","reason":"…","server_nonce":"…","revoked":false}`；授权被撤销过时 `revoked` 为 `true`（普通调用报 `AUTHORIZATION_REVOKED`，但仍可重新发起配对）。

### 4.3 一次性配对

配对必须由本机用户完成，客户端不能自行批准：

```text
C → S  {"t":"pair","server_nonce":"<本连接收到的 nonce>","client_id":"…","secret":"<64 hex>","label":"…","kind":"cli|mcp"}
S → C  {"t":"pair_pending","code":"ABCD-EFGH","expires_in_ms":120000}
C → S  {"t":"pair_poll"}                    # 约每 250ms 一次
S → C  {"t":"pair_state","state":"pending|approved|denied|expired"}
```

- 客户端把 `code` 显示给本机用户（`taovm-cli pair --data-root "<规范路径>"` 打印；MCP 服务不配对，配对 MCP 身份时提示带 `--client-label <名称>` 或 `--client-home <目录>`）。
- CLI 的配对提示（启动横幅、过期/重试、命令行 `PAIRING_REQUIRED`）带管理器实际数据根的规范绝对路径（含空格/中文时加引号）；MCP 的工具错误与 instructions 只给身份选择器与“`--data-root` 使用本 MCP 配置中的同一目录”，**不回传真实数据根/身份目录**（见第 8 节）。
- 用户在**桌面设置页“AI 与 MCP”**（或 `host` 终端）输入该码后，服务端保存配对记录并把该连接升级为已认证会话；之后的调用无需重连。
- 配对码一次性、120 秒有效、连续输错 3 次即作废；配对请求与发起连接绑定，客户端断开即作废，旧码不会被事后批准。
- 每次 `pair_poll` 都有应答。配对仍在等待时返回 `pair_state: pending`。打开的「AI 与 MCP」页每 500 毫秒刷新一次，切换到其他分类或关闭窗口后停止刷新。
- 已配对客户端再次 `pair` 返回“此前已配对”，不产生第二个授权。
- 撤销后的客户端可以重新发起配对：普通调用返回 `AUTHORIZATION_REVOKED`（而不是“未配对”），用户批准新配对后撤销标记被清除，调用恢复。
- 入口被 `disable` 关闭时，任何配对请求都返回 `AI_CONTROL_STOPPED`。

### 4.4 长期授权范围

一次批准覆盖**全部现有和新建虚拟机**（`authorization.scope = "all_machines"`, `long_term = true`），重启管理器后仍有效（但入口每次启动默认关闭，需再次 `enable`）。授权按客户端身份区分：撤销 A 不影响 B。用户可随时：（设置页）逐项撤销、撤销全部、一键停止 AI 控制（接管）、恢复 AI 控制、关闭/启用入口。

授权记录的写入顺序是“先落盘、后发布到内存”：保存失败时内存与磁盘都保持原状，管理器报告失败，不会出现“显示批准失败但密钥已可认证”或“显示已撤销但重启后复活”的情况。

## 5. 操作目录

所有操作都要已认证。入口关闭时所有请求返回 `AI_CONTROL_STOPPED`；用户接管期间写操作返回 `AI_CONTROL_STOPPED`，读取类仍可用。

| 操作 | 只读 | 参数 | `data` 主要内容 |
|---|---|---|---|
| `host_info` | 是 | 无 | `server`、`host_platform`、`storage`、`engine`、`control.enabled/paused`、`caller` |
| `host_capabilities` | 是 | 无 | `engine`、`host`（真实只读探测报告，会启动 PowerShell；已脱敏：PowerShell 仅文件名、数据卷 `<数据卷>`、Vulkan 清单仅末级名、自由文本中的绝对路径为 `<路径>`）、`authorization`、`capabilities`、`withheld` |
| `control_status` | 是 | 无 | `control.enabled/paused`、`caller`、`authorization`、`clients`、`capabilities`、`withheld` |
| `vm_list` | 是 | 无 | `count`、`machines[]`（摘要）、`issues[]` |
| `vm_get` | 是 | `vm_id` | 裁剪视图：`id`/`name`/`state`/`revision`/`generation`/`spec`/`pending`/`observed`/`runtime_bound`/`operations` |
| `vm_create` | 否 | `name`、`guest_family`、可选 `guest_arch`/`description`/`cpu_count`/`memory_mib`/`disk_gib` | 同上裁剪视图 |
| `vm_update` | 否 | `vm_id`、可选 `name`/`description`/`cpu_count`/`memory_mib`/`disk_gib`/`expected_revision` | `machine`（裁剪视图）、`outcomes[]`（`field`/`effect`/`applied`） |
| `vm_start` | 否 | `vm_id`、可选 `expected_revision` | 成功时 `machine`/`generation`/`applied_pending` |
| `vm_stop` | 否 | `vm_id`、可选 `expected_generation` | `machine`（裁剪视图） |
| `vm_restart` | 否 | `vm_id`、可选 `expected_generation` | `machine`（裁剪视图）、`generation`（保持同一会话代次）；只在已确认运行的受控会话内做来宾内复位，不是 stop+start；未运行、未确认会话、旧代次或用户接管时拒绝，失败保持运行状态 |
| `vm_pause` / `vm_resume` | 否 | `vm_id` | `machine`（裁剪视图） |
| `vm_metrics` | 是 | `vm_id` | `available`、`reason`/`reason_code`、`state_note`（Ubuntu 会话不写领域状态时说明）、`sampling`、`metrics`（有值时：`pid`/`generation`/`paused`/`sampled_at_ms`/`age_ms`/`cpu_percent`/`cpu_history_percent`/`memory_bytes`/`disk_read_bytes`/`disk_written_bytes`；计数不可读时为 `null` 并带 `counter_note`） |
| `task_list` | 是 | 可选 `vm_id` | `count`、`tasks[]`（含 `vm_id`/`vm_name`/`task`） |
| `task_get` | 是 | `vm_id`、`task_id` | 同上单条 |
| `task_cancel` | 否 | `vm_id`、`task_id`、可选 `expected_revision` | `machine`、`operation` |
| `image_list` | 是 | 无 | `count`、`images[]`（`reference_id`/`display_name`/`format`/`trust`/`presence`/`in_use`/`used_by`/`host_path_hidden`）、`issues[]` |
| `install_status` | 是 | `vm_id` | `vm_id`、`vm_name`、`status`（阶段、介质回执、`reconciliation`、`may_launch`、`retry`、`active`、`next_action`） |
| `runtime_list` | 是 | 无 | `count`、`runtimes[]`（`runtime_id`/`kind`/`version`/`build`/`api`/`commit`/`manifest_sha256`/`verified`/`already_registered`/`user_firmware`/`host_path_hidden`）；只列已登记元数据，不导入、不切换、不返回 `destination`/`install_rel` 或可执行文件路径 |
| `network_get` | 是 | `vm_id` | `vm_id`/`vm_name`/`state`、`network`（桥接只给 `interface_hidden:true`）、`port_forwards[]`（`host_address` 固定 `127.0.0.1`/`host_port`/`guest_port`）、`config`、`forwarding`（`state` 取 `not_requested|confirmed|observed|unconfirmed|invalidated|unavailable`，`confirmed`/`usable`、`generation`、`source` 为白名单来源码、`rules[]` 仅结构化端口/监听事实、`facts[]`/`missing[]` 为白名单 `{code,...}` 对象、`detail` 为固定安全说明、`checked_at_ms`）；不原样返回转发报告的 facts/missing/detail 文本，不返回 pid/启动时间或宿主路径；报告读不到时 `available=false` 并给结构化错误，不把配置当成已监听 |
| `tools_status` | 是 | `vm_id` | `vm_id`/`vm_name`、`lifecycle`、`observation_confirmed`、`tools_enabled`、`connected`、`binding_stale`、`can_begin_pairing`、`blockers[]`、`channel`（listening/address/guest_endpoint/run_generation/配对与续接是否待处理/安全失败/`session` 的能力与打开状态）、`text`/`image` 就绪摘要（纯读取路径不刷新/取消/读取或探测平台剪贴板，未探测时 blocker=`read_only_snapshot`）、`bootstrap`、`exec`/`files`（`available=enabled&&connected`；关闭 Tools 时两者与顶层统一禁用）、`notes`；整个视图由同一机器记录与可信代次的无副作用快照生成，配置关闭 Tools 时不查询适配器状态并以 `guest_tools_disabled` 抑制顶层/exec/files/剪贴板与发现，失效绑定或旧代次时 `exec`/`files` 与剪贴板状态一并抑制；不含配对码、确认码、密钥、宿主/设备指纹、会话标识或宿主路径 |
| `vm_logs` | 是 | `vm_id` | `vm_id`/`vm_name`、`count`/`total`/`truncated`、`entries[]`（`id`/`at_ms`/`kind`/`kind_label`/`category`/`severity`/`detail_code`）；只读取已脱敏活动记录（稳定事件类型与结果码，不含原始错误、路径、命令或凭据） |
| `vm_diagnose` | 是 | `vm_id` | `read_only:true`、顶层 `vm_id`/`vm_name`/`state`/`state_label`/`revision`/`generation`/`has_verified_control`，以及 `machine`、`engine`、`storage`、`runtime`（安全视图）、`metrics`、`tools`、`network`、`logs`（最近 20 条）；每项独立读取，单子项失败以 `available:false + error{code,message,hint,retryable}` 呈现，不启动探测、不请求新采样、不改状态；全部文本路径按统一规则脱敏 |
| `screen_state` | 是 | `vm_id` | 会话/启动代次、阶段、`attached`、`absolute_pointer`、`taken_over`、`local_window`、`ai_authority`、`can_send_input`（AI 能不能写）、`frame`（含 `age_ms`）、`writer`、`pixel_source`、`verified_guest_pixels=false` |
| `screen_capture` | 是 | `vm_id`、可选 `expect_session`/`expect_generation`/`after_frame`/`timeout_ms` | `frame`、`image.mime/bytes/base64` |
| `screen_region` | 是 | `vm_id`、`x`/`y`/`width`/`height`（原图像素，必填）、可选 `expect_session`/`expect_generation`/`after_frame`/`timeout_ms` | `frame`（完整原图标记）、`region`（`x`/`y`/`width`/`height`）、`image.mime/bytes/base64`（PNG 只含该区域，尺寸=`region.width x region.height`） |
| `input_claim` | 否 | `vm_id`、`frame_seq`、可选 `expect_session`/`expect_generation`/`hold` | `lease`、`lease_token`、`frame`、`released_previous`、`release_warning` |
| `input_release` | 否（接管期间仍允许） | `vm_id`、可选 `lease_token` | `released`、`release_acknowledged`、`release_error` |
| `mouse_move` / `mouse_click` / `mouse_drag` / `scroll` / `key_press` / `hotkey` | 否 | `vm_id`、`lease_token`、`session`、`frame_seq`，以及各自几何/按键字段 | `action`、`session`、`frame_seq`、`pointer_guest`、`lease` |
| `app_list` | 是 | `vm_id`、可选 `refresh` | `adapter`/`adapter_label`/`adapter_detail`、`verified`、`readiness`、`session_generation`、`entries[]`（`bundle_id`/`name`/`running`/`window_count`/`pinned_in`/`has_icon`）、`groups[]`、`window_count` |
| `app_launch` | 否 | `vm_id`、`bundle`、可选 `mode`（`quick_launch`\|`detached_window`）/`expect_generation`/`wait_ms` | `status`（`accepted`/`presented`/`focused`）、`pending`、`step`、`reused`、`launched`、`deduplicated`、`window`、`presentation`、`notice` |
| `app_attach` | 否 | `vm_id`、`bundle`、可选 `expect_generation`/`wait_ms` | 同上（`mode` 固定为独立窗口） |
| `window_list` | 是 | `vm_id` | `running`、`machine_generation`、`session_generation`、`session_state`、`focused`、`windows[]`（`key`/`bundle_id`/`name`/`role`/`phase`/`first_frame_seen`/`focused`/`input_ready`/`size`/`failure`/`presentation`） |
| `window_focus` | 否 | `vm_id`、`window_key`、可选 `expect_generation`/`wait_ms` | `status`、`window`、`presentation`、`notice` |
| `snapshot_list` | 是 | `vm_id` | `ready`、`blockers[]`（`code`/`message`/`hint`）、`evidence[]`、`entries[]`（含 `issue_kind`/`warnings`）、`issues[]`、`running`、`last_run`、`limits` |
| `snapshot_create` | 否 | `vm_id`、可选 `label`（≤ 60 字符）、可选 `retry_of` | `accepted`、`completed`（恒为 `false`）、`vm_id`、`task`、`next` |
| `snapshot_cancel` | 否 | `vm_id` | `cancel_requested`、`vm_id`、`task`、`next` |
| `vm_clone` | 否 | `vm_id`、`snapshot_id`、`confirm=true`、可选 `name`（≤ 60 字符） | `accepted`、`completed`（恒为 `false`）、`vm_id`、`snapshot_id`、`task`、`next` |
| `guest_exec` | 否 | `vm_id`、`program`、可选 `args`/`cwd`/`env`/`timeout_ms`/`max_output_bytes`/`label`/`request_id`/`wait_ms` | `accepted`、`operation`、`terminal`（含 `state`/`owner`/`finished`/`succeeded`）、`result`（仅终态；含 `succeeded`/`exit_code`/`code`/`truncated`）、`output`、`next` |
| `terminal_create` | 否 | 同上（`mode=terminal`，默认 `wait_ms=0`） | 同上 |
| `terminal_write` | 否 | `vm_id`、`terminal`、`data`（≤ 8192 字节） | `accepted`、`operation`、`terminal`、`next` |
| `terminal_read` | 是 | `vm_id`、可选 `terminal`/`after_seq`/`max_chunks`（1–2） | 带 `terminal`：`terminal`、`output`；不带：`exec`、`terminals[]`、`audit[]`（最近 16 条，已脱敏） |
| `terminal_close` | 否 | `vm_id`、`terminal` | `accepted`、`operation`、`terminal` |
| `file_list` | 是 | `vm_id`、`root`、可选 `path`/`timeout_ms` | `root`/`path`/`entries[{name,kind,size}]`/`truncated`/`skipped` |
| `file_read` | 是 | `vm_id`、`root`、`path`、可选 `offset`/`max_bytes`(≤16384)/`timeout_ms` | `root`/`path`/`offset`/`next_offset`/`eof`/`size`/`chunk_sha256`/`data_base64`/`operation` |
| `file_write` | 否 | `vm_id`、`root`、`path`、`data_base64`(≤16 KiB 原始)、可选 `overwrite`/`sha256`/`timeout_ms` | `operation`/`root`/`path`/`bytes`/`sha256`/`overwritten` |
| `file_upload` | 否 | `vm_id`、`root`、`path`、`data_base64`(≤16 KiB 原始)、可选 `upload_id`/`offset`/`finish`/`overwrite`/`sha256`/`timeout_ms` | `operation`/`root`/`path`/`upload_id`/`next_offset`/`committed`/`bytes`/`sha256`/`overwritten` |
| `file_download` | 是 | `vm_id`、`root`、`path`、可选 `offset`/`max_bytes`(≤16384)/`timeout_ms` | 同 `file_read` 分块字段，`operation=file_download` |
| `file_move` | 否 | `vm_id`、`root`、`from`、`to`、可选 `overwrite`/`timeout_ms` | `operation`/`root`/`from`/`to`/`overwritten` |

P16 命令与终端的完整语义、错误码、受理/结果分层与归属规则见 [guest-exec 通道](guest-exec-channel.md)。要点：`accepted` 只表示已受理，`result.succeeded` 才是执行成功；只有创建终端的客户端（配对 `client_id`，不取请求自报值）能写入/关闭/取消；用户接管后写类操作返回 `AI_CONTROL_STOPPED`，`terminal_read` 仍可用；用户级 `takeover` 会停掉全部在跑终端并置 `taken_over`，`resume-control` 解除阻断。控制面以同一把 FIFO 策略闸门把撤销/禁用/接管/恢复（状态变更 + 停止扫描）与 `guest_exec`/`terminal_create`/`terminal_write`/`terminal_close`（活策略/授权复核 + 后端调用）线性化：策略先完成则后续写操作不触达后端，写操作先进入后端则完成后必被扫描停止，不存在扫描后投递命令的空窗；撤销/禁用/接管后不再受理新提交/写入，未派发启动/写入被丢弃，已派发未确认启动在迟到确认后补取消，已随轮询应答发到网关的启动存在一个 RTT 窗口并由紧随其后的取消收敛，控制面不留下存活终端。发现清单按至少一台机器已连接且协商 `guest_exec` 的执行面计算 `available_now`（无机器/无会话/未协商/接管时相应为 false）。续接批准卡按本次握手协商能力明确披露是否含 `guest_exec` 与对应风险，未协商时不误导为可执行命令。

P16 来宾文件接口的完整语义、安全校验、分块与错误码见 [guest-files 通道](guest-files-channel.md)。要点：只允许**来宾 Tools 显式授权根**（`root` 标识）与根内相对路径；宿主侧与 MCP 均不接受任意宿主路径，也不把宿主共享目录当来宾文件系统；单块内容原始字节 ≤ 16 KiB；`file_list`/`file_read`/`file_download` 只读且幂等，`file_write`/`file_upload`/`file_move` 在用户接管期间返回 `AI_CONTROL_STOPPED`；默认不覆盖，摘要不符不提交；写入/上传/移动的 `overwrite=true` 也需来宾根具有 `read_write` 权限。响应脱敏按操作白名单保留合法的文件 `data_base64` 分块（防止 `/w==` 被当路径改写），读类文件操作保留真实 owner 并接入请求级取消；已派发写入/移动/上传结束块超时或撤销返回 `file_outcome_unknown`（可能已提交，不可盲重试）。

屏幕与键鼠的语义、释放路径与多客户端规则见[AI 图形控制与用户接管](../business/AI图形控制与用户接管.md)；本文只写接入面。应用与窗口的完整行为见[常用应用与独立窗口](../business/常用应用与独立窗口.md)。

应用与窗口接入要点：

- **状态只描述宿主窗口。** `status=accepted` 表示请求已受理；需要宿主窗口时工作台没有（或尚未）确认。`app_launch`/`app_attach` 快速启动本来不需要宿主窗口时 `presentation` 为 `null`；`window_list` 里当前会话窗口的 `presentation` 只来自工作台对真实窗口句柄/请求的回报（本地磁贴、快捷方式与对话框也会在真实建窗后回报），没有当前会话回报时才是 `null`，控制面不会自行填充，旧会话/旧引擎代次记录不会匹配当前窗口。`presented` 表示工作台已创建或确认了独立窗口（可能在后台，**不意味着已获得焦点**）；`focused` 只由显式 `window_focus` 产生，表示窗口已置前并且输入焦点已交接（首帧之前不会交接，见下）。`step`/`launched` 才描述来宾里发生了什么：`launch_in_guest` 是唯一真正启动进程的分支，`focus_open_proxy`/`attach_existing`/`activate_in_guest` 都是复用。
- **不抢焦点、不改机器选择。** 受信请求可以为**工作台当前未选中**的虚拟机建独立窗口，工作台不会因此切换机器；`app_launch`/`app_attach` 只保证窗口存在，已存在时保持原状，只有 `window_focus` 会把窗口置前。因此 `app_launch`/`app_attach` 最多返回 `presented`，不会返回 `focused`。
- **展示需要工作台主线程。** 独立窗口由 GPUI 主线程创建，控制通道与后台执行器都没有这个能力。因此没有工作台（例如只有 `taovm-cli host`）时，`status` 停在 `accepted`、`presentation.status` 停在 `queued`，绝不伪造 `presented`。工作台由管理器的**入队唤醒**事件驱动（与快捷方式交接共用同一个容量为 1 的通道），空闲时不轮询、不排帧。已确认的快捷方式与本地磁贴只登记等待回报的请求，由主线程在 GPUI 成功建窗后带会话戳与请求号观察回报；观察只能结算未完成的 `Ensure`，存在未完成的 `Focus` 时不会用 `Presented` 改写状态，且 `window_focus` 只接受真正置前回报的 `Focused`。宿主窗口关闭会清除当前会话展示记录（`presentation` 为 `null`）——代理窗口每次应用快照都会更新自己的引擎/助手会话戳并通知工作台，未选中机器的后台窗口与首次选中机器也同步，因此重连后关闭不会因旧戳残留；真正的新鲜停机快照仍被接受，旧裸 `None` 不会把运行代次回退；`expected_generation` 检查、打开副作用与宿主请求入队在同一个服务锁临界区完成（含真实机器/助手会话戳，单飞跟随者复用请求号），不会先启动应用再因旧 route/session 报错；控制 detached launch/attach 在触达适配器前先清扫过期排队并预留队列槽位，满队列直接拒绝且失败路径精确释放；quick_launch（即使已有代理）不登记宿主请求、不占宿主队列槽位、不等待展示，直接 accepted/presentation=null；工作台本地磁贴与快捷方式也按原打开方式执行，快速启动不会置前/新建/重附着宿主窗口或自动打开对话框；代次/取消校验先于队列满返回 code；app_attach 与 app_launch 分离单飞键，互不污染启动语义或错误；帧、输入、焦点与尺寸热路径共用内存权威代次缓存，生命周期失效在服务锁内执行且旧结果不能回填，只需在失效后的首个请求解析一次。失败后恢复以最近事件为准；会话换代（断线重连/重启）时代次/身份不匹配的旧窗口不会复用，旧未完成请求立即 `expired` 并移出队列，迟到 `presented` 回报不能改写终态，接管/撤销停止尚未执行的请求并记为 `cancelled`，工作台发现请求已取消会销毁刚建出的窗口。
- **权威身份在交接点获取。** 请求入队时携带打开计划刚绑定的窗口身份；工作台取走时，管理器用**当前服务快照**再次核对会话代次与窗口记录，并把快照里的权威身份覆盖进请求。视图不读面板缓存，所以即使应用卡片尚未加载（例如停在设置页）或缓存里没有新窗口，也能正确呈现。
- **请求会过期；暂时读不到状态有有限重试。** 排队请求 30 秒内未被工作台取走即记为 `expired`；取走后 30 秒内没有回报同样结算为过期（不会永久停在 `queued`/`dispatching`）。若交接时机器列表/快照暂时读不到，管理器最多重试 3 次（150/400/900 毫秒），工作台每次只按提示安排一次重拉；用尽后记录明确结算为 `failed`（“已重试 3 次”），不会永久滞留，也不会空闲轮询。`wait_ms` 只决定这次调用等不等确认（默认 2500，上限 10000），不影响是否启动；超时返回 `accepted`，不是失败。
- **`app_attach` 不启动进程。** 应用没有运行窗口时返回 `TAOVM_APP_NOT_FOUND` 并提示改用 `app_launch`；可附着时也只会激活/复用已有窗口。
- **`window_focus` 不新建窗口。** 窗口键必须属于当前会话；宿主窗口不在工作台会话中或未被工作台真正置前时返回 `TAOVM_APP_INVALID_STATE`。只有 `window_focus` 会主动把窗口置前；首帧之前宿主窗口可以存在，但输入焦点不交接，此时返回 `presented` 而不是 `focused`。
- **代次与撤销。** 提供 `expect_generation` 时，与当前启动代次不一致直接返回 `TAOVM_APP_STALE_GENERATION`（不触达适配器）。多个客户端可以等待同一条去重后的请求：撤销/取消一个客户端只移除它自己的等待，并停止它自己创建、没有其他客户端在等的未执行请求（共享请求保留）；**撤销全部授权、用户接管、关闭入口或关闭宿主**会把所有尚未执行的窗口请求停止（排队中与已取走都算），已展示的窗口不被关闭。
- **应用通道不可用时如实拒绝。** 没有真实 macOS 助手时 `app_list` 报告 `adapter=unavailable`、`verified=false`；`app_launch` 返回 `TAOVM_APP_CAPABILITY_UNVERIFIED`。`adapter=fixture` 只可能出现在测试/调试构建的显式夹具里，不代表真实来宾。
- **不提供路径与命令。** 五个工具都不接受也不返回宿主路径、可执行文件或启动参数；`app_list`/`window_list` 不含图标字节。宿主快捷方式的 `.lnk` 交接是另一条通道：它仍需要用户在工作台里点击确认，MCP 不能代为确认。

要点（接入方无需读内部代码即可判断下一步）：

- `screen_capture` 与 `screen_region` 的应答上限都是 **6 MiB**（最终 JSON 帧，含外层信封与换行；图像编码在预算内提前截流）。像素只出现一次；不要把 base64 转存到日志或会话记录。超限返回结构化 `SCREEN_CAPTURE_TOO_LARGE`（不截断、不降采样），连接保持可用，可在同一条连接继续下一次调用。
- **局部截图 `screen_region`**：`x`/`y`/`width`/`height` 和后续键鼠输入都使用原图像素坐标（原点左上角）；`width`/`height` 必须大于 0，`x+width`/`y+height` 不得溢出 `u32` 且不得超过原图尺寸，越界或溢出明确返回 `INVALID_REQUEST`，**不会**夹取到画面内或缩放。应答 `frame` 仍是完整原图标记（与 `screen_capture` 同义，可直接用 `frame.seq` 调 `input_claim`），`region` 给出裁剪矩形，`image` 只编码该区域的 PNG（尺寸等于 `region.width x region.height`）。若局部图像素为 `(rx, ry)`，输入坐标应为 `(region.x + rx, region.y + ry)`，不要直接发送局部图坐标。权限、`expect_session`/`expect_generation`/`after_frame`/`timeout_ms`、帧年龄与 200ms 取帧限流全部复用 `screen_capture`；用户接管期间仍可用。
- **AI 用自己的视口**：`input_claim` 设置 AI 视口（捕获帧像素），与桌面窗口的缩放完全独立——用户缩放/移动窗口不会让 AI 的坐标错位，AI 取权也不会改变用户的缩放。
- **AI 的写入权不是窗口焦点**：`input_claim` 发放显式写入权，判定不看窗口是否在前台；**不需要任何本地窗口存在**即可写入（这是已授权的正常形态）。用户在窗口里真的按下/滚动/键入会让控制台立即收回写入权并释放 AI 按住的键（粘性接管，`AI_CONTROL_STOPPED`）；仅打开窗口观察、或指针掠过窗口都**不会**打断 AI。
- **键鼠所有权**：AI 的释放（包括延迟到达的、带旧世代号的）只抬 AI 自己的键，不会抬起用户正按住的键或打断本地拖拽；本地抬手也不会抬 AI 的键。输入失败后控制面不会自动重试。
- 截图的帧标记必须先取回，再拿 `frame_seq` 去 `input_claim`；取权后每个键鼠请求都必须引用这个 `frame_seq`。控制面在发送前会重新采一帧并比对像素校验和：画面没变 → 命今重绑到新帧序号（回执里的 `frame_seq` 可能大于请求值，那是**同一张画面**的新身份）；画面变了 → `SCREEN_STALE` 并撤销写入权。因此“想了很久才点击”不会因为时间被拒，但“看着旧画面点”一定被拒。
- `input_claim` 发放的 `lease_token` 是一次性写入能力：CLI 在一次命令内用完即弃，MCP 留在本进程并自动带入后续键鼠请求，**不会**出现在工具结果里。
- 多客户端可同时观察，写入同一时间只允许一个客户端；被拒绝、用户接管、撤销、连接断开、画面过期或空闲超时都会撤销写入权并释放按住的键。

字段语义：

- 名称按领域规则去首尾空白、1–64 字符、不区分大小写唯一；重名返回 `TAOVM_APP_NAME_CONFLICT`。
- `guest_family` 取 `macos|windows|linux`；`guest_arch` 取 `aarch64|x86_64`，省略时 macOS 为 `aarch64`、其余为 `x86_64`。macOS + `x86_64` 由领域拒绝；macOS ARM 的内存下限由领域校验（当前至少 12288 MiB），低于下限返回 `TAOVM_APP_INVALID_REQUEST`。
- 省略 `expected_revision`/`expected_generation` 时管理器先读当前值再执行用例；用例仍做 CAS 校验，并发修改会返回 `TAOVM_APP_STALE_REVISION`（`task_cancel` 会重读一次并重试）。
- `vm_list` 返回摘要以保持响应有界；`vm_get` 返回裁剪视图。
- **敏感信息不进控制通道**：裁剪视图不包含共享目录的 `host_path`、桥接网卡名称、待生效变更的值、运行时安装路径和安装镜像的 `path`。`shares[]` 只给 `guest_name`/`read_only`/`host_path_hidden: true`，桥接网络只给 `mode: "bridged"`/`interface_hidden: true`，镜像只给 `host_path_hidden: true`。
- `image_list` 的 `trust` 区分“已计算 SHA-256”“导入/校验时摘要一致”“内置 Apple 参考记录一致”；`presence` 区分可用/缺失/已变化/不可读。删除、重定位、重新校验只在管理器中提供。
- `install_status` 只读：`status.installation_label` 不会把恢复准备写成“已安装”；`may_launch=false` 时必须先处理对账，控制接口不会重新提交安装或破坏性重试。
- `vm_update.disk_gib` **只允许增大**；小于当前值返回 `NOT_PERMITTED`（缩小磁盘可能丢失数据，必须由用户在管理器中单独确认）。
- `task_cancel` 只记录取消意图；执行器在安全检查点停止，不返回“已取消完成”。
- 未知字段一律拒绝（`INVALID_REQUEST`），不会被忽略。
- **`vm_metrics` 不造值**：只返回最近一次真实采样，不会为查询临时采样。`available=false` 时 `metrics` 不包含 CPU/内存/I/O 字段，`reason_code` 取 `not_running`（非 Linux 且已关机/崩溃）、`no_sample`（尚未采样、启动/停止意图态、待观测或工作台窗口未打开）、`engine_not_running`（引擎进程已退出）、`pid_reused`（PID 已被其他进程复用）、`process_unreadable`（本机进程表读不到，或采样适配器 panic/锁恢复后旧值已作废）。首个 CPU 采样点没有可比区间时 `cpu_percent=null`，不要把它当成 0%；第二个采样点的 0.0% 是真实值。内存与磁盘 I/O 是 0 或 null：`null` 表示系统没有提供可读的计数（不会用 0 B 冒充），此时 `metrics.counter_note` 解释原因。`metrics.paused` 是引擎报告的暂停状态（Ubuntu 不写领域生命周期时取自引擎观察）。`age_ms` 是采样年龄；`sampling` 说明采样只在工作台窗口打开时进行（前台 1 秒、后台 5 秒，关窗停止），因此关闭工作台后查询会停在最后一次真实值或 `no_sample`。默认 `sampling.source=workbench_sampler`。
- `snapshot_list` 只报事实：`ready=false` 时 `blockers[]` 给出原因与下一步，**未安装/未就绪时只有一条安装阻断**，不会叠加“恢复目录被占用”；`blockers[].code` 区分 `TAOVM_SNAPSHOT_NOT_INSTALLED`（从未开始/未完成）、`TAOVM_SNAPSHOT_INSTALL_DISK_MISSING`（已安装缺盘）、`TAOVM_SNAPSHOT_INSTALL_UNREADABLE`（权限/损坏/身份不符）、`TAOVM_SNAPSHOT_RECOVERY_BUSY`（真的持有锁）、`TAOVM_SNAPSHOT_RECOVERY_UNREADABLE`（锁缺失/不可读/无权限）与 `TAOVM_SNAPSHOT_MACHINE_LOCK_UNREADABLE`（操作锁取不到）。消息与提示只含可执行下一步，不含 `stat`、`os error` 或宿主绝对路径。`entries[].state` 取 `creating|complete|failed|cancelled`，`usable` 才表示可用于后续阶段；`entries[].clone_ready` 才表示可克隆，不能克隆时 `clone_blocker` 给出稳定原因（旧 v1 快照、未显式校验、缺引导卷/运行时绑定）；`issues[]` 是不构成快照的目录/文件（**不会被删除**）；`running.origin` 区分 `desktop`（工作台正在复制）与 `control`（控制通道受理）。`running` 与 `last_run` 由登记表的**一次**读取成对返回（`SnapshotObservation`），不是两次查询后拼装，因此不会混搭前后两次运行。不返回宿主管径。
- `last_run` 是**本进程**的终态：`task_id`、`task_kind`（`create|clone`）、`state`（`succeeded|failed`）、`snapshot_id`（成功时）、克隆成功时的 `target_machine_id`/`target_name`、`code`/`message`/`hint`、`phase`、`cancel_requested` 与 `persisted: false`。一致性/安装/锁/数量门禁的拒绝发生在写任何字节之前，磁盘上没有可读记录，只能由它回答；复制阶段的失败则同时体现在 `entries[].state/issue`（磁盘事实）。- **`task_id` 是运行标识**：`snapshot_create` 返回的 `task.task_id` 与 `last_run.task_id` 相同即说明终态属于那次受理。开始新一次受理会清掉上一条终态（同一次读取里不会既有 `running` 又有旧 `last_run`）；号从 1 开始、不跨重启。
- 条目问题优先给**结构化类别**：`entries[].issue_kind` 取 `TAOVM_SNAPSHOT_COPY_MISSING|COPY_LINKED|COPY_SHARED|COPY_LENGTH|COPY_UNREADABLE|ATTEMPT_CANCELLED|ATTEMPT_FAILED|ATTEMPT_CREATING`，由已校验的状态/文件检查推出；`entries[].issue` 是限长（200 字符）的说明文本，名称也限长（60 字符）并去掉控制字符，可能来自不可信的清单/进度记录，客户端应优先按 `issue_kind` 分支。`issues[].code` 里 `TAOVM_SNAPSHOT_MANIFEST_INCOMPLETE|MANIFEST_INVALID` 表示清单存在但不完整/不可信：这不是可重试条目，现场会保留，只能创建一个新快照（不要手工编辑或删除清单）。`entries[].warnings[]` 是“已发布但辅助步骤失败”的告警（例如进度记录未写回、清单回读校验未通过）：条目的 `usable` 仍为 true，但应提示用户用 `snapshot_verify` 复核，不要把成功当成失败重试。
- `snapshot_create` **只代表已受理**：`completed` 恒为 `false`，需用 `snapshot_list` 轮询阶段、`running` 与最终 `last_run`/`entries[]`。`retry_of` 只能指向**没有清单**的未完成条目（`can_retry=true`）：已发布的快照不会被覆盖；清单已存在（包括不完整/无法解析）时返回 `TAOVM_APP_SNAPSHOT_BLOCKED`，提示保留现场并创建一个新快照，不提供覆盖、修复或删除。
- `snapshot_cancel` 只取消**同一客户端受理、且调用方刚观察到的那一次**任务，且只设置取消意图：复制在下一个块边界停下，已写入的未完成内容保留供用户重试。管理器在同一把登记表锁内核对来源、客户端与 `task_id`：工作台发起或另一客户端受理返回 `NOT_PERMITTED`；观察后运行已换代（旧 `task_id`）返回可重试的 `TAOVM_APP_INVALID_STATE`，绝不会取消下一次任务。它是唯一的“停止类动作”——用户接管后仍可用（否则用户只能等整盘复制自己结束）。
- `vm_clone` **只代表已受理**：必须传 `snapshot_id` 与 `confirm=true`；只接受已显式校验通过且含引导卷、固件模板、真实 NVRAM 与运行时身份的 v2 快照。新机器使用新 UUID 与独立文件，不继承宿主授权/凭据/端口/共享目录；原机与原快照不被修改。终态用 `snapshot_list.last_run` 查；成功时 `target_machine_id` 指向新机器，若目标机器已建立后失败/取消，`last_run.target_machine_id` 同样带出该机器供定位（现场保留，不自动删除）。目标机器的启动门禁只接受 `clone/clone.json` 的 `complete`；`running/failed/cancelled` 或损坏现场都拒绝启动。就地恢复/覆盖不在接口范围。
- 单文件便携导出/导入（`.taovm-portable`）已并入桌面快照页与全新数据根空态：显式确认、保留原机/原包、新 UUID、清除宿主授权（含图片剪贴板与 Ubuntu Tools 网络授权）/凭据/端口/共享/镜像绑定、运行时按身份重新核对并执行全量清单/关键文件重算（长摘要按块可取消）、锁固件摘要与默认固件链校验、Windows 非法路径/设备名/大小写及父组件别名拒绝、目标/运行时外部根与链接拒绝、预检取消不建机、取消/中断现场与启动门禁；**控制通道不新增导出/导入操作**，仍只暴露上述四个快照/克隆操作，`vm_migrate` 仍是明确拒绝的未知操作；恢复/删除仍只由桌面快照页逐次确认。需要程序化迁移时重新使用同一套应用端口前必须先设计后台受理/所有权模型。
- 长任务与连接生命周期分开：`snapshot_create` 返回后断开连接**不会**停掉复制；重新连上（同数据根、已授权）用 `snapshot_list` 继续查询。反过来说，一次普通请求超时/断连语义不变，仍按 `TIMEOUT`/`CANCELLED` 处理。
- 用户接管 / 禁用入口 / 撤销授权会停掉控制入口受理的后台快照（撤销单个客户端只停它自己的），返回文本会写明停了几条。
- 响应统一脱敏：成功数据与错误文本中的盘符路径（含中文紧贴，如“复制C:\data\…”；含空格，如 `C:\My VMs\a.json`）、UNC（`\\server\share` 与 `//server/share`）、混合斜杠以及文本边界上的 `/…` 统一换成 `<路径>`；两侧都是汉字的斜杠（`安装/恢复`）不当作路径，路径后的普通中文/英文散文也不会被吞掉。这覆盖阻断项、证据、条目问题、`last_run` 文案与磁盘上不可信的进度记录；字段语义不变，只是不再携带本机目录。
- 快照上限来自 `limits`：每机 `max_per_machine` 个（含未完成，默认 16）、同时 `max_concurrent` 个复制（默认 2）、名称 `label_max_chars`。到上限时在写任何内容之前拒绝。
- 快照与安装是**双向登记互斥**：快照开始前在协调锁内查安装会话，安装开始前在同一把锁内查快照运行。启动不向协调锁登记，因此 `vm_start` 只做**提示性**拒绝（`TAOVM_APP_OPERATION_IN_PROGRESS` 并说明快照阶段），实际互斥由机器 OS 锁保证；安装会话进行中 `snapshot_create` 返回 `TAOVM_APP_SNAPSHOT_BLOCKED`。

`install_status` 的**恢复阶段只适用于 macOS ARM64**：P09 的恢复布局会拒绝其他系统，控制通道原样返回 `TAOVM_APP_RESTORE_PREFLIGHT_FAILED`，消息给出实际系统（例如 `P09 only adopts macOS ARM64 machines, got linux x86_64`）；不会伪造“尚未准备”。macOS ARM64 且无 recovery 时才是 `recovery_exists=false`。

明确**不提供**（不在目录内，调用返回 `UNKNOWN_OPERATION` / MCP 协议错误）：
`vm_delete`、`install_start`、`install_retry`、`install_cancel`、`task_retry`、`share_mount`、`share_unmount`、`host_command`、`vm_recover`、`vm_abandon`、`console_stop`、`text_type`、`snapshot_restore`、`snapshot_delete`、`vm_migrate`、`app_close`、`window_capture`、`window_resize`。`control_status`/`host_capabilities` 的 `withheld[]` 逐项给出 `{op,status:"withheld",reason_code:"withheld",reason}`；这些是策略或授权边界（破坏性、需用户单独确认或永不提供），不是“顺手漏接”。

计划 7.2 中尚未接入控制面的工具单独出现在 `control_status`/`host_capabilities` 的 `unimplemented[]`，每项给出稳定 `reason_code:"not_implemented"` 与原因，不会悄悄出现在可调用目录，也不会混入 `withheld`：`host_diagnostics`、`image_inspect`、`image_import`、`image_verify`、`runtime_check`、`runtime_install`、`runtime_switch`、`network_update`、`port_forward_manage`、`text_send`、`clipboard_read`、`clipboard_write`、`share_list`、`tools_install_guide`、`tools_reconnect`。计划 7.2 的 73 个工具在测试中用硬编码清单逐一断言恰好归入“可调用 / withheld / 未实现稳定原因”之一。

受限的 `file_read` 等六项来宾文件操作已入目录：只访问来宾显式授权根与根内相对路径，不接受宿主路径；`vm_clone` 语义是从已核验快照建**新机器**，就地恢复/覆盖、删除与整机迁移仍不提供；恢复/删除只由工作台快照页逐次确认，整机在线迁移不提供。安装取消、永久删除、破坏性重试、新增/移除宿主共享、缩小磁盘与文本逃逸口仍按上表拒绝；`vm_list`/`vm_get` 与镜像占用只按工作台活动列表暴露，已移除但仍保留配置的机器不出现在控制面，且镜像库仍把它们计为占用直到在工作台恢复或永久删除。

`control_status`/`host_capabilities` 的 `capabilities[].available_now` 按真实前置条件计算：除入口启用与接管门外，主机级/建机操作不依赖机器；其余机器级操作无机器时为 false；`vm_start` 还需构建的引擎可用；`vm_stop` 需已确认运行/暂停的会话，`vm_pause`/`vm_restart` 需已确认运行且已验证的会话，`vm_resume` 需已验证的暂停会话（多台机器扫描必须保留暂停事实，不能因运行中机器满足其它条件提前退出）；`screen_capture`/区域/输入类需有运行中的机器；`guest_exec`/`terminal_*` 与 `file_*` 的可用性统一从同一台机器的无副作用只读互通快照（含同代次执行面/文件面状态）读取，配置关闭 Tools 的机器直接跳过平面状态并全部为 false，失效绑定或旧代次时也全部抑制为 false；执行面连接已包含协商 `guest_exec`，文件面连接已包含协商 `guest_files`，写类还要求未接管。用户接管期间读操作与 `input_release`/`snapshot_cancel` 的规则不变。

## 6. 响应与错误

服务端应答：

```json
{"t":"response","n":1,"ok":true,"data":{…}}
{"t":"response","n":2,"ok":false,"data":null,"error":{"code":"…","message":"…","hint":"…","retryable":false}}
{"t":"bye","error":{"code":"…","message":"…","hint":null,"retryable":false}}
```

| 错误码 | 含义 | 处理 |
|---|---|---|
| `PAIRING_REQUIRED` | 未配对 | 用户运行 `taovm-cli pair --data-root "<规范绝对路径>"`（MCP 身份再加 `--client-label <名称>` 或 `--client-home <目录>`），并在设置页输入配对码 |
| `AUTHORIZATION_REVOKED` | 已被撤销（或撤销后重放） | 需用户重新批准 |
| `AI_CONTROL_STOPPED` | 入口已关闭，或用户已接管（写操作）；或入口关闭时无法配对 | 请用户启用 / 恢复；读取在接管期间仍可用 |
| `PAIRING_BUSY` / `PAIRING_DENIED` / `PAIRING_EXPIRED` / `PAIRING_FAILED` | 配对未成：已有待批准请求 / 用户拒绝 / 超时 / 配对码连续错误或授权无法保存 | 重新发起配对，由用户决定 |
| `INVALID_REQUEST` | 参数/字段/取值不允许 | 按 `hint` 修正；不要重试同一参数 |
| `NOT_PERMITTED` | 需要用户单独确认的动作（如缩小磁盘） | 在管理器中由用户确认；控制接口不提供绕过 |
| `UNKNOWN_OPERATION` | 操作不在目录内 | 用 `control_status` 查看可用操作 |
| `FRAME_TOO_LARGE` / `BAD_FRAME` | 消息超限或格式/序号错误 | 修正客户端；连接已关闭 |
| `PROTOCOL_MISMATCH` | 协议版本不一致 | 升级到同一版本 |
| `CHANNEL_USER_MISMATCH` | 客户端无法证明能解开当前用户的通道令牌（另一个 Windows 账户、错误的数根或令牌已轮换） | 用创建该数据根的账户启动客户端；不要重试同一身份 |
| `TIMEOUT` / `CANCELLED` | 超过时限或已取消 | 用读取类操作复核状态；不要盲目重放写操作 |
| `MANAGER_UNAVAILABLE` | 没有该数据根的管理器 | 先打开桌面工作台或启动 `taovm-cli host` |
| `BUSY` | 已有一次宿主探测在跑 | 稍后重试（`retryable: true`） |
| `SCREEN_STALE` | 画面内容自截图后已变化（像素校验和不同）、会话已切换，或时限内没有新帧 | 重新 `screen_state` + `screen_capture`/`screen_region` + `input_claim`；**不要**用旧坐标重试 |
| `SCREEN_MISMATCH` | 启动代次、屏幕编号或画面尺寸与声明不一致 | 重新读取状态；旧代次与旧布局的输入不会发送 |
| `SCREEN_CAPTURE_TOO_LARGE` | 截图应答的最终 JSON 帧超过 6 MiB 单帧上限（或图像编码超过同一预算） | 降低来宾分辨率或用更小区域；图片不会被截断/降采样，连接不会因此断开，可继续下一次调用 |
| `WRITER_LEASE_REQUIRED` | 发送键鼠前没有取得唯一写入权（或写入权已被本机键鼠操作收回） | 先 `screen_capture`/`screen_region` 取帧，再 `input_claim`；若是用户接管，需用户交回控制权 |
| `WRITER_LEASE_HELD` | 另一个客户端正持有键鼠写入权 | 继续观察；等持有者 `input_release` 或用户接管后重新取权 |
| `LEASE_TOKEN_INVALID` | 出示的 `lease_token` 与当前写入权不匹配（旧实例/旧租约/猜的值） | 重新 `input_claim`；不要复用其他实例的令牌 |
| `TAOVM_APP_CONSOLE_*` | 控制台层面拒绝（`console_not_attached`、`console_busy`、`input_stale_frame`、`input_focus_lost`、`pointer_not_absolute`…） | 错误文本的 hint 会带控制台的精确码；按码区分“重截图”与“不要重发” |
| `TAOVM_APP_*` | 应用用例的稳定错误码 | 例如 `TAOVM_APP_ENGINE_UNAVAILABLE`、`TAOVM_APP_RUNTIME_UNAVAILABLE`、`TAOVM_APP_INVALID_STATE`、`TAOVM_APP_NOT_FOUND`、`TAOVM_APP_STALE_REVISION`、`TAOVM_APP_IMAGE_STALE`、`TAOVM_APP_SNAPSHOT_BLOCKED`、`TAOVM_APP_SNAPSHOT_FAILED`、`TAOVM_APP_SNAPSHOT_VERIFY_FAILED`、`TAOVM_APP_OPERATION_IN_PROGRESS` |
| `TAOVM_APP_STALE_GENERATION` | 应用/窗口请求声明的启动代次与当前不一致（含机器已关机） | 重新 `app_list`/`window_list`，用新的 `machine_generation` 重试；不要重放旧代次 |
| `TAOVM_APP_OPERATION_IN_PROGRESS`（应用） | `window_focus` 尚未被工作台处理，或窗口请求队列已满 | 确认工作台已打开并显示该虚拟机；用 `window_list` 复查 `presentation`，不要重复提交 |
| `TAOVM_APP_NOT_FOUND`（应用） | 应用不在目录、机器不存在，或 `app_attach` 目标未在来宾中运行 | 先 `app_list`（`refresh: true`）确认应用；需要启动时改用 `app_launch` |

引擎边界：`host_info`/`control_status`/`host_capabilities` 的 `engine` 对象报告本构建接了什么适配器。Windows x64 自 P10d 起装配真实运行引擎，因此 `available=true`、`message` 说明“仍需通过每台机器的运行时/介质/安装证据检查”；其他宿主或未接适配器时为 `false` 并给出原因。`available=true` **不代表**任何一台机器现在能启动：`vm_start` 仍由用例的机器级预检决定；未绑定运行时时先拒绝为 `TAOVM_APP_RUNTIME_UNAVAILABLE`。只有引擎在构建层不可用时，拒绝的 `hint` 才会追加“运行引擎不可用：…”。所有情况都不会把机器改成运行中。

## 7. CLI

```text
taovm-cli [--data-root DIR] [--client-home DIR] [--json] [--timeout-ms MS] <命令>

host                                  启动无界面管理器（独占数据根，入口默认关闭）
pair [--kind cli|mcp] [--client-label <名称>]  一次性配对；MCP 必须给名称或 --client-home
status                                管理器、入口、授权、接管状态
vm list | get <id> | create | update | start | stop | restart | pause | resume | metrics <id>
vm restart <id> [--generation N]       仅对已确认运行的受控会话做来宾内复位（同一进程/代次，不是 stop+start）
vm logs <id>                          已脱敏活动记录（只读；稳定事件类型与结果码）
vm diagnose <id>                      只读聚合诊断（机器/存储/运行时/资源/互通/网络/活动）
runtime list                          已登记运行时元数据（只读；不含宿主路径，不导入/切换）
network get <vm>                      网络配置与转发事实（只读；桥接网卡名隐藏）
tools status <vm>                     来宾 Tools 互通快照与执行/文件面状态（只读；不含配对码/密钥）
task list [--vm <id>] | get <vm> <task> | cancel <vm> <task>
image list                            镜像库引用、可信状态与占用（不含宿主路径）
install status <vm>                   安装/恢复阶段与重开对账结果（只读）
vm screen <id>                        控制台状态（只读：会话、尺寸、帧年龄、接管、写入权持有者）
vm capture <id> [--out FILE]          取一帧；给 --out 时写入 PNG 文件
vm region <id> --x X --y Y --width W --height H [--out FILE] [--after-frame N] [--wait-ms MS]
                                      取原图中的区域（越界/溢出明确拒绝；PNG 只含区域，输入仍用原图坐标）
vm input <id> <动作>                   一次性键鼠：先截图取权、发送、再交回写入权
vm exec <id> [--wait-ms MS] [--timeout-ms MS] [--max-output-bytes N] [--label S] [--cwd D] [--request-id U] -- <program> [args...]
                                      在来宾中执行结构化命令（仅宿主允许列表内的普通账户程序；不经 shell）
vm terminal-create <id> [--timeout-ms MS] [--label S] [--cwd D] -- <program> [args...]
                                      创建交互终端（可写 stdin；仅创建者能写入/关闭）
vm terminal-write <id> <terminal> <data>
                                      向自己创建的终端写 stdin（单次 ≤ 8192 字节）
vm terminal-read <id> [--terminal U] [--after-seq N] [--max-chunks N]
                                      读取终端状态与增量输出；省略 --terminal 列出终端与审计
vm terminal-close <id> <terminal>     关闭/取消自己创建的终端
vm file-list <vm> <root> [--path P]   列出来宾显式授权根内目录一层（只读）
vm file-read <vm> <root> <path> [--offset N] [--max-bytes N]
                                      读取有界分块（非 --json 时写到标准输出）
vm file-write <vm> <root> <path> <text> [--overwrite]
                                      原子写入小文本（单块≤16 KiB）
vm file-upload <vm> <root> <path> --from FILE [--overwrite]
                                      分块上传本地文件（本地路径不进请求）
vm file-download <vm> <root> <path> --to FILE [--overwrite]
                                      分块下载并校验落盘（本地路径不进请求）
vm file-move <vm> <root> <from> <to> [--overwrite]
                                      同一授权根内移动文件
snapshot list <vm>                    快照清单、阻断项与当前复制进度（只读）
app list <vm> [--refresh]             应用目录与两个启动分组（只读，不含图标字节与宿主路径）
app open <vm> <bundle> [--standalone] [--generation N] [--wait-ms MS]
                                      启动或复用应用；省略 --standalone 时只在来宾桌面激活
app attach <vm> <bundle> [--generation N] [--wait-ms MS]
                                      为已运行应用附着独立窗口；不会启动新进程
window list <vm>                      代理窗口、展示状态与焦点（只读）
window focus <vm> <key> [--generation N] [--wait-ms MS]
                                      聚焦已有宿主窗口；不存在时拒绝，不新建
snapshot create <vm> [--label …] [--retry <snapshot_id>]  受理一次停机一致性快照复制
snapshot cancel <vm>                  取消控制入口受理的复制（已写入内容保留）
snapshot clone <vm> <snapshot_id> [--name …] --yes  从已核验快照克隆成新机器（受理后查 snapshot list）
```

`vm input` 每次只接受一个动作，且都会先取一张新图（命令行没有“刚看过的那一张”）：

```text
--move X Y | --click X Y | --drag X1 Y1 X2 Y2 | --scroll N | --key return | --hotkey ctrl+shift+t
```

- 坐标是截取帧的像素位置，原点在左上角；越界在发送前就被拒绝。
- `--button left|middle|right` 省略时是左键。`--key` 只接受 `return/escape/tab/backspace/arrow_*`；`--hotkey` 用 `+` 分隔，末端目标是单个可打印 ASCII 字符或同名具名键，最多三个修饰键；要发送 `+` 本身写 `ctrl++`（分隔符取“不是最后一个字符”的最后一个 `+`）。
- 无论输入成功还是被拒绝，命令结束前都会调用 `input_release`；失败时额外提示“不要重发本次输入”。
- `vm capture` / `vm region` 不会把 base64 打到终端：不给 `--out` 就只显示帧/区域标记。`--json` 的信封里同样省略 `image.base64`。`vm region` 的人类输出会写明原图尺寸、区域原点/尺寸与局部图坐标到原图输入坐标的换算。

- `vm create --name <名称> --guest <macos|windows|linux> [--arch …] [--cpu N] [--memory-mib N] [--disk-gib N]`。
- `vm update <id> [--name …] [--description …] [--cpu N] [--memory-mib N] [--disk-gib N] [--revision N]`；`--disk-gib` 只能增大，缩小返回 `NOT_PERMITTED`。
- `vm start <id> [--revision N]`；`vm stop <id> [--generation N]`；`vm restart <id> [--generation N]`（只在已确认运行的受控会话内重置，保持同一进程/代次；接管期间写类拒绝）。
- `runtime list`、`network get <vm>`、`tools status <vm>`、`vm logs <vm>`、`vm diagnose <vm>` 均为只读；不返回宿主路径、配对码或密钥；`vm diagnose` 聚合失败子项以结构化错误呈现。
- `vm metrics <id>`：只读最近一次引擎进程采样；没有有效会话时打印原因（`reason_code`），不打印 0%。
- `--timeout-ms` 是客户端时限（上限 90000）。到时客户端发送一次取消并等待 2 秒；若操作已完成则返回真实结果，否则报 `TIMEOUT` 并提示可能仍在收尾。Ctrl+C 走同一取消路径。写操作也会收到同一个取消令牌，并在提交前检查，所以“取消成功”意味着尚未提交（已提交则返回真实结果）。
- `--json` 输出单行信封：`{"ok":true,"data":…}` / `{"ok":false,"error":{…}}`。
- 退出码：`0` 成功；`2` 授权类拒绝（入口未启用、未配对、已撤销、被接管、配对失败）；`1` 其他失败。

示例：

```text
> taovm-cli vm list --data-root D:\tmp\taovm-verify --client-home D:\tmp\taovm-verify\cli
失败（AI_CONTROL_STOPPED）：AI 控制入口未启用
处理建议：请本机用户在 TaoVM 设置 → AI 与 MCP 中启用控制通道

> taovm-cli vm list …（已 enable、未配对）
失败（PAIRING_REQUIRED）：该客户端尚未与管理器配对
处理建议：由用户确认一次：先运行 taovm-cli pair，再把客户端显示的配对码输入 TaoVM 设置 → AI 与 MCP

> taovm-cli install status <id>
虚拟机：macOS 安装机（…）
恢复目录：未准备
阶段：尚未准备
安装状态：未安装（恢复准备不等于安装完成）
下一步：…
进程对账：尚无恢复目录
可重新启动/继续：否（需先处理对账结果）
控制接口不提供 install_start/install_retry：安装与破坏性重试必须由用户在机器页面逐项确认

> taovm-cli snapshot create <id> --label "安装完成基线"
已受理快照复制：控制入口 · 核对来源
复制在后台进行；用 snapshot_list 查看阶段与磁盘上的真实状态，它的 last_run 会在结束（成功/失败/取消）后给出终态

> taovm-cli snapshot list <id>
状态：当前可以创建停机一致性快照
快照：1 个
  安装完成基线  创建中  90.0 GiB（写入 1.2）  <snapshot_id>
正在复制：控制入口 · 复制内容 · 32% · 已写入 28.8 GiB
上限：每机 16 个快照，同时 2 个复制，名称 60 字符

> taovm-cli snapshot list <id>
状态：当前无法创建快照
  阻断：机器正在运行，来宾可能正在写系统盘
    下一步：先正常关机；本阶段只做停机一致性快照，不做运行中快照
快照：1 个
  安装完成基线  已取消  …

> taovm-cli snapshot cancel <id>
已请求取消快照复制：控制入口 · 复制内容 · 32% · 已请求取消
取消在下一个块边界生效；已写入的未完成内容保留，可由用户显式重试
```

说明：`snapshot list` 里“状态”一行看 `ready`；被阻断时逐条给出原因与下一步。未完成条目带“创建中/创建失败/已取消”与原因，`--retry <snapshot_id>` 只对它们生效。受理之后被门禁拒绝的尝试也会以 `last_run` 的 `failed` 出现在 `--json` 输出里（人类输出显示为上一条终态），而不是“受理完什么都没发生”。

## 8. MCP

客户端配置（路径与名称按实际替换）：

```json
{
  "mcpServers": {
    "taovm-codex": {
      "command": "C:\\path\\to\\taovm-mcp.exe",
      "args": ["--stdio", "--data-root", "D:\\TaoVM-data", "--client-label", "codex"]
    }
  }
}
```

- **一个客户端一份身份**：`--client-label` 是身份选择器，MCP 用它的 SHA-256 前缀在 `%LOCALAPPDATA%\TaoVM\control\mcp\<摘要>` 下建立稳定目录，同一个名称总是同一份身份。没有共享的 MCP 默认目录：不给 `--client-label` 也不给 `--client-home` 时服务直接拒绝启动。Codex、Claude Desktop 与 Cursor 各用不同名称，才能分别批准、分别撤销。
- 名称只用于区分与撤销，**不参与授权**；授权由用户批准的配对码与密钥决定，客户端自报名称不能获得任何权限。名称不能包含 `<`、`>`、引号或反斜杠。
- 设置页“连接本地客户端”有一个“客户端名称”输入框，按该名称生成上面的片段（`mcpServers` 键为 `taovm-<名称>`），每个客户端填不同名称；未填名称时片段保留 `<客户端名称>` 占位符并显示警告，直接粘贴会被 MCP 拒绝（不会让多个客户端共用一份授权）。
- **片段总是带 `pipe::canonical_root` 生成的规范绝对路径 `--data-root`**（即使管理器以相对路径启动，也会先转成绝对路径）。管道名由数据根与用户令牌派生，省略该参数或写相对路径只会连接到另一个根（通常是默认根），在隔离/便携数据根下会导致全部工具 `MANAGER_UNAVAILABLE`。找不到同目录的 `taovm-mcp` 时显示占位路径，而不是一个看起来可用但无法启动的路径。
- 隔离/自动化运行可用 `--client-home <目录>` 直接指定身份目录（与 `--client-label` 同时给时，目录优先、名称只影响新身份与显示）。
- 配对：用户先运行 `taovm-cli pair --kind mcp --client-label <名称>`（或对显式目录用 `--client-home <目录> --client-label <名称>`），把打印的配对码输入设置页。MCP 服务不会自行配对。
- **MCP 不回传宿主绝对路径**：工具结果与 `initialize` 的 instructions 中的配对提示只给 `--client-label "<名称>"`（显式目录时为 `--client-home <该客户端配置中的身份目录>`）与“`--data-root` 使用本 MCP 配置中的同一目录”，不打印真实数据根/身份目录；服务端把其余文本中的已知路径也替换为占位符，错误码保留。CLI 终端是人类界面，仍显示可复制的完整路径。

- stdio 只承载 MCP 帧，诊断写 stderr。
- `initialize` 返回 `serverInfo.name = "taovm"`、`capabilities.tools = {}` 与说明；`tools/list` 返回第 5 节的 54 个工具（在原有 48 项上新增 `vm_restart`、`runtime_list`、`network_get`、`tools_status`、`vm_logs`、`vm_diagnose`），并带 `readOnlyHint`/`destructiveHint`/`idempotentHint`/`openWorldHint`。`file_list`/`file_read`/`file_download` 只读且幂等，`file_write`/`file_upload`/`file_move` 不是；文件工具参数不包含任何宿主路径字段。`screen_capture`/`screen_region` 不是幂等操作（每次调用可能返回新帧），因此 `idempotentHint=false`；`snapshot_list` 是只读且幂等，`snapshot_create`/`snapshot_cancel`/`vm_clone` 不是幂等写入；`app_list`/`window_list` 是只读，`app_launch`/`app_attach`/`window_focus` 不是。`vm_metrics`、`runtime_list`、`network_get`、`tools_status`、`vm_logs`、`vm_diagnose` 只读且幂等（诊断不为查询启动采样或探测）。`vm_restart` 不是只读也不是幂等写入；只读注解与 `ControlOp::is_read_only` 一致。
- **截图返回为 MCP `image` 内容块**：`screen_capture`/`screen_region` 的工具结果里有两块内容——文本块是元数据（帧标记 + `image.mime`/`image.bytes`，**不含** base64）+ `screen_region` 的区域矩形，图像块是 `image/png` 的 base64。`structuredContent` 同样不含 base64。客户端不需要解析自然语言就能拿到帧序号。`screen_region` 的图像块只含所选区域；帧标记与后续键鼠输入仍使用原图坐标。
- 已安装 macOS 的截图与独立桌面统一取 Reims 主显示头（`gfx`、`head=0`）。客户端沿用 `screen_capture`，由当前会话确定显示源。采集失败后可用 `screen_state` 核对 `last_error`，取得新帧后再申请输入权。
- **写入权令牌不进工具结果**：`input_claim` 的结果把 `lease_token` 换成 `lease_token_held: true`，并提示下一步。后续 `mouse_*`/`key_press`/`hotkey` 由服务自动带入本进程保存的令牌；调用方不需要也不应该索要它。服务只保留自己取到的令牌，不会借用其他实例的。
- `screen_capture`/`screen_region` 的应答可以超过 128 KiB（最多 6 MiB），其余工具应答仍受协议帧上限约束；两道界限都来自操作目录，不来自负载。
- 未取权就发键鼠返回 `WRITER_LEASE_REQUIRED`；另一个客户端持有写入权时取权返回 `WRITER_LEASE_HELD`；被拒绝的输入不会重试。
- `tools/list` 不要求已配对（不暴露机器数据）；`tools/call` 才校验入口与授权。入口关闭时工具结果 `isError=true`，文本以 `AI_CONTROL_STOPPED:` 开头并提示用户在设置页启用；未配对时以 `PAIRING_REQUIRED:` 开头并给出用户操作步骤。
- 工具返回的机器数据是裁剪视图（不含共享宿主路径、网卡名、待生效值、镜像路径）；磁盘缩小会被 `NOT_PERMITTED` 拒绝。
- 未配对、已撤销、用户接管、入口关闭的分支与 P15b 一致：分别以 `PAIRING_REQUIRED:` / `AUTHORIZATION_REVOKED:` / `AI_CONTROL_STOPPED:` 开头；接管期间 `screen_state`/`screen_capture`/`screen_region`/`input_release`/`snapshot_cancel` 与所有只读诊断（`runtime_list`/`network_get`/`tools_status`/`vm_logs`/`vm_diagnose`）仍可用，写操作（含 `vm_restart`）被拒绝。
- 工具结果统一为 `{"ok":true,"data":…}` / `{"ok":false,"error":{…}}`，同时放在文本块与 `structuredContent`，调用方无需解析自然语言。
- 未知工具（含 `vm_delete`、`install_start`、`console_stop`、`text_type` 等 withheld 项与 `host_diagnostics`、`runtime_check` 等 unimplemented 项）返回 JSON-RPC 错误 `-32601` 并列出可用工具；发现面可在 `control_status` 的 `withheld[]` / `unimplemented[]` 读到各自稳定原因。
- 取消：发送 `notifications/cancelled`（`requestId` 为对应请求 id）。MCP SDK 按规范丢弃被取消请求的响应；设置页/管理器窗口会打印 `已收到取消请求：<操作>`，可用后续读取请求确认服务仍在运行。
- 单次调用默认时限 60 秒（`--timeout-ms` 可调）。`host_capabilities` 运行一次真实只读宿主探测（固定脚本、不接受调用方提供的路径），通常数秒，可能返回 `BUSY`；该工具会启动 PowerShell。

## 9. 设置页用户通道

“设置 → AI 与 MCP”：

```text
状态：控制通道未启动（原因）/ 已关闭 / 已启用 / 已接管
动作：启用 AI 控制 · 关闭入口 · 一键停止 AI 控制 · 恢复 AI 控制
配对：<名称>（<类型>）请求长期操作全部现有和新建虚拟机，剩余 N 秒
      [配对码输入]  [批准配对] [拒绝]
客户端：<名称>（<类型>）<client_id>  [撤销]
      [撤销全部授权]（第一次点击武装，第二次执行）
连接本地客户端：<规范绝对数据根> / <JSON 片段> [复制]
权限与边界：授权范围 / 授权时效 / 一键停止 / 需单独确认 / 不提供
```

所有动作都有结果提示；不可用的按钮同时显示原因。页面每秒读取一次状态（只读快照，不打开管道），只在真实变化时重绘。`taovm-cli host` 终端是同一用户通道的另一切面：stdin 结束（EOF）会请求关闭控制通道，不会留下无法撤销的已启用宿主。

## 10. 联调步骤与预期状态

在隔离目录内（所有路径都在本次临时目录）：

1. `cargo build -p taovm-desktop -p taovm-cli -p taovm-mcp`。
2. 新数据根 + 新客户端目录执行 `taovm-cli vm list` → 退出码 1、`MANAGER_UNAVAILABLE`（尚未生成通道令牌或没有管理器）；不产生任何授权或机器记录。
3. 打开 `taovm-desktop --data-dir <新目录>`（或启动 `taovm-cli host --data-root <新目录>`），`vm list` → 退出码 2、`AI_CONTROL_STOPPED`（入口默认关闭）；在设置页启用后再次 `vm list` → 退出码 2、`PAIRING_REQUIRED`。设置页复制的配置包含 `--data-root <新目录>` 与 `--client-label <该客户端名称>`。
4. 第二个管理器（`host --data-root <同一目录>`）→ 立即失败，stderr 含“已有 TaoVM 管理器”。
5. `taovm-cli pair --data-root "<规范绝对路径>"`（CLI 身份）→ 客户端打印 `配对码：XXXX-XXXX`；在设置页输入该码 → 客户端输出“配对已批准”，授权数 +1。再次 `pair` → “此前已配对”。设置页与客户端提示中的 `--data-root` 使用同一规范绝对路径（可含空格/中文）。
6. `vm create`/`vm list`/`vm get`/`vm update` 成功；`vm update --disk-gib <更小值>` → `NOT_PERMITTED`；`vm start` 在未绑定运行时/未完成安装时返回 `TAOVM_APP_RUNTIME_UNAVAILABLE` 且状态仍为 `STOPPED`（引擎在构建层不可用时为 `TAOVM_APP_ENGINE_UNAVAILABLE` 并附带原因）；`vm pause`/`vm stop` 返回 `TAOVM_APP_INVALID_STATE`；`task list` 为 0；`image list` 返回镜像库（无引用时为 0）。`install status` 对 macOS ARM64 无恢复机器返回 `recovery_exists=false`，对 Linux/Windows 返回 `TAOVM_APP_RESTORE_PREFLIGHT_FAILED`（P09 仅接受 macOS ARM64）且不启动任何东西。
7. 启动 `taovm-mcp --client-label codex`（或再加 `--client-home <隔离目录>`），`initialize` → `tools/list`（54 个，含 `vm_restart`、`runtime_list`、`network_get`、`tools_status`、`vm_logs`、`vm_diagnose` 与既有屏幕/快照/应用/命令/文件工具）→ 未配对时 `tools/call` 返回 `PAIRING_REQUIRED`，且文本不含数据根/身份目录（只给 `--client-label "codex"` 与“`--data-root` 使用本 MCP 配置中的同一目录”）；用 `taovm-cli pair --kind mcp --client-label codex`（显式目录时加 `--client-home <同一目录>`）单独配对后，`vm_list`/`host_info`/`vm_start` 返回真实结果。CLI 与 MCP 默认身份目录不同，不能共用；未给 `--client-label`/`--client-home` 的 MCP 服务拒绝启动。只读诊断无需启动虚拟机即可调用；关机机器上 `vm_restart` 返回 `TAOVM_APP_INVALID_STATE` 且保持 `STOPPED`。
8. `tools/call host_capabilities` 后立刻发 `notifications/cancelled` → 管理器输出 `已收到取消请求：host_capabilities`；随后任意读取请求正常返回。
9. 关闭并重开工作台 → 入口重新关闭（需再次启用），两个客户端仍可调用（授权持久化），机器记录保留。
10. 设置页“一键停止 AI 控制” → 写入返回 `AI_CONTROL_STOPPED`、读取仍成功；恢复后写入恢复。关闭入口后连读取也拒绝，重新启用后恢复。
11. 设置页只撤销一个 MCP 客户端（例如 `codex`）→ 该客户端下一次调用返回 `AUTHORIZATION_REVOKED`，另一个名称的 MCP 客户端与 CLI 不受影响；“撤销全部授权”才同时失效。被撤销身份再次 `pair` 并经用户批准后恢复调用。
12. 屏幕与键鼠（需要一台已启动并有控制台画面的机器；无虚拟机时以下步骤会得到 `TAOVM_APP_CONSOLE_UNAVAILABLE`，那本身也是可预期的拒绝）：`vm screen <id>` 看会话与尺寸 → `vm capture <id> --out <文件>` 得到 PNG 与帧标记 → `vm region <id> --x 100 --y 80 --width 320 --height 200 --out <区域文件>` 得到只含该区域的 PNG、原图 `frame` 与 `region`（`--x/--y/--width/--height` 越界或相加溢出返回 `INVALID_REQUEST`，不裁到画面内）→ `taovm-cli vm input <id> --click 100 200` 完成“截图→取权→点击→交回”；`vm screen` 的“键鼠写入权”应回到“无人持有”。MCP 侧：`screen_capture` 或 `screen_region` 返回 image 块 → `input_claim` 返回 `lease_token_held=true` → `mouse_click`（坐标用原图像素；局部图 `(rx, ry)` 对应 `(region.x+rx, region.y+ry)`）成功 → `input_release`。在两次点击之间再开另一个 MCP 客户端取权，应得到 `WRITER_LEASE_HELD`；在设置页“一键停止 AI 控制”后写操作得到 `AI_CONTROL_STOPPED`，而 `screen_state`/`screen_capture`/`screen_region` 仍可用，`host status` 的“键鼠写入权”显示“无人持有”。
13. 应用与窗口（真实 macOS 助手未接入时用 `taovm-cli host --apps-fixture` 的隔离夹具复现）：`taovm-cli app list <vm> --refresh` → `adapter=fixture`、`verified=false`；`app open <vm> com.apple.Safari --standalone` 在无工作台时返回 `status=accepted`、`presentation.status=queued`；`window list <vm>` 仍是 `queued`；`app attach <vm> com.apple.TextEdit` 返回 `TAOVM_APP_NOT_FOUND` 并提示改用 `app open`；`window focus <vm> <key>` 在工作台未确认时返回 `TAOVM_APP_OPERATION_IN_PROGRESS`。MCP 侧同一流程见 `taovm-mcp/tests/external_client.rs` 的 `mcp_app_control_reports_accepted_without_a_workbench`。若桌面工作台正在运行且正在显示该虚拟机，入队唤醒会让窗口直接出现：`window list` 的 `presentation.status` 从 `queued` 变为 `dispatching`（取走）再到 `presented`，首帧后 `window focus` 变为 `focused`。工作台停在其他机器或未打开时，请求 30 秒后变为 `expired`（不会事后补开）。
14. 共同等待者与接管：两个已配对客户端同时 `app open --standalone` 同一应用 → 只有一个窗口、一条 `presentation`；撤销其中一个客户端，另一个的 `app open` 仍能返回 `presented`（只移除被撤销客户端的等待）。在设置页“一键停止 AI 控制”后，尚未执行的窗口请求变为 `cancelled`，`window list` 不会显示新窗口；读取仍可用。

## 11. 已验证范围与待确认

本轮（P15/P16 操作矩阵补齐，隔离临时根与合成后端/真实管理器组合；无真实虚拟机、无 GUI、无网络，未运行真实外部命名管道进程测试，由主控后续复跑）：

- `cargo check --offline --locked -j 1 -p taovm-control -p taovm-cli -p taovm-mcp`：通过（未做全仓编译）。
- `cargo test --offline --locked -j 1 -p taovm-control --lib`：73 项通过，覆盖 54 项目录/25 项只读集合/新增 `withheld[]` 与 `unimplemented[]` 形状及重叠禁止。
- `cargo test --offline --locked -j 1 -p taovm-control --test control_channel`（定向）：`plan_7_2_tool_matrix_is_fully_classified`（73 项硬编码清单逐一归类）、`capability_available_now_reflects_machine_tools_and_negotiation`（无机器/无 Tools/未协商 `guest_exec` 与 `guest_files`/接管）、`read_only_diagnostics_and_restart_redact_sensitive_facts`（路径、指纹、确认码、会话标识裁剪与重启持有人/旧代次/接管拒绝）、`read_only_diagnostics_work_against_real_manager_and_restart_rejects_stopped`（真实管理器只读诊断与关机重启拒绝）及既有 `guest_exec_available_now_requires_connected_negotiated_session` 全部通过。
- `cargo test --offline --locked -j 1 -p taovm-cli --lib`：18 项通过（含新增 CLI 子命令解析与只读诊断输出路径断言）。
- `cargo test --offline --locked -j 1 -p taovm-mcp --bin taovm-mcp`：14 项通过（含新增 `vm_restart`/只读诊断 schema、参数校验与只读/幂等注解断言）。
- `cargo test --offline --locked -j 1 -p taovm-mcp --test external_client --no-run`：外部客户端测试代码已编译，但**未运行**真实命名管道外部客户端流程（按任务限制由主控复跑；本轮未启用真实客户端、未读写实际用户资料）。
- `cargo clippy --offline --locked -j 1 -p taovm-control -p taovm-cli -p taovm-mcp --all-targets -- -D warnings`：通过（含测试目标；未做全仓 clippy）。

返工轮（审查发现 1-3）定向回归：
- `cargo test --offline --locked -j 1 -p taovm-control --test control_channel vm_resume_available_now_keeps_paused_fact_across_multiple_machines`：通过（多机提前退出条件保留暂停事实，`vm_resume.available_now=true`）。
- `cargo test --offline --locked -j 1 -p taovm-control --test control_channel read_only_diagnostics_and_restart_redact_sensitive_facts`：通过；真实风格转发 facts/missing/detail 文本中的 PID/启动时间与路径不进入 `network_get`（转发 `facts`/`missing` 改为白名单结构化对象），`tools_status`/`vm_diagnose` 走纯读取互通接口且旧有副作用入口计数为 0。
- `cargo test --offline --locked -j 1 -p taovm-application --lib snapshot_read_only_reports_stale_binding_without_closing_channel`：通过（纯读取快照不调用 `stop_if_generation`/`stop`，不修改适配器通道；旧 text/image 状态入口计数为 0；失效绑定同时抑制 exec/files 与剪贴板状态；原 `snapshot` 仍执行收敛）。
- `cargo test --offline --locked -j 1 -p taovm-control --test control_channel stale_binding_suppresses_read_only_planes_and_discovery`：通过（失效绑定时 `tools_status`/`vm_diagnose` 的 exec/files/binding_stale 与发现清单均一致抑制）。
- `cargo test --offline --locked -j 1 -p taovm-transfer-session --lib status_read_only_never_touches_clipboard_or_refreshes`：2 项通过（文本与图片纯只读状态不触发 clipboard read/write/readiness/refresh）。

返工轮 3（剪贴板副作用与失效绑定平面一致性）：
- 新增 transfer-session 纯只读状态 `TextSync::status_read_only` / `ImageSync::status_read_only` 与 `TextSyncBlocker::ReadOnlySnapshot`，不调用 `refresh`/`cancel_all`/`prime_local`/平台剪贴板就绪探测，未探测时保持 `ready=false`。
- guest-host 增加文本/图片/执行面/文件面纯只读状态（执行面/文件面不调用 `tick`），应用层 `read_only_status` 在同一可信代次/失效判定下返回 `GuestInteropReadOnly`（snapshot+exec+files+binding_stale），控制面 `tools_status`/`vm_diagnose`/`discovery_facts` 统一使用它；失效绑定同时抑制所有依赖能力。
- 已执行：`cargo test --offline --locked -j 1 -p taovm-application --lib snapshot_read_only_reports_stale_binding_without_closing_channel`、`cargo test --offline --locked -j 1 -p taovm-control --test control_channel stale_binding_suppresses_read_only_planes_and_discovery`、`cargo test --offline --locked -j 1 -p taovm-control --test control_channel read_only_diagnostics`、`cargo test --offline --locked -j 1 -p taovm-transfer-session --lib status_read_only_never_touches_clipboard_or_refreshes` 均通过。
- 未执行：真实来宾内的 `vm_restart`（需要本机设置页启用 AI 控制并批准客户端，且机器已安装并可运行）；真实第三方 MCP 客户端；外部命名管道进程流程的本次实跑；全仓测试/clippy/xtask；真实 GUI。

返工轮 4（关闭 Tools 的 Linux 机器只读平面统一）：
- 应用层 `GuestInteropService::read_only_status` 改为一次性加载机器后复用 `snapshot_for_machine(false)`，顶层通道与执行/文件面共用同一机器状态、Tools 开关和已验证当前运行代次；`guest_tools=false` 时跳过适配器状态查询，返回顶层抑制、`exec/files` disabled 与 `guest_tools_disabled` 阻塞；运行代次/失效绑定不一致时统一清零平面连接与活动事实，仍不关闭通道、不访问剪贴板、不触发旧状态保留副作用。
- 控制面 `tools_status_json` / `discovery_facts` 对关闭 Tools 的机器统一按配置禁用裁剪，`exec/files.available` 改为 `enabled && connected`，确保 `tools_status`、`vm_diagnose` 与 `available_now` 三处一致为 false。
- 新增回归：`taovm-application --lib guest::tests` 53 项通过（含 `read_only_status_disabled_tools_suppresses_snapshot_exec_files_without_side_effects`、`read_only_status_aligns_exec_files_with_top_level_generation`）；`taovm-control --test control_channel read_only` 5 项通过（含 `disabled_tools_suppresses_read_only_planes_and_discovery`）；`available_now` 定向 3 项和 `plan_7_2_tool_matrix_is_fully_classified` 通过；`cargo clippy --offline --locked -j 1 -p taovm-control -p taovm-cli -p taovm-mcp -p taovm-application -p taovm-manager --all-targets -- -D warnings` 与 `cargo fmt --all -- --check` 通过。

既往轮次（P16 `screen_region`）已执行（Windows 11 x64，隔离临时根与合成控制台，无真实虚拟机、无 GUI、无网络）：

- `cargo test --offline --locked -j 2 -p taovm-control --lib`：71 项通过，覆盖区域像素逐字节等于原图裁剪、零宽高/越界/`u32` 溢出明确拒绝且不触发取帧、会话/启动代次与 `screen_capture` 同义、目录/只读/应答上限与参数形状；新增 `screenshot_final_json_limit_returns_error_and_keeps_connection` 锁定整帧/区域共用最终 JSON 帧上限（恰好在边界成功、超 1 字节返回结构化 `SCREEN_CAPTURE_TOO_LARGE` 且下一次调用仍成功）。
- `cargo test --offline --locked -j 2 -p taovm-control --test screen_channel`：7 项通过（新增 `region_capture_returns_only_the_region_and_keeps_original_frame_identity`，覆盖真实管道上的区域 PNG 尺寸、原图 `frame` 标记、越界/溢出拒绝与用户接管期间只读可用）。
- `cargo test --offline --locked -j 2 -p taovm-control --test control_channel`：49 项通过。
- `cargo test --offline --locked -j 2 -p taovm-mcp`：12 项纯逻辑与 2 项外部流程通过（`tools/list` 42 项含 `screen_region`，真实 MCP stdio + CLI example 均使用隔离临时根）。
- `cargo test --offline --locked -j 2 -p taovm-cli --lib`：13 项通过（含 `vm region` 参数与区域人类输出/坐标关系断言）。
- `cargo fmt --all -- --check` 与 `cargo clippy --offline --locked -j 2 -p taovm-control -p taovm-cli -p taovm-mcp --all-targets -- -D warnings` 通过。
- 仍未执行：真实来宾/QMP 像素下的局部截图一致性（`verified_guest_pixels` 仍为 false）、真实桌面窗口与多显示器、本轮未跑全量 workspace/CI。

**上一轮在隔离副本与本仓内实际执行（Windows 11 x64，含外部 EXE 与真实 PowerShell 探测）；本轮返工未执行命令，新增回归待主控复验**：

- 真实管理器 + 真实 SQLite + 真实命名管道的 25 项控制端到端用例（入口默认关闭/启用、配对与重启持久、机器增改查、裁剪视图、磁盘缩小、接管/撤销隔离、协议边界、第二管理器拒绝、桌面宿主服务启停且立即关闭 2 秒内返回、stdin EOF 后宿主停止且管道关闭、非默认数据根（含空格/中文）的复制配置与配对提示使用规范绝对路径、相对数据根规范化为绝对路径、错误通道证明在入口状态披露前被拒、`install_status` 只读与无路径、引擎可用性与拒绝原因一致）。
- 控制面 26 项库内用例（proof/配对码/DPAPI 身份并发首用/注册表故障注入/通道令牌与证明/镜像与机器视图裁剪（含旧记录中的桥接网卡名）/命令提示引号）；CLI 输出 4 项与 MCP 目录/参数/信封 5 项纯逻辑用例。
- `cargo test --offline --workspace` 共 1249 项通过、0 失败、6 项 ignored。

本轮（P15c 返工）新增、尚未执行（由主控代验）：名称→目录映射与无共享默认、OS 文件锁串行首次身份生成、一个身份只允许一个活 MCP 实例（含外部进程重复启动被拒）、被取消读保留半帧、服务端“半帧跨请求完成”连接继续可用、自报名称不改写授权归属、MCP 未命名拒绝启动、配对提示/工具错误无数据根与身份目录、标签→身份选择器的复制配置断言、外部用例的命名配对/独立撤销与路径断言，`HostReport::control_view` 对 `host_capabilities` 的路径脱敏（含外部工具文本断言），以及**非 Tokio 线程（真实桌面主线程形状）上的 `ControlService::start`、默认关闭、本地 IPC、安全关停与同根重启**（修复 `named_pipe.rs` 的 “there is no reactor running” 启动 panic）。外部测试的 CLI 入口改为 Cargo 构建的 `taovm-cli-for-test` example，不再依赖旧的 `target/debug/taovm-cli.exe`。

本轮（P16b）已执行（隔离临时根，合成控制台，无真实虚拟机）：

- `cargo test --offline -p taovm-control`：50 项库内用例 + 27 项控制通道端到端 + 2 项桌面宿主启动 + 6 项屏幕端到端，全部通过。其中新增的端到端用例锁住“本机用户操作后 AI 写入被拒（`AI_CONTROL_STOPPED`）、租约撤销、`screen_state.taken_over=true` 且 `can_send_input=false`”。
- `cargo test --offline -p taovm-console`：58 项，其中 4 项锁住本轮修复：本地输入立即接管并先释放 AI 按住的键（事件顺序断言）、AI 与窗口视口互不干扰、接管期间 AI 不能再取权且无写入权时即使窗口有焦点也被拒、窗口失焦不影响 AI 输入。
- `cargo test --offline -p taovm-application`（95）、`-p taovm-manager`（110，含状态映射与本机优先说明断言）、`-p taovm-install`（106）、`-p taovm-ui`（87）通过；`cargo check -p taovm-ui -p taovm-desktop` 通过。
- `cargo test --offline -p taovm-mcp`（11 纯逻辑 + 1 外部流程，`tools/list` 26 个工具）、`-p taovm-cli`（6+2）通过；`cargo clippy -p taovm-application -p taovm-console -p taovm-manager -p taovm-control -p taovm-ui --all-targets -- -D warnings` 与 `cargo xtask architecture` 通过。
- `cargo test --offline -p taovm-mcp`：11 项纯逻辑用例（含图片只出现一次、工具结果不含 `lease_token`、六个键鼠工具必须带会话与帧序号）+ 1 项外部流程（`tools/list` 26 个工具、真实 CLI 与 stdio），全部通过。
- `cargo test --offline -p taovm-cli`（4 项）、`cargo test --offline -p xtask`（38 项）、`cargo xtask architecture` 通过；`cargo clippy -p taovm-control -p taovm-cli -p taovm-mcp -p xtask --all-targets -- -D warnings` 与 `cargo fmt --all` 通过。

本轮（P21e 在原会话内修复五项复审核对问题；基线仍为 P19c）已执行（隔离临时根与合成数据，无真实虚拟机磁盘）：

- 合入后操作目录为 29 项 = P15b 的 16 项 + P16b 的 10 项屏幕/输入 + P21 的 3 项快照；`cargo test --offline -p taovm-mcp` 的 11 项纯逻辑与 1 项外部流程（`tools/list` 29 个工具）通过。
- `cargo test --offline -p taovm-control`：63 项库内用例 + 39 项控制通道端到端 + 2 项桌面宿主启动 + 6 项屏幕端到端，全部通过。新增/更新：取消归属（A 受理的复制 B 不能取消，`NOT_PERMITTED`）、观察后换代不取消下一次任务（可重试 `INVALID_STATE`）、含空格路径整段脱敏且不吞掉后续文案、真实管理器上的损坏安装记录不外传数据根、接管/禁用/撤销停掉已受理快照、`snapshot_list` 只读一次登记。
- `cargo clippy --offline --workspace --all-targets -- -D warnings`、`cargo fmt --all -- --check`、`cargo xtask architecture` 通过。
- P19c 基线保留验证：`taovm-apps` 75 项、`taovm-apps-protocol` 61 项、`taovm-apps-host` 29 项、`taovm-download` 63 项全部通过；快捷方式交接帧、启动路径与权限控制未改。
- 仍未执行：真实第三方 MCP 客户端对“受理 → 轮询 → 取消”的节奏、真实 macOS 系统盘快照、真实窗口内点击路径。

本轮（P19e：P19d 返工兼接入 candidate13 基线）已执行（隔离临时根；无真实来宾、无 GUI、无网络）：
- 基线整合：work 重建在 candidate13（含 P19c-hot2 首帧/事件唤醒、P21f、P13f）之上，保留 P19d 交付文件；操作目录 34 项 = 16 + 10 屏幕/输入 + 3 快照 + 5 应用/窗口（P16 整合到 candidate21 后为 41 项：在 36 项基线上新增 5 项来宾命令/终端，保留 `vm_metrics` 与 `vm_clone`）。
- `cargo test --offline -p taovm-application`：210 项通过（含 2 项 `attach` 与 `app_control` 契约用例）。
- `cargo test --offline -p taovm-manager`：227 项通过、1 项 ignored；应用用例 42 项（新增 14 项：身份交接、dispatching 到期、会话换代、共同等待者、全局停止、事件唤醒、取消/超时等）。
- `cargo test --offline -p taovm-control`：64 项库内 + 45 项控制通道端到端 + 2 项桌面宿主启动 + 6 项屏幕端到端，全部通过；新增 6 项应用端到端（含“撤销 A 不影响 B 的共享请求”与“接管停止排队请求”）。
- `cargo test --offline -p taovm-cli -p taovm-mcp`：9+3 与 11 项纯逻辑 + 2 项外部流程（`tools/list` 36 个工具；真实 MCP stdio + `taovm-cli host --apps-fixture`）。
- `cargo test --offline -p taovm-ui`：146 项通过；`cargo check -p taovm-desktop` 通过；`cargo fmt --all -- --check` 与定向 `cargo clippy` 无警告。
- 仍未执行：GUI 会话里“MCP 发起 → 窗口出现”的视觉/焦点、真实 macOS 助手与 TCC 授权、Explorer 双击 `.lnk`、真实 Codex/Claude 接入后的应用控制。

本轮（P19f：返工并接入 candidate20 基线，含 P13 UI/P12 并发修复/P20 Ubuntu/P21 最新）已执行（隔离临时根；无真实来宾、无 GUI、无网络）：

- 基线整合：work 重建在 candidate20 之上，保留上游 UI/并发/Ubuntu/快照能力与全部 P19 交付；操作目录 34 项不变。
- 修复“未选中机器建窗抢焦点”：`app_launch`/`app_attach` 可为未选中机器后台建窗，但 `WindowOptions.focus=false`、不置前、不改变机器选择；只有显式 `window_focus` 才置前。控制应答中 `app_launch`/`app_attach` 最多 `presented`，`focused` 只来自显式 focus。
- 修复“交接暂时读不到状态 → 永久滞留”：`take` 返回 `retry_in_millis`，每个请求最多重试 3 次（150/400/900 毫秒），工作台每次只安排一次延时重拉；用尽后记录结算 `failed`（“已重试 3 次”），停止/撤销/过期清除重试状态，无周期轮询。
- `cargo test --offline -p taovm-application`：219 项通过。
- `cargo test --offline -p taovm-manager`：254 项通过、1 项 ignored；新增 6 项应用用例（交接暂时失败后恢复、用尽后明确失败、停止时清除重试，以及撤销单个客户端只停自己的已受理请求、共享请求保留、撤销时清理待重试）。
- `cargo test --offline -p taovm-control`：64 库 + 46 端到端 + 2 桌面 + 6 屏幕，全部通过（新增“已受理后撤销 → 请求不进工作台”）。
- `cargo test --offline -p taovm-cli -p taovm-mcp`：7+2 与 11 + 2 外部流程（`tools/list` 34）。
- `cargo test --offline -p taovm-ui`：156 通过（新增 2 项 UI 消费策略回归：`Ensure` 不置前/不依赖机器选择、重试等待边界）。
- `cargo check -p taovm-desktop` 通过；`cargo fmt --all -- --check` 与定向 `cargo clippy` 无警告。
- 仍未执行：真实 Windows 窗口管理器/多 DPI 的焦点行为、真实 Windows 仓储读失败路径、可见桌面里的多窗口交错。

本轮（P11 资源监控，整合到 candidate12：主仓 c6a19f7 + P12l）已执行（隔离临时根；无真实虚拟机、无 GUI、无网络）：

- 基线：work = `../candidate12` + 监控改动；相对 candidate12 只有 23 个 P11 文件（新增 5、修改 18），上游 P12/P12l、共享目录、打包、文本同步、Ubuntu、应用与架构门禁保持不变；`Cargo.toml`/`Cargo.lock` 未改。
- 操作目录 36 项 = P15b 的 16 + P16b 的 10 屏幕/输入 + P21 的 4 快照/克隆 + P19d 的 5 应用/窗口 + `vm_metrics`；`read_only` 为 15（`vm_metrics` 只读，`vm_clone` 为写），`vm_metrics` 参数只有 `vm_id`。
- `cargo test --offline -p taovm-stambha --lib metrics`：5 项通过（身份不可证、PID 复用、真实两次采样、进程不存在、不可读计数映射为 `None`）。
- `cargo test --offline -p taovm-application --lib`：250 项通过（含 16 项资源采样用例：首点未知、前后台节流、交错代次、PID 复用、退出、目标消失、时钟回拨、历史上限、重复目标、暂停不重置历史、计数未知保持 `None`、`invalidate_all` 清值但保留节流，以及折叠偏好区分未设置与显式选择的 workbench 偏好回归）。
- `cargo test --offline -p taovm-manager --lib`：271 项通过、1 项 ignored（含 10 项资源用例：Running 记录 + 可证身份、Ubuntu 许可阶段、状态过滤、真实 sysinfo 采样与退出/PID 复用、阻塞适配器时缓存查询不等待心跳，以及适配器 panic、心跳锁中毒、适配器锁中毒、缓存锁中毒四种故障恢复）。
- `cargo test --offline -p taovm-control --lib`：66 项通过；`-p taovm-control --test control_channel`：46 项通过。新增 `metrics_view` 形状（缺会话/退出不出现 0 值、计数 `null` 不写成 0、暂停状态、Ubuntu 领域状态说明）与只读参数回归。
- `cargo test --offline -p taovm-ui --lib`：171 项通过（资源卡单位/比例/“未知”文案、乱序拉取合并、显式折叠选择优先、暂停状态、未知计数、Linux 样本可见性不依赖一次性 UI 状态，以及关窗/“放弃并退出”后拒绝在途样本且禁止再采样的闸门回归）。
- `cargo test --offline -p taovm-cli --lib`：8 项通过（含“无采样不打印 0%、计数不可读打印破折号”摘要）。
- `cargo test --offline -p taovm-mcp`：11 项纯逻辑 + 2 项外部流程（`tools/list` 36 个工具）通过。
- `cargo check --offline -p taovm-cli -p taovm-mcp -p taovm-desktop` 通过；定向 `cargo clippy --offline --all-targets -- -D warnings`（stambha/application/control/manager/ui/cli/mcp）与 `cargo fmt --all -- --check`、`cargo xtask architecture` 通过。
- 仍未执行：真实 macOS/Ubuntu 来宾上的长期采样、真实 GUI 窗口与计划 §9.2 整机性能基线（需要在真实宿主机上按固定硬件/缓存测量），100 台运行机器的许可读取/采样耗时；未跑全量 workspace 测试与 release 构建。


以下为上一轮（P15b/P15c）已执行记录：

- `long_capability_probe_is_cancellable_and_leaves_the_host_usable`：经产品宿主探测真实启动 PowerShell，取消在 1 秒内到达。
- `crates/taovm-mcp/tests/external_client.rs`（1 项，Windows-only，真实 CLI 流程 + `taovm-mcp` stdio）：`cargo test --offline -p taovm-mcp`，外部链路 1 项通过，约 11 秒；CLI 入口是 Cargo 在同一次测试中构建的 `taovm-cli-for-test` example（调用真实 `taovm_cli::main_entry`），不再依赖 `target/debug/taovm-cli.exe`；只使用测试自建临时数据根与两个临时 client home，输出已隐去码和标识。
- 仍未执行：桌面设置页的真实窗口视觉、键盘焦点、DPI 与浅深色；需要实机截图验收。
- 屏幕与键鼠：真实 Stambha 托管 vGPU 下的 `screendump` 一致性、点击落点精度、输入延迟（P95 ≤ 50 ms 目标）、非 US 布局与输入法、多显示器均未验收；`verified_guest_pixels` 仍为 `false`，不得写成已验收的真实桌面。

未覆盖（不在本次验收，不得视为可用）：

- 运行引擎接入后的真实启动/停止/暂停/恢复仍需一台已 `Ready` 并绑定运行时的机器；本轮外部用例的机器均未绑定运行时，只验证了拒绝分支。任务执行与真正的长任务取消（当前 `task_cancel` 无任务可取消）仍未验证。
- 安装执行与破坏性重试（必须由用户在机器页面确认）；安装任务的取消也只在页面提供，控制面未暴露 `install_cancel`。
- macOS/Linux：控制通道只有 Windows 命名管道实现，其他平台明确返回“仅 Windows 提供”，不会退回无保护文件或明文密钥。
- 第二 Windows 账户的管道负向测试（需要第二个本地账户；本轮未执行）；自定义 DACL 未实现。可执行的用户约束是 DPAPI 通道令牌 + 连接时的通道证明 + 默认 DACL + 用户批准；不把默认 DACL 写成已加固。
- 同 Windows 用户的其他进程被视为同一信任域（DPAPI 用户范围），未宣称能防御同用户恶意进程。配对密钥在本次配对消息中经本机管道传输；通道要求同一用户的令牌证明与默认 DACL，未额外做管道内加密，也不把它描述为跨用户安全通道。

## 12. 与 P10 / P12 的对接点

- **P10（桌面、图形与生命周期）**：屏幕帧、键鼠与显示窗口接入后，按工具组新增操作并沿用同一授权/接管门；控制通道禁止传输连续高帧率视频，画面走本地共享内存或纹理路径。会话代次变化、画面过期或用户接管时，服务端必须释放已按下的按键与鼠标并拒绝旧输入。
- **P12（TaoVM Tools 配对）**：来宾通道是独立授权域。可复用“一次性配对码 + 用户批准 + 长期信任 + 撤销标记”的规则与界面文案，但密钥存储与传输独立，来宾侧不得留下明文长期凭据；本机控制通道的授权不能替代来宾配对。
- **P16（来宾命令/文件/截图）**：屏幕与键鼠已按 P16b 入目录（`screen_state`/`screen_capture`/`screen_region`/`input_claim`/`input_release` 与六个键鼠操作），每个单独标注只读/破坏性，写入额外要求一次性写入权。`screen_region` 只输出请求区域并与 `screen_capture` 共用权限、帧标记、过期/会话语义、6 MiB 上限与 200ms 取帧限流。来宾命令与终端、受限来宾文件操作（`file_list`/`file_read`/`file_write`/`file_upload`/`file_download`/`file_move`）已入目录；文件只访问来宾显式授权根与相对路径，宿主侧仅传有界分块且不持有根路径。未实现的仍不在目录内：`text_type`（任意文本）、`console_stop`（停止安装）；任意宿主路径、删除与新增宿主共享仍不提供。
- **P21（打包）**：`client_config` 从运行目录推导 `taovm-mcp` 路径；安装器调整目录后必须同步推导并做真实路径验收。

## 13. 外部客户端回归（已在隔离临时根执行，主控可复跑）

`crates/taovm-mcp/tests/external_client.rs` 验证真实可执行文件之间的 P15b v2 链路。它不模拟任何协议层，只通过子进程的标准输入/输出观察行为。CLI 进程由 `taovm-mcp` 包内 test-only example `taovm-cli-for-test` 提供：Cargo 在 `cargo test` 里编译它，它调用真实 `taovm_cli::main_entry`，因此不存在旧 EXE 或清洁构建缺件：

1. 临时根内启动 CLI example 的 `host --data-root <临时根>`；入口默认关闭、`enable`、第二管理器拒绝。
2. CLI 首次配对（临时 `--client-home`）；重复配对幂等。
3. CLI 创建/查询/修改/启动/暂停、任务列表；`vm start` 返回机器自身的前置条件拒绝（未绑定运行时/未完成安装，不声称引擎不可用）。
4. CLI `image list`（空库）与 `install status`：Linux 机器得到 `TAOVM_APP_RESTORE_PREFLIGHT_FAILED`（P09 仅接受 macOS ARM64）；再创建 macOS ARM64 机器（12 GiB 内存），其 `install status` 成功返回 `recovery_exists=false`、`stage_label=尚未准备`。
5. `taovm-mcp.exe --data-root <临时根> --client-home <另一临时目录> --client-label codex`：未给身份选择器的 MCP 进程先验证被拒绝启动；同身份再启动第二个 MCP 进程也被拒绝（实例锁），提示换名称；再验证 `initialize` 的 instructions 带 `--client-label` 与 `codex`、不含临时根/身份目录；stdio `tools/list`（26 个）→ 未配对 `tools/call` 被拒且文本不含数据根/身份目录 → 用 `taovm-cli pair --kind mcp --client-home <同一目录> --client-label codex` 配对（管理器输出“已批准客户端 codex”）→ `host_info`/`vm_list`/`image_list`/`install_status`/`vm_start` 真实结果 → 未知/破坏性工具被拒。MCP 的 `install_status` 对 Linux 返回同样的 P09 限制，对 macOS 返回成功的未准备状态。
6. MCP `notifications/cancelled` 取消长探测，随后再次探测（对 BUSY 有有限重试）。
7. 用户接管（写拒绝、读可用）、`revoke all`（CLI `AUTHORIZATION_REVOKED`、MCP `isError`）、管理器重启后授权仍在、最终退出并再次启动以证明实例锁与管道已释放。

运行前置：

```powershell
cargo test --locked -p taovm-mcp
# 或 cargo test --workspace；不要再先 cargo build，也不要只跑 --test external_client
```

安全与可靠性约束：

- 所有数据根和两个 `--client-home` 都建在本次 `%TEMP%` 子目录下；不读取默认数据根、真实用户虚拟机和授权记录。每个用例的临时根本身由进程内原子序号选候选并以 `create_dir` 原子占用（目录已存在则顺延），不依赖墙钟时间戳：同一测试进程里的并行用例不会拿到同一目录或互相删除根、争抢 `locks/manager-instance.lock` 与 `control/channel.token`，同机其他测试进程则由 PID 隔离；`parallel_verification_roots_are_isolated` 用多线程同步起跑回归这一不共享约束。
- 只接受 Cargo 构建的 `taovm-cli-for-test` example 与 `CARGO_BIN_EXE_taovm-mcp`，没有环境变量或命令行覆盖任意程序路径；example 不是产品产物，不进入发布包。
- 每个等待都有上限（CLI 30 s、主机启动 30 s、MCP 20 s/120 s、退出宽限 10–20 s）；子进程退出后 `finish` 以 5 s 上界等待 stdout/stderr 读取线程通过完成信号排空，之后才允许快照完整 transcript（panic 诊断仅在进程已退出时做同样排空），不靠固定 sleep 等输出到达；`finish_drains_stdout_and_stderr_readers` 回归该约束。CLI 超时会被终止并失败，子进程只在自身句柄上 `kill/wait`，panic 时 `Drop` 兜底，不按进程名操作。
- 配对码只用于一次控制台输入；测试日志只打印“已显示配对码（已隐去）”，所有 panic transcript 通过注册 secret 替换为 `<已隐去>`，不记录码或凭证。
- 主机 `quit` 后再次启动并退出，验证释放；临时目录在 `Drop` 中仅删除本次创建的子目录。
- `host_capabilities` 会启动产品自己的固定 PowerShell 探测（非测试进程），因此该用例需要允许此行为的执行环境；上一轮已用隔离临时根执行并通过，P15c 返工后由主控复跑。
