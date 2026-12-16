<!-- @author kongweiguang -->

macOS 的远程登录固定命令复用本执行面；受信客户端、来宾授权、状态与实机
限制见 [macOS Tools 与远程登录对接](../integrations/macos-remote-login.md)。

# 来宾命令与终端：当前已实现行为（P16）

本文只记录本仓库中**已实现且有测试依据**的行为；线格式与控制面/MCP/CLI 契约见
[guest-exec 通道](../integrations/guest-exec-channel.md)，取舍与返工记录见
[P16 设计](../design/P16-来宾命令与终端.md)，通道的认证与配对见
[来宾协作通道](guest-channel.md)。

## 1. 范围与边界

已实现（单进程回环 + 产品控制通道）：

- 通过既有 P12 受信通道（TLS 1.3 双向认证 + 已协商能力）承载**结构化**来宾命令
  与终端生命周期：受理、开始确认、输出、结束、取消、超时、输出截断、用户接管、
  重连取代旧会话、审计脱敏。
- 命令只在**来宾用户账户权限**下执行；请求是「程序 + 参数」数组，不经过 shell。
- 宿主进程没有任何派生进程的入口；宿主侧只有排队与状态机，源码断言测试固定
  这条约束。
- **产品可达**：控制面提供 `guest_exec`、`terminal_create`、`terminal_write`、
  `terminal_read`、`terminal_close`；MCP 工具目录与 CLI（`taovm-cli vm exec` 等）
  由同一份 `ControlOp` 与参数结构生成；装配层为每台机器显式启用执行面。
- **受理与执行结果分开**：控制面应答固定有 `accepted`（仅受理）、`terminal`
  （状态）、`result`（仅终态存在，`succeeded` 才是成功）与 `output`（增量分页）；
  CLI 退出码 0=已终局且成功、1=已终局未成功、2=只受理尚无终局。
- **用户接管/撤销接线**：只有用户显式 `takeover` 会把执行面置为“已接管”并阻止 AI 新提交，
  `resume-control` 解除阻断；`disable`、`revoke all`、单客户端撤销只停止对应的在跑终端，
  **不**置接管态（重新启用/重新配对后命令仍可受理）。
- **策略变更与提交/写入互斥有序**：控制面用同一把 FIFO 策略闸门包住“撤销/禁用/接管/恢复 +
  状态变更 + 停止扫描”和“活策略/授权复核 + 后端提交/写入”。因此不存在“撤销扫描结束后
  才投递命令”的空窗：提交/写入若先进入临界区，策略扫描必在其后收走终端；若策略先完成，
  后续提交/写入在触达后端前就被拒。在途请求分三类明确处理：已进入后端的提交/写入先完成
  再被扫描停止；尚未进入后端的在途请求在闸门后复核活策略并拒绝（其取消令牌同时被置位）；
  已受理并等待结果的 `guest_exec` 随撤销/接管取消而从等待循环返回错误，终端状态由扫描
  收敛。撤销/禁用/接管后**不再受理新的提交/写入**，也不会留下控制面仍视为存活的终端；
  但已随轮询应答发到网关的 `Start` 仍会在来宾下一次轮询取得 `Cancel` 之前落入 `apply`，
  存在一个 RTT 的启动窗口，随后由紧随其后的取消由来宾杀进程收敛；不能承诺撤销瞬间
  来宾进程已经不存在。
- **前置条件与错误分层（Ubuntu 默认断网）**：控制面 `vm_create` 新建 Ubuntu/
  Linux 机器沿用产品默认 `guest_tools=false`、`ubuntu_tools_network=false` 且网络断开，
  不自动启用 Tools、不建立连接。Tools 未启用时 `guest_exec`/终端操作（含只读查询）
  返回 `TAOVM_APP_GUEST_CHANNEL_UNAVAILABLE`（消息说明未启用 TaoVM Tools），不能
  误报为未运行；只有用户显式启用 Tools 后，未运行或运行会话未确认才返回
  `TAOVM_APP_GUEST_NOT_RUNNING`/通道未确认。控制接口不提供自动开启 Tools 的字段，
  测试须显式构造“Tools 已启用且未运行”的机器，分别核对两类错误。
- **发现清单的可用性**：`control_status`/`host_capabilities` 的
  `capabilities[guest_exec/terminal_*].available_now` 只有控制入口允许（写类还需未接管）
  且至少一台机器执行面已启用、已连接并已协商 `guest_exec` 时才为 true；无机器、无已连接
  Tools 会话或未协商时均为 false（实际调用仍会按 `vm_id` 校验运行态、允许列表与归属）。
  `terminal_read` 只看入口启用与执行面已连接，接管期间仍可为 true。
- **按客户端归属**：只有创建终端的客户端可以写入/关闭/取消，其他已配对客户端只读
  观察；用户接管期间写类操作被控制面拒绝，只读的 `terminal_read` 仍可用。
- **与既有数据面共用一条 TLS 会话（candidate12 引入，candidate21 保持）**：执行面只是同一 P12
  会话上的 `exec_poll` 帧，宿主 `ChannelHandler` 按 `exec_` 前缀分流，与纯文本
  剪贴板、共享目录/文件传输、应用助手 `apps_*` 中继共存。交互式 `vm exec`、`run_transfer_plan` 与后台
  代理（`--agent`）都把命令轮询并入已有的会话循环（`data.p12_mut()`），**不会**
  为命令另开 `open_session()`（那会按 P12 同机新会话规则把文本/共享数据面踢下线）；
  应用中继也以同一方式附着在同一条会话上，配置 `apps` 或 `--apps` 只增加轮询与有界帧分块，不关闭文本/命令面。
  代理的续接批准（P12l 单次活跃会话确认）、固定端点（P12i）、撤销与共享目录授权
  完全沿用既有流程，执行面不新增监听、不绕过批准。
- **协议版本与能力**：基线协议为 3.3（最低 3.3）；可选能力集合合并为
  `clipboard_text`、`clipboard_image`、`clipboard_files`、`file_transfer`、
  `shared_folders`、`guest_exec`、`guest_files`、`apps`（均不进入必需集合）。未配置 `exec` 时宿主与
  来宾工具都不声明 `guest_exec`，也不接受执行帧；文本/共享/文件数据面不受影响。
  来宾文件接口（`guest_files`）的根由来宾本地授权，与执行面共用同一条会话轮询，
  详见 [来宾文件接口](guest-files.md)。应用助手中继（`apps`）同样与文本/共享/命令共用同一条
  已认证会话，不另开连接或监听。

未实现 / 未验证：

- 真实来宾 VM（macOS / Windows / Linux 客体）上的命令执行：`SystemRunner` 已实现
  结构化 `Command` 派生与非阻塞 stdin，以及三平台固定受信系统目录解析；Windows
  宿主上用非测试隔离探针只运行系统自带 `whoami` 验证真实输出，但**尚未在真实来宾
  VM 验收**；离线测试只用脚本化固定夹具，测试构建里执行器拒绝派生。macOS 仅逻辑
  测试，真实解析/执行需 macOS 来宾与 Tools 实机另验。
- UI 展示执行面（互通页/概览页未接线；后端已有 `guest_exec_status` 等查询）。
- 产品允许列表的用户编辑/持久化：装配层当前按来宾系统家族固定为只读诊断程序集合（见 §2），协议输入维持裸程序名。
- 伪终端（PTY）、窗口尺寸、信号选择、交互式全屏程序；仅普通管道 stdin/stdout/stderr。
- 跨会话恢复终端、按命令二次确认、多客户端共享写入租约。

## 2. 授权与执行边界

| 约束 | 实现方式 | 测试 |
|---|---|---|
| 只在来宾普通账户权限下执行 | 执行器直接派生进程，不切换用户、不请求提权 | `policy::tests::elevation_is_denied_by_name`、`guest::tests::local_policy_rejects_programs_the_host_should_not_have_sent` |
| 不提供宿主任意命令 | 宿主侧只有 `ExecPlane` 队列；源码断言扫描 `taovm-guest-host`；控制面 `host_command` 永远 withheld | `taovm-guest-host::exec::tests::host_adapter_never_spawns_processes`、`taovm-control` 目录测试 |
| 不解释 shell | 程序与参数分离；`sudo`/`su`/`doas`/`pkexec`/`runas`… 永远拒绝；`sh`/`bash`/`zsh`/`cmd`/`powershell`/`pwsh`/`wsl`… 默认拒绝，显式开启才放行 | `shell_requires_explicit_policy`、`exec_config_is_explicit_and_strict` |
| 提权/shell 身份归一化 | 提权与 shell 拒绝按 basename、小写、去 `.exe` 后判定（所有平台一致）：`runas.exe`、`bash.exe`、`C:\...\runas.exe` 不能绕过；允许列表本身不做 `.exe` 归一化 | `elevation_is_denied_by_name`、`shell_requires_explicit_policy`、`allowlist_matches_exact_names_and_rejects_script_extensions` |
| 默认拒绝一切程序 | `ExecPolicy` 允许列表默认为空；产品装配层显式给出只读诊断集合 | `default_policy_denies_every_program`、`product_exec_policy_is_a_narrow_read_only_allow_list` |
| 环境变量值不上线 | 请求只带变量**名**；值来自来宾自己的环境 | `environment_names_are_allowlisted_by_shape_and_denylist` |
| 加载器注入被拒 | `LD_PRELOAD`、`DYLD_INSERT_LIBRARIES`、`NODE_OPTIONS` 等名称拒绝 | 同上 |
| 按客户端归属 | 终端记录 `owner`；写入/关闭/取消校验调用方；幂等重试也要求同一调用方 | `only_the_creating_client_may_operate_a_terminal`、`terminal_ownership_is_recorded_and_reuse_is_refused` |
| 产品允许列表（按来宾系统家族） | `manager/guest.rs` 按 `GuestFamily` 选择裸名只读诊断：Linux `uname/whoami/id/pwd/echo/df/uptime`；macOS 另加 `sw_vers`；Windows 只保留可信本机 `whoami`/`hostname` 且强制空参数（任何 `/option` 或远程/写主机名参数均拒绝），不引入 `systeminfo`/`tasklist`/`netstat`。宿主在受理前按机器记录家族复核，通道服务只持跨家族只读并集；不开启 shell、不提权、不含 `.cmd`/`.bat` 等脚本扩展；Windows 执行器仅解析阶段为裸名补 `.exe`，Unix 不剥除 `.exe` | `product_exec_policy_selects_family_allowlist_without_shell`、`manager_guest_host_enforces_product_policy_by_guest_family`、`allowlist_matches_exact_names_and_rejects_script_extensions`、`no_argument_programs_reject_any_argv_only_for_listed_names`、`linux_media_config_templates_are_valid_and_non_secret` |
| 受信程序解析（Linux/macOS/Windows） | 只从固定受信系统目录（Linux/macOS：`/usr/bin`、`/bin`、`/usr/sbin`、`/sbin`；Windows：OS 安装根 `System32`/`SysWOW64`）解析为规范化完整文件路径，不读 PATH/当前目录；拒绝受信目录外绝对路径、改名/链接别名、脚本/启动器扩展名（`.cmd`/`.bat` 等）与 Windows 重解析点（逐级检查从盘根 `C:\` 后开始，不对 `C:` 盘符前缀做 `symlink_metadata`）；Unix 不剥除/不补 `.exe`；子进程 PATH 固定 | `trusted_program_resolution_ignores_foreign_paths_and_rejects_aliases`、`macos_resolution_rule_matches_linux_fixed_directories`、`windows_resolution_rejects_foreign_whoami_and_reparse_points`、`allowlist_matches_exact_names_and_rejects_script_extensions` |
| Linux 私有传输目录 | staging/download 必须为当前用户有效 uid 所有且 0700；链接、组/其他权限、他用户预建可写父目录或不可信关键祖先拒绝 | `private_transfer_directory_mode_requires_exact_0700`、`linux_directory_chain_requires_owned_final_and_safe_ancestors`、`effective_uid_parser_uses_second_uid_field` |
| 策略与提交互斥有序 | 控制面 `ControlPolicy` FIFO 闸门覆盖撤销/禁用/接管/恢复与停止扫描，以及执行面提交/写入的活策略复核与后端调用；停止扫描后无新提交或新终端 | `revoke_and_disable_wait_for_inflight_exec_submit_and_write`、`takeover_waits_for_inflight_exec_submit_and_write` |
| 未派发/在途启动处理 | 终端被停止后，未派发的 Start 被丢弃；已派发未确认的 Start 在迟到确认后立即收到 Cancel；停止后只保留取消动作 | `cancelling_a_queued_terminal_discards_its_undelivered_start`、`stopping_a_dispatched_start_sends_cancel_after_the_late_ack` |
| 实际 agent 与执行器同边界 | 交互式、共享数据面与 `--agent` 均经 `build_exec_host` 把 `ExecConfig::policy()` 绑定到 `GuestExecHost` 后再交给 `SystemRunner`；策略拒绝先于派生 | `exec_host_binds_policy_before_system_runner_for_all_entrypoints` |

## 3. 请求与状态

- 请求字段：`program`、`args[]`、可选 `cwd`（绝对路径、无 `..`）、`env[]`（仅名称）、
  可选 `timeout_ms` / `max_output_bytes` / `label`、`mode`（`one_shot` / `terminal`）、
  可选幂等键 `request_id`（UUID）。
- 状态：`queued → running → exited | failed | cancelled | timed_out | truncated |
  taken_over | superseded`。只有来宾**确认开始**后宿主才显示 `running` 并开始计超时。
- 「受理」与「开始」是两件事：宿主把动作排进队列时状态是 `queued`，来宾拒绝或
  派生失败会回 `rejected`，终端直接 `failed`，不会出现“看起来在跑其实没跑”。
- **动作串行**：同一终端同一时刻至多一个未确认动作；后续写入/关闭/取消在队列里
  等待那个确认（其他终端的动作不受阻）。
- 同一 `request_id` 重复提交（同一调用方、同一整条计划）返回同一终端；整条计划的
  任一字段不同（含超时、输出上限、环境名、标签）或调用方不同都被拒绝。
- `close_input`/`write` 只对已 `running` 的终端模式有效；排队中的终端只能取消。

## 4. 限额、编码、超时与帧预算

产品默认值（`ExecPolicy`，两端共用）：

| 项 | 默认 |
|---|---|
| 并发终端 | 4 |
| 参数个数 / 单个参数字节 | 64 / 4096 |
| 程序名或路径字节 | 256 |
| 环境变量名个数 | 16 |
| stdin 累计 / 单次 | 64 KiB / 8 KiB |
| 超时默认 / 上限 | 30 s / 600 s |
| 输出上限（stdout+stderr）/ 单块 | 256 KiB / 16 KiB |
| 单帧 JSON 预算 | 40 KiB（P12 应用数据上限 48 KiB 之下） |
| 排队等待开始上限 | 10 s |
| 终端历史 / 审计条目 | 各 128 条（只淘汰已结束终端，运行中永不淘汰） |
| 单次读取分块数 | 控制面 1–2（默认 1） |

- **输出上限**：超过上限的终端变为 `truncated`，宿主同一次应答里下发取消动作；
  来宾自己也会在上限处杀进程。两侧都不会把截断的输出当成完整结果。
- **编码**：来宾把字节流按 UTF-8 解码，跨分块保留未完成字符（stdout/stderr
  各自一份缓冲），非法字节替换为 `U+FFFD` 并计数；宿主看到替换字符即标记
  `encoding_recovered`。编码问题不会让命令失败。
- **帧预算**：控制字符经 JSON 转义膨胀 6 倍，所以来宾按“转义后长度”切分事件；
  装不进一帧的启动请求在宿主受理阶段就被拒绝（`exec_invalid_request`），不会让
  协议层以“应用负载超限”关掉整条会话。
- **超时**：来宾在本地截止时间到点时自己杀进程并上报 `timed_out`；宿主在自己的
  截止时间到点时把终端收敛为 `timed_out` 并下发取消。先应用真实事件再收敛超时，
  截止同刻到达的真实退出不会被超时覆盖。
- **取消/关闭**：`exec_cancel` / `terminal_close` 把终端置为 `cancelled` 并下发取消；
  已派发未确认的启动在确认到达后才轮到取消动作。
- **排队超时**：从未确认的启动动作被撤掉并判 `failed/exec_not_started`；已派发但
  确认未回的启动同样判未开始并**补一个取消**，确认迟到时取消按顺序下发——不会留下
  一个已经起来却没人跟踪的进程。
- **用户接管**：`exec_takeover`（用户动作）立即把所有在跑终端置为 `taken_over`、
  下发取消，并在 `resume` 之前拒绝新提交（`exec_user_takeover`）。

## 5. 重连、代次、清理与用户接管

终端绑定 `ExecFence { session_id, host_generation }`，两个值都来自已认证事实：

- 绑定**更低**代次被拒绝（`exec_stale_generation`），避免旧运行凭据复活。
- 同代次**新会话**（重连）取代旧终端为 `superseded`；旧会话的执行请求直接得到
  `exec_session_superseded`（P12 通常更早一步就以 `superseded` 关闭旧连接）。
- 每次轮询都核对来宾自报的围栏与本端已认证围栏；不一致即拒绝。
- 会话结束（`on_close`）**只解绑本连接绑定过的围栏**；一条辅助连接/未绑定处理器
  关闭不会解绑别人的执行面。
- **与文本/共享数据面共用会话**：`run_transfer_plan` 在 `OpenData` 建立的数据会话
  上通过 `pump_exec_round(host, session.p12_mut())` 推进命令轮询（`ReceiveHost` /
  `RunTextSync` 每个周期一次），`CloseData` 或计划结束先 `shutdown` 本地进程；
  `--agent` 后台入口的 `run_attached_inner` 同样每轮先 `pump_exec_round`，能力未
  协商时不发执行帧（只报 `agent_exec_blocked`，文本互通照常工作）。执行面围栏
  取该会话的 `session_id` 与 `host_generation`，重连后由新会话重建（旧进程被杀）。
  回归：宿主 `exec_and_text_sync_share_one_authenticated_session`（同一回环 TLS 会话
  上文本往返 + 固定命令执行 + 会话仍活）与工具 `agent_polls_exec_on_the_same_session_as_text_sync`
  （宿主只收到配对 + 一条数据会话报告，且执行面轮询计数 > 0）。
- **来宾侧清理**：`GuestExecHost::shutdown` 杀掉全部本地进程；`Drop` 再做一次兜底；
  轮询循环（`run_exec_loop`）在任何退出路径（错误、宿主拒绝、被取代、上限）都先
  调 `shutdown`；真实执行器 `SystemProcess` 的 `Drop` kill+wait；重连用 `rebind`
  换围栏前先杀旧进程。因此“工具退出/断线后仍有一个没人观察的子进程”不会发生。
- **来宾代理寿命**：`exec` 配置的 `max_polls` 默认不设上限（只用于有界验收）；命令
  超时上限 600 秒，代理不会在 60 秒时自行退出。可重试的协议错误（心跳超时/对端
  断开）在 `reconnect_attempts` 内重开会话；`superseded` 不重连（否则两条工具会
  互顶）。注意 `reconnect_attempts` 默认是 0（不自动重连），仓库内没有 Tools 配置
  生成器，断线自动恢复需要在部署时显式配置该值。
- **真实执行器的退出与尾段**：`try_wait` 只有在“输出缓冲为空 + 所有读取线程已结束
  + 结束之后再把通道抽干仍为空”时才报告退出码（包含已缓存退出码的后续调用）。
  子进程写完即退出时，最后一段输出不会被 `Exited` 抢在前面而丢失。
- 旧代次的拒绝不计入「最近错误」：一次正常重连不应在界面留下红色失败。
- **产品接管钩子**：只有控制台/桌面 `takeover` 调 `guest_exec_takeover()`（终端置
  `taken_over` 并阻止新提交），随后 `stop_control_work(None)` 取消在途请求与后台
  快照；`resume-control` 调 `guest_exec_resume_all()` 解除阻断。`disable`、关闭通道、
  `revoke all` 与单客户端撤销走 `guest_exec_stop_client(owner)`：只取消对应终端
  （`cancelled`），不置 `taken_over`；因此 disable→enable 与 revoke all→重新配对
  不会遗留“已接管”阻断。这些策略动作与执行面提交/写入都在控制面 `ControlPolicy`
  FIFO 闸门内完成；`stop_control_work` 的调用方必须先持有该闸门，入口开关、接管
  标志、撤销登记与停止扫描不会和提交/写入穿插，也不依赖锁外的前后补查。
- **未派发与已派发的启动**：停止/取消/接管先把终端置终态再排 Cancel；队列中尚未
  派发的 Start 因终端已终态而被丢弃，不会在取消后首次下发；已经派发但未确认的
  Start 属于在途动作，Cancel 排在它的确认槽后，迟到确认到达后的下一次轮询立即下发
  Cancel 由来宾杀进程。**已经随轮询应答发出到网关的 Start** 在来宾下一轮轮询取得
  Cancel 之前仍可能落入 `apply`（一个 RTT 的启动窗口），主机只能保证终端已终态、
  Cancel 紧随其后下发并由来宾杀进程，不能声称撤销完成时来宾进程必然尚未启动。
  来宾断线/重连由 `shutdown`/`rebind` 与 `SystemProcess::Drop` 兜底清理。

## 6. 审计与脱敏

- 每个受理的命令写一条审计：创建者、程序、参数、工作目录、标签、模式、最终相位、
  退出码、stdout/stderr 字节数、是否截断、时间戳。
- 脱敏规则：秘密开关（`--password`、`--token`、`--api-key`、Windows `/p`、`/pass`、`/rp`、`-p` 等，支持 `=`、`:` 与空白分隔）连同值替换成 `***`；终端视图与审计使用同一套规则，
  看不出来的值按形状替换（`Bearer`、`sk-`、32 位以上十六进制、40 位以上混合
  base64、URL userinfo）；**自由文本（标签、工作目录）里嵌的凭据形状同样整段遮掉**
  （`token sk-…`、`Authorization: Bearer …`、`api_key=…`）；控制字符换空格；
  超长截断为 64 字符 + `…`。
- 环境变量只记名字，stdin 内容从不进审计。
- 审计有界（默认 128 条），淘汰最旧条目；被淘汰条目的后续状态更新被忽略，
  不会写到别的条目上。终端历史同样有界且从不淘汰运行中的终端。

## 7. 代码位置与依赖方向

| 组件 | 位置 | 职责 |
|---|---|---|
| 规则层 | `crates/taovm-guest-exec` | DTO、策略、状态机、编码、审计脱敏、宿主执行面、来宾执行宿主与执行器端口 |
| 能力协商 | `crates/guest-protocol/src/capability.rs` | 可选能力 `guest_exec` |
| 宿主适配器 | `crates/taovm-guest-host/src/exec.rs` | 围栏绑定、`exec_poll` 路由、归属校验、状态/受理/取消/接管/审计 |
| 来宾工具 | `crates/taovm-tools/src/system_runner.rs` + `main.rs` + `agent.rs` | 非阻塞 stdin 的真实执行器；交互式与后台代理在既有会话循环内共用同一 P12 会话轮询执行面；配置节 `exec` |
| 应用层 | `crates/application/src/guest.rs` + `workbench.rs` | 执行面 DTO、`GuestChannelHost` 执行端口、用例前置条件与接管/撤销/恢复用例、`WorkbenchBackend` 默认拒绝 |
| 装配 | `crates/taovm-manager/src/guest.rs` + `lib.rs` | 类型换算、按 `GuestFamily` 选择产品允许列表 `product_exec_policy`、通道只读并集、`with_exec` 启用、后端转发 |
| 控制面 | `crates/taovm-control/src/{admission,wire,args,dispatch,server}.rs` | 5 个操作、参数结构、应答分层、FIFO 策略闸门与接管/撤销/恢复钩子 |
| 入口 | `crates/taovm-cli/src/{main,output}.rs`、`crates/taovm-mcp/src/main.rs` | `vm exec` / `vm terminal-*`、工具 schema/描述/校验、退出码 |

依赖方向：`taovm-tools → taovm-guest-exec`；`taovm-guest-host → taovm-guest-exec`；
`taovm-manager → taovm-guest-host`（经重导出的规则层类型换算）；
`taovm-control → taovm-application / taovm-manager`；规则层只依赖
`serde`/`serde_json`/`thiserror`/`uuid`。宿主进程里没有任何 `ProcessRunner` 实现。

## 8. 测试与证据

本仓库实跑（`cargo test -p … --offline`，Windows x64，Rust 1.95，`-j 2`）：

- `taovm-guest-exec`：83 个单元测试。在原有覆盖上新增：整条计划幂等键、关闭输入需
  运行中、单终端动作串行等待确认、序号不匹配的确认不生效、排队超时后补取消、
  终端历史有界且不淘汰运行中终端、标签脱敏、自由文本凭据形状脱敏、
  归属记录与复用拒绝、宿主析构杀进程、转义长度与 serde_json 一致、
  控制字符密集输出的帧预算切分、未派发启动/排队写入在取消后被丢弃、已派发启动在迟到确认后补取消。
- `taovm-guest-host`：66 个测试（基线 38 + 执行面 15 + 应用中继/受控文件 13）：原有 12 条执行面回环
  用例 + 终端归属校验 + 按客户端停止/用户接管（含“停全部不置接管态、真正接管才
  置位并拒绝”的回归）+ `exec_and_text_sync_share_one_authenticated_session`
  （同一回环 TLS 会话上文本往返 + 固定命令执行 + 受控根文件写入/读取 + 应用握手/目录/断线重连 + 会话仍活）。
- `taovm-tools`：70 个单元测试（基线 35 + 执行面 11 + 受控文件/应用助手中继与配置公平调度 15 + Linux 新增 9）：非阻塞 stdin 在写满管道时不阻塞、
  执行循环无 600 轮上限、交换失败与宿主拒绝两条退出路径都停掉本地进程、
  `max_polls` 可选、已缓存退出码仍等读取线程结束并抽干最后一段输出、
  `agent_polls_exec_on_the_same_session_as_text_sync` 验证宿主只收到配对 + 一条
  数据会话且执行面轮询计数 > 0；`exec_host_binds_policy_before_system_runner_for_all_entrypoints`
  验证三条入口共用策略绑定宿主且测试构建不派生进程；应用侧新增 stdio 信封/固定 sibling 路径/最新帧覆盖/
  多窗口帧轮转切片/释放响应优先/文件切片片间推进/协议撤销分类保留/helper 重启 epoch 隔离/优雅关闭/
  `--apps` 与配置严格校验；受控文件配置也按显式、严格规则解析；Linux 新增覆盖
  `ubuntu_guestfwd` 固定端点/旧名拒绝、平台安全存储不可用 fail closed、缺省存储根、
  0700/uid/目录链所有者与祖先、受信系统程序解析及非执行位、Linux 只读介质模板解析。
- `taovm-application`：279 个（P16 执行端口默认拒绝、接管/恢复用例与 candidate21 的
  P11 资源监控用例以及 P17/P18 应用用例一同通过）。
- `taovm-manager`：330 通过、1 项既有测试忽略（另有 1 项共享目录端到端测试通过；
  产品执行策略最小允许列表与提权/shell 拒绝回归保留，P11 指标、P21 快照/克隆与 P17/P18 应用用例全部通过）。
- `taovm-control`：72 单元 + 55 控制通道集成 + 2 桌面启动 + 7 屏幕通道；新增
  `guest_exec_is_reachable_over_the_control_channel`（发现清单、参数形状、Ubuntu
  控制面默认断网且 Tools 未启用返回通道不可用、显式构造 Tools 已启用且未运行返回
  NOT_RUNNING、只读终端列表、接管后写拒绝/读允许、恢复后重新可达）与
  `disable_and_revoke_all_do_not_leave_guest_exec_taken_over`（disable→enable 与
  revoke all→重配对仍可受理；只有 `takeover` 调一次接管钩子并置位，
  `terminal_read` 读回 `taken_over=true`，`resume-control` 后重新可达），
  `guest_exec_available_now_requires_connected_negotiated_session`（无机器/无已连接
  Tools/未协商 `guest_exec` 时五个 executing/terminal 操作 available_now 均为 false，
  接管时写类不可用而 terminal_read 仍可用），以及
  `revoke_and_disable_wait_for_inflight_exec_submit_and_write` 与
  `takeover_waits_for_inflight_exec_submit_and_write`（3 种策略事件 × 提交/stdin 写入
  均由后端闸门证明在途写入先完成、扫描在后、策略完成后新提交/写入不触达后端且
  无控制面存活终端遗留）。
- `taovm-cli`：11 + 4 个单元测试（新增 `vm exec` 参数保持结构化、摘要区分
  已受理与成功/未成功、CLI 退出码规则；保留 P11 `vm metrics` 用例）。
- `taovm-mcp`：11 个单元测试 + 2 个真实进程外部客户端测试；工具目录 47 项（保留 `vm_metrics`/`vm_clone` 等基线工具，含 5 项来宾命令/终端与 6 项来宾文件），
  `guest_exec`/`terminal_*` 不再是 withheld；外部测试用真实 MCP 进程调用
  `guest_exec` 并看到应用层 `TAOVM_APP_NOT_FOUND`（证明链路可达、未执行任何命令），
  同时验证整行命令字段被拒绝为 `INVALID_REQUEST`。
- `guest-protocol`：89 单元 + 43 回环集成（含 `guest_exec`/`guest_files`/`apps` 可选能力协商
  与续接批准视图协商能力用例；版本仍为 3.3、最低 3.3）。
- `taovm-ui`：218 个（新增续接批准命令能力披露与风险确认用例：已协商 `guest_exec` 显示风险、要求勾选风险确认且按钮为
  “含命令执行”，确认绑定当前请求并在替换/消失时清除；未协商/空能力明确显示不会开启命令执行且按钮为“不含命令执行”）。
- `xtask`：81 个（架构门禁、离线打包与 Linux 介质 9 项回归）；`cargo xtask architecture` 通过，
  新成员 `taovm-guest-files` 与 Linux 介质模块均在白名单内。
- 本次整合到 `candidate21` 基线实跑：`cargo test --offline --locked -j 2 -p guest-protocol
  -p taovm-guest-exec -p taovm-guest-host -p taovm-tools -p taovm-application
  -p taovm-manager -p taovm-control -p taovm-cli -p taovm-mcp -p xtask` 与
  `-p taovm-ui --lib` 均 0 失败（含 P14g 共享目录、P12l 批准式续接、应用控制/快照、P11 资源监控、`vm_metrics`、
  `vm_clone`、P16 策略竞态与续接批准披露、Ubuntu 既有用例；`taovm-ui` 218、manager 330 通过/1 ignored
  + share_e2e 1 通过）。
- `cargo fmt --all -- --check`；`cargo clippy --offline --locked -j 2 -p guest-protocol
  -p taovm-guest-exec -p taovm-guest-host -p taovm-tools -p taovm-application
  -p taovm-manager -p taovm-control -p taovm-cli -p taovm-mcp -p taovm-ui -p xtask
  --all-targets -- -D warnings` 通过；`cargo xtask architecture` 通过。

未执行：全量 `cargo xtask ci`、release 构建、`taovm-desktop` 编译与真实窗口运行、
真实来宾与真实命令、真实虚拟机上的 MCP 端到端执行。

## 9. 当前不支持

- UI 展示执行面状态与允许列表编辑界面（当前为装配层固定的只读诊断集合）；续接批准卡已按协商事实披露命令能力与风险。
- 真实来宾执行器验收、PTY、信号与窗口尺寸。
- Linux 只读介质的真实 Ubuntu 挂载、`ubuntu_guestfwd` 固定端点 `10.0.2.100:47823`
  可达性与真实 Q35 固定只读 `ide.2` CD-ROM 挂载/不从光盘引导；显式选择公共入口与
  固定参数已离线回归，但真实在 Linux 运行交叉编译出的 ELF、动态加载器/
  glibc 实际加载与命令执行也未执行（仅在 Windows 上运行测试，Linux 夹具非执行位
  与目录所有者/祖先校验的真实内核行为仍未实机执行；见[Linux Tools 与只读介质](LinuxTools与只读介质.md)）。
- 跨会话恢复终端、命令级二次确认、多客户端写入租约（按归属隔离）。
- 多来宾并发调度与速率限制。
