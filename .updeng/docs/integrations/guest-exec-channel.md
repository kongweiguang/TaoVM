<!-- @author kongweiguang -->

# 来宾命令通道接入（guest-exec，协议 3.3 数据面）

面向接入方：宿主适配器（`taovm-guest-host`）、来宾工具（`taovm-tools`）以及后续的
MCP / CLI / 界面。本文自包含，不需要读内部代码即可开发与联调。

业务现状与验证范围见 [来宾命令与终端](../business/guest-exec.md)。

## 1. 双方职责

| 侧 | 职责 | 不做 |
|---|---|---|
| 宿主 | 受理结构化请求、排队动作、收敛状态、记录审计、接管与取消 | 不派生进程、不读写来宾文件、不解释 shell |
| 来宾 | 轮询动作、按策略校验、派生进程、读输出、杀进程、上报确认与事件 | 不接受「整行命令」、不提权、不重启会话 |

前置条件：

1. 已按 [guest-tools-pairing](guest-tools-pairing.md) 完成配对并建立 P12 会话。
2. 双方都声明能力 `guest_exec`（宿主需配置执行策略；来宾需配置 `exec` 节）。
3. 宿主为这台机器配置了允许列表；空列表等于拒绝一切程序。

## 2. 能力协商

- 能力名：`guest_exec`；**可选**，不在必需集合里。
- 任一端不声明 → 交集里没有它 → 另一端不得发送执行帧。
- 宿主在来宾未声明时不绑定执行面，但**不关闭会话**（文本同步等仍可用）；
  状态里 `last_error.code = "exec_capability_missing"`。

## 3. 交换顺序

数据面是**来宾轮询驱动**的（宿主不能凭空往认证连接里写帧）：

```text
来宾                                         宿主
 |-- exec_poll {fence, ack?, event?} ------->|
 |<-- exec_action {action} | exec_idle | exec_error --|
 |   （按 action 执行/写 stdin/关 stdin/杀进程）
 |-- exec_poll {fence, ack=applied, event=output} -->|
 |<-- exec_action ... / exec_idle ------------------|
```

约束：

- 一次轮询最多携带**一个**确认与**一个**事件；应答最多携带**一个**动作。
- 确认与事件都必须由同一终端的后续轮询送达；宿主不会主动重发动作。
- 顺序无关紧要：确认先到、事件先到都可以；宿主按动作序号与事件序号分别校验。

## 4. 帧

所有帧都是单条 JSON，放进 P12 的 `Data` 帧（序列化后 ≤ 48 KiB）。执行面帧的
`type` 以 `exec_` 开头，宿主据此与剪贴板/文件帧分流。

### 4.1 来宾 → 宿主：`exec_poll`

```json
{
  "type": "exec_poll",
  "fence": { "session_id": "3f0f7a52-0c1a-4a2f-9b0e-6c8f1b0d2a11", "host_generation": 7 },
  "ack": { "type": "applied", "terminal": "b0c0d1e2-1111-4222-8333-444455556666", "action_seq": 1 },
  "event": {
    "type": "output",
    "terminal": "b0c0d1e2-1111-4222-8333-444455556666",
    "seq": 1,
    "stream": "stdout",
    "data": "Darwin guest 24\n",
    "truncated": false
  }
}
```

字段：

| 字段 | 必填 | 语义 |
|---|---|---|
| `fence.session_id` | 是 | 本连接的 P12 会话标识（`GuestSession::session_id`） |
| `fence.host_generation` | 是 | 宿主权威代次（`GuestSession::host_generation`），必须 ≥ 1 |
| `ack` | 否 | 对上一个动作的确认 |
| `event` | 否 | 一个终端事件 |

`ack`：

```json
{ "type": "applied",  "terminal": "<uuid>", "action_seq": 1 }
{ "type": "rejected", "terminal": "<uuid>", "action_seq": 1, "code": "exec_shell_denied" }
```

`event`：

```json
{ "type": "output", "terminal": "<uuid>", "seq": 3, "stream": "stderr", "data": "warn\n", "truncated": false }
{ "type": "exited", "terminal": "<uuid>", "seq": 4, "exit_code": 0, "truncated": false, "timed_out": false }
{ "type": "failed", "terminal": "<uuid>", "seq": 4, "code": "exec_runner_failed" }
```

### 4.2 宿主 → 来宾：应答

```json
{ "type": "exec_idle" }

{ "type": "exec_error", "code": "exec_session_superseded" }

{
  "type": "exec_action",
  "action": {
    "seq": 1,
    "terminal": "b0c0d1e2-1111-4222-8333-444455556666",
    "kind": {
      "type": "start",
      "spec": {
        "terminal": "b0c0d1e2-1111-4222-8333-444455556666",
        "plan": {
          "program": "uname",
          "args": ["-a"],
          "cwd": null,
          "env": [],
          "timeout_ms": 30000,
          "max_output_bytes": 262144,
          "mode": "one_shot",
          "label": null
        }
      }
    }
  }
}
```

动作类型：

| `kind.type` | 字段 | 语义 |
|---|---|---|
| `start` | `spec.terminal`、`spec.plan` | 派生进程；一次性模式立即关闭 stdin |
| `write` | `data` | 写 stdin（仅终端模式，UTF-8，≤ 8 KiB/次） |
| `close_input` | — | 关闭 stdin（发 EOF），进程自行结束 |
| `cancel` | `reason` | 终止进程；`reason ∈ cancelled/closed/timeout/takeover/output_limit/superseded` |

`exec_error` 的码见 §7；来宾收到后应停止本地进程并重建连接。

### 4.3 宿主受理接口（服务层，不是线上帧）

```json
{
  "request_id": null,
  "program": "uname",
  "args": ["-a"],
  "cwd": null,
  "env": [],
  "timeout_ms": 30000,
  "max_output_bytes": 262144,
  "label": "检查内核版本",
  "mode": "one_shot"
}
```

- `program`：程序名或**绝对**路径；相对路径、含 `..` 的路径拒绝；Windows 脚本/
  启动器扩展名（`.cmd`/`.bat`/`.ps1`/`.vbs`/`.lnk` 等）一律拒绝。允许列表按
  basename 精确匹配（Windows 大小写不敏感；所有平台都不剥离 `.exe`，Unix 上
  `whoami` 与 `whoami.exe` 是两个不同名字），协议输入优先使用裸程序名。宿主按
  来宾系统家族选择固定只读诊断名单：Linux 为 `uname/whoami/id/pwd/echo/df/uptime`，
  macOS 增加 `sw_vers`，Windows 只保留可信本机 `whoami`/`hostname` 且只允许空参数
  （任何 `/option`、远程查询或写主机名参数都以 `exec_invalid_request` 拒绝），
  不引入 `systeminfo`/`tasklist`/`netstat`；均不开启 shell、不提权、不含可改写系统
  的参数型工具。来宾执行器只从固定受信系统
  目录解析可执行文件：Linux/macOS 为 `/usr/bin`、`/bin`、`/usr/sbin`、`/sbin`，
  Windows 为 OS 安装根的 `System32`、`SysWOW64`。裸名只查这些目录（仅 Windows
  解析阶段自动补 `.exe`，Unix 不补也不剥）；绝对路径必须 canonicalize 到这些目录
  的直接子文件，并落到规范化完整文件路径；不读取 `PATH`、当前目录或请求 `cwd`，
  拒绝外部绝对路径、脚本扩展名、目录/非普通文件、改名别名链接与 Windows 重解析点
  （macOS 同样拒绝最终目标符号链接；Windows 重解析点逐级检查从盘根 `C:\` 之后
  才调用，绝不把 `C:` 前缀当作盘符相对路径）。子进程 `PATH` 也固定为受信系统目录。
- `args[]`：逐项传递，不做 shell 展开；不含 NUL。
- `env[]`：只允许变量**名**（`[A-Za-z_][A-Za-z0-9_]*`），值不上线。
- `cwd`：绝对路径，无 `..`，≤ 1024 字节。
- `timeout_ms`：1..=600000，缺省 30000。
- `max_output_bytes`：1..=策略上限（默认 262144），缺省策略上限。
- `mode`：`one_shot`（默认，开始即关闭 stdin）或 `terminal`。
- `label`：≤ 64 字符，控制字符替换为空格。
- `request_id`：幂等键；同 id 不同命令会被拒绝。

帧预算：一个执行帧序列化后必须 ≤ 40 KiB（低于 P12 的 48 KiB 应用数据上限）。
装不下时宿主在受理阶段就返回 `exec_invalid_request`（reason `request does not fit
one data frame`），来宾在输出侧按转义后的长度重新切分。

写 stdin 的前置条件：终端必须已经 `running`（来宾已确认开始）且 `mode=terminal`；
一次性命令从一开始就关闭 stdin，写入得到 `exec_input_not_accepted`。

## 5. 状态机

```text
queued ──(来宾 applied)──> running ──> exited（退出码可能非零）
   │                          ├──────> failed
   │                          ├──────> cancelled
   │                          ├──────> timed_out
   │                          ├──────> truncated
   │                          ├──────> taken_over
   │                          └──────> superseded
   └──(来宾 rejected / 排队超时)──> failed
```

规则：

- 只有确认后才有 `started_at_ms` 与 `deadline_ms`；“已派发”不当作“已运行”。
- **同一终端至多一个未确认动作**：待确认期间的后续动作（写入/关闭输入/取消）在
  队列里等待，不覆盖上一个确认；不同终端的动作不受阻。来宾可以省掉 `ack` 字段，
  但那不会推进状态；序号不匹配的确认不生效。
- 写入与 `close_input` 只对已 `running` 的终端模式有效；排队中的终端只能 `cancel`。
- 排队超时：未派发的启动被撤掉；已派发但未确认的启动也会判
  `failed/exec_not_started`，并补一个 `cancel` 排在启动后——确认迟到时取消才下发。
- 进入终态后不再接受输出、输入或第二次结束（幂等：第一次结果保留）；终态保留
  待确认槽位直到确认到达。
- 输出序号从 1 开始、每个终端单调递增；重复序号被忽略，跳号返回
  `exec_sequence_gap`（宁可报错也不拼接残缺输出）。
- 结束事件里 `timed_out` 优先于退出码；`truncated` 是次一级原因。
- 先应用确认与事件再收敛超时：截止同一刻到达的真实退出不会被超时覆盖。

## 6. 限额、编码与超时

默认值见业务文档 §4。接入方要遵守的三点：

1. **不要依赖默认值做安全判断**：限额以宿主策略为准，来宾用同一份策略复核。
2. **编码**：来宾必须按 UTF-8 解码，非法字节替换为 `U+FFFD` 并计数；宿主看到替换
   字符即置 `encoding_recovered=true`。编码问题不导致失败。
3. **超时双端各自执行**：来宾在本地截止时间杀进程并报 `timed_out`；宿主在自己的
   截止时间收敛状态并下发 `cancel`。两端都不依赖对方。
4. **代理寿命**：来宾工具的 `exec.max_polls` 默认不设上限（只用于有界验收），
   命令超时上限 600 秒；可重试的协议错误在 `reconnect_attempts` 内重开会话并换围栏
   （旧围栏的本地进程先被杀），`superseded` 不重连。`reconnect_attempts` 默认为 0
   （不自动重连），仓库内没有配置生成器；自动断线恢复需在部署配置里显式设置。
5. **来宾清理**：任何退出路径（错误/拒绝/被取代/上限）先杀本地进程；执行器与来宾
   宿主的析构函数再兜一次底，不存在无人观察的子进程。
6. **退出不抢在尾段之前**：真实执行器只在“输出缓冲为空 + 所有读取线程已结束 +
   结束之后再抽一次仍为空”时上报退出码（含已缓存退出码的后续调用）；子进程写完即
   退出时，最后一段输出不会因 `Exited` 先到而被宿主当终态丢弃。
6. **非阻塞 stdin**：真实执行器的写入入队后由专用线程完成（单终端总量受 64 KiB
   策略上限约束），不会因管道写满而卡住轮询循环。

## 7. 错误码

| 码 | 触发 | 处理 |
|---|---|---|
| `exec_invalid_request` | 字段形状/长度/编码不合法 | 修正请求，不要重试 |
| `exec_program_not_allowed` | 程序不在允许列表 | 由用户加允许列表 |
| `exec_elevation_denied` | `sudo`/`su`/`doas`/`pkexec`/`runas`… | 由用户在来宾里完成提权操作 |
| `exec_shell_denied` | 解释器未显式放行 | 改用结构化程序，或由用户开启 |
| `exec_env_denied` | 加载器/解释器注入变量 | 换变量名 |
| `exec_too_many_terminals` | 并发终端达上限 | 先关闭终端 |
| `exec_unknown_terminal` | 终端不存在或已被取代 | 重读终端列表 |
| `exec_terminal_finished` | 对已结束终端写/取消前 | 只读取结果 |
| `exec_input_not_accepted` | 一次性命令写入 / stdin 已关闭 | 改用终端模式 |
| `exec_stdin_limit_exceeded` | stdin 累计或单次超限 | 分段写或改用文件 |
| `exec_output_limit_exceeded` | 输出超限 | 过滤输出后重跑 |
| `exec_sequence_gap` | 输出序号跳号 | 重建会话 |
| `exec_stale_generation` | 宿主代次低于已绑定代次 | 重新连接 |
| `exec_session_superseded` | 旧会话轮询 | 重新连接 |
| `exec_user_takeover` | 用户已接管 | 等用户恢复 |
| `exec_not_owner` | 终端属于另一个客户端（写入/关闭/取消/幂等重试） | 只能由创建者操作；其他客户端用 `terminal_read` 观察 |
| `exec_not_connected` | 没有已绑定会话 | 等 Tools 连接 |
| `exec_invalid_state` | 状态机/内部不一致 | 读状态后再试 |
| `exec_runner_failed` | 来宾派生或管道失败 | 查看来宾侧错误 |
| `exec_runner_not_allowed` | 来宾执行器拒绝该程序 | 让两端允许列表一致 |
| `exec_not_started` | 排队超时，来宾从未确认 | 检查 Tools 是否在轮询 |
| `exec_timeout` | 运行超时 | 加长超时或收窄任务 |
| `exec_cancelled` | 调用方取消/关闭 | 预期结果 |
| `exec_truncated` | 输出被截断 | 收窄输出 |
| `exec_capability_missing` | 来宾未协商 `guest_exec` | 在 Tools 启用命令数据面 |

服务层把这些码包在 `exec_rejected` 里（消息包含内层码）；未配置执行面是
`exec_not_enabled`，没有会话是 `exec_not_connected`。

## 8. 重连、代次与用户接管

- 围栏 = `(session_id, host_generation)`。
- 绑定更低代次被拒（`exec_stale_generation`）；同代新会话取代旧终端
  （`superseded`），旧会话的轮询得到 `exec_session_superseded`（P12 通常更早以
  `superseded` 关闭旧连接）。
- **与文本/共享数据面共用同一条已认证会话（协议 3.3 基线）**：宿主在同一
  `ChannelHandler` 上按 `exec_` 前缀分流，执行面不另开连接；来宾工具的交互式
  数据面计划与 `--agent` 后台代理在各自的会话循环里用同一个 `GuestSession`
  轮询执行帧，不调用第二次 `open_session()`（否则会按 P12 同机新会话规则把
  文本/共享目录数据面 `superseded`）。P12l 的单次活跃会话确认与续接批准、
  P12i 的固定回环端点与撤销、P14g 的共享目录授权均沿用既有流程，不需要也不
  提供任何旁路。协议最低/当前版本为 3.3；可选能力 `guest_exec` 与
  `shared_folders`、`guest_files` 等并列，不进入必需集合，未声明时不得发送执行帧；
  来宾文件通道见 [guest-files 通道](guest-files-channel.md)。
- 停止与接管是两件事：会话结束时宿主把在跑终端置 `superseded`，来宾换围栏时杀掉
  本地所有进程（“断线后仍有一个没人观察的进程”不会发生）。用户显式接管
  （`exec_takeover` / 控制台 `takeover`）才置 `taken_over` 并阻止新提交，`resume`
  才能解除；`disable`、关闭通道、`revoke`/`revoke all` 只取消对应终端
  （`cancelled`），不置 `taken_over`——重新启用或重新配对后命令仍可受理。
- **策略变更与提交/写入线性化**：控制面用同一把 FIFO 闸门覆盖撤销/禁用/接管/恢复
  的状态变更与停止扫描，以及 `guest_exec`/`terminal_create`/`terminal_write`/
  `terminal_close` 的活策略/授权复核与后端调用。因此不能出现“撤销扫描结束后才投递
  命令”的空窗：先进入临界区的提交/写入会在扫描前完成，随后被扫描停掉；策略先完成则
  后进入的提交/写入在触达后端前得到 `AUTHORIZATION_REVOKED` / `AI_CONTROL_STOPPED`。
  在途处理是明确的：已进入后端的提交/写入先完成再被扫描停止；尚未进入后端的在途
  请求在闸门后复核活策略并拒绝；已受理等待结果的请求随取消令牌从等待循环返回。
  撤销/禁用/接管后不再受理新的提交/写入，也不会留下控制面仍视为存活的终端；但已随
  轮询应答发到网关的 `Start` 会在来宾下一轮轮询取得 `Cancel` 之前落入 `apply`，存在
  一个 RTT 的启动窗口，由紧随其后的取消收敛，不能声称撤销瞬间来宾进程尚未启动。
- **未派发/在途启动与写入**：停止/取消/接管先把终端置终态并排 Cancel；尚未派发的 Start
  与 stdin 写入因终端已终态而被丢弃，不会在取消后首次派发；已经派发但未确认的 Start
  属于在途动作，Cancel 排在其后，迟到确认到达后下一次轮询立即下发 Cancel 由来宾杀进程。
  若 `Start` 已随上一轮轮询应答发到网关，来宾仍可能先应用它，再在下一轮拿到 Cancel
  杀进程——这是一个 RTT 的启动窗口，属于明确记录的在途语义。

## 9. 审计

宿主为每条受理的命令保留一条有界审计（默认 128 条）：程序、脱敏参数、工作目录、
标签、模式、最终相位、退出码、stdout/stderr 字节数、截断标记、时间戳。

脱敏：

- 秘密开关连同值替换为 `***`（`--password`、`--token`、`--api-key`、Windows `/p`、
  `/password`、`/passwd`、`/pass`、`/pw`、`/pwd`、`/rp`、`-p` 等；支持 `=`、`:`
  与空白分隔，终端视图与审计共用同一规则）。
- 名字看不出来的值按形状替换（`Bearer …`、`sk-…`、≥32 位十六进制、≥40 位混合
  base64、URL userinfo）。
- 控制字符 → 空格；超长 → 64 字符 + `…`（不留原始长度）。
- 环境变量只记名字；stdin 内容从不进审计。

## 10. 联调步骤

1. 宿主配置执行策略（允许列表 + 限额），来宾配置 `exec.allowed_programs`，
   两端列表保持一致；任一端为空则任何命令都不会被执行。
2. 完成配对并建立会话，确认 `guest_exec` 在协商能力里（宿主状态
   `exec_status().connected == true`）。
3. 提交一条**无副作用**的固定命令（例如 `uname -a`），观察状态从 `queued` 到
   `running` 再到 `exited`，并用增量读取取回输出。
4. 验证截断：提交一个输出明显超过上限的命令，确认 `truncated` 与取消动作。
5. 验证超时与取消：提交长命令，分别用超时与 `exec_cancel` 结束，确认来宾本地
   进程被杀（`exec_status().live == 0`）。
6. 验证接管：`exec_takeover` 后在跑终端应为 `taken_over`，新提交应被拒；`exec_resume`
   后恢复。
7. 验证重连：新开一条会话，确认旧终端 `superseded`、旧会话轮询被拒。
8. 验证审计：确认审计条目包含命令与结果，且不含任何秘密值。

失败分支的排查顺序：能力是否协商 → 会话是否绑定（`exec_not_connected`） →
允许列表 → 请求形状 → 围栏/代次 → 限额。

## 11. 产品入口：控制面 / MCP / CLI

控制面（`taovm-control`）新增 5 个操作，MCP 工具名与 CLI 子命令同源：

| 操作 / MCP 工具 | CLI | 写/读 | 说明 |
|---|---|---|---|
| `guest_exec` | `taovm-cli vm exec <vm-id> [--wait-ms N] [--timeout-ms N] [--max-output-bytes N] [--label S] [--cwd D] [--request-id U] -- <program> [args...]` | 写 | 一次性命令；默认等待 5000 ms，上限 15000 ms，0=只受理 |
| `terminal_create` | `taovm-cli vm terminal-create <vm-id> [--timeout-ms N] [--label S] [--cwd D] -- <program> [args...]` | 写 | 终端模式，可写 stdin；默认不等待 |
| `terminal_write` | `taovm-cli vm terminal-write <vm-id> <terminal> <data>` | 写 | 写 stdin，单次 ≤ 8192 字节；仅创建者 |
| `terminal_read` | `taovm-cli vm terminal-read <vm-id> [--terminal U] [--after-seq N] [--max-chunks 1..2]` | 只读 | 带 `terminal` 读状态+增量输出；省略时列出终端与最近 16 条审计 |
| `terminal_close` | `taovm-cli vm terminal-close <vm-id> <terminal>` | 写 | 取消/关闭终端；仅创建者 |

参数（`GuestExecArgs` 等）`deny_unknown_fields`：没有 `command`/`shell` 这类整行字段。
`vm_id` 为 UUID；`terminal`/`request_id` 也必须是 UUID。`program` 为空、`data` 超限、
整行命令字段都在控制面就被拒绝（`INVALID_REQUEST`），不触达适配器。

应答（`guest_exec` / `terminal_create`）：

```json
{
  "accepted": true,
  "operation": "guest_exec",
  "terminal": {
    "terminal": "b0c0d1e2-1111-4222-8333-444455556666",
    "owner": "<paired-client-id>",
    "program": "uname", "args": ["-a"], "mode": "one_shot",
    "state": "running", "code": null, "exit_code": null,
    "finished": false, "succeeded": false,
    "stdout_bytes": 0, "stderr_bytes": 0, "truncated": false, "encoding_recovered": false
  },
  "result": null,
  "output": {"terminal": "…", "chunks": [], "next_seq": 0, "finished": false, "truncated": false},
  "next": "accepted 只表示已受理；用 terminal_read …，result 非空才表示已有终局"
}
```

- `accepted=true` 只表示控制面已把请求交给应用层并受理入队（HTTP/控制帧成功不是
  执行成功）。
- `result` 仅在终态存在：`{finished:true, state, code, exit_code, succeeded,
  truncated, encoding_recovered, stdout_bytes, stderr_bytes}`；`succeeded` 只在
  `state=exited && exit_code=0 && !truncated` 时为真。
- `output` 是增量页（`next_seq` 作为下次 `after_seq`）；默认给至多 2 块，避免超过
  128 KiB 控制帧上限。
- `terminal_write`/`terminal_close` 同样返回 `accepted=true` + 刷新后的 `terminal`，
  不包含 `result`。
- `terminal_read`（带 terminal）返回 `{terminal, output}`；不带 terminal 返回
  `{exec, terminals, audit}`，`exec` 含 `enabled/connected/session_id/
  host_generation/taken_over/live/queued/last_error`。

CLI 退出码（`vm exec` / `vm terminal-create`）：`0` 已终局且成功；`1` 已终局未成功
（非零退出/失败/超时/取消/接管/截断）；`2` 只受理、等待到期仍无终局；拒绝/连接失败
沿用控制面错误退出码。

权限与接管：

- 入口未启用 → `AI_CONTROL_STOPPED`；用户接管后写类操作全部 `AI_CONTROL_STOPPED`，
  只读的 `terminal_read` 仍可用。策略变更（disable/revoke/takeover）与执行面提交、
  stdin 写入、关闭终端在同一控制面 FIFO 闸门下有序：撤销/禁用/接管后不再受理新的
  提交/写入，也不留下控制面存活终端；已派发到网关的启动有一个 RTT 窗口，由紧随其后的
  Cancel 收敛，详见 §8；在途请求按上节规则完成或拒绝。
- **发现清单可用性**：`control_status`/`host_capabilities` 的
  `capabilities[guest_exec/terminal_*].available_now` 还要求至少一台机器执行面已启用、
  已连接且已协商 `guest_exec`（写类另需入口允许且未被接管）；无机器、无 Tools 会话、
  未协商时均为 false，不再按入口开关虚报可执行。实际调用仍逐机校验运行态、允许列表、
  终端归属与在途状态。
- **续接批准 UI 披露**：`RefreshRequestView.capabilities` / `GuestRefreshRequest.capabilities`
  保存本次握手的已协商能力交集（来自认证握手，不接受界面自行推断）。含 `guest_exec`
  时批准卡必须明确显示命令执行能力与风险、要求勾选“我已知晓本次续接包含命令执行能力及风险”
  后批准按钮才可用，并把按钮标为“含命令执行”；未含时明确显示“未协商 `guest_exec`”、
  批准不会开启命令，按钮标为“不含命令执行”；旧快照空能力按未协商保守展示，不得误导为
  仍带命令权限。
- 终端的 `owner` 是配对时的 `client_id`（不取请求自报值）；只有 owner 能写入、
  关闭、取消，其他已配对客户端只读观察（否则 `exec_not_owner`）。
- 用户级“一键接管”（控制台/桌面 `takeover`）调用 `guest_exec_takeover`：终端置
  `taken_over=true`，新提交在控制面被 `AI_CONTROL_STOPPED` 拒绝（直接调应用层则
  是 `exec_user_takeover`）；`resume-control` 调 `guest_exec_resume_all` 解除阻断。
  `disable`、`revoke all`、单客户端撤销只调 `guest_exec_stop_client(owner)`，
  只取消对应终端，不置接管态；因此 disable→enable 与 revoke all→重新配对后
  `guest_exec` 仍然可达，不会遗留一个用户无从得知的“已接管”阻断。
- 未配置执行面的后端：`terminal_read` 返回 `exec.enabled=false`；写类操作返回
  `TAOVM_APP_GUEST_CHANNEL_UNAVAILABLE`（消息含 `exec_not_enabled`）；未运行时返回
  `TAOVM_APP_GUEST_NOT_RUNNING`。

## 12. 已验证范围与待确认项

已验证（单进程、真实回环 TLS、脚本化固定执行器，不派生任何进程）：本文字段形状、
轮询顺序、状态机、限额、编码替换、截断、双端超时、取消、接管、重连取代、审计脱敏、
能力缺失与未配置两条阻断路径、动作串行与迟到确认清理、帧预算切分、归属校验、
来宾侧析构清理与非阻塞 stdin；控制面竞态回归用后端闸门逐项证明撤销/禁用/接管与
在途提交/stdin 写入互斥有序、扫描后不再触达后端且无存活终端；规则层回归证明未派发
启动被丢弃、已派发启动在迟到确认后补取消；工具回归证明交互式、共享数据面与 `--agent`
共用策略绑定宿主，`SystemRunner` 不会先于策略校验接触计划。续接批准视图携带协商能力，
UI 用例验证含/不含/空能力三种披露与按钮文案。

受信程序解析与平台策略（P16 policy 收紧，续派修正）：独立可测的解析器单测覆盖
Linux/macOS 固定目录规则、Windows 固定 `System32`/`SysWOW64` 规则、外部同名假
`whoami.exe` 与外部绝对路径拒绝、相对/父段/脚本扩展拒绝、Unix 不剥除/不补 `.exe`、
Windows 重解析点（含盘根组件遍历）拒绝；宿主产品策略按来宾系统家族选择只读诊断
裸名并拒绝跨家族程序，仍未开启 shell 或提权；测试构建仍由 `SystemRunner` 自身拒绝
派生。Windows 宿主上用非测试
隔离探针只运行系统自带 `whoami`（临时目录同名假文件只作为 cwd/PATH 干扰且从不运行，
不修改宿主环境变量，输出仅记录退出码与脱敏摘要）验证走系统程序真实输出；Linux
既有解析逻辑与单测保留（本轮在 Windows 上以跨平台逻辑回归验证，未在 Linux 客体
复跑）；macOS 本机只做逻辑测试，真实 macOS 来宾解析/执行需可用 macOS 来宾与 Tools
实机另验。
控制面与入口：`taovm-control` 集成测试验证五个操作在发现清单中、参数形状严格、
未运行虚拟机被应用层拒绝、只读终端列表可用、接管后写拒绝/读允许、恢复后重新可达；
`taovm-mcp` 外部客户端测试用真实 MCP 进程调用 `guest_exec` 到达应用层并得到
`TAOVM_APP_NOT_FOUND`（未执行任何命令）。

待确认：真实来宾 VM（macOS/Windows/Linux 客体）上的执行器行为、PTY/信号、真实 NAT
转发、真实虚拟机上经 MCP/CLI 执行固定命令的端到端路径、允许列表的用户配置界面；
其中 Windows 宿主上的受信解析与非测试 `whoami` 隔离运行只证明同一平台路径规则和
真实系统程序输出，不等同于 Windows 11 来宾 VM 内验收；macOS 真实解析/执行仍需在
可用 macOS 来宾与 Tools 上另验。本文示例是按实现推导的结构示例，不是真实来宾的
实测抓包。
