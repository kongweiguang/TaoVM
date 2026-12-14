<!-- @author kongweiguang -->

# 来宾文件通道接入（guest-files，协议 3.3 数据面）

面向接入方：宿主适配器（`taovm-guest-host`）、来宾工具（`taovm-tools`）以及
CLI / MCP / 控制面调用方。本文自包含，不依赖读内部代码。当前实现行为与验证范围见
[来宾文件接口](../business/guest-files.md)，设计取舍见
[P16 文件接口设计](../design/P16-来宾文件接口.md)。

## 1. 前置条件与职责

1. 已按 [guest-tools-pairing](guest-tools-pairing.md) 完成配对并建立 P12 已认证会话。
2. 宿主配置启用文件面（产品装配默认启用）并声明可选能力 `guest_files`。
3. 来宾 Tools 配置显式给出 `files.roots` 并声明 `guest_files`。根只存在于来宾本地，
   宿主永远拿不到其绝对路径。
4. 任一端不声明 → 协商交集没有 `guest_files` → 不得发送文件帧；宿主不绑定文件面但
   不关闭会话（文本/共享/命令仍可用），状态记录 `file_capability_missing`。

职责：宿主只排队与收敛状态（不读写文件系统）；来宾按同一份规则校验根/路径/限额并执行
真实文件操作。协议不新增监听、端口或认证步骤，文件帧与文本/共享/命令帧共用同一条
P12 TLS 会话；交互式计划与 `--agent` 都把轮询并入已有会话循环。

## 2. 来宾 Tools 配置 `files`

```json
{
  "files": {
    "roots": [
      { "id": "workspace", "path": "/Users/me/work", "access": "read_write" },
      { "id": "logs", "path": "/Users/me/logs", "access": "read_only" }
    ],
    "idle_ms": 100,
    "max_polls": null
  }
}
```

- `roots` 必填；每项 `id` 是 1..=32 位 `[A-Za-z0-9_-]`，`path` 是来宾本地真实目录，
  `access` 省略为 `read_only`，写/上传/移动需显式 `read_write`。重复标识、缺失/链接/
  非目录路径在启动时拒绝。
- `idle_ms` 是轮询间隔，`max_polls` 仅用于有界验收（省略/0 不设上限）。
- 配置对象 `deny_unknown_fields`；路径不会进入任何线上帧、事件或错误文本。

## 3. 交换顺序与帧

数据面是**来宾轮询驱动**的：

```text
来宾                                             宿主
 |-- guest_file_poll {fence, ack?, event?} ------>|
 |<-- guest_file_action {action} / guest_file_idle / guest_file_error --|
 |    执行 list/read/write/upload_chunk/abort_upload/move
 |-- guest_file_poll {fence, ack=applied, event=result|failed} -->|
 |<-- 下一个动作 / idle -------------------------|
```

- 每次轮询最多一个确认（`ack`）与一个事件（`event`）；应答最多一个动作。
- 动作带 `seq`、`operation`（UUID）、`timeout_ms`（剩余相对超时）与 `kind`；
  同一围栏内来宾要求 `seq` 严格递增，重复/倒退序号直接 `rejected/file_invalid_state`，
  防止重放提交。换新围栏时宿主从 1 重新编号，来宾 `rebind` 同步复位 `last_action_seq`，
  新会话的合法动作不会被旧基线误拒。
- 单帧 JSON 预算 ≤ 40 KiB（低于 P12 应用数据上限 48 KiB）；内容以 base64 分块进入
  `data_base64`，**原始字节每块上限 16 KiB**（base64 约 21.8 KiB）。
- 所有类型 `deny_unknown_fields`；帧 `type` 以 `guest_file_` 开头，宿主据此与文本、
  共享目录（`file_offer` 等）、执行（`exec_`）帧分流。
- 确认/事件中的 `operation` 与 `action_seq` 必须匹配当前待确认动作；顺序上确认先到、
  事件先到均可，终态后的迟到事件被忽略；已派发目标变更的终态可能是
  `file_outcome_unknown`（结果不确定）而不是成功/可重试失败。

### 3.1 围栏与类型

```json
{ "session_id": "3f0f7a52-0c1a-4a2f-9b0e-6c8f1b0d2a11", "host_generation": 7 }
```

`session_id` 与 `host_generation` 来自已认证 P12 会话事实，拒绝 nil/0。低代次返回
`file_stale_generation`；同代新会话取代旧操作，仅排队/读类操作返回
`file_session_superseded`，已派发目标变更返回 `file_outcome_unknown`；旧连接的轮询被
明确拒绝，不会作用到新会话状态。连接关闭 `unbind` 同样按是否已派发目标变更区分。

### 3.2 来宾 → 宿主：`guest_file_poll`

```json
{
  "type": "guest_file_poll",
  "fence": { "session_id": "3f0f7a52-0c1a-4a2f-9b0e-6c8f1b0d2a11", "host_generation": 7 },
  "ack": { "type": "applied", "operation": "b0c0d1e2-1111-4222-8333-444455556666", "action_seq": 1 },
  "event": {
    "type": "result",
    "operation": "b0c0d1e2-1111-4222-8333-444455556666",
    "result": { "kind": "moved", "overwritten": false }
  }
}
```

`ack.type` 为 `applied`（随后有 `result` 事件）或 `rejected {operation, action_seq, code}`
（无结果事件）。`event.type` 为 `result {operation, result}` 或
`failed {operation, code}`。`ack`/`event` 均可省略。

### 3.3 宿主 → 来宾：`guest_file_action` / `guest_file_idle` / `guest_file_error`

```json
{
  "type": "guest_file_action",
  "action": {
    "seq": 1,
    "operation": "b0c0d1e2-1111-4222-8333-444455556666",
    "timeout_ms": 15000,
    "kind": {
      "type": "upload_chunk",
      "upload_id": "11111111-1111-4111-8111-111111111111",
      "root": "workspace",
      "path": "docs/report.bin",
      "offset": 0,
      "data_base64": "YWJj",
      "finish": false,
      "overwrite": false
    }
  }
}
```

动作 `kind.type` 与字段：

| `kind.type` | 字段 | 语义 |
|---|---|---|
| `list` | `root`、可选 `path` | 列举目录一层；`path` 省略=根本身 |
| `read` | `root`、`path`、`offset`、`max_bytes`（1..=16384） | 读取有界区间 |
| `write` | `root`、`path`、`data_base64`、`overwrite?`、`expected_sha256?` | 一次性原子写入（≤16 KiB 原始） |
| `upload_chunk` | `upload_id`、`root`、`path`、`offset`、`data_base64`、`finish`、`overwrite?`、`expected_sha256?` | 追加上传分块；结束块校验摘要并原子提交 |
| `abort_upload` | `upload_id` | 放弃上传会话并删除临时文件（撤销/超时清理） |
| `move` | `root`、`from`、`to`、`overwrite?` | 同根原子移动普通文件 |

`guest_file_idle` 表示当前无动作；`guest_file_error {code}` 表示宿主拒绝本次轮询（不关闭
会话），码包括 `file_not_connected`、`file_capability_missing`、`file_stale_generation`、
`file_session_superseded`、`file_invalid_request`、`file_invalid_state`。

### 3.4 结果 `result.kind`

| `kind` | 字段 |
|---|---|
| `listing` | `entries[{name, kind:file|directory|link|other, size}]`、`truncated`、`skipped` |
| `read` | `offset`、`next_offset`、`eof`、`size`、`chunk_sha256`、`data_base64` |
| `written` | `bytes`、`sha256`、`overwritten` |
| `uploaded` | `upload_id`、`next_offset`、`committed`、`bytes`、`sha256?`、`overwritten` |
| `aborted` | `upload_id` |
| `moved` | `overwritten` |

结果不包含来宾绝对路径或文件正文（正文只在 `read.data_base64`，且 ≤16 KiB）。

## 4. 校验、默认值与错误码

- 路径：只接受 `/` 分隔相对路径；拒绝绝对路径、盘符、UNC、反斜杠、`.`/`..`、空段、
  控制字符、保留设备名、尾点/空格、超长（>4096 字节/单段>255 字节）；所有公开路径
  拒绝 `.taovm-upload-`/`.taovm-replace-` 保留临时组件（列举也不返回），前缀按 ASCII
  大小写不敏感匹配并保守拒绝 Windows 8.3 短名形状。
- 根/目录：授权时绑定真实目录身份并拒绝链接/重解析点；访问前后复核身份；通过
  `SecureDir` 目录句柄逐段打开（Windows 锁住祖先目录、Unix `openat` 无跟随），拒绝
  符号链接/目录联接/Windows 重解析点；打开后核对句柄身份与多硬链接。公开操作打开后若
  真实身份命中活跃上传临时文件也拒绝，防止大小写/短名别名绕过。
- 父目录绑定：写入/上传/移动在解析、临时文件写入前与提交前重新解析协议路径并比对
  父目录身份/最终名称，目录被替换成链接或另一目录时拒绝；提交后再从根重新解析并比对
  父目录身份。Unix 无内核强制目录锁，若父目录在提交前被并发移出根，提交后复核失败：
  覆盖写入/上传恢复 `.taovm-replace-` 备份（无旧目标则删除新目标），移动反向移回源目录
  并恢复目标备份，然后返回身份/路径错误；回滚后根外不保留本次新内容。
- 写入/上传：先在已绑定父目录内排他创建保留前缀临时文件并同步；摘要不符不提交；
  默认不覆盖（`file_already_exists`，硬链接/排他创建原子提交），`overwrite=true` 时覆盖前
  复核目标身份与根身份并创建保留备份；失败、取消、TTL/断线清理临时文件。Unix 覆盖为
  `renameat` 原子替换，Windows 用同目录备份替换并在失败时恢复；`move` 默认不覆盖使用
  原子硬链接/排他复制后删源。Windows 无硬链接复制/移动回退在删除临时/源文件前释放源
  句柄，避免共享模式冲突和临时文件残留。
- 截止时间与取消：来宾在提交前按单调时钟检查动作截止时间；控制面请求取消与客户端
  撤销停止对应真实 owner 的排队/派发操作：未派发或读类返回 `file_cancelled`/`CANCELLED`，
  已派发的写入/移动/上传结束块返回 `file_outcome_unknown`（可能已提交，不得盲重试）。
- 限额：单块/单次读取 16 KiB、列举 128 条、单文件 4 GiB、活跃上传 4、队列 16、
  上传空闲 TTL 120 秒、超时默认 15 秒上限 60 秒。
- 稳定错误码（`file_` 前缀）：`file_invalid_request`、`file_root_denied`、
  `file_root_read_only`、`file_path_rejected`、`file_not_found`、
  `file_already_exists`、`file_not_a_file`、`file_not_a_directory`、`file_link_rejected`、
  `file_hardlink_rejected`、`file_identity_changed`、`file_too_large`、
  `file_chunk_limit_exceeded`、`file_offset_mismatch`、`file_digest_mismatch`、
  `file_too_many_uploads`、`file_io_failed`、`file_not_connected`、
  `file_capability_missing`、`file_stale_generation`、`file_session_superseded`、
  `file_timeout`、`file_outcome_unknown`、`file_cancelled`、`file_user_takeover`、
  `file_not_owner`、`file_too_many_operations`、`file_invalid_state`。

## 5. 撤销、断线与多路复用

- 文件列举/读取/下载同样记录真实配对 `client_id` 作为 owner；请求级取消令牌穿过
  应用层与宿主等待循环，等待期间每片检查并取消未派发/读类操作；已派发目标变更
  （含超时、撤销、断线、会话换代）返回 `file_outcome_unknown` 而不是可重试失败或确定
  的 `file_session_superseded`。
- 控制面写类文件操作（`file_write`/`file_upload`/`file_move`）只把“活策略/授权复核 +
  短提交入队”放在 `ControlPolicy` FIFO 闸门内；应用/装配/宿主层拆分为 `submit` 与 `wait`，
  票面仅在进程内流转，等待阶段完全在闸门外执行。拆分票面实际持有原文件面、操作身份与
  所属机器（应用层以进程内不透明资源透传），旧无票面 API 使用固定上限 FIFO 兼容表，不在
  每次提交遍历全表且不删除未等待票面；通道在短提交与等待之间停止/重建或同机有新提交时，
  仍从原文件面终态返回 `file_outcome_unknown`（已派发）或 `file_session_superseded`
  （未派发），不误报 `file_not_connected`/`file_invalid_state`，跨机票面被拒绝。撤销/禁用/手动接管可及时取得
  闸门并置取消令牌/停止扫描，`guest_file_stop_client` 按真实 owner 取消活跃操作并排队
  `abort_upload`；慢轮询不会拖住其它客户端、其它虚拟机或策略事件，扫描后到达的提交在
  触达后端前被拒。
- 控制面撤销/禁用/关停调用 `guest_file_stop_client(client)`：按真实 owner 取消对应
  客户端（或全部）活跃操作并排队 `abort_upload`；不置用户接管态。用户接管时写类
  操作在控制面被 `AI_CONTROL_STOPPED` 拒绝，只读操作仍可达应用层。`resume-control`
  后恢复写。
- 控制面响应出口只对 `file_read`/`file_download` 的顶层合法有界 `data_base64` 与
  `screen_capture`/`screen_region` 的 `image.base64` 跳过路径脱敏，保证分块内容（例如
  `/w==`、`/9j/...`）逐字节不变；其他字段/操作仍统一脱敏，非法或超限的 `data_base64`
  不会绕过。
- 会话关闭/重连/工具退出/析构删除所有未提交上传临时文件；旧会话与低代次不能再操作。
- 文件轮询与 `exec_poll`/文本共享轮询在同一会话循环中顺序推进：交互式传输计划、
  命令/文件交互计划与 `--agent` 均复用同一 `GuestSession`（`p12_mut()`），不另开连接。

## 6. 控制面 / MCP / CLI 接口

六个控制操作（MCP 工具名相同，CLI 为对应 kebab-case 子命令）；参数均为闭合对象，
**没有任意宿主路径字段**：

| 操作 | CLI | 只读 | 参数 | 应答要点 |
|---|---|---|---|---|
| `file_list` | `vm file-list` | 是 | `vm_id`、`root`、可选 `path`/`timeout_ms` | `root`/`path`/`entries`/`truncated`/`skipped` |
| `file_read` | `vm file-read` | 是 | `vm_id`、`root`、`path`、可选 `offset`/`max_bytes`/`timeout_ms` | `offset`/`next_offset`/`eof`/`size`/`chunk_sha256`/`data_base64`/`operation` |
| `file_write` | `vm file-write` | 否 | `vm_id`、`root`、`path`、`data_base64`、可选 `overwrite`/`sha256`/`timeout_ms` | `bytes`/`sha256`/`overwritten` |
| `file_upload` | `vm file-upload` | 否 | `vm_id`、`root`、`path`、`data_base64`、可选 `upload_id`/`offset`/`finish`/`overwrite`/`sha256`/`timeout_ms` | `upload_id`/`next_offset`/`committed`/`bytes`/`sha256`/`overwritten` |
| `file_download` | `vm file-download` | 是 | `vm_id`、`root`、`path`、可选 `offset`/`max_bytes`/`timeout_ms` | 同读取分块字段，`operation=file_download` |
| `file_move` | `vm file-move` | 否 | `vm_id`、`root`、`from`、`to`、可选 `overwrite`/`timeout_ms` | `root`/`from`/`to`/`overwritten` |

- 控制面在分发前检查 `root` 形状、路径形状、`data_base64` 合法性与 ≤16 KiB、摘要
  64 位十六进制、`timeout_ms` 范围与 `upload_id` UUID；`host_path`/`source_path` 等
  多余字段被 `INVALID_REQUEST` 拒绝。
- `file_upload` 省略 `finish` 时：无 `upload_id` 的首块默认提交；续块默认未结束，末块
  需显式 `finish=true`。`file_write`/`file_upload` 默认 `overwrite=false`。
- CLI `file-upload --from`、`file-download --to` 的本地路径只由 CLI 进程使用：上传
  按 16 KiB 流式分块并附完整摘要，下载逐块校验摘要并写入本地临时文件；默认发布用
  硬链接/排他创建保证不覆盖，`--overwrite` 在 Unix 原子 rename、Windows 备份替换且
  失败恢复旧文件，绝不先删旧目标；本地路径不会出现在控制请求中。`file-read` 非
  `--json` 时把解码内容写到标准输出。
- MCP 上传/写入只接收内联 `data_base64` 分块（每块 ≤16 KiB），下载返回有界分块；
  调用方按 `next_offset` 继续。`file_list`/`file_read`/`file_download` 为只读且幂等；
  写类操作在用户接管期间返回 `AI_CONTROL_STOPPED`。

请求/响应示例：

```json
{"vm_id":"11111111-1111-4111-8111-111111111111","root":"workspace","path":"docs/note.txt"}
```

`file_read` 应答：

```json
{
  "root": "workspace",
  "path": "docs/note.txt",
  "offset": 0,
  "next_offset": 3,
  "eof": true,
  "size": 3,
  "chunk_sha256": "c3f00e...",
  "data_base64": "YWJj",
  "operation": "file_read"
}
```

`file_upload` 首块应答：

```json
{
  "operation": "file_upload",
  "root": "workspace",
  "path": "docs/report.bin",
  "upload_id": "11111111-1111-4111-8111-111111111111",
  "next_offset": 3,
  "committed": false,
  "bytes": 3,
  "sha256": null,
  "overwritten": false
}
```

## 7. 错误处理与联调步骤

1. 确认宿主与来宾都声明 `guest_files`（`control_status`/`terminal_read` 的能力与
   会话能力），并在来宾 Tools 配置 `files.roots`；未配置时先看到
   `file_capability_missing`/`file_not_connected`，不是空目录。
2. 用 `file_list` 确认根标识与相对路径；用 `file_read` 按 `next_offset` 读完并核对
   `chunk_sha256`；读取文件不存在得到 `file_not_found`。
3. 在只读根上尝试 `file_write` 应得到 `file_root_read_only`；在读写根写入同名文件默认
   得到 `file_already_exists`，显式 `overwrite=true` 才能替换。
4. 分块上传：首块省略 `upload_id` 且 `finish=false` → 用返回的 `upload_id` 与
   `next_offset` 发送后续块 → 末块 `finish=true` 并带 `sha256`；摘要不符得到
   `file_digest_mismatch`，不产生目标文件。
5. 用 `file_move` 验证同根移动；跨根/绝对路径/`..`/符号链接/硬链接分别得到
   `file_path_rejected`/`file_link_rejected`/`file_hardlink_rejected`。
6. 在操作执行中撤销客户端或关闭 Tools 会话：仅排队/读类得到取消/取代/超时，已派发
   写入/移动/上传结束块得到 `file_outcome_unknown`，且合成根内不残留
   `.taovm-upload-*.tmp`；用户接管期间写操作得到 `AI_CONTROL_STOPPED`、只读列举仍可用。
7. 失败排查顺序：能力协商 → 会话绑定/围栏 → 根标识与权限 → 相对路径/链接/硬链接 →
   分块偏移/摘要/覆盖标志 → 超时/撤销。

## 8. 已验证范围与未验证项

已验证（单进程、合成临时根、真实回环 TLS）：能力协商与缺失不关会话；列举/写入/
读取/分块上传/移动、默认不覆盖、只读根拒绝、摘要不符回滚、越界/链接/硬链接拒绝、
保留临时前缀隐藏与公开路径拒绝（含大小写与 8.3 别名形状）、父目录替换拒绝、保留备份
恢复、重连后动作序号复位、重复动作序号拒绝、超时、断线与换代下已派发变更结果不确定、
撤销清理临时文件；真实控制通道慢文件轮询回归验证撤销/禁用/手动接管在等待阶段仍阻塞时
及时完成、取消令牌置位、后续写入被拒且已派发变更返回 `file_outcome_unknown`；真实回环
TLS 慢轮询用例验证请求取消与策略停止无需来宾动作即可收敛；通道在短提交后停止/重建及
同机后续提交时等待仍使用票面持有的原文件面/操作身份，已派发写入保留结果不确定语义且
拒绝跨机票面；同一会话上文本/命令/文件
多路复用；控制面与 MCP 工具发现、参数闭合（拒绝宿主路径字段）、接管门禁和链路到达
应用层；读类操作真实 owner 与请求级取消；`data_base64` 分块与整帧/`screen_region`
局部截图 PNG 经脱敏出口逐字节保持；CLI 本地覆盖失败保留旧目标；Windows 无硬链接
复制/移动回退在删除前释放源句柄。

未验证：真实 macOS/Windows/Linux 来宾安装与真实文件系统权限/长路径/盘满/只读卷/
大小写不敏感卷与 Windows 8.3 短名实际生成、Unix 并发改名下提交后回滚的故障注入压测、
真实虚拟机经 MCP/CLI 大文件传输吞吐与跨进程恢复、UI 展示、删除/递归/通配/属性保留/
跨根移动。本文示例是按实现推导的结构示例，不是真实来宾实测抓包。
