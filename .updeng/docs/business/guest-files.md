<!-- @author kongweiguang -->

# 来宾文件接口：当前已实现行为（P16）

本文只记录本仓库中**已实现且有测试依据**的行为；线格式与控制面/MCP/CLI 契约见
[guest-files 通道](../integrations/guest-files-channel.md)，取舍与边界见
[P16 文件接口设计](../design/P16-来宾文件接口.md)。此能力与宿主共享目录无关：
宿主共享目录不会被当作来宾文件系统，本接口也不新增宿主共享。

## 1. 范围与入口

- 经已配对 TaoVM Tools 的同一条 P12 认证 TLS 会话承载来宾端**受控根内**文件操作：
  列举、读取、写入、分块上传、分块下载、同根移动。
- 根由**来宾 Tools 配置显式授权**；宿主只提交根标识（`root`）与根内 `/` 分隔相对路径。
  宿主不能提交宿主机路径，也不能添加/扩大来宾根。
- CLI/MCP 操作名固定为 `file_list`、`file_read`、`file_write`、`file_upload`、
  `file_download`、`file_move`；参数结构 `deny_unknown_fields`，不存在 `host_path`、
  `source_path` 等任意宿主路径字段。
- 可选能力 `guest_files`（与 `guest_exec` 等并列，不进入必需集合）；协议版本保持 3.3。
  未配置/未协商时宿主不绑定文件面且不关闭整条会话，文件帧返回 `file_capability_missing`
  或 `file_not_connected`，不伪装成空目录。
- 与文本、共享目录、命令面、应用助手中继（`apps`）共用同一条会话：交互式计划与 `--agent` 都把
  `guest_file_poll` 并入已有会话循环，不另开 TLS 连接；`apps` 只附着同一会话，不取代或关闭文件面。

## 2. 来宾配置与根授权

Tools 配置新增可选 `files` 节：

```json
{
  "files": {
    "roots": [
      { "id": "workspace", "path": "/Users/me/work", "access": "read_write" },
      { "id": "logs", "path": "/Users/me/logs" }
    ],
    "idle_ms": 100
  }
}
```

- `id`：1..=32 位 ASCII 字母/数字/`_`/`-`，协议里唯一引用的名字；重复标识拒绝。
- `path`：只存在于来宾本地的真实目录；不接受文件、符号链接/重解析点或不可读身份。
- `access`：`read_only`（缺省）或 `read_write`；写/上传/移动需要 `read_write`，只读根
  返回 `file_root_read_only`。
- 启动时绑定真实目录身份（卷/文件标识与创建时间）；每次访问前后复核，目录被替换、
  删除或变成链接返回 `file_root_denied`。配置里的路径不进入任何线上帧或错误文本。

## 3. 操作语义

### `file_list`

输入 `vm_id`、`root`、可选 `path`（省略表示根）、可选 `timeout_ms`；返回
`entries[]`（`name`/`kind=file|directory|link|other`/`size`）、`truncated`、`skipped`。
目录在前、名称排序，最多 128 条；符号链接只报告为 `link` 不跟随；非 UTF-8/非法名称
计入 `skipped`。不返回绝对路径；`.taovm-upload-`/`.taovm-replace-` 保留前缀的未提交
临时/备份项不返回，任何公开路径也不得指向它们。保留前缀按大小写不敏感匹配并保守拒绝
Windows 8.3 短名形状；公开操作打开文件后还按真实身份拒绝活跃临时文件，防止别名访问。

### `file_read` / `file_download`

输入 `vm_id`、`root`、`path`、可选 `offset`（默认 0）、`max_bytes`（默认与上限
16 KiB）、可选 `timeout_ms`。每次返回**有界分块**：
`offset`、`next_offset`、`eof`、`size`、`chunk_sha256`、`data_base64`。
两个操作共用同一分块语义（`file_download` 是流式下载入口，`file_read` 是便利读取入口）。
只读；缺失返回 `file_not_found`，链接/硬链接/非普通文件分别拒绝。控制面响应脱敏
只对这两个操作的顶层合法有界 `data_base64` 跳过路径改写，分块内容逐字节保持（如
`0xFF` 的 `/w==`、JPEG 的 `/9j/...` 不会被改成 `<路径>`），其他字段仍统一脱敏。

### `file_write`

输入 `vm_id`、`root`、`path`、`data_base64`（标准 base64，编码前 ≤ 16 KiB）、
可选 `overwrite`（默认 false）、可选 `sha256`、`timeout_ms`。通过已打开且锁定的目标
父目录句柄创建排他临时文件（保留前缀）并 `sync_all`；写入前与提交前重新解析协议路径
并核对父目录身份/最终名称，父目录被替换为链接/重解析点或另一目录时拒绝，不把目标
写移出授权根。可选摘要不符返回 `file_digest_mismatch`；默认不覆盖
（`file_already_exists`，排他提交），显式 `overwrite=true` 才替换；每个阶段检查本地
截止时间。返回 `bytes`、`sha256`、`overwritten`。不会隐式创建父目录。

### `file_upload`

分块上传，输入 `vm_id`、`root`、`path`、`data_base64`（原始 ≤ 16 KiB）、可选
`upload_id`、`offset`、`finish`、`overwrite`、`sha256`、`timeout_ms`。

- 首块省略 `upload_id`（或由管理器生成）创建会话；未提交块返回
  `upload_id`、`next_offset`、`committed=false`、`bytes`。
- 后续块必须带同一 `upload_id` 与上次 `next_offset`；偏移不符返回
  `file_offset_mismatch` 并清理临时文件。上传会话按调用方归属，另一已配对客户端复用
  返回 `file_not_owner`。
- `finish` 省略时：首块（无 `upload_id`）默认结束并提交；携带 `upload_id` 的续块默认
  未结束，末块需显式 `finish=true`。结束时校验可选完整 `sha256`，不符不提交；成功返回
  `committed=true`、`bytes`、`sha256`、`overwritten`。
- 活跃上传会话上限 4，单文件上限 4 GiB，空闲 120 秒过期删除临时文件；工具退出/重连
  或撤销时由 `abort_upload`/`shutdown` 删除未提交临时文件。提交前目标若已存在且未
  允许覆盖返回 `file_already_exists`。

### `file_move`

输入 `vm_id`、`root`、`from`、`to`、可选 `overwrite`、`timeout_ms`。只允许同一授权根
内普通文件；源或目标链接/硬链接/目录拒绝，同路径返回 `file_invalid_request`；默认不覆盖
（原子硬链接或排他复制后删源，不会用可能覆盖的 `rename`；目标存在返回
`file_already_exists`），显式 `overwrite=true` 才替换；提交前核对源/目标父目录身份与
目标现状，提交后再次解析路径复核并在父目录已移出根时反向移回、恢复目标备份后报错；
返回 `overwritten`。

## 4. 安全与错误规则

- 路径类型层拒绝绝对路径、盘符、UNC、反斜杠、`.`/`..`、空段、控制字符、保留名、
  尾点/空格、超长路径；所有操作拒绝 `.taovm-upload-`/`.taovm-replace-` 保留组件
  （大小写不敏感并保守拒绝 Windows 8.3 短名形状）；逐段经目录句柄打开并拒绝符号链接/
  目录联接/Windows 重解析点。
- 根与各级父目录绑定真实目录身份：Windows 持有不共享删除的目录句柄锁住祖先，Unix
  使用 `openat`/`linkat`/`renameat`/`unlinkat`；写入/上传/移动在临时文件写入前、提交前
  重新解析路径并比对父目录身份与最终名称，提交后再从根解析复核一次：若 Unix 下父目录
  被并发改名移出根，删除新目标或恢复 `.taovm-replace-` 备份并返回错误（移动反向移回
  并恢复目标），不把本次提交留在根外。目录替换拒绝为 `file_identity_changed`/
  `file_link_rejected`。
- 打开文件后比较句柄身份与解析身份，多硬链接文件拒绝（`file_hardlink_rejected`）；
  打开后的身份若等于活跃上传临时文件也拒绝公开读取/移动/覆盖，兜底大小写/短名别名。
- 原子落盘：临时文件仅存在于目标父目录且带保留前缀，不在列举出现且公开路径拒绝；
  失败/取消/断网/析构清理；覆盖提交复核目标身份与根身份，Windows 无硬链接排他复制/
  移动回退在删除临时/源文件前关闭源句柄，避免共享冲突残留。
- 子步骤在本地单调截止时间前再次检查；宿主已派发写入/移动/上传结束块后若超时、撤销、
  断线或会话被取代，结果为 `Uncertain/file_outcome_unknown`（可能已提交，不可盲重试）；
  仅未派发/读类超时为 `file_timeout`，取消为 `file_cancelled`；旧代次
  `file_stale_generation`，未派发/读类被取代为 `file_session_superseded`；来宾拒绝重复/
  倒退的动作序号，换新围栏时复位序号基线。
- 宿主与来宾稳定码均以 `file_` 前缀开头；应用层映射 `file_not_enabled`/
  `file_not_connected` 为 `TAOVM_APP_GUEST_CHANNEL_UNAVAILABLE`，`file_rejected` 为
  `TAOVM_APP_INVALID_REQUEST`（消息保留内层 `file_*` 码），显式启用 Tools 后未运行时为
  `TAOVM_APP_GUEST_NOT_RUNNING`。Ubuntu 控制面 `vm_create` 默认 `guest_tools=false`、
  `ubuntu_tools_network=false` 且断网；Tools 未启用时文件操作（含只读列举）返回
  `TAOVM_APP_GUEST_CHANNEL_UNAVAILABLE`，不能误报为未运行；控制接口不自动开启
  Tools 或受限网络，测试须显式构造 Tools 已启用且未运行的前提。

## 5. 超时、断线、撤销与接管

- 操作缺省超时 15 秒，显式 `timeout_ms` 1..=60000；宿主 `tick` 收敛超时并忽略迟到事件。
- 围栏 `(session_id, host_generation)`；更低代次拒绝，同代新会话取代旧操作；`on_close`
  只解绑本连接绑定过的围栏。
- 读类文件操作（列举/读取/下载）与控制面一样记录真实配对客户端 owner；请求级取消
  令牌穿透控制面/应用层/宿主等待循环，未派发或读类已派发操作返回 `file_cancelled`
  （控制面 `CANCELLED`），已派发的写入/移动/上传结束块返回 `file_outcome_unknown`。
- 单客户端撤销/禁用/关停调用 `guest_file_stop_client`：按真实 owner 取消其活跃操作
  （包括读取/下载）并排队 `abort_upload` 清理临时文件；不置用户接管态。用户接管时
  写类操作在控制面被 `AI_CONTROL_STOPPED` 拒绝，只读列举/读取/下载仍可用；
  `resume-control` 后恢复写。
- 写类文件操作（`file_write`/`file_upload`/`file_move`）经控制面 `ControlPolicy` 闸门
  做“活策略/授权复核 + 短提交入队”，等待来宾完成放在闸门外（应用/宿主拆分 `submit`
  与 `wait`，票面仅进程内使用）。因此一次慢写入（默认 15 秒、最大 60 秒超时）不会阻塞
  禁用/撤销/手动接管、取消令牌置位、停止扫描或其他机器的写操作；策略事件先入闸则后续
  提交直接拒绝，提交先入闸则在扫描前已入队并被收敛。已派发目标变更等待方仍得到
  `file_outcome_unknown`（控制面映射不可重试状态错误，消息保留原因码），未派发/读类为
  `file_cancelled`/`CANCELLED`。拆分票面实际持有原文件面、操作身份与所属机器（应用层以
  进程内不透明资源透传）；旧无票面 API 使用固定上限 FIFO 兼容表，不在每次提交遍历全表且不
  删除未等待票面。通道在短提交与等待之间停止/重建或同机有新提交时不会误报
  `file_not_connected`/`file_invalid_state`；已派发写入仍为 `file_outcome_unknown`，未派发
  写入为 `file_session_superseded`，跨机票面直接拒绝。
- Tools 重连替换围栏前/退出/析构都会删除所有未提交上传临时文件，并在围栏变化时
  复位动作序号，使新宿主从 1 重新编号的合法动作可被接受。

## 6. CLI / MCP 当前入口

- CLI：
  - `taovm-cli vm file-list <vm> <root> [--path P]`
  - `taovm-cli vm file-read <vm> <root> <path> [--offset N] [--max-bytes N]`（非 `--json`
    时把解码内容写标准输出）
  - `taovm-cli vm file-write <vm> <root> <path> <text> [--overwrite]`
  - `taovm-cli vm file-upload <vm> <root> <path> --from <本地文件> [--overwrite]`
    （CLI 本地分块读取、计算完整摘要，仅发送有界 base64 分块与相对路径）
  - `taovm-cli vm file-download <vm> <root> <path> --to <本地文件> [--overwrite]`
    （CLI 分块校验、本地临时文件发布；默认用硬链接/排他创建绝不覆盖，显式覆盖在 Unix
    原子 rename、Windows 备份后替换且失败恢复旧文件，不会先删旧文件；本地路径不发给控制面）
  - `taovm-cli vm file-move <vm> <root> <from> <to> [--overwrite]`
- MCP 工具名为六个 `file_*` 操作；上传/写入只接收 `data_base64`（≤16 KiB/块），下载
  返回有界 `data_base64` 与 `next_offset`/`eof`，工具参数里没有本地/宿主路径字段。
  `file_list`/`file_read`/`file_download` 为只读且幂等；`file_write`/`file_upload`/
  `file_move` 在用户接管期间被拒绝。

## 7. 验证入口与证据

```powershell
cargo test --offline --locked -j 2 -p taovm-guest-files
cargo test --offline --locked -j 2 -p taovm-guest-host
cargo test --offline --locked -j 2 -p guest-protocol
cargo test --offline --locked -j 2 -p taovm-control --test control_channel guest_files
cargo test --offline --locked -j 2 -p taovm-tools
cargo test --offline --locked -j 2 -p taovm-cli
cargo test --offline --locked -j 2 -p taovm-mcp
cargo xtask architecture
```

- `taovm-guest-files`：22 个单元测试，覆盖根授权/替换检测、越界/链接/硬链接/只读
  拒绝、写入/读取/移动/分块上传/摘要不符回滚/断线清理、保留临时前缀隐藏与拒绝（含
  大小写与 8.3 别名形状）、父目录替换拒绝、重连后动作序号复位、重复动作序号/零超时
  拒绝，以及操作队列/确认/超时/取代/断线/换代/上传归属/撤销与已派发变更结果不确定状态。
- `taovm-transfer`：保留备份恢复与 Windows 无硬链接复制/移动回退的句柄释放回归测试。
- `taovm-guest-host`：合成根回环 TLS 用例与宿主等待测试，验证能力协商、同一会话
  文本+命令+文件多路复用、真实临时根上的列举/写入/默认不覆盖/读取/上传/移动、只读
  拒绝、超时、撤销清理临时文件、请求取消中断读取、已派发写入超时结果不确定与能力
  缺失不关会话；新增真实回环 TLS 慢轮询用例，验证策略停止与请求取消都无需等待来宾
  动作即返回 `file_outcome_unknown`；`file_wait_after_channel_stop_or_rebuild_uses_submit_plane`
  覆盖短提交后、等待前通道停止/重建及同机后续提交的窄窗口，确认等待使用票面持有的原
  文件面与操作身份，且跨机使用被拒绝。
- `taovm-control`：`guest_files_are_reachable_over_the_control_channel` 验证发现清单、
  参数拒绝任意宿主路径/越界路径、控制面新建 Ubuntu 默认断网/Tools 未启用返回通道不可用、
  显式构造 Tools 已启用且未运行返回 NOT_RUNNING、接管期间写拒绝/只读可达；
  `file_read_keeps_owner_and_request_cancel_interrupts_it` 验证读操作保留真实 owner、
  请求级 Cancel 中断读取返回 `CANCELLED`，以及合法 `data_base64`（`/w==`）经响应
  脱敏出口逐字节不变；`real_channel_slow_file_poll_policy_is_timely_and_reports_outcome_unknown`
  通过真实本地控制通道验证：慢等待闸门未释放时撤销/禁用/手动接管仍及时完成，取消令牌
  已置位、后续写入被拒，释放等待后已派发写入返回 `TAOVM_APP_INVALID_STATE` 且消息保留
  `file_outcome_unknown`；`screen_region` 局部截图的 PNG base64 同样不被脱敏改写。
- `taovm-mcp` 外部进程用例验证 48 个工具发现（含六个文件工具），`file_list` 可达
  应用层，`host_path`/`source_path` 被 `INVALID_REQUEST` 拒绝。
- `cargo xtask architecture` 通过，新 crate 与依赖边在白名单内。

## 8. 明确未验证与未提供

- 真实 macOS/Windows/Linux 来宾上的 Tools 安装与真实用户目录权限、真实文件系统
  （含长路径/权限/盘满/只读卷、大小写不敏感卷与 Windows 8.3 短名实际生成、Unix 并发
  改名下提交后回滚故障注入）未验收；当前测试只用合成临时根与回环 TLS。
- 真实虚拟机经 MCP/CLI 大文件上传下载吞吐、断网后跨进程恢复未验收。
- UI 展示、根配置编辑界面未实现（本轮明确不改 UI）；既有应用助手未改。
- 删除、递归目录、通配、属性/时间戳保留、跨根移动、压缩/加密传输未提供。
