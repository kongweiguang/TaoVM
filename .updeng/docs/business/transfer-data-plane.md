<!-- @author kongweiguang -->

# 剪贴板与文件传输数据面现状

本文只记录当前 crate **已实现且有测试依据** 的行为。未实现能力见文末，不得把
设计文档中的方案当成已交付。

## 1. 对外入口

`TransferService` 是唯一有状态入口，单线程 `&mut self`：

```text
new(ServiceConfig)                                  创建服务与 sessions/recoverable 暂存根
open_session(SessionGrant, SessionOptions)         打开认证会话
close_session(SessionId)                           关闭；保留可恢复共享文件，清剪贴板
set_focus(Uuid) / clear_focus()                    焦点路由与抢占
bind_focus(SessionId)                              焦点切回后显式重新绑定
set_clipboard_policy(SessionId, ClipboardPolicy)   修改策略并清空剪贴板暂存
request_mount / confirm_mount / add_mount          一次性挂载批准
install_share / sync_shares / revoke_share         共享目录安装、同步与撤销
list_share(session, mount, path?)                  列出已批准共享一层
ShareLedger::request / confirm / revoke / restore  共享授权台账与身份复核
send_text / send_image / send_files                构造剪贴板 offer
receive_clipboard(SessionId, offer, sink)          写入本地落点并生成回执
handle_receipt / cancel_clipboard                  发送确认与本地取消
preempt_clipboard                                  用户抢占：清空排队与附件暂存
begin_send / begin_attachment_send                 发起文件/附件传输
accept_file / receive_chunk / finish_file          接收、分块、提交
next_chunk / finish_send / resume_send             发送、结束、续传回退
confirm_commit                                     核对提交回执
suspend_file / resume_file                         同会话接收中断与恢复
cancel_file                                        取消发送或接收
recoverable_for_session                            列出同机器/代次可恢复的共享文件
resume_recoverable_receive / resume_recoverable_send  跨连接恢复接收/发送
resume_recoverable_send_offer                      恢复发送并返回已复核的 offer
cancel_recoverable                                 取消并删除恢复暂存
revoke_machine / shutdown                          撤销某机、退出时清除全部暂存
mounts() / mount(MountId)                          读取已批准挂载
```

公开 DTO 均为 serde 类型，字段标签使用 `snake_case`；`deny_unknown_fields` 用于
所有结构体。`FileChunk.data` 使用 Base64 字符串。

## 2. 文本剪贴板

已实现：

- UTF-8 中文、英文、多行、`\r\n`、制表符、emoji 原样传输。
- 空文本、NUL、除 `\n`/`\r`/`\t` 外的控制字符拒绝。
- 默认 24 KiB 上限；`send_text` 同时检查序列化后的 offer 不超过 60 KiB，
  留出 P12 64 KiB 帧余量。
- 方向四态：`off`、`host_to_guest`、`guest_to_host`、`both`。
- 默认双向文本；图片、文件默认关闭。
- 发送端 pending 记录、接收端 `Applied` 回执、发送端摘要核对。
- `send_text` 对“刚应用摘要”原样回发返回 `duplicate_content`；
  `send_text_explicit` 只跳过该回环窗口，供用户主动 A→B→A；能力、方向、
  焦点、上限与 pending 数量仍全部校验。
- 同一内容 UUID 重放返回 `duplicate_content`；刚应用摘要原样发回也返回
  `duplicate_content`。
- 合法地 A→B→A 再次复制同一段内容会被正常应用；不再按历史摘要误判回环。
- 取消后迟到回执返回 `Discarded`，不会把已取消内容标记为成功。
- 落点失败返回 `sink_unavailable`，附件暂存保留，可用新的内容标识重试。

未实现：

- 真实系统剪贴板写入。`ClipboardSink` 是端口；本 crate 只带
  `MemoryClipboard`。所谓“已粘贴”只表示端口调用成功。
- 超过 24 KiB 的文本。没有流式文本路径。
- 富文本、HTML、RTF、多格式协商。
- 系统剪贴板“清空”语义；空文本被拒绝。

## 3. 图片与文件剪贴板

已实现：

- `AttachmentKind { Image, Files }`；图片仅 `image/png`。
- 图片先经文件传输面提交，再由 `send_image` 引用；文件集合由
  `send_files` 引用已确认的附件传输。
- 图片默认上限 16 MiB；文件默认最多 64 条、总计 64 MiB。
- 会话级附件暂存另有累计字节/条目上限（默认 64 MiB / 64 条）；已提交但未被
  引用的附件也计入，超限返回 `limit_exceeded` 且不创建新暂存。
- 附件引用校验 transfer id、名称、大小、摘要与附件类型；接收端应用前重新读取
  暂存并核对摘要。
- 应用成功后删除附件暂存；策略拒绝/落点失败时保留，断开/退出时清理。
  剪贴板附件**不进入**跨连接恢复区。
- 本 crate 不保存系统剪贴板内容；`MemoryClipboard` 仅属于当前测试/适配对象，
  会话关闭或进程退出后不保留任何跨会话系统剪贴板数据。
- 发送成功后该附件传输从发送端表移除，不能重复引用。

未实现：

- 非 PNG 图片与格式转换。
- 目录条目与递归目录复制。
- 拖放事件源本身；拖放层可调用同一 API。
- 系统剪贴板的多文件/图片格式细节。

## 4. 方向与焦点

已实现：

- 方向按本端角色解释，Host 的发送是宿主→来宾。
- Host 侧发送、接受附件、接收剪贴板都要求当前焦点机器等于对端，且会话焦点
  代次未过期。
- `set_focus` 推进单调代次；取消不再聚焦会话的 pending offer、附件与剪贴板
  附件传输；显式挂载文件传输不受影响。
- 焦点切回不自动恢复，必须 `bind_focus`。
- 来宾侧无多虚拟机焦点，不检查焦点。

## 5. 文件传输

已实现：

- 只接受普通文件；目录、非常规文件拒绝。
- 源必须是已批准挂载内、相对路径解析成功的文件；挂载绑定的来宾必须等于会话
  对端。
- 双向：宿主→来宾、来宾→宿主共用同一状态机。
- 分块默认 16 KiB，范围 4 KiB–32 KiB；序号严格递增，长度精确匹配。
- SHA-256 在发送前流式计算；接收端边写边算，提交前核对。
- 目标挂载必须读写；只读挂载只能作为源。
- `accept_file` 阶段检查同名冲突；提交前再次解析并排他创建。
- 硬链接优先；不支持时 `create_new` 复制；同一目标永不覆盖。
- 取消删除暂存；中断保留暂存并返回续传点；续传点必须对齐整块边界。
- 跨连接恢复：只有 `Destination::Mount` 的共享文件进入有界恢复区；新会话必须
  同本端/对端机器、同代次、同角色，并重新核对挂载授权、目标不存在、暂存长度/
  部分摘要（接收）或源文件长度/完整摘要（发送）。旧代次、变更的源文件、已占用
  目标或失效授权都会被拒绝并删除恢复暂存。发送方向恢复使用
  `resume_recoverable_send_offer` 返回已复核 offer，宿主→来宾取回可据此重新排队。
- 恢复配额满时淘汰最旧记录并清理暂存；单条超过总字节上限仍拒绝。恢复目录写入
  `.taovm-owned` 所有权标记，启动只清理带标记、且目录内只含标记/part 的遗留项。
- 空文件合法：零分块，空摘要，排他提交。
- `close_session` 删除剪贴板附件与其余暂存；共享文件按配额保留，`cancel_file` /
  `cancel_recoverable` / `revoke_machine` / `shutdown` 删除自己的暂存，不触碰
  源文件。清理逐项检查元数据，遇到链接/重解析点跳过。

未实现：

- 目录递归、批量清单、**跨进程**续传（恢复限同一 `TransferService` 生命周期；
  启动清理旧进程暂存不等于可跨进程续传）。
- 文件属性/权限/时间戳保留。
- 进度百分比以外的 UI 事件；进度由 `ChunkAck.received_bytes` 推导。
- 大文件性能基线；当前同步读取，调用方必须放到后台线程。

## 5.1 宿主拖放上传（P13/P14）

- 用户从资源管理器拖入主工作台/桌面观察窗口/来宾应用代理窗口的普通文件走
  既有 P13 分块文件面：`TransferService::authorize_drop_file` 生成进程内
  一次性源授权（不写入挂载表/共享台账），`prepare_drop_send` 在短锁内消费授权
  并打开/核验源句柄，锁外流式计算摘要且在每块前检查取消标记，随后
  `commit_drop_send` 在锁内按当前作业复验后才创建 `recoverable=false` 的
  `Destination::Mount` 传输；宿主绝对路径不进入任何线上 DTO。取消/关闭可
  同步撤销剩余授权并立即返回，不等待整文件哈希，也不留下取消后的新传输。
- `GuestAck::Mounts` 增加可选 `writable` 子集（旧帧缺省为空），宿主准备的
  拖放目标必须来自其中且必须是当前已认证会话；缺失/只读在创建传输前拒绝。
- `FileOffer` 新增可选 `recoverable` 字段：缺省 `true` 且省略序列化保持旧形状；
  拖放与剪贴板附件设 `false`，断线/取消不进入恢复区并清理两端暂存。
- `close(session)` 只在没有已提交前缀且当前文件未发出 `FileFinish` 时删除进行中
  拖放作业；若 `completed_files > 0` 保留为 `session_closed_partial`，发出
  `FileFinish` 保留为 `outcome_unknown`；已完成/失败/取消等终态作业作为有界
  无授权摘要保留到 dismiss 消费或上限淘汰，不因会话关闭丢失 UI 尚未观测的结果。
- `validate_real_directory_chain` / `canonical_directory` 逐段拒绝祖先链接与
  Windows 重解析点；先以组件重建去除尾部 `/` / `/.` 防止 POSIX 链接跟随绕过，
  macOS 仅放行目标为 `private/{var,tmp,etc}` 的固定系统别名。来宾工具重连按
  根/权限/身份协调挂载，保留未变化 MountId 以兼容 P14 共享恢复。
- 新增 `GuestAck::FileRejected { transfer_id, code }`：来宾拒绝单条 offer（如同名
  `already_exists`/只读）时不关闭多路复用会话，宿主把作业落为失败并展示原因。
- `HostTransferState` 提供 `prepare_host_drop` / `confirm_host_drop` /
  `host_drop_progress` / `cancel_host_drop` / `dismiss_host_drop` 作业状态机；
  同会话一次顺序发送一组文件，失焦/暂停/断开前（尚未发出 `FileFinish`）会排队
  `Cancel` 让来宾清理未提交暂存并释放未消费授权。`FileFinish` 发出后的取消
  等待 Commit 回执按真实结果结算；断开则标记 `outcome_unknown`。同会话只保留
  一个待确认预览，确认失败/过期/关闭均释放授权；作业表硬上限 16，来宾已完成
  回执表硬上限 32，均淘汰最旧条目。
- `GuestAck::Mounts` 增加可选 `download` 明确当前下载目标；多个可写挂载且未
  指定 `download` 时宿主拒绝歧义。来宾配置根目录在 Tools 侧以 `symlink_metadata`
  拒绝链接/重解析点，Windows 私有目录检查同样拒绝，且不先 `canonicalize` 再
  挂载；重连时先移除旧普通挂载再按当前配置安装。

## 6. 挂载批准与路径

已实现：

- `MountRequest::new` 默认只读；`with_access(ReadWrite)` 必须显式调用。
- `request_mount` 规范化真实目录，拒绝链接/重解析点、文件系统根、与暂存区
  重叠的目录，待批准数量上限 32。
- `confirm_mount` 只接受同一 request 的显式 `UserConfirmation`；请求确认后
  立即移出待处理表，重复确认失败。
- `UserApproval` 字段私有、不可克隆、不实现 serde；台账记录签发，消费时移除
  签发记录，因此同一批准不能二次消费。
- `add_mount` 先做同目录/同来宾重复检查，再消费批准；跨服务批准被拒。
- 同一服务内重复挂载返回 `already_exists`。
- 相对路径拒绝绝对路径、盘符、UNC、反斜杠、`..`、`.`、空段、双斜杠、控制
  字符、Windows 非法字符、结尾点/空格、保留设备名、超长。
- 逐段 `symlink_metadata`；符号链接、Windows 重解析点拒绝；中间段必须是目录；
  最终必须是普通文件。
- 目标存在返回 `already_exists`，原内容不变。

未实现/限制：

- `openat`/`O_NOFOLLOW` 级别的原子无跟随打开；当前是“检查 + 排他提交”，存在
  极窄 TOCTOU 窗口。
- 挂载移除（一次性批准挂载）、重新挂载、自动挂载、文件变化通知；共享目录已支持
  安装、运行中同步与撤销，但一次性批准挂载仍没有移除入口。
- 真实 VirtioFS/WebDAV/Apple 目录共享；本 crate 只处理本地授权目录。
- 真实符号链接/目录联接夹具在当前 Windows 账户下无法创建（无
  `SeCreateSymbolicLinkPrivilege`）；判定逻辑由单元测试与条件夹具覆盖。

## 6.1 受限共享目录（P14e）

已实现：

- `ShareLedger` 只接受服务签发的一次性请求 + 用户确认；配置、MCP、迁移或快照中的
  路径不会自动生成授权。
- 记录绑定目标来宾机器 UUID、规范化宿主路径（仅本地）、目录身份（卷/设备号、
  文件索引/inode、创建时间）、只读/读写与单调授权版本。
- 默认只读；写权限由确认时的显式布尔值授予；同一路径已存在记录（含需重新确认）
  时不能重复添加。
- 身份不符只标记 `NeedsReapproval`，不进入数据面；用户 `revalidate` 且身份重新
  匹配后才前进版本。撤销留下墓碑，旧快照不能复活同一共享标识。
- `install_share` 用共享 UUID 固定挂载 UUID；安装前复核目录身份。
  `sync_shares` 先完整校验再增删，删除会取消该挂载上的在途传输与恢复记录。
  `revoke_share` 立即移除挂载并清理。
- `list_share` 只返回相对路径、单段名称、类型与大小；最多 128 条，名称非法/非
  UTF-8 计入 `skipped`。宿主路径不进入 DTO。
- 列举前后各复核一次目录身份；逐段拒绝链接/重解析点；链接条目只报告 `Link`。
  打开文件后把句柄身份与解析身份比较；多硬链接文件拒绝。
- Windows 身份/链接数来自句柄查询（`GetFileInformationByHandle(Ex)`），Unix 使用
  std 元数据；平台身份不可用时 fail closed。

未实现/限制：

- 目录递归、批量清单、目录变化通知、自动挂载。
- 真实 macOS 本地挂载；当前是 TaoVM Tools 文件服务。
- 跨进程续传与真实来宾断网；恢复仍限同一 `TransferService` 生命周期。

## 7. 会话、代次与清单

已实现：

- `SessionGrant` 校验：session UUID 非 nil、local/peer 机器非 nil 且不同、
  代次 ≥ 1、协议主版本 = 3、能力名格式合法且不重复。
- 入站帧分别校验机器与代次，返回 `machine_mismatch` / `generation_mismatch`。
- 同一 session UUID 不能重复打开。
- `close_session` 返回取消 offer 数、中止传输数、删除暂存文件数与保留的恢复
  传输数；会话随后关闭，调用返回 `session_closed`。
- 剪贴板附件只存在 `<staging_root>/sessions/<session_uuid>`，关闭/退出即删除；
  共享文件恢复暂存在 `<staging_root>/recoverable/<transfer_id>`，有独立条数/
  字节配额（默认 8 条 / 8 GiB）。
- 恢复记录绑定本端/对端机器 UUID、双方代次、角色与 MountId；`recoverable_for_session`
  只列匹配项，`resume_recoverable_*` 再复核授权、目标、尺寸与摘要。
- `revoke_machine` 关闭该机器会话并删除其恢复记录；`shutdown`/`Drop` 删除全部
  会话与恢复暂存。所有清理只作用于自己的暂存根，不触碰用户目录或源文件。

## 8. 稳定原因码

`TransferError::code()`：

```text
invalid_input, limit_exceeded, session_closed, session_mismatch, grant_rejected,
unsupported_protocol, unsupported_capability, policy_denied, focus_lost,
duplicate_content, machine_mismatch, generation_mismatch, path_rejected,
access_denied, already_exists, transfer_not_found, invalid_state, digest_mismatch,
io_error, cancelled, preempted, approval_invalid, approval_pending, encode_error,
staging_conflict, frame_too_large
```

`RejectReason::code()`：

```text
unsupported_capability, policy_denied, limit_exceeded, duplicate_content,
focus_lost, attachment_missing, attachment_unavailable, invalid_content,
sink_unavailable, machine_mismatch, generation_mismatch, session_mismatch
```

错误不含绝对路径、文件内容或凭据；I/O 错误只保留 `ErrorKind`。剪贴板正文、
文件名与目标路径的 `Debug` 输出被替换为类型/长度/摘要，避免误把 `{:?}` 写进
日志或诊断包。

## 9. 验证入口

```powershell
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test
```

测试覆盖：

- `src/*/tests`：摘要向量、路径规则、去重淘汰、批准一次性、排他提交、分块计数、
  安全清理。
- `tests/clipboard.rs`：文本 Unicode、方向、焦点抢占/重绑、用户主动抢占、
  去重回环、A→B→A 合法重复制、回执核对、取消、落点失败、图片/文件附件、
  累计暂存配额、断开清理、代次/会话/机器绑定。
- `tests/files.rs`：两个真实临时目录的双向读写、只读拒绝、一次性批准、同名不
  覆盖（接受与提交两阶段）、路径越界/目录/链接夹具、乱序/超长分块、摘要不符、
  取消重试、同会话中断续传、空文件、跨机器/旧代次、断线恢复或取消。
- `tests/recovery.rs`：跨连接恢复成功、旧代次拒绝、目标被占用、源文件摘要/尺寸
  变化、恢复配额、撤销与退出清理。
- `tests/shares.rs`：真实临时目录的共享列举、路径不泄漏、目录替换、撤销取消
  在途/恢复、只读拒绝、同名不覆盖、硬链接、链接条目与超过 260 字符的长路径。
- `tests/session.rs`：会话事实校验、代次 0/nil 反序列化、最大文本/分块帧、线格式
  标签、内部标签枚举未知字段拒绝、路径线校验。
- `taovm-transfer-session/tests/tls_transfer.rs`：真实 P12 TLS 上的文本/图片、文件
  断线续传（恢复配额 1）、能力/应用帧上限、取消、并发重连、宿主→来宾动作与
  挂载发现、恢复取消、迟到回执、旧连接未关时的立即恢复/取消，以及撤销清理。
- `taovm-transfer-session` 文本协调器（26 个单元）与 `taovm-guest-host` 回环 TLS
  文本同步（5 个）：权限/方向/重复回环/取消/旧会话隔离/锁屏失焦接管撤销换代，
  “来宾未请求文本能力时数据会话仍建立”、“多虚拟机焦点只路由当前机器”、
  焦点先于连接时双向可达与回执后 `pending` 归零；P13e 追加内容级拒绝只提示
  一次、临时失败下个 tick 重试的定向回归。
- `taovm-platform-clipboard`：Windows 6 / macOS 5 个不触碰系统剪贴板的
  映射/失败关闭/锁屏 unknown 单测；Windows 编译通过，macOS 分支只用仅含
  objc2 依赖的最小目标做了 `aarch64-apple-darwin` 类型检查（不链接）。
- 隔离工作区的宿主/来宾双进程验收（未随本仓库发布，由主控复验）：双方显式启用数据能力
  协商、文本/图片、部分文件断线恢复提交与撤销清理；全量由主控执行，本轮
  数据面单项按授权单独执行通过。

## 10. 明确未验证

- 真实 OS 剪贴板与真实虚拟机；P12 TLS 上的文本/图片/文件帧往返已在 `taovm-transfer-session` 集成测试覆盖。
- macOS/Windows 真实系统剪贴板写入与首次授权提示。
- 真实虚拟机内文件读写、权限与长路径。
- 符号链接/重解析点真实夹具。
- 目录传输、拖放事件、跨进程续传、超大文本流式传输。
- 性能、8 小时稳定性、并发与内存峰值。
