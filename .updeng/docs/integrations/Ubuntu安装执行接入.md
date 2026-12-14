# Ubuntu x64 安装执行接入（P20c）

本文自包含，说明如何从应用层接到 Ubuntu 安装/试用执行器，以及接入方必须满足的
约束。目标读者是后续为该能力补 CLI/MCP 入口、或替换执行后端的实现者。

## 1. 分层与依赖方向

```text
taovm-ui ──┐
           ├──> taovm-application ──> taovm-domain
taovm-cli ─┘            ▲
taovm-mcp               │ 实现 WorkbenchBackend / UbuntuInstallGateway
                        │
                   taovm-manager ──> taovm-install::ubuntu ──> taovm-stambha / taovm-restore / taovm-images / taovm-console
                                     └──> taovm-linux-media（共享 schema 2 完整校验）
```

- 视图只调用 `WorkbenchBackend`；它不链接 `taovm-install`、`taovm-stambha`，
  也不接触 QMP、进程或磁盘（`cargo xtask architecture` 会拒绝 UI 源码导入）。
- 应用层类型在 `taovm_application::ubuntu`：`UbuntuInstallStatus`、
  `UbuntuStartRequest`、`UbuntuSessionView`、`UbuntuToolsMediaView`、
  `UbuntuInstallGateway`。它们没有“已安装”字段——产品无法证明来宾安装完成。
- 执行器在 `taovm_install::ubuntu`：`UbuntuEngine`、`UbuntuStartRequest`、
  `UbuntuSnapshot`、`UbuntuRunRecord`、`UbuntuToolsMediaSelection`、
  `build_boot_plan`、`verify_ubuntu_runtime`；Tools 只读 ISO 的完整校验复用
  `taovm_linux_media::verify_iso_file_cancellable`（与 xtask 同一实现，产品不依赖
  xtask）。

## 2. 应用层契约

```rust
// 只读；不创建磁盘/进程；会话对账可写回一条“进程已不在”的退出事实。
fn ubuntu_install_status(&self, id: MachineId) -> Result<UbuntuInstallStatus, ServiceError>;

// 启动：试用 / 安装 / 从系统盘启动。失败不得留下“正在运行”的观测。
fn start_ubuntu_session(&self, request: UbuntuStartRequest)
    -> Result<UbuntuInstallStatus, ServiceError>;

// Tools 只读 ISO 的显式用户入口：完整校验/取消/移除；失败或取消保留旧选择。
// 不自动执行介质、不自动挂载、不生成配对授权；不删除用户 ISO 或影响其他机器。
fn select_ubuntu_tools_media(&self, id: MachineId, iso_path: String)
    -> Result<UbuntuInstallStatus, ServiceError>;
fn select_ubuntu_tools_media_cancellable(
    &self,
    id: MachineId,
    iso_path: String,
    cancel: &CancelToken,
) -> Result<UbuntuInstallStatus, ServiceError>;
fn clear_ubuntu_tools_media(&self, id: MachineId)
    -> Result<UbuntuInstallStatus, ServiceError>;

fn stop_ubuntu_session(&self, id: MachineId, session: u64)
    -> Result<UbuntuInstallStatus, ServiceError>;
fn pause_ubuntu_session(&self, id: MachineId, session: u64)
    -> Result<UbuntuInstallStatus, ServiceError>;
fn resume_ubuntu_session(&self, id: MachineId, session: u64)
    -> Result<UbuntuInstallStatus, ServiceError>;

// 用户已确认系统中没有该 QEMU 后，写回 ExplicitAbandon。
fn abandon_ubuntu_session(&self, id: MachineId, session: u64, confirmed: bool)
    -> Result<UbuntuInstallStatus, ServiceError>;
```

`WorkbenchBackend` 对这组方法的默认实现是“未接入”：新装配必须显式覆盖，避免
默认值被当成可用。`UbuntuInstallGateway` 只有同一组语义，供将来 CLI/MCP 使用。

`UbuntuInstallStatus.can_trial/can_install/can_continue` 是后端复核后的结论，
界面不得自行推导。`install_blocker` 说明为什么不能安装（当前只有“已有系统盘”）。
`tools_media: Option<UbuntuToolsMediaView>` 展示本机显式选择经完整校验后的文件名、
大小、ISO/清单完整 SHA-256、版本、manifest schema、`unsigned` 与固定“不证明发布者
身份”说明；`tools_media_blocker` 只描述选择记录/文件明显异常（不阻断试用/安装/
断网 Continue）；`can_select_tools_media/can_clear_tools_media` 在启动中、活动或
未确认会话时为 false，不结束任何进程。选择/移除是显式动作，Continue 启动前仍
重新完整校验，不信任缓存或介质自报身份。

## 3. 校验顺序（实现契约）

启动时必须按此顺序检查，任何一步失败都不得产生后续副作用：

1. `request.validate()`：安装容量在 8–4096 GB；
2. 系统家族与宿主：Windows x64 + Linux x86_64；
3. 机器修订号与调用方一致（防止对已变化的配置启动）；
4. 纯读复核：安装/试用镜像大小 + 流式 SHA-256（可取消）、运行时执行前闸门 +
   机器锁一致性；Continue+Tools 若存在 Tools 只读介质选择，按当前 schema 2 完整
   复核 ISO/旁挂摘要/包内固定规则并逐项比对选择记录，变化/缺失/取消均拒绝；无选择
   则不挂载；启动计划与 vars 摘要（不创建文件，不写盘）；
5. 取得 `ubuntu/session.lock` 独占锁（fs2，与 P04 锁同机制）；被持有时按
   “可能已有进程”拒绝；
6. 锁内重读许可并判定空闲（无 PID / 已不在 / 未知三态，见 §5.1）；
7. 写 `Launching` 意图（`spawn_intent=false`）；写失败则不创建任何数据文件；
8. 磁盘：试用不碰盘；安装按 `DiskProvenance` 新建或（仅 `Unused` 且容量相同）
   原样沿用；从系统盘启动要求 `Used`/`PossiblyUsed`；`Unknown` 一律拒绝；
9. 独立 vars 副本（首次 `create_new` 复制）；摘要变化时回写许可；
10. 文件身份：安装/Tools ISO 与系统盘不得是同一真实文件（`same-file`），系统盘
    必须在 `disks/`，ISO 不得在机器目录内；Tools ISO 还必须在 Q35 独立固定只读
    CD-ROM 盘位 `ide.2`（`tools-cd0`），启动顺序固定 `order=c` 且无 bootindex；
11. 写 `spawn_intent=true`；从此即使崩溃，盘也不再被视为空盘；
12. spawn、记录 PID 与启动时间（读不到则保留 `None`）、写 `Running` 许可、
    QMP 握手、绑定控制台；
13. 只有全部成功才向调用方返回 `Running` 事实；机锁在返回时释放。

`WorkbenchBackend` 层在启动前额外登记“数据根写入者”，与同卷下载/托管复制、
macOS 安装互斥（见业务文档 §4.1）；失败立即解除登记。启动还会调用
`ensure_no_snapshot_run`，并在登记时取得每机 OS 锁（与 P21b 快照复制、P04
生命周期操作同一把锁）；快照源闸门反向检查未结算的 Ubuntu 许可（见业务文档 §4.2）。

### 3.1 Ubuntu Continue+Tools 的启动接线（P12/P20 A）

只有 Linux x86_64、`Continue` 且有效投影配置同时满足 `guest_tools=true` 和
`ubuntu_tools_network=true` 才走这条接线；试用、安装和未启用受限通道的 Continue
维持 `-nic none` 且不写领域会话。旧记录缺少 `ubuntu_tools_network` 时默认 false，
不会因旧 `guest_tools=true` 静默接入。默认 Linux x64 网络仍是「断开」；受限网卡
固定 `virtio-net-pci,netdev=ubuntu-tools,mac=52:54:00:12:34:56,romfile=`（空 `romfile=`
禁用启动 ROM，无需网络启动，不引入外部固件；固定 MAC 保持硬件身份稳定），网络
保持 `restrict=on,ipv6=off`。Tools 只读 ISO 是独立显式选择：仅有上述配置不会
隐式挂载；已选且复核通过时在 Continue 额外追加固定只读 CD-ROM
`-drive file=<tools.iso>,media=cdrom,format=raw,readonly=on,if=none,id=tools-cd0`
与 `-device ide-cd,bus=ide.2,unit=0,drive=tools-cd0`（Q35 系统盘仍 ide.0、安装介质
ide.1；不从光盘引导、无 bootindex、不自动执行/授权）。管理器顺序：

1. 校验状态/镜像/运行时/host 预检后取得 Ubuntu 数据根租约，并用
   `preview_ubuntu_launch` 原子读取实际启动配置与 `pending` 快照；Continue+Tools
   在启动读取阶段持 `ubuntu_tools_media_lock` 读取本机选择记录并完整复核，启动
   标记期间禁止选择/移除/配置写入；
2. `GuestInteropService::prepare_ubuntu_listener(id)` 预绑定并持久化固定
   `127.0.0.1:<port>`（避开已配置端口转发），此时没有 HostAuthority、不开启配对；
   所有启动模式（含断网 Continue/试用/安装）从读取投影前持有进程内“正在启动”
   标记，并拒绝启动期间的配置/放弃待生效写入；
3. `MachineService::begin_ubuntu_session_with_snapshot` 为请求修订预留领域
   `Starting` 代次并返回与投影一致的 `launch_spec` 和启动快照；
4. 把该代次与 `tools_host_port` 交给 Ubuntu 引擎固定模板生成 argv（引擎会话号 =
   领域代次，参数使用投影后的 CPU/内存），启动 QEMU；
5. 真实启动成功后 `RunSessionAuthority::confirm_live(id, gen)`，再以启动快照
   确认领域 `Running` 与已验证 `RunSession`（并发新增 pending 不提交）；
6. `guest.ensure_listening(id)` 接管预绑定端口启动监听（不开启配对窗口）；
7. 不创建领域会话的试用/安装/断网 Continue 在引擎启动成功后按启动快照提交
   `pending`（重复提交幂等）；只提交仍与当前 pending 完全相同的快照项，已放弃
   或被立即生效新配置覆盖的旧项跳过，不覆盖新值/不复活旧值；
8. 启动任何一步失败都释放预绑定监听；仅引擎实际无本代次会话时回滚领域
   `Starting`，终态失败只按实际退出/未确认回收写 `Stopped/Crashed/Unknown`，不伪造终态。

状态刷新/观测/恢复识别进程内“正在启动”标记与该代次工具会话登记，不把预留
`Starting` 当作重开遗留；没有领域会话的 Ubuntu 试用/安装/旧 Continue 由通用
`observe_machine`/`recover_machine` 查询引擎，运行/未确认时返回错误而不会伪造
已停止。领域不变量强制 `ubuntu_tools_network` 为真时 `guest_tools` 必须为真，
关闭 Tools 同步清除通道位。

自然关机/用户停止/崩溃/未确认回收通过 `UbuntuTerminalObserver` 终态桥处理：先
`terminate` 同一代次授权，再按代次关闭来宾通道并结算领域（正常终态 `Stopped` 或
`Crashed`，未确认回收 `Unknown`）；`stop/abandon` 路径做同样兜底。重开后
`observe_machine`/`recover_machine`/`abandon_unconfirmed_run` 也按 Ubuntu 许可对账
领域会话，进程不在则结算、身份未知保持 `Unknown`，不再永久卡住。暂停/继续同步
领域 `Paused/Running`。真实配对仍只能在用户主动点击后经 `begin_pairing` 开启，
控制面/CLI/MCP 没有绕过入口。

## 4. 目录与文件

```text
<data-root>/
├── machines/<uuid>/
│   ├── machine.json / runtime.lock     P04 投影（本模块不修改）
│   ├── firmware/uefi-vars.fd           本机独立 NVRAM 副本
│   ├── disks/system.raw                本机独立系统盘（稀疏 raw）
│   └── ubuntu/
│       ├── session.json                运行许可
│       ├── tools-media.json            本机 Tools 只读 ISO 显式选择与封存摘要
│       ├── session.lock                跨进程机锁（fs2，零字节协调文件）
│       ├── engine.stderr.log           QEMU 标准错误（由进程层搬运）
│       └── console/{,shots}            控制台临时帧与截图
└── runtimes/<install_rel>/             受信运行时（QEMU + EDK2）
```

许可中只保存相对路径（`runtime_rel`、`disk_rel`），数据根可整体搬移。

## 5. 错误码映射

| 执行器错误码 | 应用层 | 含义 |
|---|---|---|
| `WhpxUnavailable` | `EngineFailed` | 宿主确认未通过，明确未执行 |
| `DiskSpaceInsufficient` | `InvalidState` | 空间不足，未创建磁盘 |
| `MachineExists` | `InvalidState` | 已有系统盘且不能证明未使用，拒绝覆盖 |
| `MediaNotReady` | `InvalidState` | 系统盘可证明为空，拒绝“从系统盘启动” |
| `MediaFileMissing` | `InvalidState` | 没有系统盘（启动路径） |
| `MediaReceiptMismatch`（Tools ISO 复核失败） | `ImageRejected` | 未通过当前 schema 2 完整校验/与选择记录不一致，不挂载 |
| `InvalidPath` / `InvalidInput`（Tools 选择） | `InvalidRequest` | 非绝对路径、非 ISO 或非 Continue+Tools 组合被拒 |
| `PathConflict` / `StateCorrupt`（Tools 记录/身份） | `InvalidState` | 记录损坏、ISO 在机器目录或与系统盘同文件 |
| `LaunchAlreadyPending` / `MachineBusy` | `InvalidState` / `OperationInProgress` | 已有会话或进程 |
| `LaunchNotReconciled` | `EngineUnverified` | 无法证明上次运行已结束 |
| `Runtime*` | `RuntimeUnavailable` | 运行时缺失/被替换/未批准 |
| `Ipsw*`（复用镜像错误码） | `ImageStaleBinding` | ISO 缺失/被替换/摘要不符 |
| `Cancelled` | `Cancelled` | 用户取消，未执行 |
| 其它 | `EngineFailed` | 未分类失败，保留原始文本 |

`UbuntuStartFailure.may_have_started == true` 时一律映射为
`EngineUnverified`：界面不能说“明确未执行”。

## 5.1 运行许可与身份

`ubuntu/session.json` 的 `process_start_time` 是**可选**字段：刚 spawn 的子进程可能
读不到启动时间。跨进程对账使用单一判定函数，只有两种情况算“已不在”：该 PID 不
存在，或两侧启动时间都可读且不同。其余（无 PID、进程表不可读、PID 存在但时间
缺失）一律为“未知”：不写退出、不释放启动权限、不允许放弃。因此写入端不需要
保证时间必定可读，但**绝不能**把缺省当成“时间不同”。

`disk_rel`、`disk_gib` 与 `disk_prior` 一起判断系统盘归属：`DiskProvenance` 只看
许可里的 prior，本次尝试只能升级（PID → `Used`；spawn 意图 → 至少 `PossiblyUsed`），
不会因一次失败的 Continue 把已用盘降级成空盘——`Unused`（意图已写、spawn 意图
未写、无 PID）可无损重试且必须容量相同；`PossiblyUsed`（已写 spawn 意图但无 PID）
不重装、可尝试从该盘启动；`Used`（记录过 PID）正常使用；`Unknown`（无许可、
非本盘或无归属记录）既不重装也不启动。

放弃入口先经 `abandon_precheck`（与放弃写入共用同一判定）：只有 `Allowed` 时
界面才提供按钮；`NotNeeded`/`Blocked` 带准确原因返回。跨进程机锁同样覆盖放弃，
避免与启动交错。

## 6. 控制台接入

`ManagerBackend::console_owner` 的路由顺序是：P09 安装会话 → Ubuntu 会话 →
macOS 正常运行会话。三者共用 `taovm_console::ConsoleHub` 与同一路 QMP；Ubuntu
会话的控制台阶段文案是“Ubuntu 控制台”。`console_request_stop` 只对 P09 安装
任务有效；Ubuntu 与 macOS 正常运行都必须回机器页操作，避免绕过代次与会话编号。

## 7. 隔离测试

`crates/taovm-install/src/ubuntu/` 用隔离临时目录与项目内 QMP 夹具：

- 合成 ISO：写入随机字节并计算真实 SHA-256，验证摘要不符被拒；
- 合成运行时：`UbuntuEngine::with_test_runtime` 注入 `UbuntuRuntimeSource`，
  QEMU 指向 `tests/qemu_fixture.rs` 由当前 profile 的 example 目标构建到
  `examples/qemu_fixture<EXE_SUFFIX>` 的真实子进程（不是真实 QEMU）。测试不扫描
  `deps/qemu_fixture-<hash>.exe`，避免旧缓存中缺少新 QMP 命令的替身被误选；
- 覆盖：试用启动→观测→停止、旧会话编号拒绝、无控制台句柄拒绝、WHPX 未确认
  零副作用、容量闸门、已有磁盘不覆盖、从系统盘启动缺盘拒绝、放弃需确认、
  vars 只复制一次且保留来宾写入；
- 本轮新增：Tools ISO 选择 -> 启动前复核 -> 取消/失败保留旧选择 -> 移除不删 ISO、
  按机器目录隔离、损坏记录拒绝、ISO 内容篡改/超过大小/相对路径/机器目录内文件
  拒绝；Continue+Tools 固定只读 CD 槽位 `ide.2`/`tools-cd0`、Q35 单系统盘、
  `order=c` 禁止光盘引导、禁止 bootindex/角色交换/去只读/换总线；非 Continue 或
  缺介质时引擎在写许可/建盘前拒绝；manifest schema 2/unsigned 提示与取消独立错误
  回归。既有身份判定、盘决定、文件身份、机锁与崩溃恢复回归保持通过。
- 真实 QEMU/WHPX、真实 Rock Ridge 挂载、网络隔离、来宾 TLS 配对与 keyring 仍未
  实机验证，不能把离线通过写成可用。

真实 QEMU、真实 ISO 与来宾验收由主控在实机执行；离线测试不加载固件/磁盘。

## 8. 未实现（接入方不要假设）

- CLI/MCP 尚未暴露这组方法（`WorkbenchBackend` 已具备，控制通道的 dispatch
  需要单独的任务单）。
- 没有“删除系统盘”“重装到同一台机器”的产品动作。
- 没有安装完成检测（不解析串口、不读来宾文件系统、不查 UEFI 启动项）。
- Windows 来宾与 Linux ARM64 不在范围内。
- Ubuntu Continue+Tools 的真实 QEMU `guestfwd + restrict=on` 参数接受性、隔离语义
  （外网/LAN/其它宿主服务阻断）、真实固定 Tools CD 槽位挂载与真实来宾配对尚未
  验证；本轮只提供固定模板、预绑定端口时序、共享 schema 2 校验与合成/回环回归。
  一次性无盘隔离子探针由主控另行审查运行。
