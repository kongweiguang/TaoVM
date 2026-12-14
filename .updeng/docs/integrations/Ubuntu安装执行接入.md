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
```

- 视图只调用 `WorkbenchBackend`；它不链接 `taovm-install`、`taovm-stambha`，
  也不接触 QMP、进程或磁盘（`cargo xtask architecture` 会拒绝 UI 源码导入）。
- 应用层类型在 `taovm_application::ubuntu`：`UbuntuInstallStatus`、
  `UbuntuStartRequest`、`UbuntuSessionView`、`UbuntuInstallGateway`。它们没有
  “已安装”字段——产品无法证明来宾安装完成。
- 执行器在 `taovm_install::ubuntu`：`UbuntuEngine`、`UbuntuStartRequest`、
  `UbuntuSnapshot`、`UbuntuRunRecord`、`build_boot_plan`、`verify_ubuntu_runtime`。

## 2. 应用层契约

```rust
// 只读；不创建磁盘/进程；会话对账可写回一条“进程已不在”的退出事实。
fn ubuntu_install_status(&self, id: MachineId) -> Result<UbuntuInstallStatus, ServiceError>;

// 启动：试用 / 安装 / 从系统盘启动。失败不得留下“正在运行”的观测。
fn start_ubuntu_session(&self, request: UbuntuStartRequest)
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

## 3. 校验顺序（实现契约）

启动时必须按此顺序检查，任何一步失败都不得产生后续副作用：

1. `request.validate()`：安装容量在 8–4096 GB；
2. 系统家族与宿主：Windows x64 + Linux x86_64；
3. 机器修订号与调用方一致（防止对已变化的配置启动）；
4. 纯读复核：镜像大小 + 流式 SHA-256（可取消）、运行时执行前闸门 + 机器锁
   一致性、启动计划与 vars 摘要（不创建文件，不写盘）；
5. 取得 `ubuntu/session.lock` 独占锁（fs2，与 P04 锁同机制）；被持有时按
   “可能已有进程”拒绝；
6. 锁内重读许可并判定空闲（无 PID / 已不在 / 未知三态，见 §5.1）；
7. 写 `Launching` 意图（`spawn_intent=false`）；写失败则不创建任何数据文件；
8. 磁盘：试用不碰盘；安装按 `DiskProvenance` 新建或（仅 `Unused` 且容量相同）
   原样沿用；从系统盘启动要求 `Used`/`PossiblyUsed`；`Unknown` 一律拒绝；
9. 独立 vars 副本（首次 `create_new` 复制）；摘要变化时回写许可；
10. 文件身份：ISO 与系统盘不得是同一真实文件（`same-file`），系统盘必须在
    `disks/`，ISO 不得在机器目录内；
11. 写 `spawn_intent=true`；从此即使崩溃，盘也不再被视为空盘；
12. spawn、记录 PID 与启动时间（读不到则保留 `None`）、写 `Running` 许可、
    QMP 握手、绑定控制台；
13. 只有全部成功才向调用方返回 `Running` 事实；机锁在返回时释放。

`WorkbenchBackend` 层在启动前额外登记“数据根写入者”，与同卷下载/托管复制、
macOS 安装互斥（见业务文档 §4.1）；失败立即解除登记。启动还会调用
`ensure_no_snapshot_run`，并在登记时取得每机 OS 锁（与 P21b 快照复制、P04
生命周期操作同一把锁）；快照源闸门反向检查未结算的 Ubuntu 许可（见业务文档 §4.2）。

## 4. 目录与文件

```text
<data-root>/
├── machines/<uuid>/
│   ├── machine.json / runtime.lock     P04 投影（本模块不修改）
│   ├── firmware/uefi-vars.fd           本机独立 NVRAM 副本
│   ├── disks/system.raw                本机独立系统盘（稀疏 raw）
│   └── ubuntu/
│       ├── session.json                运行许可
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
| `MediaFileMissing` | `InvalidState` | 没有系统盘 |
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
- 本轮新增：身份判定矩阵与“活 PID + 缺启动时间”回归（真实当前进程 PID）、
  空盘拒绕继续启动、盘决定矩阵、ISO 角色伪装/去只读/同文件双角色/重复设备、
  未知 `-drive` 键、硬链接与旁路盘的文件身份闸门、机锁竞争与释放、意图写入
  失败零盘创建、崩溃窗口（未写 spawn 意图）可标记结束且盘仍可证明未用、失败
  Continue 不降级已用盘、无 PID 且有同映像进程时拒绝放弃（扫描注入、结果确定）。

真实 QEMU、真实 ISO 与来宾验收由主控在实机执行；离线测试不加载固件/磁盘。

## 8. 未实现（接入方不要假设）

- CLI/MCP 尚未暴露这组方法（`WorkbenchBackend` 已具备，控制通道的 dispatch
  需要单独的任务单）。
- 没有“删除系统盘”“重装到同一台机器”的产品动作。
- 没有安装完成检测（不解析串口、不读来宾文件系统、不查 UEFI 启动项）。
- Windows 来宾与 Linux ARM64 不在范围内。
