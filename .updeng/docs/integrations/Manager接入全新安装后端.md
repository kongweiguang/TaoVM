<!-- @author kongweiguang -->

# 接入全新安装执行后端（Manager → taovm-install）

本文自包含地说明桌面产品如何调用 `taovm-install`。接入方不需要读内部源码；但必须保留所有显式授权、现场复核和错误语义。

## 1. 依赖方向与装配

```text
taovm-ui → taovm-application ← taovm-manager → taovm-install
                                              → taovm-restore
                                              → taovm-stambha
                                              → taovm-images
```

- `taovm-ui` 只依赖 `taovm-application`，不得引用 `taovm-install`、`taovm-restore` 或 `taovm-stambha`。
- `taovm-manager` 是唯一装配点：后台线程拥有 `PreparedInstall` 与 `InstallCancelToken`。
- 架构门禁已把 `taovm-install` 加入成员、依赖边与直接依赖允许清单。

## 2. 应用层契约

```rust
use taovm_application::install::{
    InstallConsent, RestoreInstallObserver, RestoreInstallRequest, RestoreInstallResult,
    RestoreInstallStatus, RestorePostInstallTarget,
};
use taovm_application::{CancelToken, ServiceError};

// 1) 读取唯一状态：准备、介质回执、进程对账。
let status: RestoreInstallStatus = backend.restore_install_status(machine_id)?;

// 2) 通过 start_allowed() 或 retry_allowed() 选择动作。
// 用户确认并点击提交按钮后，才从当前状态构造请求。
let consent = InstallConsent::new(apple_terms, network_signing, trusted_source);
let mode = status.mode.expect("已准备记录应带模式");
let retry = status.retry.map(|offer| offer.confirmation(machine_id, mode));
let phase = status.retry.map(|offer| offer.phase).or(status.start_phase)
    .expect("可提交的动作必须有阶段");
let request = if phase.is_post_install() {
    RestoreInstallRequest::continue_post_install(
        machine_id,
        mode,
        RestorePostInstallTarget {
            phase,
            preparation_revision: status.preparation_revision.expect("当前记录修订"),
        },
        retry,
    )
} else {
    RestoreInstallRequest::new(machine_id, mode, consent, retry)
};

// 3) 后台执行；observer 必须只做轻量记录。
let cancel = CancelToken::new();
let result: RestoreInstallResult =
    backend.run_restore_install(request, &cancel, observer)?;
```

`InstallConsent::new` 的三个布尔值来自用户在本次界面的实际勾选。恢复重试还需单独勾选风险。勾选仅更新草稿，按钮提交才构造执行请求。安装后按钮确定启动目标，绑定阶段和修订，使用原系统盘。重试请求使用 `offer.confirmation(machine_id, mode)` 绑定机器、模式、修订、阶段和尝试号。

## 3. 状态字段

| 字段 | 语义 | 界面约束 |
|---|---|---|
| `recovery_exists` | `recovery/` 是否存在 | false 时只展示预检/准备入口 |
| `mode` / `mode_label` | 持久化恢复模式 | 未记录时显示“未记录”，不默认推荐 |
| `stage` / `stage_label` | P09 状态机阶段 | 只显示一次，不另建摘要卡 |
| `next_action` | 状态机下一步文案 | 不要从阶段自行推断更激进的动作 |
| `installation_label` | 系统状态 | 区分介质已制作、系统已恢复待设置和“已安装就绪” |
| `start_phase` | 状态机提供的普通启动阶段 | 终态和待对账状态没有普通启动动作 |
| `post_install_phase` / `post_install_interrupted` | 原盘恢复证据及已结算的中断 | 控制“继续首次启动 / 继续设置”提示 |
| `media_ready` / `media_label` | 介质回执是否存在 | 介质已制作不等于可跳过恢复门禁 |
| `media_receipt_sha256` | 回执摘要 | 只显示短哈希或详情 |
| `digest_verified` / `image_sha256` | 准备时实际流式核对 | 重开不重新扫描 25 GiB |
| `preparation_state` / `changes` | 未完成安装的准备快照一致性 | `Changed`/`Blocked` 禁止开始。`Ready` 通过身份检查后为 `Current`，变更列表为空 |
| `reconciliation` / `reconciliation_detail` | 进程对账 | `Launching`/`OrphanRunning`/`Unknown` 阻断新启动 |
| `may_launch` | 是否可安全启动 | 不代替 `preparation_state`/`active` 检查 |
| `retry` | 显式重试提议 | 必须用 `offer.confirmation(...)` 二次确认；旧尝试号/修订会被拒绝 |
| `pending_launch` | 无法证明的启动许可 | 仅 `can_abandon` 时显示安全放弃入口；绑定 permit 与准备修订 |
| `active` / `progress` | 本进程内任务 | 运行中只显示取消，不显示第二个开始 |
| `notes` | 附加说明 | 不写凭据或完整路径 |

`RestoreInstallStatus::start_allowed()` 与 `retry_allowed()` 组合后端动作、目录、一致性、进程对账和活跃任务门禁。界面使用这两个方法决定当前可提交的动作。

读取 `Ready` 状态时，后端核对 `machine_id`、P04 机器标记和恢复目录边界。保存端口或正常启停带来的新修订属于当前配置，安装记录保留准备时的快照。`Ready` 的安装动作关闭，正常启动按运行引擎的门禁判断。此前各阶段的安装执行与对账仍用 `verify_unchanged` 核对准备快照。

## 4. 管理器侧复核顺序

`ManagerBackend::run_restore_install` 的顺序不可交换：

1. 实际恢复检查三项授权。安装后请求仅授权原盘启动。
2. 机器存在、未运行、恢复目录存在、准备快照为 `Current`。
3. 先执行一次 `reconcile`；`Launching`/`OrphanRunning`/`Unknown` 直接返回 `RestoreInstallBlocked`，不进入 `drive`，也不重复开盘。
4. 注册本进程会话；同机已有任务返回 `OperationInProgress`。跨进程由 recovery OS 锁兜底；不同机器可独立进行。
5. 构造绑定机器/模式的 `InstallAuthorization`。
6. 解析已登记运行时副本、镜像库当前引用与实时来源证据；记录的运行时/IPSW 路径必须与当前引用一致。
7. 现场宿主探测（含一次临时空 WHPX 分区自检）与 `PreparedInstall::open`。
8. 在恢复锁内核对下一动作、安装后目标和重试确认。只有状态机给出制作介质动作、请求具有介质授权时才能制作，并执行原有哈希、来源及空间校验。
9. 启动前再次探测宿主。使用现有介质时按阶段校验回执、盘身份及空间。空间不足或取消在启动许可提交前返回。
10. `drive_with_defaults` 自动衔接恢复/首次启动/设置助理；`retry_required` 不自动重跑。
11. 结果返回后重新读取持久化状态；界面以状态为准，不把结果对象当第二份状态；每台机器独立保存任务，完成回写按 machine id，不按当前选中。

## 5. 取消与重开

- UI 的“取消安装”只调用 `CancelToken::cancel()`；管理器通过桥接线程把它转给 `InstallCancelToken`。
- 恢复阶段先记录停止请求，再按 `Child` 句柄停止 QEMU，最后写回 `Stopped`；任务在写回前保持 Running。
- 发布/提交状态不可取消；迟到的取消由执行层说明，不删除已发布文件。
- 重开工作台先调用 `restore_install_status`；`reconcile` 只修正“进程已不在”的观测，不生成 permit、不启动进程。
- `taovm-ui` 每台机器独立保存状态、预检、准备、无盘检查、安装、进度与确认；切换机器不会把 A 的完成写进 B，也不会丢失 A 的取消入口或准备结果。
- 宿主探测：不同机器可独立预检/安装；只有临时 WHPX 分区自检在探测瞬间串行。
- `Launching`/`OrphanRunning`/`Unknown` 不允许新启动；没有原句柄不得按 PID 终止。`Launching` 或旧状态无启动时间时可使用 `abandon_restore_launch`：只有其他机器运行会话同时绑定 PID、启动时间与同一已知运行时才能排除对应候选；同名但映像不可读或归属不明一律 fail closed。
- 用户确认重试后，请求带 `offer.confirmation(...)`。安装后进程已结算且没有启动故障证据时，可以从持久化阶段继续，尝试号继续递增。恢复与已确认为启动失败的重试仍受上限约束。

## 6. 错误映射

| 场景 | 应用错误码 |
|---|---|
| 三项授权未齐 | `TAOVM_APP_RESTORE_INSTALL_AUTHORIZATION_REQUIRED` |
| 无恢复目录、机器变化、进程未对账、并发会话 | `TAOVM_APP_RESTORE_INSTALL_BLOCKED` |
| 已有后台任务 | `TAOVM_APP_OPERATION_IN_PROGRESS` |
| IPSW/运行时/回执/来源不符 | `TAOVM_APP_RESTORE_INSTALL_FAILED`（消息带 P09 稳定原因） |
| 用户取消 | `TAOVM_APP_CANCELLED` |
| 状态机要求重试 | 返回 `Ok(RestoreInstallResult { retry_required: true, .. })`，不自动重试 |
| 状态机失败或阻断 | 结果 `stage` 保留终态，`fault` 优先显示持久化原因；活动记录为失败，重开状态的下一步保留诊断 |

错误对象带 `hint`；UI 展示原因与下一步，不自动重试破坏性动作。

## 7. 线程与关闭保护

- `restore_install_status` 可在 UI 的后台执行器调用；它会短暂取得 recovery 锁做对账。
- `run_restore_install` 必须由单一后台 worker 线程拥有；不要跨线程共享 `PreparedInstall`。
- 安装运行期间，主窗口关闭必须被阻止并提示先取消/等待；settings/wizard 不应操作同一机器。
- 管理器在任务期间拒绝改名、改配置、启动、绑定运行时、准备恢复、无盘检查与绑定镜像的移除/重定位/重新校验。
- 不持久化 Apple 账号、令牌或凭据；结果只保留阶段、PID、退出码、哈希与清理状态。

## 8. 控制通道中的接入边界（P15b）

- `WorkbenchBackend::restore_install_status` 经控制通道映射为只读 `install_status`（参数 `vm_id`）；返回阶段、介质回执、对账结果与下一步，不返回恢复目录或媒体路径。
- `run_restore_install`、`abandon_restore_launch` 与破坏性重试 **不** 映射为控制操作：控制通道无法表达逐项授权与具体尝试号确认；`install_start`/`install_retry` 不在目录内。
- 控制通道与桌面共用同一个管理器实例（数据根实例锁），且恢复目录 OS 锁仍按机器互斥：同一机器不可能同时由 CLI/MCP 和界面启动两个安装。

## 9. 已验证与未验证

已运行：`taovm-install` 70 项、`taovm-manager` 51 项、`taovm-ui` 55 项、`taovm-stambha`/`taovm-restore`/`taovm-application`/`taovm-desktop`/`xtask` 相关测试，`cargo fmt --all -- --check`、workspace clippy `-D warnings` 与 `cargo xtask architecture`。本轮返工未重新运行完整 `cargo xtask ci`；由主控复跑。P15b 已把 `install_status` 接成只读控制操作（见上文）；全仓 `cargo test --workspace` 1249 项通过，`cargo xtask ci` 未在本阶段执行。

未验证：真实介质制作、真实 QEMU/WHPX/首帧/设置助理、真实 Apple 签名、原生窗口在 790×600/1280×800 下的布局与取消时序。接入方不得把单元测试或合成夹具当作真实安装已成功。
