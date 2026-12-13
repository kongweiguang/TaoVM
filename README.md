<!-- @author kongweiguang -->
# TaoVM

目标支持 Windows 与 macOS 宿主、多操作系统客体、桌面融合与本地 AI 自动化的原生虚拟机工作台。产品与仓库统一使用 TaoVM 名称。本目录是独立 Git 仓库，位于外层工作区的 `code/taovm/`。

本仓库不重复记录阶段状态。阶段划分、验收条件与唯一进度表见外层[实施计划](../../TaoVM-实施计划.md)与[实施进度](../../TaoVM-实施进度.md)；两份文件不在本仓库内。下文能力均为目标，未在真实环境验证前不承诺可用。

## 当前实现（P04 领域与持久化）

P04 完成领域模型、共用用例、SQLite 仓储、任务状态与恢复，但仍未接入运行引擎和 GPUI。当前构建不能启动、暂停或关闭虚拟机；`NoEngine` 对所有引擎操作返回“不可用”。

P04 已实现：

- `taovm-domain`：强类型 UUID、结构化错误；配置/待生效/观测/会话/租约/任务/能力/运行时锁分离；macOS ARM、Windows、Linux 宿主矩阵与资源、桥接校验；立即/下次启动/关机后/不可修改四类生效规则；运行中延迟修改只在成功启动后应用；任务两阶段取消与中断恢复。
- `taovm-application`：桌面、CLI、MCP 共用的 `MachineService`；修订号 CAS、启动代次校验、单控制租约、协作取消；每台机器持有 OS 级会话锁，其他连接不能 recover/observe/start 活跃会话；独立观测不能改写进行中的启动/停止/暂停；引擎事实与并发配置写入冲突时重读合并；确定未执行的失败回退，结果未知时保留意图并可用 `recover_machine` 同会话转入对账。
- `taovm-infrastructure`：SQLite WAL 单权威；独立 UUID 目录、`.taovm-machine` 标记；`machine.json` 与 `runtime.lock` 在数据库写事务内原子生成，跨连接按写锁串行；`open_with_recovery` 返回投影修复报告；`locks/` 下的 OS 文件锁随进程崩溃自动释放；陌生目录、链接/重解析点、越界路径、外来数据库、未知格式均被拒绝且不删除；单条损坏记录不遮蔽其他机器；运行时多版本并存，机器锁不被新版本覆盖。
- `xtask`：新增成员、lib-only 目标、层依赖白名单、源码越层导入扫描；UI/desktop 可依赖应用与领域，但不得依赖基础设施。

P03 已实现（未改动）：

- Rust 2024 workspace，Windows x64 上编译与门禁通过。
- `taovm-desktop` 原生窗口生命周期代码：创建失败时退出码 1，最后一个窗口关闭时请求退出。
- `taovm-ui` 自定义标题栏、240px 可收起侧栏、搜索与单一空态、状态栏、浅色/深色/跟随系统、关于与“新建虚拟机”说明弹窗。
- 快捷键已注册：侧栏、搜索、外观、关于、Esc 清除搜索。

未实现：虚拟化引擎、镜像库、任务执行器、CLI/MCP 可执行程序、GPUI 与 P04 用例接线、设置页、外观持久化、侧栏拖动调宽、WebView。点击“新建虚拟机”仍只显示 P03 说明。

未验证：可见窗口、视觉与窄屏布局、DPI、焦点链、创建失败分支、最后窗口关闭后的进程退出（P03 由主控验收）；P04 的领域与存储行为只在单元/集成测试和本机临时数据目录中验证，未经真实引擎、真实界面或用户数据验收。

## 开发与门禁

Windows x64 是当前验收平台；macOS 是目标平台，P03 未验证。Rust edition 2024，workspace `rust-version = "1.95"`（默认 stable 实际通过；清单中的 1.98 基线未通过 `rust-toolchain.toml` 固定）。`gpui-pre =0.3.14`、`gpui-kit =0.11.0` 固定，`Cargo.lock` 提交。

```powershell
cargo run -p taovm-desktop
cargo run -p taovm-desktop -- --check
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo xtask architecture
cargo xtask ci
```

`cargo xtask ci` 串行执行 fmt、Clippy、测试、架构检查、桌面构建和无窗口 `--check`；任一步失败即停止并保留退出码，不递归 xtask。架构门禁读取真实 `cargo metadata` 与 `Cargo.lock`，按包名而非别名判断依赖；`[patch]`/`[replace]` 与 `.cargo/config.toml` 用 TOML 语义解析；GPUI 家族（含 `gpui`、`gpui-pre-*`、`gpui-kit-*`、`gpui-base`、`gpui-component`）只允许 UI crate 直接依赖。P04 增加领域/应用/基础设施成员、lib-only 目标、每层直接依赖白名单与源码越层扫描；UI/desktop 可向下依赖应用与领域，但不得依赖基础设施。

P04 的 SQLite 通过 `rusqlite 0.43`（MIT）以 bundled 方式引入，内含 SQLite（public domain），Windows 与 macOS 使用同一版本；`uuid 1`（Apache-2.0/MIT）只用于强类型标识；`fs2 0.4`（MIT/Apache-2.0）提供进程崩溃自动释放的 OS 文件锁。首次构建会编译 SQLite，耗时高于纯 Rust crate。核心用例可用 `cargo test -p taovm-domain -p taovm-application -p taovm-infrastructure` 单独验证。

| 操作 | Windows 快捷键 |
|---|---|
| 收起 / 展开侧栏 | `Ctrl+B` |
| 聚焦搜索 | `Ctrl+F` |
| 循环切换外观 | `Ctrl+Shift+L` |
| 关于 | `F1` |
| 清除搜索 / 关闭弹窗 | `Esc` |

窗口最小 560 × 360 逻辑像素；宽度低于 860 收窄留白，高度低于 560 缩小空态图标并隐藏底部提示。侧栏收起后 `Ctrl+F` 的代码路径是先展开、在输入重新渲染后聚焦，此焦点链未实机验证；搜索词不显示在空态正文，避免超长词撑破布局。关于弹窗按窗口尺寸限制宽度并滚动正文。以上为代码和单测行为，视觉、焦点链、DPI 仍需主控验收。

主控验收：

1. 运行 `cargo run -p taovm-desktop`，检查标题栏、侧栏、空态与状态栏。
2. `Ctrl+B` 收起后按 `Ctrl+F`，确认侧栏展开、搜索获得焦点且后续输入不被吞；`Esc` 确认清空并回到工作台。输入超长搜索词，确认主区和按钮不被撑开。
3. `F1` 检查关于弹窗；缩到 560 × 360 检查按钮和弹窗不裁切。
4. `Alt+F4` 关闭最后一个窗口，确认进程退出；`--check` 退出码为 0 且不打开窗口。

创建失败与关闭退出目前是代码路径：`open_window` 出错立即 `exit(1)`，最后一个窗口关闭时调用 `quit`；两项均未在真实窗口失败/关闭中复现，需主控验收。

## 领域与持久化（P04）

详细已实现行为见[领域模型与持久化](.updeng/docs/business/领域模型与持久化.md)，取舍见[P04 设计](.updeng/docs/design/P04-领域与持久化设计.md)。

`MachineService` 是三个入口共用的用例接口。P05 接线时的最小组装：

```rust
// 先修复派生投影，再由应用层处理会话与任务的中断恢复。
let (store, projection_report) =
    taovm_infrastructure::SqliteStore::open_with_recovery(data_root)?;
let store = std::sync::Arc::new(store);
let service = taovm_application::MachineService::new(
    store.clone(),
    store.clone(),
    std::sync::Arc::new(taovm_infrastructure::NoEngine),
    std::sync::Arc::new(taovm_infrastructure::SystemClock),
    std::sync::Arc::new(taovm_infrastructure::FileOperationLock::new(
        store.data_root().clone(),
    )),
    taovm_domain::HostPlatform::WindowsX64,
);
let recovery = service.recover(&taovm_application::CancelToken::new())?;
```

- 数据目录内 `state.db` 是唯一权威；`machines/<uuid>/machine.json` 与 `runtime.lock` 是从已提交记录生成的投影，手工修改会在恢复时被覆盖并报告。
- 修改必须带 `expected_revision`；启停必须带当前 `generation`；控制租约只保证单写者，不是认证。
- 客户重启后活动会话变为“状态待确认”，租约释放；重新取得控制会重绑会话租约，观测确认后才能启动、暂停、继续或关机。“待确认”按可能仍在运行处理，危险配置变更仍被拒绝。运行中的会话由启动它的服务持有 OS 会话锁；其他连接不会把活跃启动/运行误判为孤儿。
- 未接引擎时能力全部为未验证，启动在调用引擎前即失败；不会出现虚假的“运行中”。引擎结果未知或响应不一致时保留意图，先调用 `recover_machine` 再观测；确定未执行的失败回退并允许重试。
- 运行时按版本并存，安装或激活新版本不改变既有机器锁；固件只随运行时锁更新，切换必须显式重绑，配置不能绕过摘要。
- 存储拒绝外来 SQLite 文件、未知格式、陌生机器目录、链接/重解析点（含数据根本身）与越界路径，不提供删除或迁移 API；单条损坏记录进入问题列表，不阻断其他机器。

上述行为由单元/集成测试覆盖，包括真实关闭重开后的接管与暂停/继续/关机、活跃启动/会话期间另一连接 recover/observe/start 被拒绝、持有者释放后恢复、两个独立 SQLite 连接的启动竞态、不确定启动/停止失败的同会话恢复、取消零写入、注入投影失败后恢复、损坏记录隔离、并发投影修订、运行时锁不漂移与原子写碰撞保留；仍未在真实引擎、真实 UI 或用户数据上验收。

## 能力矩阵

按计划第一章整理。同架构硬件虚拟化优先，跨架构模拟单独说明性能差异。

| 宿主平台 | Windows 客体 | Linux 客体 | macOS ARM64 客体 |
|---|---|---|---|
| Windows x64（首期实验基线） | QEMU + WHPX，目标 | QEMU + WHPX，目标 | Stambha + Reims vGPU，实验性，优先研究 |
| macOS Apple Silicon | Windows ARM + QEMU/HVF，后续 | Apple Virtualization 或 QEMU/HVF，后续 | Apple Virtualization，后续 |
| Windows ARM64 | 后续验证 | 后续验证 | 后续研究 |
| Linux | QEMU + KVM，后续 | QEMU + KVM，后续 | 暂不承诺 |

边界：

- macOS 客体只支持 ARM64，不投入 Intel macOS 客体；Windows 与 Linux 客体保留 x86_64 与 ARM64。
- 不自行分发系统镜像；不要求注册 TaoVM 账号，不依赖云端控制服务。
- 首期不建设插件市场，不提供云虚拟机售卖；插件化仅作内部能力注册。
- Apple 软件许可、硬件适用范围、Windows 授权和第三方驱动分发在发布前分别核验。

## 实验限制

Windows x64 上运行 macOS ARM64 是实验性技术路线，首条链路为 IPSW 全新安装。以下数据来自参考实现 Reims-Go 的 ARM 预览文档，只说明参考环境表现，不代表 TaoVM 已验证：

- 从 IPSW 安装至少需要数据目录 86 GiB 可用空间；若还要在客户端内下载约 25.6 GB 的 IPSW，建议预留 112 GiB 以上。空间不足时明确阻断，不擅自清理用户数据。
- 最低 12 GiB 内存，推荐 16 GiB 配 8 个 vCPU。配置 16G 时恢复环境可见约 8.9 GiB，安装完成后 macOS 可见物理内存约 9.6 GiB。
- 全新恢复加两次自动重启到设置助理，NVMe 上实测约 26 至 40 分钟；机械硬盘明显更慢，同一块慢速磁盘上不要并行多台恢复安装。
- 默认启用开发恢复模式：向 Apple 签名服务请求启动票据但跳过 FDR 设备配置，安装后没有 FDR 配置与激活记录。标准恢复在参考环境约 165 秒后于 `fdr_recover` 中止，返回 `AMRError: 53` 与 `INSTALL REFUSED`，尚不能区分虚拟设备被拒或网络代理中断。
- 设置助理静置约 11 小时后，来宾看门狗会复位并退出虚拟机；系统盘保持完整，可再次启动续作。
- 认证与 SEP/ACM 行为、GPU 加速与输入延迟、重复冷启动、长时间稳定性和许可合规均未在 TaoVM 中验证。上游 AMD 启动补丁不等于问题已解决，禁止把配置成功当作功能可用。

## 架构分层

目标分层见计划第八章。依赖自上而下，领域层不依赖 GPUI、Tokio 运行器、SQLite、QEMU 或 Win32。

- **入口层**：`taovm-desktop`（GPUI）、`taovm-cli`、`taovm-mcp`（本地 stdio）。
- **统一应用接口**：三个入口共用同一用例，不复制业务逻辑。
- **用户级会话管理器**：桌面窗口关闭后仍能观察和控制现有虚拟机。
- **Application**：`taovm-application`，用例、任务编排与长任务进度；只依赖领域与端口。
- **Domain**：`taovm-domain`，领域模型、状态机与规则；不依赖文件、进程、数据库、UI 或异步运行时。
- **Ports**：能力契约 `HostProbe`、`GuestRecipe`、`EngineProvider`、`MachineController`、`ImageInspector`、`DisplayProvider`、`InputProvider`、`NetworkProvider`、`GuestChannel`、`AppProvider`、`SnapshotProvider`；P04 已落地仓储、运行时注册、引擎、时钟与取消。
- **适配层**：`taovm-infrastructure`，宿主平台、运行引擎（QEMU/WHPX/HVF、Stambha/Reims vGPU、Apple Virtualization）、来宾系统配方、来宾协作（TaoVM Tools）、存储与运行时（SQLite、虚拟磁盘）。P04 只有 SQLite 与 `NoEngine`。

约定：首版静态注册内置实现，配合独立运行时进程与版本化协议；同一个系统配方可匹配不同引擎，同一个引擎也可服务多种配方。虚拟化命令、文件操作与系统调用不得直接写在 UI 回调中。模块按真实依赖逐步拆分，不预建空 crate。

## 交互约束

- 单主窗口工作台：默认 1280 × 800，适配 100% 至 200% DPI；侧栏 228 至 240px，可拖动与收起；只提供浅色、深色两套主题，支持跟随系统；不使用大面积装饰性渐变、无意义卡片和过度阴影。
- 新建虚拟机使用独立的四步窗口：操作系统 → 安装镜像与版本 → 硬件配置 → 确认与预检。系统类型与具体镜像版本分离，创建后可修改适用配置。
- 编辑配置在详情页按分类导航与搜索；更多操作为锚定下拉菜单；右键使用原生上下文菜单；重命名内联编辑；虚拟机桌面与单个应用各用独立原生窗口。
- 菜单、快捷键、CLI、MCP 必须调用同一个应用用例，不允许不同入口各自实现。
- 每项配置声明生效时机：立即生效、下次启动生效、关机后修改、创建后不可直接修改。运行中禁止直接修改不支持热更新的磁盘与固件；能力状态由后端返回。
- 不可用功能必须给出具体原因和处理方式；强制断电、删除磁盘、破坏性恢复需明确后果确认；成功提示短暂且非阻塞。

## 运行时参考

- [Reims-Go ARM 预览文档](../../ref/Reims-Go/docs/arm64-preview.md)：带有 macOS ARM64 实测记录的参考实现文档，涵盖 WHPX 前提、Vulkan 驱动、`stambha-hosted` 运行时导入、`vm create --restore-ipsw`、无窗口恢复、两次自动重启、看门狗与开发恢复模式。
- [Reims-Go 源码](../../ref/Reims-Go)：参考 ARM 安装、运行时管理、宿主检测、QMP、虚拟机配置、来宾工具与桥接网络。
- QEMU + WHPX 用于 Windows x64 上的 Windows/Linux 客体；Apple Virtualization 用于 Apple Silicon 宿主；Stambha + Reims vGPU 用于 macOS ARM 实验链路。

以上相对链接指向外层工作区的 `ref/`，不属于本仓库，单独克隆后不可用。参考工程只作源码依据，禁止整体复制、软链或作为路径依赖；复用前须完成 P02 技术验证，记录能力、依赖、许可证和复用边界。

## 独立仓库与数据边界

- 本仓库只包含产品代码、资源与文档。外层工作区另行保存实施计划、进度、设计原型与参考源码，不进入本仓库，也不随本仓库提交。
- 参考源码、历史设计原型与用户数据都不属于产品仓库；不得复制进仓库或写入仓库内路径。
- 虚拟机数据放在用户选择的数据目录，不在仓库内：

  ```text
  TaoVM/
  ├── machines/<uuid>/   # machine.json、runtime.lock、disks、firmware、snapshots、recovery、logs
  ├── locks/<uuid>.lock  # OS 会话/操作锁，崩溃自动释放，不自动删除
  ├── runtimes/
  ├── images/
  ├── cache/
  └── state.db
  ```

- 状态区分为 `MachineSpec`、`RuntimeLock`、`ObservedState`、`PendingChanges`、`RunSession`、`Operation`、`CapabilityReport`；运行不依赖 UI 窗口存活，重新打开客户端后可恢复观察与控制。P04 中 `state.db` 是唯一权威，`machine.json`/`runtime.lock` 只作派生投影；恢复与路径防护规则见[业务文档](.updeng/docs/business/领域模型与持久化.md)。
- `locks/` 只保存 OS 会话/操作锁，不自动删除；数据库提交失败可能留下无对应行的机器目录或锁文件，TaoVM 不自动删除孤儿目录，后续清理需单独授权设计。
- 镜像、磁盘、固件、运行时包、构建产物、日志与凭据一律不提交；`Cargo.lock`、源代码与文档必须可跟踪。具体忽略规则见 `.gitignore`。

## 进度与证据

阶段状态、已验证内容和提交一律以外层实施进度表为唯一来源，本仓库不维护副本。门禁只对实际存在的代码生效，阶段验收以可复现证据为准；参考实现的实测数据不等于 TaoVM 通过。
