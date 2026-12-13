<!-- @author kongweiguang -->
# TaoVM

目标支持 Windows 与 macOS 宿主、多操作系统客体、桌面融合与本地 AI 自动化的原生虚拟机工作台。产品与仓库统一使用 TaoVM 名称。本目录是独立 Git 仓库，位于外层工作区的 `code/taovm/`。

本仓库不重复记录阶段状态。阶段划分、验收条件与唯一进度表见外层[实施计划](../../TaoVM-实施计划.md)与[实施进度](../../TaoVM-实施进度.md)；两份文件不在本仓库内。下文能力均为目标，未在真实环境验证前不承诺可用。

## 当前实现（P03 收尾）

P03 只完成原生工作台外壳，不表示虚拟机能力可用。

已实现：

- Rust 2024 workspace，Windows x64 上编译与门禁通过。
- `taovm-desktop` 原生窗口生命周期代码：创建失败时退出码 1，最后一个窗口关闭时请求退出。
- `taovm-ui` 自定义标题栏、240px 可收起侧栏、搜索与单一空态、状态栏、浅色/深色/跟随系统、关于与“新建虚拟机”说明弹窗。
- 快捷键已注册：侧栏、搜索、外观、关于、Esc 清除搜索。

未实现：虚拟机创建与运行、镜像库、任务中心、设置页、外观持久化、侧栏拖动调宽、MCP、WebView。点击“新建虚拟机”只显示说明。

未验证：可见窗口、视觉与窄屏布局、DPI、焦点链、创建失败分支、最后窗口关闭后的进程退出。实施者未操作真实窗口；上述行为由主控独立验收。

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

`cargo xtask ci` 串行执行 fmt、Clippy、测试、架构检查、桌面构建和无窗口 `--check`；任一步失败即停止并保留退出码，不递归 xtask。架构门禁读取真实 `cargo metadata` 与 `Cargo.lock`，按包名而非别名判断依赖；`[patch]`/`[replace]` 与 `.cargo/config.toml` 用 TOML 语义解析；GPUI 家族（含 `gpui`、`gpui-pre-*`、`gpui-kit-*`、`gpui-base`、`gpui-component`）只允许 UI crate 直接依赖。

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
- **Application**：用例、任务编排与长任务进度。
- **Domain**：领域模型、状态机与规则。
- **Ports**：能力契约 `HostProbe`、`GuestRecipe`、`EngineProvider`、`MachineController`、`ImageInspector`、`DisplayProvider`、`InputProvider`、`NetworkProvider`、`GuestChannel`、`AppProvider`、`SnapshotProvider`。
- **适配层**：宿主平台、运行引擎（QEMU/WHPX/HVF、Stambha/Reims vGPU、Apple Virtualization）、来宾系统配方、来宾协作（TaoVM Tools）、存储与运行时（SQLite、虚拟磁盘）。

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
  ├── runtimes/
  ├── images/
  ├── cache/
  └── state.db
  ```

- 状态区分为 `MachineSpec`、`RuntimeLock`、`ObservedState`、`PendingChanges`、`RunSession`、`Operation`、`CapabilityReport`；运行不依赖 UI 窗口存活，重新打开客户端后可恢复观察与控制。
- 镜像、磁盘、固件、运行时包、构建产物、日志与凭据一律不提交；`Cargo.lock`、源代码与文档必须可跟踪。具体忽略规则见 `.gitignore`。

## 进度与证据

阶段状态、已验证内容和提交一律以外层实施进度表为唯一来源，本仓库不维护副本。门禁只对实际存在的代码生效，阶段验收以可复现证据为准；参考实现的实测数据不等于 TaoVM 通过。
