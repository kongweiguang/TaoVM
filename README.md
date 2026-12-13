<!-- @author kongweiguang -->
# TaoVM

目标支持 Windows 与 macOS 宿主、多操作系统客体、桌面融合与本地 AI 自动化的原生虚拟机工作台。产品与仓库统一使用 TaoVM 名称。本目录是独立 Git 仓库，位于外层工作区的 `code/taovm/`。

本仓库不重复记录阶段状态。阶段划分、验收条件与唯一进度表见外层[实施计划](../../TaoVM-实施计划.md)与[实施进度](../../TaoVM-实施进度.md)；两份文件不在本仓库内。下文能力均为目标，未在真实环境验证前不承诺可用。

## 当前实现（P05 原生工作台、P04 持久化、P06b 宿主探测）

P06b 把 P06a 隔离验收通过的只读宿主探测接入产品，形成 `taovm-host` 适配器、`taovm-application::host` 报告契约，以及设置·运行环境/开发与诊断的真实入口。P05 把 GPUI 工作台接到 P04 的真实 SQLite 用例。当前构建可以创建、保存、搜索、收藏、排序和重命名虚拟机配置，切换机器并重启读回；仍然没有运行引擎，所以安装、启动、桌面画面、Tools、快照、MCP 与资源采样都被明确阻断或标注为不可用。

P06b 已实现：

- 新增 `taovm-host`：系统/CPU/内存/数据盘、`WHvGetCapability`、GPU 与 Vulkan 物理设备、物理网卡/Npcap/桥接前置条件、显式运行时清单逐文件 SHA-256、显式固件哈希与 PE/固件卷头、检查清单建议。
- 报告契约与取消令牌位于 `taovm-application::host`；UI 只依赖应用层，由 `taovm-manager` 在 GPUI 后台执行器上调用适配器，渲染不等待进程或哈希。
- 设置·运行环境：首次进入自动探测一次；显示“正在检测/正在取消/检测完成/检测失败/已取消”、原因与“重新检测/取消”；取消是独立终态，提示“已取消，未更改设置”并可重试，不显示红色错误；可选填写绝对路径的运行时目录与固件文件，默认留空且不扫描旧环境；点击检测时把输入写入 `ui-state.json` 的 `host_probe`，重启回填。
- 设置·开发与诊断：同一份探测结果、探测边界说明和启动恢复提示；主窗口状态栏“诊断”对话框提供“打开运行环境”入口。
- WHPX API 与 Windows 可选功能分开展示，静态元数据与 API 冲突时保留“证据冲突”警告；内存同时显示总量与当前空闲，数据盘显示剩余空间；运行时显示 kind/commit/API、manifest SHA-256、完整性计数与五个关键文件角色；固件显示 SHA-256 与关联/已知样本说明。
- 安全：只运行库内固定 PowerShell 脚本（`-EncodedCommand`，数据目录经环境变量作为纯数据传入）；PowerShell 按“标准 MSI → 官方 Microsoft Store 包（发布者 `8wekyb3d8bbwe`，WindowsApps 根目录）→ 系统 5.1 回退”选择，商店发现只用 5.1 执行一次固定 `Get-AppxPackage` 只读查询并由 Rust 校验；不使用 PATH、当前目录或应用执行别名，5.1 回退在报告与设置页明确标注；清单条目拒绝 `..`/绝对路径/UNC 并做 realpath 包含检查；哈希按 64 KiB 分块检查取消与总截止时间；不请求管理员权限、不执行运行时或固件二进制。
- `xtask` 增加 `taovm-host` 成员、依赖边、lib-only、直接依赖白名单；新增 UI 源码门禁，禁止 `std::fs`/`std::process`/`std::net`/`taovm_host`/`taovm_infrastructure` 直接进入视图层。

P06b 不声明：探测到 WHPX API 成功、Vulkan 设备或运行时哈希一致，都不等于虚拟机可启动；未创建 WHPX 分区、未启动 VM、未渲染、未建立网络。

P05 已实现：

- 主窗口 1280 × 800，最小 720 × 560；236px 侧栏可拖到 204–320、可收起为 58px、双击复位；窄于 900px 自动用图标栏和可关闭抽屉。
- 浅色、深色、跟随系统三态与统一令牌；标题栏、侧栏、画布、卡片、选中态和状态色使用同一套颜色；主题、侧栏宽度/收起状态、收藏/排序与主窗口位置尺寸写入数据根下的 `ui-state.json`，跨重启恢复。
- 真实机器列表：搜索名称/系统/架构/描述；收藏与“我的虚拟机”分组；最近使用、名称、创建时间、手动排序；收藏、折叠状态和手动顺序持久化；内联重命名支持 Enter 提交、Esc 取消、F2 进入。
- 右键与“更多”菜单：收藏、编辑配置、重命名、启动、手动上移/下移；未接入的桌面、暂停、关机、快照恢复、目录、删除、日志和 SSH 均写明原因，不产生空点击。
- 页头、概览、配置、快照、活动、互通、镜像库、任务中心、设置和 MCP 入口；概览只显示真实配置和“暂无画面/暂无采样”，不放置示例机器、假截图、假进度或假指标。
- 独立四步建机窗口：操作系统家族 → 镜像来源/版本 → 硬件与网络 → 预检确认；上一步保留输入；名称、CPU、内存、磁盘、桥接与 macOS 内存下限由领域校验；保存后立即选中并读回。当前只提供“稍后安装（仅保存配置）”，不会把保存写成安装成功。
- 搜索式配置编辑：分类导航、字段生效时机、真实保存/放弃/恢复推荐；名称/描述/CPU/内存/磁盘/网络/剪贴板/显示/工具/共享移除；固件、系统和架构按只读原因展示。
- 后台执行列表、创建、改名、配置保存、启动、任务取消、偏好保存和诊断读取；请求带代次，关闭窗口后的回调因 weak entity 失效；保存/改名/创建/启动错误就地显示并给出安全重试。主窗关闭会拦截脏配置草稿、打开的新建向导和在途保存；偏好退出刷新在后台执行，旧代次不能覆盖新代次。
- 独立设置窗口：13 个分类、搜索、实际主题切换、数据目录/快捷键/宿主只读事实；“运行环境”与“开发与诊断”接真实宿主探测（含 PowerShell 来源、取消正常终态、重试与显式运行时/固件路径），其余未接入类别逐项说明，不使用假开关。

P04 已实现：

- `taovm-domain`：强类型 UUID、结构化错误；配置/待生效/观测/会话/租约/任务/能力/运行时锁分离；macOS ARM、Windows、Linux 宿主矩阵与资源、桥接校验；立即/下次启动/关机后/不可修改四类生效规则；运行中延迟修改只在成功启动后应用；任务两阶段取消与中断恢复。
- `taovm-application`：桌面、CLI、MCP 共用的 `MachineService`；修订号 CAS、启动代次校验、单控制租约、协作取消；每台机器持有 OS 级会话锁，其他连接不能 recover/observe/start 活跃会话；独立观测不能改写进行中的启动/停止/暂停；引擎事实与并发配置写入冲突时重读合并；确定未执行的失败回退，结果未知时保留意图并可用 `recover_machine` 同会话转入对账。
- `taovm-infrastructure`：SQLite WAL 单权威；独立 UUID 目录、`.taovm-machine` 标记；`machine.json` 与 `runtime.lock` 在数据库写事务内原子生成，跨连接按写锁串行；`open_with_recovery` 返回投影修复报告；`locks/` 下的 OS 文件锁随进程崩溃自动释放；陌生目录、链接/重解析点、越界路径、外来数据库、未知格式均被拒绝且不删除；单条损坏记录不遮蔽其他机器；运行时多版本并存，机器锁不被新版本覆盖。
- `taovm-manager`：唯一装配层；打开数据根、修复投影、执行恢复、构造 `MachineService` 与 `NoEngine`，并向 UI 暴露 `WorkbenchBackend`；偏好文件读写也在后台执行。
- `xtask`：成员、lib-only 目标、层依赖白名单、源码越层导入扫描；UI/desktop 只依赖应用/领域/管理器，不依赖基础设施。

未实现：虚拟化引擎、镜像导入与识别、安装任务执行器、桌面/单应用窗口、Tools 与剪贴板、SSH、快照、CLI/MCP 可执行程序、真实资源采样、删除与迁移入口。宿主探测只证明本机当前事实与显式资产的哈希/格式，不证明 macOS ARM 可启动；当前“启动”按钮会调用真实用例，但新建机器尚未绑定运行时时返回“缺少运行时”，绑定后仍会因能力未验证而阻断，状态保持已关机；“保存配置”不会创建安装任务。

未验证：可见窗口的视觉、焦点链、DPI、读屏、高对比度与多显示器由主控实机验收；领域/存储/管理器行为只在临时数据目录和无窗口测试中验证，未经真实引擎或用户数据验收。宿主探测在 P06a 隔离目录与本机真实运行时上只读复跑过，并确认使用官方商店 PowerShell 7.7；设置页可见交互、取消、Esc 关闭与真实点击仍需原生窗口验收。

## 开发与门禁

Windows x64 是当前验收平台；macOS 是目标平台，P05 原生窗口尚未实机验收。Rust edition 2024，workspace `rust-version = "1.95"`（默认 stable 实际通过；清单中的 1.98 基线未通过 `rust-toolchain.toml` 固定）。`gpui-pre =0.3.14`、`gpui-kit =0.11.0` 固定，`Cargo.lock` 提交。

```powershell
cargo run -p taovm-desktop
cargo run -p taovm-desktop -- --data-dir <隔离临时目录>
cargo run -p taovm-desktop -- --check
cargo run -p taovm-host --example probe -- --data-dir <绝对临时目录>
cargo run -p taovm-host --example probe -- --data-dir <绝对临时目录> --runtime <绝对运行时目录> --firmware <绝对 efi> --compact
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo xtask architecture
cargo xtask ci
```

`--check` 与 `--help` 不初始化 GPUI、不打开窗口，也不创建数据目录；`--data-dir` 只在该次运行和写入偏好时使用。默认数据根在 Windows 为 `%LOCALAPPDATA%\TaoVM`，macOS 为 `~/Library/Application Support/TaoVM`，Linux 按 `XDG_DATA_HOME`，不会回退到当前工作目录。

`cargo xtask ci` 串行执行 fmt、Clippy、测试、架构检查、桌面构建和无窗口 `--check`；任一步失败即停止并保留退出码，不递归 xtask。架构门禁读取真实 `cargo metadata` 与 `Cargo.lock`，按包名而非别名判断依赖；`[patch]`/`[replace]` 与 `.cargo/config.toml` 用 TOML 语义解析；GPUI 家族（含 `gpui`、`gpui-pre-*`、`gpui-kit-*`、`gpui-base`、`gpui-component`）只允许 UI crate 直接依赖。成员为 domain、application、infrastructure、host、manager、ui、desktop、xtask；UI 可依赖应用/领域，桌面可依赖 UI/manager/应用/领域，manager 才可依赖基础设施与宿主探测适配器，`taovm-host` 只依赖应用层、serde、serde_json 与 sha2；UI 源码不得导入 `std::fs`/`std::process`/`std::net`/`taovm_host`/`taovm_infrastructure`。

P04 的 SQLite 通过 `rusqlite 0.43`（MIT）以 bundled 方式引入，内含 SQLite（public domain），Windows 与 macOS 使用同一版本；`uuid 1`（Apache-2.0/MIT）只用于强类型标识；`fs2 0.4`（MIT/Apache-2.0）提供进程崩溃自动释放的 OS 文件锁。首次构建会编译 SQLite，耗时高于纯 Rust crate。核心用例可用 `cargo test -p taovm-domain -p taovm-application -p taovm-infrastructure -p taovm-manager` 单独验证。

| 操作 | Windows 快捷键 |
|---|---|
| 新建虚拟机 | `Ctrl+N` |
| 重命名所选虚拟机 | `F2` |
| 收起 / 展开侧栏 | `Ctrl+B` |
| 聚焦搜索 | `Ctrl+F` |
| 循环切换外观 | `Ctrl+Shift+L` |
| 关于 | `F1` |
| 清除搜索 / 关闭弹层 | `Esc` |

窗口最小 720 × 560 逻辑像素。侧栏默认 236px，可拖到 204–320px，双击分隔条复位，收起为 58px；宽度低于 1150px 详情信息列下移，低于 900px 侧栏变为图标栏，展开时以 236px 抽屉覆盖并加遮罩。快捷键只在菜单和关于/设置中显示，不在搜索框或按钮上重复。

## 主控实机验收路径（P05）

以下路径待主控在隔离桌面执行；本文不把未执行的步骤写成通过。使用临时数据根，避免触碰真实用户数据：

```powershell
$root = Join-Path $env:TEMP ("taovm-p05-" + [guid]::NewGuid().ToString())
cargo run -p taovm-desktop -- --data-dir $root
```

1. 首屏：标题栏左侧侧栏开关、蓝色叠层标志、新建按钮、外观菜单；侧栏搜索、收藏/我的虚拟机分组、排序下拉、底部镜像库/任务/设置；状态栏显示本机、0 台运行中、MCP 未启用、无运行任务、诊断。
2. 新建与保存：`Ctrl+N` 或标题栏按钮打开独立窗口；步骤 1 选 Windows/macOS/Linux，macOS 自动 ARM64 且内存低于 12GB 会阻止，Windows/Linux 的 ARM64 选项标注未验证；步骤 2 确认只有“稍后安装（仅保存配置）”可选；步骤 3 输入名称、CPU、内存、磁盘、网络；步骤 4 查看预检并点“保存配置”（无需形式性勾选）。窗口关闭后列表出现新机器并自动选中，状态为已关机。`Esc` 或取消在有草稿时打开放弃确认；选择“继续编辑”回到原步骤，输入不丢。
3. 配置编辑：选中机器 → “编辑配置”；搜索“桥接”“内存”等；修改名称、CPU、内存、磁盘、网络、剪贴板、Tools；点“保存”后重启应用，字段仍在。重名、空名称、CPU 0、macOS 内存 8GB、桥接空网卡都应就地报错且不提交；离开再回来仍能继续修正。
4. 列表交互：搜索无结果显示“没有匹配的虚拟机”与清除入口；`Esc` 清空并回到列表；`Ctrl+F` 展开并聚焦搜索。点击行选中，`↑`/`↓`/`Home`/`End` 在列表获得焦点后移动；双击名称或 `F2` 进入内联重命名，Enter 提交、Esc 取消；右键与“更多”菜单中收藏、编辑、重命名、手动上移/下移可用；未配置运行环境时“启动”显示原因，不再是无反馈点击。
5. 收藏/排序/侧栏：收藏同一台机器后它同时出现在“收藏”和“我的虚拟机”，选中态同步；切换最近使用/名称/创建时间/手动后重启保持；拖动分隔条 204–320px、双击复位、`Ctrl+B` 收起为 58px，重启后宽度与收起状态保留。窗口缩到 720×560 检查无整页横向滚动、主操作可见；低于 900px 侧栏为图标栏，展开为抽屉并可点遮罩或 Esc 关闭。
6. 主题：外观菜单与 `Ctrl+Shift+L` 在跟随系统→浅色→深色间循环；设置→外观也可切换；重启后保留。检查标题栏、侧栏、卡片、选中行、错误/状态色与禁用项；深色不是浅色反相。
7. 阻断与错误：点击概览“启动”，应出现缺少运行时或能力未验证的就地错误并保持已关机；概览显示“暂无画面/暂无采样”，无示例机器、假截图或假指标。图片页“导入镜像”、快照页“创建快照”、互通页“安装 Tools”、设置 MCP 按钮都应显示具体限制对话框或可见原因。
8. 设置与关于：侧栏“设置”打开独立窗口，13 个分类可切换、搜索可过滤并保留分类上下文；进入“运行环境”自动开始只读检测并显示真实分区，可取消、重新检测、填写绝对路径的运行时/固件；PowerShell 行显示商店/MSI 来源；进入“开发与诊断”显示同一份结果、边界说明与启动恢复提示；MCP 分类明确未启用；关于页显示版本、宿主和快捷键。设置窗口关闭不退出主窗口；主窗口关闭退出进程。
9. 宿主探测与诊断：状态栏“诊断”打开存储诊断，包含“宿主探测 → 设置·运行环境”和“打开运行环境”按钮；探测失败时页面保留错误码、原因与“重新检测”；取消后显示独立的“已取消”与“已取消，未更改设置”，可重新检测，不显示红色报错；`Esc` 关闭设置后不应继续跑探测；不填运行时/固件时仍显示系统、WHPX、GPU/Vulkan、网络与建议，并明确“未指定”。
10. 重开与恢复：关闭主窗口后重新运行同一 `--data-dir`，确认机器、收藏、排序、选择、主题、侧栏宽度和窗口位置/尺寸恢复；将某台机器的 `machines/<uuid>/machine.json` 改为非法 JSON 后重开，确认启动诊断报告修复、列表仍可用、投影被重写为合法 JSON。

无窗口可复跑用例：

```powershell
cargo test -p taovm-manager
cargo test -p taovm-ui
cargo test -p taovm-host
```

`taovm-manager` 测试用各自新建临时目录，覆盖真实创建、保存、切机选择、关闭重开、非法名称/资源、无引擎启动保持已关机、修订冲突不覆盖、损坏投影修复、偏好读回与宿主探测请求的路径/取消/错误分类。`taovm-ui` 覆盖工作台视图状态与宿主探测行（WHPX 分行、冲突、PowerShell 来源与 5.1 回退、内存/磁盘、运行时/固件哈希、建议分级、代次、取消正常终态与重新发起、首次触发）。`taovm-host` 覆盖真实本机探测、受信任 PowerShell 选择、相对路径/固件数量拒绝、运行时篡改/缺失/路径逃逸、固件格式与端到端资产关联。它们不替代上面的原生窗口与真实引擎验收。

## 领域与持久化（P04）

详细已实现行为见[原生工作台](.updeng/docs/business/原生工作台.md)与[领域模型与持久化](.updeng/docs/business/领域模型与持久化.md)，取舍见[P04 设计](.updeng/docs/design/P04-领域与持久化设计.md)。

`MachineService` 是三个入口共用的用例接口。P05 已把这套装进 `taovm-manager`，桌面入口只打开数据根并取得 `WorkbenchBackend`：

```rust
let manager = taovm_manager::Manager::open(data_root)?;
let backend = manager.backend();
let preferences = backend.load_preferences().unwrap_or_default();
// 主窗口只持有 backend；SQLite、锁与 NoEngine 都在 manager 内装配。
```

`Manager::open` 先调用 `SqliteStore::open_with_recovery` 修复派生投影，再调用 `MachineService::recover` 把活动会话改为待确认并中断运行中的任务；两件事都返回报告，不自动启动或继续。UI crate 不依赖 infrastructure，管理器也不做安装或启动。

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
- **装配层**：`taovm-manager` 打开数据根、执行恢复、构造 `MachineService` 与偏好存储，并向 UI 提供 `WorkbenchBackend`；不包含视图或引擎。
- **统一应用接口**：三个入口共用同一用例，不复制业务逻辑。
- **用户级会话管理器**：桌面窗口关闭后仍能观察和控制现有虚拟机。
- **Application**：`taovm-application`，用例、任务编排与长任务进度；只依赖领域与端口。
- **Domain**：`taovm-domain`，领域模型、状态机与规则；不依赖文件、进程、数据库、UI 或异步运行时。
- **Ports**：能力契约 `HostProbe`、`GuestRecipe`、`EngineProvider`、`MachineController`、`ImageInspector`、`DisplayProvider`、`InputProvider`、`NetworkProvider`、`GuestChannel`、`AppProvider`、`SnapshotProvider`；P04 已落地仓储、运行时注册、引擎、时钟与取消。
- **适配层**：`taovm-infrastructure`，宿主平台、运行引擎（QEMU/WHPX/HVF、Stambha/Reims vGPU、Apple Virtualization）、来宾系统配方、来宾协作（TaoVM Tools）、存储与运行时（SQLite、虚拟磁盘）。P04 只有 SQLite 与 `NoEngine`。
- **宿主探测适配器**：`taovm-host`，只读宿主与显式资产测量，依赖 `taovm-application::host` 契约；由 `taovm-manager` 在后台执行器调用。UI 不链接它。

约定：首版静态注册内置实现，配合独立运行时进程与版本化协议；同一个系统配方可匹配不同引擎，同一个引擎也可服务多种配方。虚拟化命令、文件操作与系统调用不得直接写在 UI 回调中。模块按真实依赖逐步拆分，不预建空 crate。

## 交互约束

- 单主窗口工作台：默认 1280 × 800，最小 720 × 560，适配 100% 至 200% DPI；侧栏 204 至 320px、可收起为 58px；只提供浅色、深色两套主题与跟随系统；不使用大面积装饰性渐变、无意义卡片和过度阴影。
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
  ├── ui-state.json      # 主题、侧栏宽度/收起、排序、收藏、上次选择、窗口位置与显式探测路径；非权威
  └── state.db
  ```

- 状态区分为 `MachineSpec`、`RuntimeLock`、`ObservedState`、`PendingChanges`、`RunSession`、`Operation`、`CapabilityReport`；运行不依赖 UI 窗口存活，重新打开客户端后可恢复观察与控制。P04 中 `state.db` 是唯一权威，`machine.json`/`runtime.lock` 只作派生投影；恢复与路径防护规则见[业务文档](.updeng/docs/business/领域模型与持久化.md)。
- `locks/` 只保存 OS 会话/操作锁，不自动删除；数据库提交失败可能留下无对应行的机器目录或锁文件，TaoVM 不自动删除孤儿目录，后续清理需单独授权设计。
- 镜像、磁盘、固件、运行时包、构建产物、日志与凭据一律不提交；`Cargo.lock`、源代码与文档必须可跟踪。具体忽略规则见 `.gitignore`。

## 进度与证据

阶段状态、已验证内容和提交一律以外层实施进度表为唯一来源，本仓库不维护副本。门禁只对实际存在的代码生效，阶段验收以可复现证据为准；参考实现的实测数据不等于 TaoVM 通过。
