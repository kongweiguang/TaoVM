<!-- @author kongweiguang -->
# TaoVM

TaoVM 是一个本地优先的虚拟机工作台。当前验证基线是 **Windows x64 实验版**；macOS 宿主支持仍是目标平台，尚未实机验收，实际 macOS ARM 恢复与安装链路也仍待验证。本仓库只保存产品代码、资源与文档，阶段状态和验收证据由外层工作区维护，本 README 不把未验收能力写成可用，并可独立阅读。

## 用途

当前在 Windows x64 上提供实验性原生桌面工作台，通过统一应用用例管理虚拟机配置、镜像、运行环境、快照与本地控制入口。界面、CLI 与 MCP 共用同一后端，不在视图层直接访问数据库、进程或网络；虚拟化与来宾数据留在用户数据目录，不进入产品仓库。macOS 宿主原生界面、实际 macOS ARM 恢复安装与其他平台组合尚未验证，不在此承诺可用。

## 使用

```powershell
# 启动工作台；默认数据根见下
cargo run -p taovm-desktop

# 使用隔离数据根，避免触碰真实用户数据
cargo run -p taovm-desktop -- --data-dir <隔离临时目录>

# 无窗口启动检查与帮助；--check/--help 不初始化 GPUI、不创建数据目录
cargo run -p taovm-desktop -- --check
cargo run -p taovm-desktop -- --help
```

默认数据根：Windows 为 `%LOCALAPPDATA%\TaoVM`，macOS 为 `~/Library/Application Support/TaoVM`，Linux 按 `XDG_DATA_HOME`，不回退到当前工作目录。当前可用的原生界面以 Windows x64 实验版为准，其它宿主路径仅保留目标配置、尚未完成实机验收。主窗口默认 1280×800，最小 790×600 逻辑像素；设置是独立窗口。

| 操作 | Windows 快捷键 |
|---|---|
| 新建虚拟机 | `Ctrl+N` |
| 重命名所选虚拟机 | `F2` |
| 收起 / 展开侧栏 | `Ctrl+B` |
| 聚焦搜索 | `Ctrl+F` |
| 手动上移 / 下移列表项 | `Alt+↑` / `Alt+↓` |
| 循环切换外观 | `Ctrl+Shift+L` |
| 关于 / 快捷键参考 | `F1` |
| 关闭弹层 / 清除搜索 | `Esc` |

## 可用与限制

当前可用的是 **Windows x64 实验版**；macOS 宿主支持、实际 macOS ARM 恢复安装与其他宿主平台尚未实机验收。本仓库不维护容易过时的手工功能清单；界面中的真实状态、业务文档与主控验收记录才是可用性的依据。

- 本地工作台已覆盖虚拟机配置与持久化、偏好的保存与恢复、搜索/收藏/排序/重命名、镜像引用库、宿主只读探测、诊断、活动、设置与关于等基础路径，并有对应自动化测试。
- 在 322a409 基线的 Windows x64 隔离验收中，已通过 Ubuntu 24.04.5 Server 真实安装（不依赖 SSH）、首次配对、来宾内真实 `uname -s` 执行与票据复用。该结果只覆盖这条受限链路，不表示所有来宾能力或所有安装/运行路径均已验收，也不代表 SSH、桌面/输入、剪贴板、共享目录、应用窗口或其它来宾系统可用。
- 安装、正常运行、来宾互通、桌面/应用窗口、快照、CLI/MCP 等能力按模块逐步接入；缺少运行时、介质、宿主证据、已核验组件或用户授权时会明确阻断，不伪造启动、进度或成功。
- 除上述已验收的 Ubuntu 窄路径外，真实 macOS 来宾安装与启动、macOS ARM 恢复安装、Ubuntu 其余安装与首次从系统盘启动路径、Windows 11 实际安装与启动、真实桌面/单应用采集与输入、真实系统剪贴板/锁屏、第三方 MCP 客户端、真实来宾 SSH/资源采样，以及 macOS/Linux 宿主原生界面与 DPI/无障碍等尚未全部实机验收；合成适配器、回环链路和无窗口测试不能替代真机验收。
- 能力矩阵是目标规划：Windows x64 上的 Windows/Linux 客体目标为 QEMU + WHPX，macOS ARM64 客体为实验性 Stambha 路线；macOS Apple Silicon、Windows ARM64 与 Linux 宿主的其他组合仍属后续范围。macOS 客体只支持 ARM64；不自行分发系统镜像，不要求 TaoVM 账号，不依赖云端控制服务。
- macOS ARM64 实验路线的容量与耗时数据来自参考实现文档，不代表 TaoVM 已验证：参考环境要求数据目录至少 86 GiB 可用空间（下载约 25.6 GB 的 IPSW 时建议预留 112 GiB 以上）、最低 12 GiB 内存（推荐 16 GiB 配 8 vCPU）；实际行为与许可合规以真机验收为准。

## 编译与检查

当前验收平台为 Windows x64（实验版），macOS 仅为目标平台、原生界面与 ARM 恢复安装尚未验证；Rust edition 2024，workspace `rust-version = "1.95"`，`gpui-pre =0.3.14`、`gpui-kit =0.11.0` 固定，`Cargo.lock` 提交。首次构建会编译 bundled SQLite；离线环境可在 `cargo` 后加 `--offline --locked`。

```powershell
# 构建桌面、CLI 与 MCP
cargo build -p taovm-desktop -p taovm-cli -p taovm-mcp

# 常规门禁
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo xtask architecture
cargo xtask ci

# 核心/界面定向测试
cargo test -p taovm-domain -p taovm-application -p taovm-infrastructure -p taovm-manager
cargo test -p taovm-ui
```

`cargo xtask ci` 串行执行 fmt、Clippy、测试、架构检查、桌面构建与无窗口 `--check`，任一步失败即停止并保留退出码。架构门禁读取真实 `cargo metadata` 与 `Cargo.lock`：GPUI 家族只允许 UI crate 直接依赖，UI 源码不得直接导入文件/进程/网络或适配器 crate；具体依赖边以 xtask 检查为准。

诊断与隔离验证示例（均使用显式临时目录，不触碰真实数据）：

```powershell
# 仅测试/调试构建：应用目录隔离夹具必须配私有数据根，不含真实来宾或输入
cargo run -p taovm-desktop -- --apps-fixture --data-dir <隔离临时目录>

# 只读宿主探测
cargo run -p taovm-host --example probe -- --data-dir <绝对临时目录>
cargo run -p taovm-host --example probe -- --data-dir <绝对临时目录> --runtime <绝对运行时目录> --firmware <绝对 efi> --compact

# 本地镜像导入（会流式计算一次整文件 SHA-256）
cargo run --release -p taovm-manager --example import_image -- --ipsw <ipsw> --data-dir <绝对临时目录> --machine-name <名称>
cargo test -p taovm-images --test real_ipsw -- --ignored --nocapture

# 只读恢复预检：不创建 recovery、不制作介质、不启动 VM
cargo run -p taovm-restore --example preflight -- <机器目录> <运行时目录> <ipsw> [development|standard]

# 隔离数据根的接线验收：显式临时根、受信来源、绑定、无盘 QMP、只读预检
cargo run -p taovm-manager --example runtime_wiring -- --data-root <隔离临时根> --runtime <preview.3 目录> --machine <机器 UUID> --restore-mode development|standard --confirm-trusted-source
```

## 安全与数据边界

- 数据根内的 `state.db` 是唯一权威；`machines/<uuid>/machine.json`、`runtime.lock`、`ui-state.json`、`apps-state.json` 等是投影或非权威视图。`locks/` 下的 OS 锁随进程崩溃释放但不自动删除；未知目录、链接/重解析点、越界路径与外来数据库会被拒绝，不擅自清理用户数据。
- 镜像、磁盘、固件、运行时包、构建产物、日志、密钥与本地状态不提交；只提交产品代码、资源、文档与 `Cargo.lock`。凭据留在系统安全存储或用户数据目录，不进入仓库或界面日志。
- 本地 AI/MCP 控制入口默认关闭，首次使用需本机用户批准并按客户端独立配对、撤销与接管；不提供任意宿主命令。下载只接受 HTTPS，拒绝凭据地址与跳转到本机/内网的地址，限长且不覆盖同名目标，来源不明的临时文件保留而不删除。
- 安装、恢复、快照恢复、删除与退出等高风险动作需明确确认并重新核对权威记录；失败或结果不确定时保留现场与真实错误，不把未知状态显示为成功或已关机。

## 文档与参考

- 业务行为：[原生工作台](.updeng/docs/business/原生工作台.md)、[领域模型与持久化](.updeng/docs/business/领域模型与持久化.md)、[镜像库](.updeng/docs/business/镜像库.md)、[运行环境与恢复预检](.updeng/docs/business/运行环境与恢复预检.md)、[全新安装与恢复执行](.updeng/docs/business/全新安装与恢复执行.md)、[正常运行与生命周期](.updeng/docs/business/正常运行与生命周期.md)、[快照与停机一致性](.updeng/docs/business/快照与停机一致性.md)、[本地控制与配对](.updeng/docs/business/本地控制与配对.md)、[常用应用与独立窗口](.updeng/docs/business/常用应用与独立窗口.md)、[共享目录与文件访问](.updeng/docs/business/共享目录与文件访问.md)、[文本同步](.updeng/docs/business/文本同步.md)、[图片剪贴板](.updeng/docs/business/图片剪贴板.md)、[Ubuntu 安装与试用](.updeng/docs/business/Ubuntu安装与试用.md)、[Windows 11 来宾预检](.updeng/docs/business/Windows11来宾预检.md)、[Linux Tools 与只读介质](.updeng/docs/business/LinuxTools与只读介质.md)、[资源监控](.updeng/docs/business/资源监控.md)。
- 接入约定：[本地 CLI 与 MCP 控制接口](.updeng/docs/integrations/本地%20CLI%20与%20MCP%20控制接口.md)、[Manager 接入全新安装后端](.updeng/docs/integrations/Manager接入全新安装后端.md)、[应用助手通道接入](.updeng/docs/integrations/应用助手通道接入.md)、[Windows 离线分发包](.updeng/docs/integrations/Windows离线分发包.md)、[QMP 桌面控制台接入](.updeng/docs/integrations/QMP桌面控制台接入.md)。
- 设计取舍与约束：[DESIGN.md](DESIGN.md)、[P04 领域与持久化设计](.updeng/docs/design/P04-领域与持久化设计.md)、[P05 活动记录与日志设计](.updeng/docs/design/P05-活动记录与日志设计.md)、[P05 新建默认配置](.updeng/docs/design/P05-新建默认配置.md)、[P17b/P18 应用窗口接入设计](.updeng/docs/design/P17b-P18-应用窗口接入设计.md)、[P19a 宿主快捷方式与并发激活设计](.updeng/docs/design/P19a-宿主快捷方式与并发激活设计.md)。
- 外层资料（不在本仓库内，单独克隆时不随附）：实施计划、实施进度与参考工程由外层工作区维护；参考工程只作源码依据，禁止整体复制、软链或作为路径依赖。本 README 的日常使用与验收边界不依赖这些外部路径即可阅读。
