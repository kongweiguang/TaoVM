<!-- @author kongweiguang -->

# TaoVM Tools Windows x64 用户级安装包（P12/P20）

本目录提供 Windows x64 来宾 `taovm-tools.exe` 的**用户级**本地开发版安装包装配：
固定文件清单、离线打包、校验、安装/卸载、手动启动与可选的当前用户登录自启动
快捷方式。它只打包已构建好的本地开发版二进制，不编译跨平台运行时、不联网、不
签名、不发布；不需要管理员权限，不写注册表、不建计划任务、不安装系统服务。

与 `packaging/windows/` 的宿主桌面/CLI/MCP 离线包分开：本目录只产出 Windows 来宾
Tools 包，宿主包不包含 Windows 来宾 Tools。

## 固定文件集合

规范目录 `TaoVM-Tools-<版本>-windows-x64/` 只包含：

| 文件 | 作用 |
|---|---|
| `payload/bin/taovm-tools.exe` | Windows x64 来宾工具二进制（本地已构建） |
| `payload/share/INSTALL.txt` | 离线安装/安全边界说明 |
| `payload/share/agent-config.example.json` | **非秘密**示例配置（`__TAOVM_DATA_ROOT__` 由安装器替换） |
| `tools/TaoVmToolsPackage.psm1` | 校验、配置交接、安装/卸载、启动项共享模块 |
| `tools/install-user.ps1` | 用户级安装（可选 `-LaunchAtLogin`，仅用户主动选择） |
| `tools/start-tools.ps1` | 手动交互式/`--agent` 启动与日志重定向 |
| `tools/uninstall-user.ps1` | 卸载程序文件，保留数据/DPAPI 身份 |
| `tools/verify-package.ps1` | 目录/归档/已安装目录校验 |
| `manifest.json` | 版本、目标、固定角色、逐文件大小与 SHA-256、未签名状态 |
| `SHA256SUMS` | 只记录 `manifest.json` 的 SHA-256 |

清单的 `payload` 恰好记录上表前八个文件（不含 `manifest.json`/`SHA256SUMS`）；多一个
未规定文件或少一个必需文件都拒绝。打包与校验两侧独立维护同一固定集合。

## 打包（离线、只打包本地开发版）

先离线构建 Windows 主机本机目标上的 `taovm-tools`（本任务不运行全量构建）：

```powershell
cargo build --release --locked --offline -j 1 -p taovm-tools
```

再生成未签名包（目录、stored ZIP、`.zip.sha256` 旁挂摘要）：

```powershell
pwsh -NoProfile -File packaging\windows-tools\build-user-package.ps1
# 或指定已有二进制与输出目录：
pwsh -NoProfile -File packaging\windows-tools\build-user-package.ps1 `
    -Binary target\release\taovm-tools.exe -Out target\windows-tools-package -Version 0.1.0
```

脚本也支持 `-Build` 自行执行上面的窄范围离线 release 构建；默认只打包已有二进制，
避免意外编译。相同输入（同一二进制、同一版本与源文件）重复打包得到逐字节相同的
清单、`SHA256SUMS`、ZIP 与旁挂摘要：ZIP 只写 stored 条目、固定时间戳与 Ordinal
排序，不写入构建时间、用户名或绝对工作目录。`-Force` 只替换本工具自己的同名产物，
且先完整校验暂存产物；失败不破坏旧包。

## 校验

```powershell
pwsh -NoProfile -File packaging\windows-tools\verify-package.ps1 `
    -Package target\windows-tools-package\TaoVM-Tools-0.1.0-windows-x64.zip -AllowUnsigned
```

未签名本地开发包必须显式 `-AllowUnsigned`；校验只证明内容与清单一致，不证明发布者
身份（签名与发布不在本阶段范围）。目录与 ZIP 都会核对：`SHA256SUMS` 与
`manifest.json` 互证、固定文件集合、逐文件大小/哈希、无链接/重解析点、路径穿越/
尾点尾空格/保留设备名拒绝，以及示例配置无秘密字段、`store.kind=platform`、
Windows 受信命令只允许 `whoami`/`hostname` 且禁止 shell 解释器。ZIP 还要求旁挂摘要
与 stored 未压缩条目。

## 安装、重复安装与卸载

安装与卸载都只需要普通用户 PowerShell，可指向含中文/空格的自定义 `-Root`；默认安装
根为 `%LOCALAPPDATA%\Programs\TaoVM Tools`，与宿主包 `%LOCALAPPDATA%\Programs\TaoVM`
及产品数据根 `%LOCALAPPDATA%\TaoVM` 分开。`-DataRoot` 默认
`%LOCALAPPDATA%\TaoVM\Tools`（与 `taovm-tools` 平台存储默认根一致），安装器只把它
写进非秘密配置，**不创建、不读取、不修改**该目录；身份仍由
`taovm-secure-store` 的 Windows DPAPI 槽位保存。

```powershell
# 从解包目录安装（-Root/-DataRoot 可换成中文与空格路径）
pwsh -NoProfile -File tools\install-user.ps1 `
    -Package <包目录或 .zip> -Root "<安装根>" -DataRoot "<数据根>" -AllowUnsigned

# 重复安装同一包会重新校验并修复程序文件，保留已存在的合法配置
pwsh -NoProfile -File tools\install-user.ps1 ... -AllowUnsigned

# 卸载程序文件（保留用户修改的配置、未知文件与数据/身份根）
pwsh -NoProfile -File tools\uninstall-user.ps1 -Root "<安装根>" -DataRoot "<数据根>"
```

配置交接：安装器读取包内非秘密示例（或显式 `-AgentConfig <文件>`），校验后把
`__TAOVM_DATA_ROOT__` 替换成实际数据根，并把 `store.path` 写成数据根，生成
`<安装根>\config\agent.json`，权限/内容不含任何配对码、运行秘密或密钥。用户提供
`-AgentConfig` 时同样递归拒绝秘密字段（含 `secret_key`/`api_key`/`client_secret` 等）、
`memory`/`protected_file` 存储、任何未声明字段（含 `files.roots[]` 元素）、非空的
一次性 `transfer.plan`、`reset_guest_identity=true` 与白名单外的命令/shell 解释器。
重复安装默认保留已存在且合法的配置。安装器会在 state 的 `config` 记录
`owned`、`sha256`、`source`（`example`/`agent-config`/`existing`）与 `templateSha256`；
卸载只在 `owned=true`、`source=example`、当前配置摘要等于记录、`templateSha256` 与
state.files 记录的已安装示例摘要及当前示例字节都一致、且用示例模板重算内容完全
一致时才删除生成配置。无法证明归属或未修改（含 `owned=false`、用户迁移数据根后
重装、示例模板被篡改、自定义 `-AgentConfig` 等）一律保留并在卸载输出说明原因；
日志文件（含 `logs\agent.log`）也不在卸载删除范围。

安装是带预检的事务：在安装根互斥体内先冻结并校验包快照（不再在写入时重新读取源目录/
ZIP），再完成路径/数据根隔离、重解析点（junction/符号链接）逐级检查、现有状态与配置
校验、启动项冲突预检；随后备份将被触碰的旧文件并写入程序/配置/启动项，最后写 state。
任一步失败按内存备份恢复旧程序、旧配置、旧 state 与旧启动项，并清理本次新建的暂存/
空目录；首次失败不留下半成品。安装根、数据根及其祖先或目标子目录出现重解析点时安装、
卸载、已安装校验都直接拒绝，绝不沿 junction 写入或删除。

## 可选登录自启动与手动启动

安装器**不会自动启动**、不会配对，也不会默认创建登录启动项。只有用户显式
`-LaunchAtLogin` 才在当前用户 Startup 文件夹写入 `TaoVM Tools.lnk`（无管理员）。
快捷方式用 Unicode `.lnk` 保存含中文/空格的安装路径，目标为系统 `cmd.exe`，参数只做
stdin 重定向与日志追加，命令行中只有安装后的 `bin\taovm-tools.exe`、安装后的非秘密
`config\agent.json`、日志路径与 `--agent`；配对码/运行秘密/密钥不进入命令行、配置、
日志或启动脚本。state 记录是否启用启动项、快捷方式绝对路径与生成文件 SHA-256；重装/
卸载必须同时满足 state 记录、文件摘要与完整命令结构（TargetPath、精确 Arguments、
WorkingDirectory、Description）才认领/覆盖/删除，用户改写或自建的同名快捷方式拒绝
覆盖并保留。卸载只允许清理**系统实际 Startup 目录**或**本次显式传入的 `-StartupDir`**
下的本安装快捷方式；不信任 `state.startup.path` 指向任意位置。自定义 Startup 目录
安装后，卸载时必须再次明确传入同一 `-StartupDir`，否则整体预检失败、不删任何文件
（快捷方式/程序/状态均保留）；state 被篡改为其他任意路径同样拒绝。自动化测试必须用
`-StartupDir <临时模拟目录>`，绝不触碰真实启动项或用户目录。

```powershell
# 仅用户主动选择登录启动；-StartupDir 仅测试/模拟用
pwsh -NoProfile -File tools\install-user.ps1 ... -AllowUnsigned -LaunchAtLogin -StartupDir "<模拟启动目录>"

# 手动交互式配对（在控制终端无回显输入一次性码）
pwsh -NoProfile -File tools\start-tools.ps1 -Root "<安装根>"

# 手动后台入口（只读 DPAPI 运行凭据；stdout/stderr 追加到日志）
pwsh -NoProfile -File tools\start-tools.ps1 -Root "<安装根>" -Agent -LogPath "<日志>"
```

`start-tools.ps1` 只把配置写入 `taovm-tools.exe` 的 stdin，不把配置/秘密放进 argv；
`-Agent` 使用 `--agent`，没有可用身份时输出 `agent_pairing_required`
（`code=guest_identity_missing`，退出码 3），不建连接、不创建身份、不重置状态。脚本
同步等待子进程退出并返回其退出码。后台入口不读配对码，只使用终端交互配对后由
`taovm-tools` 写入平台存储的 DPAPI 运行凭据；Windows 后台 stdin 来自安装后的非秘密
配置，stdout/stderr 由启动脚本重定向到 `logs\agent.log`（或显式 `-LogPath`），日志
只有结构化事件，不含秘密或确认码。

## 测试（只使用临时模拟目录）

```powershell
pwsh -NoProfile -File packaging\windows-tools\tests\lifecycle-smoke.ps1 `
    -ToolsBinary target\debug\taovm-tools.exe -WorkRoot <临时目录>
```

测试在 `-WorkRoot` 下创建唯一临时子目录（PowerShell 7 与 Windows PowerShell 5.1
均验证 189 项），覆盖：确定性打包（两次构建逐字节一致）、未签名校验与篡改拒绝、
固定文件集合/嵌套秘密字段/未知 schema/命令白名单拒绝、中文/空格前缀安装、重复安装、
重解析点（junction）安装/数据根/卸载拒绝且不越界写入删除、现有坏配置与启动项冲突
预检失败零半成品、升级中途失败回滚旧程序/配置/state、锁等待期间替换源包被冻结快照/
锁内复验拒绝、篡改 state 路径表不删除修改过的配置与日志、配置归属闭环（owned=false、
迁移数据根重装、示例模板篡改均保留并说明）、自定义 Startup 目录必须卸载时再次显式
传入、篡改 state.startup 指向任意用户路径拒绝删除且零删除、启动项归属/用户改写保护、
可选登录快捷方式（模拟 `-StartupDir`，只解析/校验不注册系统启动项）、已安装校验、
卸载保留模拟数据/身份/未知文件，以及可选的真实二进制未配对 `--agent`（临时
`store.path`；期望 `agent_pairing_required`/退出码 3 且不创建身份文件）。
脚本不访问网络、不启动真实 VM/GUI、不读写真实 Windows 用户目录、不读取真实身份、
不执行真实配对。回环 TLS 合成宿主的配对后连接/退出回收由 `taovm-tools` 既有离线
测试覆盖（见业务/对接文档），本任务不改动 Rust 源码。

## 不在本目录范围

- 代码签名、公证、时间戳、发布或上传；
- MSI/EXE 安装器、机器级安装、系统服务、计划任务、注册表启动项；
- 自动配对、配对码输入自动化、读取/删除真实 DPAPI 身份或用户数据；
- 真实 Windows 11 来宾内配对、登录自启动与剪贴板实机验收（当前快照缺少经核验的
  Windows 11 安装固件/TPM 组件，不在本任务内绕过）；
- 命令执行器安全加固（仅 `whoami`/`hostname` 空参数）；本包示例只列这两项并禁用
  shell，但不把 exec 作为包可用前提。
