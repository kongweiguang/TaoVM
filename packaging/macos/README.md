<!-- @author kongweiguang -->

# TaoVM Tools macOS 用户安装包（P12h）

本目录只准备**普通用户**安装包的构建与安装脚本、一个用户级 LaunchAgent
模板与一份非秘密示例配置。它不包含安装介质、不自动安装，也没有在真实 macOS
来宾上运行过；后台入口本身未在真实 launchd 会话验证。

## Windows 侧最小首启包（P12 / P14 / P16）

Windows 使用**来源可信的本项目** macOS ARM64 `taovm-tools` 制作该机专属包。
真实二进制及其可信摘要由独立构建任务提供；这里不编译、不下载。制包器从宿主
提供的机器 UUID、宿主指纹、Tools 固定端口和权限选择生成 `Install.command`，
并自动嵌入压缩包和二进制摘要。只有规范 UUID、64 位十六进制摘要、1–65535
端口与固定权限枚举可进入脚本，不接受任意 shell 文本。

示例中，`$binaryHash`、`$machineId`、`$hostFingerprint`、`$toolsPort` 由受信宿主
从权威构建结果和目标机器的配对信息取得，不从待验证介质读取：

```powershell
$json = & pwsh -NoProfile -File packaging\macos\build-bootstrap.ps1 `
  -Binary $binary -ExpectedSha256 $binaryHash -MachineId $machineId `
  -HostFingerprint $hostFingerprint -ToolsPort $toolsPort `
  -AllowDiagnostics -FileAccess read_write -AllowRemoteLogin -ConfirmMacSshGuard `
  -Out target\macos-bootstrap
if ($LASTEXITCODE -ne 0) { throw 'TaoVM Tools 制包失败' }
$result = $json | ConvertFrom-Json

# 将制包结果的两个摘要保存在宿主可信上下文，并在制作/挂载介质前独立重读校验。
& pwsh -NoProfile -File packaging\macos\verify-bootstrap.ps1 `
  -Directory target\macos-bootstrap -ArchiveSha256 $result.archive_sha256 `
  -InstallerSha256 $result.installer_sha256
if ($LASTEXITCODE -ne 0) { throw 'TaoVM Tools 校验失败' }
```

输出目录的父目录必须已存在，输出目录必须不存在。输出严格只有
`taovm-tools-macos-arm64.tar.gz` 和 `Install.command`；摘要及机器信息以 JSON
输出给宿主，不额外放进介质。制包时会调用独立校验器重读两个文件；介质接入方
还须在使用前用宿主保留的摘要复核，并绑定目标机器。来宾不能把同一不可信介质
里的脚本和摘要当作来源认证；这套未签名本地包依赖受信二进制、宿主和介质交接。
Mach-O 头检查只能排除明显的格式或架构错误，不能证明程序来源或运行成功。

归档内固定为 `taovm-tools`、`Run.command`、`Uninstall.command` 和
`Share.command`；介质对外仍只有压缩包与 `Install.command` 两件文件。

宿主可显式选择 `-AllowDiagnostics`：允许 `uname`、`whoami`、`id`、`pwd`、
`echo`、`df`、`uptime`，不允许 shell。`-FileAccess` 为 `none`、`read_only` 或
`read_write`，默认 `none`；仅可授权来宾用户目录中 TaoVM 专用的 `workspace`，
不会授权整盘。至少选择一种能力，否则现有 Tools 在配对后没有持续数据面。
宿主端也必须启用相应能力。上例的 `-AllowRemoteLogin` 额外授权受限系统查询与
开关请求，必须同时提供 `-ConfirmMacSshGuard`，由制包者确认可信二进制包含本版
macOS 固定参数约束；这不是对二进制内容的自动证明。两项都省略时不授权远程登录。
`-EnableSharedFolders` 是独立可选权限，允许 `workspace/shared-out` 作为共享发送
源、`workspace/shared-in` 作为取回落点；持续计划还会启用宿主到来宾的文本剪贴板，
不启用反向文本或图片。宿主仍须单独批准共享目录并启用相应文本能力；未协商
或系统锁屏可能阻断持续计划。无论选项如何，制包和安装均不自动开启 SSH。

来宾登录后运行可信只读介质上的 `Install.command`：中文界面显示机器、宿主
指纹、端口与上述权限；用户应核对宿主显示的指纹和端口，确认一次后再按现有
Tools 提示输入一次性配对码。无需手输摘要、
UUID、指纹或端口；配对码不进入脚本、配置或参数。若介质未保留可执行位，可用
`/bin/bash /Volumes/<可信介质>/Install.command` 运行。配对或网络失败后，用同一
机专属介质重试并重新输入新的配对码。

安装先在私有临时目录备齐程序、非秘密配置与标记，再使用系统 Foundation 的
不覆盖移动发布；只允许临时目录与用户安装目录在同一卷。同一机器的不同配置
使用并列版本，旧配置和工作目录保留；复用版本时逐项核对程序、配置及辅助脚本。
来宾运行前须自行停止旧 Tools 会话。普通失败会清理临时目录；强制终止可能遗留
系统临时目录，但不会把尚未发布的内容作为安装目录。配对后进程需保持运行；
本包不安装 LaunchAgent。

如果宿主身份重置后，来宾因本地记录的宿主代次较高而拒绝重新配对，用户须先在
宿主撤销旧配对并停止 Tools，再在该版本执行 `/bin/bash Uninstall.command --reset-pairing`。
该显式操作仅尝试清理本用户三个 TaoVM Keychain 槽位，保留程序、配置和工作文件；
完成后重新开启配对窗口并运行 `Run.command`。宿主撤销状态不能由脚本验证。

选择共享后可运行同版本的 `Share.command`，列出已授权共享、取回文件到
`shared-in`，或从 `shared-out` 上传到第一个共享。每次操作需先停止旧 Tools
进程，并由用户在宿主重新打开配对窗口、在来宾输入新配对码；共享结果由实际
操作报告，不代表 Finder 挂载或通过实机验收。

卸载前应先由用户在宿主撤销来宾配对、停止所有 Tools，并按需关闭及验证远程登录。
`Uninstall.command` 可按用户选择尝试删除该用户的三个专用 Keychain 槽位；
拒绝或无法确认时保留程序。卸载保留工作区、共享文件、传输暂存与无法核验的
文件，本地清理也不能证明宿主已撤销配对。旧版配置始终保留；含未知文件或内容
已变化的版本整个保留。

同一宿主管理器内，从准备端口到介质启动、来宾配对和 MCP 操作的完整顺序见
[macOS Tools 单次介质对接](../../.updeng/docs/integrations/macos-tools-media.md)。

来宾依赖 macOS ARM64 内置的 Bash、`tar`、`shasum`、`stat`、`osascript` 与
Foundation，以及可选钥匙串清理所用的 `security`，不需要 SSH、Xcode 或来宾编译器。
账户、可信介质挂载、宿主配对窗口
和 `10.0.2.2:<固定端口>` 通路是外部前置条件。真实 macOS 的 Foundation 移动、
未签名程序执行、Keychain、配对、网络、命令和文件操作均未实机验证。

Windows 隔离 smoke 使用 PowerShell 7、Node.js 和 Git for Windows 自带 Bash：

```powershell
pwsh -NoProfile -File packaging\macos\tests\bootstrap-smoke.ps1
```

它使用没有可运行代码的 Mach-O 格式夹具，并在测试副本中替换 macOS 平台接口；
夹具不交付、不运行，配对步骤固定返回失败；共享计划的 JXA 用内存替身执行。
该测试不能证明真实 Mac 已配对、共享可用或可控。

## 文件

| 文件 | 作用 |
|---|---|
| `build-bootstrap.ps1` / `verify-bootstrap.ps1` | Windows 离线制备并独立复核机器专属两文件 |
| `Install.command` / `Run.command` | 来宾确认、安装及再次运行固定版本；前者由宿主按机器生成 |
| `Share.command` / `Uninstall.command` | 用户显式发起单次共享操作，或保留工作文件并清理可核验程序 |
| `build-user-package.sh` | 在 macOS 构建主机上编译 `taovm-tools` 与 Swift `taovm-apps-helper`，并打包成 `TaoVM-Tools-<版本>-aarch64-apple-darwin.tar.gz`；只打包，不安装 |
| `install-user.sh` | 由用户解包后手动运行；安装到 `~/Library/Application Support/TaoVM/Tools`，不需要 sudo |
| `com.taovm.tools.plist` | 用户级 LaunchAgent 模板；`install-user.sh --launch-at-login --agent-config <文件>` 时写入 `~/Library/LaunchAgents`，由用户自己 `launchctl bootstrap` |
| `agent-config.example.json` | 后台入口配置示例；**只有非秘密字段**，`__TAOVM_HOME__` 由安装脚本替换为 `$HOME` |

## 使用

```bash
# 构建主机：macOS（arm64），已安装 Rust 1.95 与 aarch64-apple-darwin target
./packaging/macos/build-user-package.sh --out ~/Desktop/taovm-pkg

# 来宾机：用户解包后自行执行
tar -xzf TaoVM-Tools-0.1.0-aarch64-apple-darwin.tar.gz -C ~/Downloads/taovm-tools
~/Downloads/taovm-tools/install-user.sh            # 只安装二进制
~/Downloads/taovm-tools/install-user.sh --launch-at-login \
    --agent-config ~/Downloads/taovm-tools/agent-config.example.json
```

首次配对必须在终端里完成：

```bash
"$HOME/Library/Application Support/TaoVM/Tools/bin/taovm-tools" < tools-config.json
# 应用助手/受控中继模式（与 tools 同目录的 taovm-apps-helper）：
"$HOME/Library/Application Support/TaoVM/Tools/bin/taovm-tools" --apps < tools-config.json
```

配置从 stdin 读取且**不含任何秘密**；一次性配对码由工具直接从控制终端无回显
读取。宿主互通页显示配对码与宿主指纹，用户核对后输入。`--apps` 只是在同一
已认证会话上启用应用助手中继：配置里的文本/共享/命令数据面仍共用这条连接，
不会另开会话把其他数据面踢下线。配对成功时工具会把
运行凭据写入平台安全存储（macOS 登录 Keychain；本构建未在真实 Mac 验证），
这是后台入口**唯一**可用的连接凭据来源。

需要通过已配对 Tools 使用受限命令、来宾授权文件或按需管理远程登录时，先在
同一份配置中显式启用相应能力。配置片段、MCP 调用顺序和未验证项见
[macOS Tools 与远程登录对接](../../.updeng/docs/integrations/macos-remote-login.md)。

## LaunchAgent 现在做什么（未验证）

- `--agent` 从 launchd 的 `StandardInPath` 读取**非秘密**配置，不会读取配对码，
  也不会创建身份或重置状态。
- 宿主侧回环端口按机器固定（首次开始配对时选取并写入本机状态）；重启不会
  换端口，端口被其他进程占用时宿主明确阻断并要求显式“重置通道端口”，不随机
  改绑、也不信任占用者。
- 它只使用已持久化的运行凭据，且该凭据绑定本机身份、宿主身份、配对标识与
  宿主当前运行代次。宿主受控重启（新代次）后，已配对设备发起**续接请求**，
  但宿主不会自动签发：用户必须在互通页看清设备（完整 UUID/指纹）与 6 位单次
  会话确认码后选择“允许接入”。确认码只在发起请求的来宾进程内存与该进程的
  交互终端（后台代理通常没有，因而不会显示）与宿主界面中出现，**不写文件、
  不进事件或日志**；长期身份密钥本身不足以自动接入，TaoVM 也不保证区分同一
  来宾用户下的所有进程。批准绑定当前活跃会话，连接断开/超时/拒绝即释放；
  同一台来宾的另一个实例会被 `refresh_conflict` 挡住，不能覆盖批准。
- 没有可用凭据时输出 `agent_pairing_required`；快速重试预算用完后进入慢等待
  （`agent_waiting_for_host`），不会静默永久退出也不忙轮询；等待批准时输出
  `agent_awaiting_approval`（不含确认码）并在同一活跃连接上按退避持续轮询
  （默认 5 秒、最大 10 秒，严格小于 60 秒批准有效期），没有硬超时退出。
  用户拒绝时输出 `agent_refresh_rejected` 并停止，不重新请求。短时断线、剪贴板
  被占用等瞬时故障不会删除凭据；模板使用 `KeepAlive=false`，进程只在终局状态
  或用户停止时退出。
- 宿主暂时关闭和会话连续中断会先快速重试，再按配置低频等待；健康会话后的
  中断不累计生命周期次数。明确撤销、用户拒绝续接和被更新会话取代仍会停止，
  不自动恢复授权，也不让两个 Tools 进程相互争抢会话。
- 连接成功后会接入现有文本互通数据面（`transfer.text_sync`），未就绪时只报告
  blocker（例如锁定、未授权、能力缺失），不会声称剪贴板可用。
- 稳定地址是前置条件：配置里的 `peer` 必须是宿主可复现的来宾可见地址
  （例如已由 P10d 提供的 `10.0.2.2:<固定端口>` 转发）。宿主每次运行随机取端口
  且没有固定转发时，后台入口无法自动找回端点；本仓库没有实现端点发现。

## 未验证

- 真实 Mac 来宾上的 launchd 加载、日志路径、Keychain 首次访问授权对话框、
  TCC/Accessibility、系统锁屏状态与真实剪贴板读写。
- 后台入口在真实 macOS 来宾上从配对到跨重启恢复的完整链路。
- 示例配置里的 `10.0.2.2` 转发是否真的可达宿主回环端口。

## 不在本目录范围

- 公证、签名、`.pkg` 安装器（需要 root 与 Apple 开发者凭据，属于发布阶段）。
- 任何密钥、配对码或用户数据的打包。
- Linux / Windows 来宾的安装包。
