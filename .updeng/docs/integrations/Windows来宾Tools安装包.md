<!-- @author kongweiguang -->

# Windows 来宾 Tools 用户级安装包对接说明（P12/P20）

本文面向上游构建、安装/运维脚本与文档对接方，描述 `packaging/windows-tools/`
提供的离线包格式、校验/安装/卸载/启动接口与安全边界。实现与验证范围见业务文档
[Windows 来宾 Tools 用户级安装](../business/Windows来宾Tools安装.md)；协议与配对
字段仍以 [guest-tools-pairing.md](guest-tools-pairing.md) 为准，本安装包不新增
协议字段或命令。

## 1. 产物与固定契约

打包入口：

```text
packaging/windows-tools/build-user-package.ps1
  -Binary <taovm-tools.exe 路径>   可选；默认 target\release\taovm-tools.exe
  -Out <输出目录>                  可选；默认 target\windows-tools-package
  -Version <版本>                  可选；默认读取 workspace Cargo.toml
  -Force                          仅替换本工具自己的旧三件套
  -Build                          可选；离线 release 窄构建 taovm-tools
```

产物三件套：

| 产物 | 内容 |
|---|---|
| `TaoVM-Tools-<版本>-windows-x64/` | 规范包目录：`manifest.json`、`SHA256SUMS`、固定 8 个载荷文件 |
| `TaoVM-Tools-<版本>-windows-x64.zip` | 确定性 stored-only 归档，固定时间戳/Ordinal 顺序 |
| `TaoVM-Tools-<版本>-windows-x64.zip.sha256` | `"<64位小写sha256>  <zip文件名>\n"` 旁挂摘要 |

`manifest.json`（schema 1）字段：

| 字段 | 值/约束 |
|---|---|
| `package.id` | 固定 `taovm-windows-tools-x64` |
| `package.version` | 1..=32 字符，`[0-9A-Za-z][0-9A-Za-z._+-]*`，不含 `..` |
| `package.target` | 固定 `x86_64-pc-windows-msvc` |
| `package.kind` / `layout` | 固定 `user` / `user-tools` |
| `signature.status` / `reason` / `detail` | 固定 `unsigned` / `no-signing-certificate` / 本地开发版说明 |
| `payload[]` | 恰好固定 8 项，每项 `path`、`size`、`sha256` |

固定 `payload` 集合：

```text
payload/bin/taovm-tools.exe
payload/share/INSTALL.txt
payload/share/agent-config.example.json
tools/TaoVmToolsPackage.psm1
tools/install-user.ps1
tools/start-tools.ps1
tools/uninstall-user.ps1
tools/verify-package.ps1
```

`SHA256SUMS` 只接受一行 `<manifest.json sha256>  manifest.json`。包生成器与校验/
安装侧分别维护同一固定集合；任何删减、注入、链接/重解析点、非法路径/大小写碰撞
或摘要不符都拒绝。ZIP 额外要求旁挂摘要匹配且所有条目为 stored（`compressed == size`）。

## 2. 校验与安装入口

所有入口在普通用户 PowerShell 5.1/7 下运行，不需要管理员或 Rust 工具链：

```text
# 校验包目录/归档（未签名必须 -AllowUnsigned）
tools/verify-package.ps1 -Package <目录或.zip> -AllowUnsigned

# 校验已安装目录（固定 8 文件精确集合 + 大小/哈希 + 配置非秘密/platform）
tools/verify-package.ps1 -Installed -Root <安装根> -AllowUnsigned

# 安装（默认根 %LOCALAPPDATA%\Programs\TaoVM Tools，默认数据根 %LOCALAPPDATA%\TaoVM\Tools）
tools/install-user.ps1 -Package <目录或.zip> [-Root <前缀>] [-DataRoot <数据根>]
  [-AgentConfig <非秘密json>] [-LaunchAtLogin [-StartupDir <模拟/自定义Startup目录>]]
  -AllowUnsigned [-LockTimeoutSeconds <秒>]

# 卸载（只删固定程序文件白名单/可证明归属且未修改的生成配置/允许目录内归属启动项）
tools/uninstall-user.ps1 [-Root <安装根>] [-DataRoot <数据根>]
  [-StartupDir <安装时相同的自定义/模拟启动目录>] [-LockTimeoutSeconds <秒>] [-WhatIf]
```

退出码：0 成功（含幂等“未安装/未删除”和 `-WhatIf` 预览）；1 校验/安装/卸载/
启动失败。失败原因写入标准输出的人类可读中文消息，不包含配置内容或秘密。
安装/卸载在安装根互斥体内执行；安装先冻结包字节快照与全部冲突/路径/状态/配置/
启动项预检，再备份事务；中途失败回滚旧文件，首次失败不留半成品。自定义 Startup
目录安装后，卸载必须再次显式传入同一 `-StartupDir`，否则整体预检失败且不删任何
文件（快捷方式/程序/状态均保留）；卸载只允许清理系统实际 Startup 目录或本次显式
传入目录下的本安装快捷方式，不信任 state 指向的其他任意路径。

安装后的目录形状：

```text
<安装根>\
  bin\taovm-tools.exe
  config\agent.json            # 已替换占位符的非秘密配置；store.kind=platform
  share\INSTALL.txt
  share\agent-config.example.json
  tools\TaoVmToolsPackage.psm1
  tools\install-user.ps1
  tools\start-tools.ps1
  tools\uninstall-user.ps1
  tools\verify-package.ps1
  state\install.json           # schema/packageId/version/buildId/manifestSha256/files/config/startup
  logs\agent.log               # 仅在 -Agent 启动时追加；卸载不删除日志
  <用户/未知文件保留>
```

`state.config` 为 `{path,sha256,owned,source,templateSha256}`，其中 `source` 为
`example`/`agent-config`/`existing`；卸载仅在 `owned=true`、`source=example`、配置
摘要等于记录、`templateSha256` 与 state.files 的已安装示例摘要及当前示例字节都
一致、且模板重算内容一致时删除配置，否则保留并输出原因。`state.startup` 为
`{enabled,path?,sha256?}`，启用时记录快捷方式绝对路径与文件 SHA-256，但卸载只把
它当候选，必须落在系统实际 Startup 目录或本次显式 `-StartupDir` 下，再核对摘要与
完整命令结构；指向任意其它路径则整体预检失败。`state.files` 仅用于已安装校验
（必须恰好是固定 8 文件），卸载不按该表删除任意路径。

默认程序根 `%LOCALAPPDATA%\Programs\TaoVM Tools` 与宿主包
`%LOCALAPPDATA%\Programs\TaoVM`、数据根 `%LOCALAPPDATA%\TaoVM` 分开。安装器强制
检查安装根与数据根/默认产品数据总根互不包含，且拒绝卷根；安装根、数据根、目标
子目录/文件的已存在路径链逐级拒绝 NTFS junction/符号链接/重解析点。自定义含
中文/空格的 `-Root`/`-DataRoot` 只要满足隔离且路径链无重解析点即可安装。

## 3. 配置交接格式

输入配置必须匹配 `taovm-tools` 的 stdin `CommandConfig`（严格拒绝未知字段），
且满足额外安装边界：

- 顶层允许字段：`peer`、`peer_transport`、`machine_uuid`、
  `heartbeat_interval_ms`、`heartbeat_timeout_ms`、`heartbeat_count`、`idle_ms`、
  `reconnect_attempts`、`renew_identity_days`、`reset_guest_identity`、
  `host_fingerprint`、`transfer`、`exec`、`apps`、`files`、`agent`、`store`；
- `store` 必须是 `{"kind":"platform"}`（可带 `path`）；安装器会把 `store.path`
  写成解析后的数据根，保持 Windows DPAPI 身份由 `taovm-secure-store` 管理；
- `reset_guest_identity` 必须省略或为 `false`；后台配置禁止 `transfer.plan`
  非空；必须有 `transfer.text_sync` 或显式 `source_root`/`download_root`；
- `exec` 若存在，`allowed_programs` 必须恰好是 `whoami` 与 `hostname`（大小写
  归一后排序比较），`allow_shell_interpreters` 必须为 `false`。受信命令的
  “空参数”安全边界依赖执行器安全任务，本安装包不把 `exec` 作为可用前提；
- 递归拒绝任何字段名含 `pairing`/`secret`/`token`/`passw`/`private`/`credential`/
  `api`/`auth`/`cookie`/`bearer`/`key` 的字段（含 `run_secret`、`pairing_code`、
  `secret_key`、`api_key`、`client_secret`、`private_key`、`key_hex` 等）；
- 严格校验全部嵌套对象 schema：`files.roots[]` 元素只允许 `id`/`path`/`access`
  （`read_only`/`read_write`），`transfer.text_sync` 只允许声明字段与枚举值，
  `exec`/`apps`/`files`/`agent`/`store` 的未知字段一律拒绝；
- 包内示例模板允许 `__TAOVM_DATA_ROOT__` 占位符；安装后配置必须无残留占位符，
  `transfer.staging_root` 与 `store.path` 为绝对路径且前者非空。

包内 `agent-config.example.json` 默认 `peer_transport=loopback`、
`peer=127.0.0.1:54321`、`machine_uuid` 为占位 UUID，连接真实来宾时由用户改成
互通页给出的端点与虚拟机 UUID（NAT 场景见协议对接文档的 `stambha_nat` 约束）。
`start-tools.ps1` 与登录启动项只接受已安装且通过上述校验的配置。

## 4. 启动与登录自启动接口

```text
tools/start-tools.ps1 [-Root <安装根>] [-Config <安装后配置>]
  [-Agent] [-LogPath <日志文件>]
```

- 配置经 stdin UTF-8 字节传入 `taovm-tools.exe`（不进入 argv/环境变量/日志）；
- 无 `-Agent`：交互式入口，由终端控制台无回显读一次性配对码；
- `-Agent`：唯一参数 `--agent`，同步等待进程退出并返回其退出码；stdout/stderr
  追加到 `-LogPath`（默认 `<安装根>\logs\agent.log`）并回显到当前标准输出；
  未配对时真实二进制输出 `{"event":"agent_pairing_required","code":"guest_identity_missing",...}`
  并退出码 3，不连接、不创建身份/数据目录；
- 不接收额外透传参数，避免把秘密带进命令行。

`-LaunchAtLogin` 生成 `<StartupDir>\TaoVM Tools.lnk`：

- 默认 `StartupDir` 为 `%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup`；
  自动化/测试必须传 `-StartupDir <临时模拟目录>`，不得触碰真实启动项/用户目录；
- Target 为系统 `cmd.exe`，Arguments 为
  `/d /c ""<安装根>\bin\taovm-tools.exe" --agent < "<安装根>\config\agent.json" >> "<安装根>\logs\agent.log" 2>&1"`
  （仅引用安装后二进制、非秘密配置、日志路径与 `--agent`）；
- 安装/重装/卸载判定归属必须同时满足 state.startup 启用、路径一致、文件 SHA-256
  一致与完整命令结构（TargetPath、精确 Arguments、WorkingDirectory、Description）
  匹配；仅参数包含工具/配置子串不足以认领；卸载还必须验证路径位于系统实际 Startup
  目录或本次显式传入的 `-StartupDir` 下，自定义目录未再次传入则拒绝卸载；
- 外部同名文件、用户改写过的快捷方式不被覆盖也不被卸载删除；未启用 `-LaunchAtLogin`
  的安装卸载绝不触碰 Startup 目录里的任何用户同名快捷方式；
- 安装不自动执行启动项；由 Windows 用户登录机制或用户手动执行启动脚本。

## 5. 测试与证据接口

```text
pwsh -NoProfile -File packaging/windows-tools/tests/lifecycle-smoke.ps1 `
  -ToolsBinary <taovm-tools.exe> -RequireRealBinary -WorkRoot <临时目录>
```

冒烟脚本只在 `-WorkRoot` 下创建唯一临时子目录，使用临时模拟 `Startup` 目录、
临时 `DataRoot`/`store.path` 与夹具二进制；不写真实 Windows 用户目录、不注册
启动项、不读取/修改真实 DPAPI 身份、不访问网络、不启动 VM/GUI、不执行真实配对。
脚本在 PowerShell 7/5.1 各验证 189 项，覆盖点与未覆盖项见业务文档 §5。既有 Rust 离线测试
`agent::tests::missing_identity_requires_pairing_without_connecting` 与
`agent::tests::agent_recovers_after_user_approves_the_continuation` 覆盖未配对
身份行为和真实回环 TLS 合成宿主的代理启动/配对后连接/退出回收；本打包任务不
修改 `crates/taovm-tools` 源码，也不要求把 `exec` 作为包可用前提。

## 6. 失败分支摘要

| 场景 | 行为/原因 |
|---|---|
| 未传 `-AllowUnsigned` | 拒绝：说明未签名开发版；不改磁盘 |
| 包目录/归档/清单/摘要/载荷被改 | 校验/安装失败并指出摘要/哈希/缺件/未记录文件/非法路径；首次安装不创建根；校验后/锁等待期间替换源包在冻结快照/锁内复验阶段拒绝 |
| 归档非 stored、缺少 `.sha256` 或文件名不符 | 拒绝解包 |
| 配置含秘密字段、嵌套未知字段（含 `files.roots[]`）、非 `platform`、`__TAOVM_DATA_ROOT__` 残留、`reset_guest_identity=true`、非空 plan | 安装/启动前拒绝，不写配置/启动项 |
| `exec` 允许列表不是 `whoami`+`hostname` 或启用 shell | 拒绝配置 |
| 安装根/数据根/目标子目录或文件含 junction/符号链接/重解析点 | 安装/卸载/已安装校验拒绝，不越界写入或删除 |
| 安装根与数据根/产品数据总根重叠或卷根 | 拒绝安装/卸载 |
| 已有外部同名或被用户修改的 `TaoVM Tools.lnk` | 拒绝覆盖，不删除外部/用户文件 |
| 升级写入/配置/启动项/state 中途失败 | 回滚恢复旧程序/配置/state/启动项，清理新建空目录，无半成品 |
| 卸载 state 被篡改增删路径表 | 仅按固定 8 文件白名单删除；修改配置与 logs 文件保留 |
| 配置 `owned=false`/迁移数据根/示例模板被篡改/自定义 AgentConfig/无法证明未修改 | 卸载保留配置并在输出说明原因 |
| 自定义 Startup 目录卸载未再次传入 `-StartupDir` | 整体预检失败，不删快捷方式/程序/状态 |
| `state.startup` 指向系统 Startup 与显式 `-StartupDir` 之外的任意路径 | 拒绝按 state 清理，不删任何文件 |
| 安装后文件被改 | `verify-package.ps1 -Installed` 拒绝（state.files 必须恰好固定集合）；重装同一包修复 |
| 卸载根指向数据/身份根 | 拒绝且不触碰身份 |
| 没有 `state\install.json` 的目录 | 卸载不认领、不删除 |
| 未配对 `--agent` | `agent_pairing_required` / `guest_identity_missing`，退出码 3，不建身份/数据目录 |
| 后台启动配置无效/模板未替换 | 启动脚本退出 1，不启动子进程；不泄露配置内容 |
| `-Agent` 子进程退出 | 等待并原样返回其退出码，日志保留结构化事件、不含秘密/确认码 |
