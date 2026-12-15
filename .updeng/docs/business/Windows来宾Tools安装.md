<!-- @author kongweiguang -->

# Windows 来宾 Tools 用户级安装（P12/P20）

本文只记录当前仓库已实现且有离线验证依据的行为。对应代码与脚本位于
`packaging/windows-tools/`；它只打包本地已构建的 Windows x64 来宾
`taovm-tools.exe`，不包含宿主桌面/CLI/MCP，也不改动
`crates/taovm-tools/` 的协议实现。宿主 Windows x64 离线包仍归
`packaging/windows/`（其 README 已更新文件归属）。

## 1. 范围与边界

- **用户级**：默认安装根 `%LOCALAPPDATA%\Programs\TaoVM Tools`，不需要管理员，
  不写注册表、不建计划任务、不安装系统服务、不联网、不自动启动、不自动配对。
- **最小装配**：包内固定集合只有 `taovm-tools.exe`、一份安装/安全说明、一份
  **非秘密**示例配置、共享模块与安装/启动/卸载/校验脚本，另加
  `manifest.json`/`SHA256SUMS`。没有运行时、固件、镜像、日志或凭据。
- **本地开发版本**：清单签名状态固定 `unsigned`（`no-signing-certificate`），
  不提供签名、发布、上传入口；校验与安装都要求显式 `-AllowUnsigned`。校验只证明
  内容与清单一致，不能证明发布者身份。
- **数据与身份隔离**：程序安装根与数据根（默认 `%LOCALAPPDATA%\TaoVM\Tools`）
  必须互不包含，且安装根不能触达产品数据总根 `%LOCALAPPDATA%\TaoVM` 或卷根。
  安装器只把数据根写进非秘密配置，不创建、不读取、不删除该目录；身份与运行
  凭据仍由 `taovm-secure-store` 的 Windows DPAPI 槽位保存。除字符串隔离外，安装根、
  数据根、目标子目录与文件逐级检查重解析点（NTFS junction/符号链接）；任何
  已存在组件是链接时安装/卸载/已安装校验都拒绝，绝不沿链接写入或删除。
- **非目标**：真实 Windows 11 来宾内的配对、登录自启动、系统剪贴板和执行器
  实机验收。当前快照缺少经核验的 Windows 11 UEFI/Secure Boot/TPM 2.0 组件，
  不在本任务内绕过；执行器空参数安全依赖独立执行器安全任务，本包不把 `exec`
  当作包可用前提。

## 2. 固定包内容与确定性

规范目录 `TaoVM-Tools-<版本>-windows-x64/` 的 `manifest.json.payload` 恰好记录：

1. `payload/bin/taovm-tools.exe`（本地开发版 Windows x64 PE，仅检查 `MZ` 头）
2. `payload/share/INSTALL.txt`
3. `payload/share/agent-config.example.json`
4. `tools/TaoVmToolsPackage.psm1`
5. `tools/install-user.ps1`
6. `tools/start-tools.ps1`
7. `tools/uninstall-user.ps1`
8. `tools/verify-package.ps1`

另含 `manifest.json`（schema 1、包标识 `taovm-windows-tools-x64`、目标
`x86_64-pc-windows-msvc`、`kind=user`、`layout=user-tools`、逐文件 size/SHA-256、
未签名状态）与 `SHA256SUMS`（只记录 `manifest.json` 摘要）。少一个必需文件、
多一个未规定文件、尾点/尾空格/保留设备名/路径穿越/重解析点都拒绝。

`build-user-package.ps1` 产出规范目录、`TaoVM-Tools-<版本>-windows-x64.zip` 与
`.zip.sha256`。ZIP 由脚本内置的 stored-only 写入器生成：固定 DOS 时间戳
`2020-01-01 00:00:00`、Ordinal 排序、无 extra/comment/data descriptor、CRC32
表算法固定；因此同样的二进制/版本/模板在 PowerShell 5.1 与 7 下重复打包得到
逐字节相同的清单、摘要、ZIP 与旁挂摘要。使用 stored-only 是因为 .NET Framework
的 `CompressionLevel.NoCompression` 仍会写 deflate method=8（多 5 字节），不能
作为跨版本确定性格式。

示例配置只含非秘密字段：`store.kind=platform`、`peer_transport` 可改、
`transfer.staging_root` 使用 `__TAOVM_DATA_ROOT__/staging` 占位符、`exec`
只列 `whoami` 与 `hostname` 且 `allow_shell_interpreters=false`。校验器递归拒绝
任何含 `pairing`/`secret`/`token`/`passw`/`private`/`credential`/`api`/`auth`/
`cookie`/`bearer`/`key` 的字段名（包括 `run_secret`、`pairing_code`、`secret_key`、
`api_key`、`client_secret` 等），并对所有嵌套对象按 `taovm-tools` 的严格 schema 拒绝
未知字段（含 `files.roots[]` 元素的 `id/path/access` 白名单、`transfer.text_sync`、
`exec`、`apps`、`files`、`agent`、`store`）；同时拒绝 `reset_guest_identity=true`、
非空 `transfer.plan`、非 `platform` 存储及白名单外命令。Windows 受信命令的
“空参数”限制由执行器安全任务保证；本包示例只保留两项命令并禁用 shell，不声称
`exec` 已验证或可用。

## 3. 安装与配置交接

`install-user.ps1` 在安装根互斥体内先执行完整预检并冻结来源包快照：目录逐文件
读取字节并校验哈希，ZIP 用单个只读共享句柄同时核对旁挂摘要与条目哈希，所有固定
载荷字节冻结在内存；安装阶段只写这份快照，不再打开源 ZIP/源目录重读，避免校验后
替换源包绕过篡改拒绝。随后校验可选 `-AgentConfig`、现有配置合法性、现有状态、
路径隔离与重解析点、启动项冲突，全部通过后才进入写入事务。

- **安装事务**：事务前把将被覆盖/删除的旧程序文件、配置、state、启动项冻结到
  内存备份；任何写入/配置/启动项/state 失败都回滚恢复旧文件或删除本次新建文件，
  并清理新建空目录（原子写临时文件也清理），首次失败不留下安装根或半成品；升级
  中途失败保持旧程序与旧 state。
- **配置交接**：默认从包内非秘密示例（或显式 `-AgentConfig`）解析，替换
  `__TAOVM_DATA_ROOT__` 为解析后的数据根，并显式写入 `store.path`（保持
  `platform/DPAPI`），生成 `<安装根>\config\agent.json`。安装后配置不能残留占位符；
  与 `files.roots` 单元素数组也保持 JSON 数组形态。
- **重复安装**：同一包重复安装会重新校验、修复被改坏的程序文件；已存在且合法的
  `config\agent.json` 默认保留，同一构建的 `installedAt` 保持不变。
- **配置归属与卸载**：state.config 记录 `owned`、`sha256`、`source`
  （`example`/`agent-config`/`existing`）与 `templateSha256`。卸载只删除固定 8 个
  程序文件的相对路径白名单，绝不按可被本地篡改的 `state.files` 路径表删除任意文件；
  生成配置必须同时满足 `owned=true`、`source=example`、当前配置摘要等于 state 记录、
  `templateSha256` 与 state.files 记录的已安装示例摘要及当前示例字节都一致，且用
  示例模板重算内容逐字节一致才删除。无法证明归属或未修改的情况（`owned=false`、
  既有配置被保留、用户迁移数据根后重装、示例模板被篡改、自定义 `-AgentConfig`、
  校验失败等）一律保留配置并在卸载输出说明原因。logs 下日志与安装根未知文件全部保留。
  启动项只允许清理系统实际 Startup 目录或本次显式传入 `-StartupDir` 下的本安装产物，
  并需 state 启用、文件 SHA-256、完整命令结构均匹配；用户自建/改写同名快捷方式不覆盖、
  不删除。数据/身份根不读取、不删除，没有 state 的目录不认领。
- **安装根互斥**：安装/卸载按安装根哈希使用命名互斥体串行，被强杀遗留的
  abandoned 互斥体可接管。

## 4. 可选手动启动与登录自启动

安装器**不会自动启动**。`start-tools.ps1` 只做最小封装：从安装后的非秘密配置
读取 JSON，以 UTF-8 字节写入 `taovm-tools.exe` 的 stdin，不把配置/配对码/秘密放进
命令行；等待子进程退出并原样返回退出码。交互式模式由控制终端无回显输入一次性
配对码；`-Agent` 传递唯一的 `--agent`，只读取 `taovm-secure-store` 中已持久化的
DPAPI 运行凭据，不读配对码、不创建身份、不重置状态，并把 stdout/stderr 追加到
`logs\agent.log`（或显式 `-LogPath`）且同步回显到当前标准输出。未配对时真实
二进制返回事件 `agent_pairing_required`（`code=guest_identity_missing`，退出码 3），
不建立连接、不创建身份、不创建数据目录。

登录自启动只有显式 `-LaunchAtLogin` 才生成：在用户 Startup 文件夹（默认
`%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup`，自动化必须用
`-StartupDir` 指向临时模拟目录）创建 `TaoVM Tools.lnk`。快捷方式用 Unicode
`.lnk` 保存含中文/空格的安装前缀，Target 为系统 `cmd.exe`，Arguments 只做 stdin
重定向与日志追加，引用安装后的 `bin\taovm-tools.exe`、安装后的非秘密
`config\agent.json`、日志路径与 `--agent`；配对码、运行秘密、密钥不进入命令行、
配置、日志或启动项。state 记录 `startup.enabled/path/sha256`；重装/卸载只有在
state 启用、文件摘要与完整命令结构（TargetPath、精确 Arguments、WorkingDirectory、
Description）全部匹配时才覆盖/删除，用户自建/改写同名快捷方式拒绝覆盖并保留。
卸载只允许清理**系统实际 Startup 目录**或**本次显式传入的 `-StartupDir`** 下的
本安装快捷方式，不信任 `state.startup.path` 指向任意位置：自定义 Startup 目录
安装后必须在卸载时再次明确传入同一 `-StartupDir`，否则整体预检失败、不删任何
文件；state 被篡改为其他任意路径（即使文件哈希与命令结构碰巧一致）同样拒绝。

源码侧说明：`crates/taovm-tools/src/agent.rs` 与 `main.rs` 已实现后台入口从
stdin 读非秘密配置、无终端不读配对码、未配对输出 `agent_pairing_required`；
Windows 侧把非秘密配置文件重定向到 stdin、把结构化事件写到日志/标准输出的路径
由本安装包的 `start-tools.ps1` 与登录快捷方式提供，本轮不改 Rust 源码。

## 5. 验证与未覆盖

已执行（仅离线、1 job、临时目录夹具，详见交付交接）：

- `packaging/windows-tools/tests/lifecycle-smoke.ps1`：在 PowerShell 7 与
  Windows PowerShell 5.1 下使用真实 `target\debug\taovm-tools.exe` 各跑 189 项
  检查，覆盖两次打包逐字节一致、未签名默认拒绝/显式接受、篡改（载荷/清单/
  旁挂摘要/注入/缺件）拒绝且不创建安装根、嵌套秘密字段（`secret_key`/
  `client_secret`）/未知 schema/白名单外命令拒绝、含中文/空格自定义前缀从 ZIP
  安装、重复安装保留配置与状态、已安装校验与篡改修复、安装根/数据根/bin/logs
  为 junction 时安装/卸载拒绝且不越界写入删除、现有坏配置与外部启动项冲突预检
  失败零半成品、升级中途配置写入失败回滚旧程序/模块/state/配置、锁等待期间替换
  源包在锁内复验失败不创建根、篡改 state 路径表后卸载仍保留修改配置与 logs 文件、
  配置归属闭环（复制同数据根既有配置/迁移数据根后重装记 owned=false 并保留且说明、
  篡改已安装示例模板不删除配置并说明）、未修改生成配置清理、自定义 Startup 目录
  卸载未显式传入时拒绝且零删除、显式再次传入后清理、篡改 state.startup 指向任意
  用户快捷方式时拒绝且不删快捷方式/程序/状态、启动项用户改写保护/未启用时用户
  自建快捷方式保留、模拟 Startup 目录的可选快捷方式（只写临时 `.lnk`，不注册
  系统启动项）、卸载保留模拟 DPAPI 身份/配对记录/安装根未知文件、重复卸载幂等、
  真实二进制未配对 `--agent` 输出 `agent_pairing_required`/退出码 3 且不创建身份
  与数据目录。
- `cargo test --locked --offline -j 1 -p taovm-tools agent::tests::missing_identity_requires_pairing_without_connecting -- --exact`
  通过（1 项）。
- `cargo test --locked --offline -j 1 -p taovm-tools agent::tests::agent_recovers_after_user_approves_the_continuation -- --exact`
  通过（1 项；真实回环 TLS 合成宿主：代理启动、续接批准后建立认证会话、宿主
  离开后退出并回收，确认码不落盘）。
- `cargo build --locked --offline -j 1 -p taovm-tools`（debug，供上述包冒烟使用）。

未覆盖/未验证：

- 真实 Windows 11 来宾内的安装、终端配对、DPAPI 首次真实身份创建、剪贴板、
  登录自启动真实执行与系统重启恢复；需要可用的 Windows 11 来宾与经核验固件/
  TPM 组件，本轮未绕过。
- 真实桌面/Startup 文件夹写入与用户目录；自动化只写临时模拟 Startup 目录。
- 命令执行器 `exec` 的实际安全验收（含 `whoami`/`hostname` 空参数强制）依赖
  独立执行器安全任务；本包只提供示例白名单与配置/启动前校验。
- 代码签名、公证、发布、MSI/机器级安装、自动更新。
- 真实 host/guest 配对与真实身份读取不在自动化测试内；回环 TLS 验证使用既有
  合成宿主与内存测试替身，不触碰真实用户凭据。
