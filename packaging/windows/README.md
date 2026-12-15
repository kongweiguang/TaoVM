<!-- @author kongweiguang -->

# TaoVM Windows x64 本地分发（P21）

本目录提供 Windows x64 宿主程序的**离线**打包、校验、用户级并排安装、回退与
卸载流程。它只分发宿主程序（`taovm-desktop.exe`、`taovm-cli.exe`、`taovm-mcp.exe`）
和安装脚本，**不包含**运行时、固件、IPSW、虚拟磁盘、镜像或任何凭据；Windows
来宾 Tools 的用户级安装包归 `packaging/windows-tools/`，不在本目录。

## 产物

`cargo xtask windows-package`（或本文末尾的 `build-offline.ps1`）在
`target\windows-package\` 生成三件东西：

| 产物 | 作用 |
|---|---|
| `TaoVM-<版本>-windows-x64\` | 包目录（规范形态）：`manifest.json`、`SHA256SUMS`、`payload\`、`tools\` |
| `TaoVM-<版本>-windows-x64.zip` | 与包目录逐字节对应的确定性归档（stored、固定时间戳） |
| `TaoVM-<版本>-windows-x64.zip.sha256` | 归档摘要旁挂文件 |

同样的输入重复打包会得到**相同的**清单、摘要与归档字节，因此“重建后哈希不变”
本身可以当作一次校验。

## 开发机：离线打包

```powershell
# 1) 离线 release 构建 + 打包（要求依赖已在本机 cargo 缓存里）
pwsh -NoProfile -File packaging\windows\build-offline.ps1

# 2) 只打包已有产物（不重复编译）
pwsh -NoProfile -File packaging\windows\build-offline.ps1 -Binaries target\release -Version 0.1.0 -Out D:\taovm-pkg
```

等价的直接调用：

```powershell
cargo xtask windows-package build --out target\windows-package
cargo xtask windows-package pack --binaries target\release --version 0.1.0
cargo xtask windows-package verify target\windows-package\TaoVM-0.1.0-windows-x64.zip --allow-unsigned
```

`build` 只在 Windows 主机上执行，并且固定 `--release --locked --offline`：需要联网
拉依赖时直接失败，不会悄悄改用网络。

归档校验（`verify` 与安装）需要与 `.zip` 同目录的 `.zip.sha256` 旁挂摘要：
`cargo xtask windows-package verify` 和 PowerShell 侧都会核对它，缺了或对不上都拒绝。
`--force` 重打包会先把整套新产物（目录 + 归档 + 旁挂摘要）在暂存里做完并校验，
再一次性发布；中途失败（包括归档路径被目录占用）时旧包三件东西原样保留。

## 目标机：校验、安装、回退、卸载

解包后直接运行包内脚本（不需要 cargo、不需要管理员权限、不联网）：

```powershell
# 校验包（未签名开发版必须显式接受）
powershell -NoProfile -ExecutionPolicy Bypass -File tools\verify-package.ps1 `
    -Package ..\TaoVM-0.1.0-windows-x64.zip -AllowUnsigned

# 安装到当前用户（默认 %LOCALAPPDATA%\Programs\TaoVM）
powershell -NoProfile -ExecutionPolicy Bypass -File tools\install-user.ps1 -AllowUnsigned

# 回退到上一个已安装构建（未签名包的回退同样要显式接受）
powershell -NoProfile -ExecutionPolicy Bypass -File tools\rollback-user.ps1 -AllowUnsigned

# 卸载程序文件，保留用户数据
powershell -NoProfile -ExecutionPolicy Bypass -File tools\uninstall-user.ps1
```

安装后入口是安装根下的三个启动器：`TaoVM.cmd`（桌面）、`TaoVM-cli.cmd`、
`TaoVM-mcp.cmd`。启动器只写 `%~dp0` 加相对路径，因此用户名或安装根含中文、
空格时也不会被 cmd 的代码页读坏；回退只重写这三个文件与一个状态文件。
`verify-package.ps1 -Installed` 除了核对构建目录与状态，还逐字节核对三个启动器确实
指向当前构建（把 `TaoVM.cmd` 改指向另一个构建会被发现）；重装同一构建或回退会
重写启动器。

安装根的归属标记 `state\events.log` 在根刚创建时就会写入一条 `init` 事件：坏包首次
安装不创建任何目录，而激活失败（例如 `current.json` 写不成）留下的残留目录能被
`uninstall-user.ps1` 识别并清除。版本号首字符必须是字母或数字（与安装侧一致，
`--version -1` 在打包阶段就被拒）。

安装、回退、卸载、`verify-package.ps1 -Installed` 都在同一把安装根互斥体（按安装
根路径命名）下进行：两个安装同时启动会串行执行，不会出现“状态指向 A、启动器指向
B”。等不到锁时默认等 60 秒后报错；自动化可以用 `-LockTimeoutSeconds <秒>` 改短。
上一个持锁进程被强杀留下的 abandoned 互斥体会被下一个操作接管（带一条警告）。

## 安装根与数据根

| 目录 | 默认位置 | 谁写 |
|---|---|---|
| 程序 | `%LOCALAPPDATA%\Programs\TaoVM` | 安装脚本 |
| 用户数据 | `%LOCALAPPDATA%\TaoVM`（见 `taovm-manager::paths`） | 产品本身 |

两者互不包含由脚本强制检查：把 `-Root` 指到数据根内、或让安装根包含数据根，
都会被拒绝（安装、回退、卸载每次都检查）。卸载因此**结构上**不可能删除用户数据，
也没有“同时删数据”的开关；它只删“确认过的安装根”：要么 `state\current.json` 的
`schema=1`、构建条目合法（`path=packages\<buildId>`）且该构建目录里有带本工具包标识的
清单，要么 `state\events.log` 符合本工具事件格式且存在 `packages\` 或状态文件。卷根、
普通目录下恰巧同名的 `state\` / `packages\`、`schema=99` 之类的伪造状态都不会被删；
失败残留（`init` 事件）与 `current.json` 被改坏的真实安装根仍可卸载。

## 包内文件集合是固定契约

除 `manifest.json` 与 `SHA256SUMS` 外，包内必须**恰好**是这九个文件：三个入口
可执行文件（`payload/bin/taovm-{desktop,cli,mcp}.exe`）、`payload/share/INSTALL.txt`
与五个脚本（`tools/` 下的 `TaoVmPackage.psm1` 与四个 `*-user.ps1` / `verify-package.ps1`）。
少了任何一个（例如删掉 `rollback-user.ps1` 再重写清单与摘要）或多了清单未规定的
文件，两侧校验器都会拒绝。新增/删除随包文件必须同时改 xtask 与 `TaoVmPackage.psm1`
的必需清单。

路径规则同样两侧一致：只允许 `payload/…` 与 `tools/…` 的正斜杠相对路径；拒绝
反斜杠、盘符、控制字符、`.`/`..` 片段，以及 Windows 会静默改写的尾空格/尾点
（`.. `、`x.`）与保留设备名（`CON`、`NUL`、`COM1` 等）。

## 未签名说明

本阶段没有代码签名授权，包内签名状态固定为 `unsigned`
（`no-signing-certificate`）。校验能证明“内容与清单一致”，**不能**证明发布者身份；
能同时改写包内容和摘要的人无法被这套机制发现，只有 Authenticode 签名才能。
因此所有校验/安装/回退入口都要求显式 `-AllowUnsigned` / `--allow-unsigned`。

## 测试

```powershell
# 打包/校验的单元与回归（临时目录内，离线）
cargo test -p xtask --offline --locked windows_package

# 端到端：用一份已生成的包验证安装、篡改拒绝、并排安装、回退、卸载保留数据
# （还包括并发互斥、非安装根卸载保护、缺失组件、路径归一化与旁挂摘要用例）
pwsh -NoProfile -File packaging\windows\tests\lifecycle-smoke.ps1 `
    -Package target\windows-package\TaoVM-0.1.0-windows-x64
powershell -NoProfile -ExecutionPolicy Bypass -File packaging\windows\tests\lifecycle-smoke.ps1 `
    -Package target\windows-package\TaoVM-0.1.0-windows-x64
```

冒烟脚本只在系统临时目录里工作（安装根路径刻意含中文与空格），不接触真实安装、
注册表或用户数据。

## 不在本目录范围

- 代码签名、公证、时间戳（需要证书与授权）。
- MSI/EXE 安装器、开始菜单快捷方式、注册表登记、系统服务。
- 自动更新、增量更新、安装时联网。
- 运行时、固件、IPSW、虚拟磁盘或任何凭据。Linux 来宾只读 Tools 介质由
  `packaging/linux/` 与 `cargo xtask linux-media` 另行制作/校验；`taovm-tools`
  macOS 来宾安装包见 `packaging/macos/`；Windows 来宾 Tools 用户级安装包见
  `packaging/windows-tools/`（只含来宾 `taovm-tools.exe`，本目录不包含）。
- 删除用户数据。
