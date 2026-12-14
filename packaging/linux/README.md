<!-- @author kongweiguang -->

# TaoVM Tools Linux 只读介质（P12/P20）

本目录提供 Linux x86_64 `taovm-tools` 的**只读 ISO 介质**制作、清单与离线校验
入口，以及两份不含秘密的配置示例。精确的 schema 2 打包/完整校验实现在共享库
`crates/taovm-linux-media`（xtask 只做命令转发，产品不反向依赖 xtask）；Ubuntu
Continue 显式选择公共入口与卡片复用同一校验，并把通过复核的 ISO 挂到 Q35 独立
固定只读 CD-ROM 盘位 `ide.2`（不从光盘引导）。介质不自动安装、不自动配对、
不执行任何主机命令，也不含密钥、配对码、运行秘密、用户数据或主机路径。

## 产物与固定文件集合

`cargo run --locked --offline -j 2 -p xtask -- linux-media pack --binary <路径>`
在 `target/linux-media/`（或 `--out` 目录）生成：

| 产物 | 作用 |
|---|---|
| `TaoVM-Tools-<版本>-linux-x64/` | 规范目录：`manifest.json`、`SHA256SUMS`、`taovm-tools`、`README.txt`、两份配置示例 |
| `TaoVM-Tools-<版本>-linux-x64.iso` | 确定性 ISO 9660 + Rock Ridge 只读镜像，内容与目录逐字节一致 |
| `TaoVM-Tools-<版本>-linux-x64.iso.sha256` | ISO 归档摘要旁挂文件，验证 ISO 时同时核对 |

介质内固定包含且只包含这些载荷：

- `taovm-tools`：Linux x86_64 ELF（校验 ELF64 little-endian、`EM_X86_64`、可执行/共享对象类型）；
- `README.txt`：离线使用与安全边界说明；
- `tools-config.example.json`：交互式终端配对 + 只读诊断 `exec` 允许列表
  （`uname/whoami/id/pwd/echo/df/uptime`，禁止 shell 解释器）；
- `transfer-config.example.json`：显式 `staging_root`/`source_root`/`download_root`
  与共享文件验收 `plan` 示例（运行前按机器修改）；
- `manifest.json`：版本、目标、固定角色、逐文件大小与 SHA-256、未签名状态；
- `SHA256SUMS`：载荷与 `manifest.json` 的摘要，挂载后可直接 `sha256sum -c`。

同样的输入（同一 ELF、同一版本、同一模板）重复制作得到逐字节相同的 ISO。
ISO 使用固定时间戳与固定卷标 `TAOVM_TOOLS`；不把构建时间、用户名或工作目录写进
镜像。未签名状态固定为 `unsigned`（`no-signing-certificate`），校验只证明内容与
清单一致，不证明发布者身份。

## 构建（离线，不擅自安装工具链）

Linux 目标依赖 `ring` 的 C/汇编构建脚本，仅有 Rust target 不足以链接；本目录
脚本不安装编译器、不联网拉依赖。无 Linux C 工具链时可使用现有本地便携 Zig 作为
临时 CC/AR/linker（已置于 `target/toolchain`，仅在进程内设置
`CC_x86_64_unknown_linux_gnu`、`CXX_x86_64_unknown_linux_gnu`、
`AR_x86_64_unknown_linux_gnu`、`CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER`
指向调用 `zig cc -target x86_64-linux-gnu` / `zig ar` 的临时包装器；工具链与
包装器不入库/不随介质分发）。最新实测基于 candidateBridge 整合，用新
`CARGO_TARGET_DIR=target/linux-rebuild-v5` 与 `--out target/linux-media-v5` 保留旧
ELF/ISO 并重新编译校验；详见
[Linux Tools 与只读介质](../../.updeng/docs/business/LinuxTools与只读介质.md) §4。

在具备 Linux 目标 C 编译器/链接器与 sysroot 的构建主机（或 Linux 主机）上：

```powershell
# 1) 离线构建 Linux 来宾工具（要求已安装目标与可用链接器）
cargo build --release --locked --offline -j 2 -p taovm-tools --target x86_64-unknown-linux-gnu

# 2) 打包成只读介质并校验（等价封装见 build-media.ps1）
cargo run --locked --offline -j 2 -p xtask -- linux-media pack `
  --binary target\x86_64-unknown-linux-gnu\release\taovm-tools
```

也可让脚本依次调用构建与打包（失败会原样报出缺失工具链，不安装）：

```powershell
pwsh -NoProfile -File packaging\linux\build-media.ps1
# 只打包已有 ELF：
pwsh -NoProfile -File packaging\linux\build-media.ps1 `
  -Binary target\x86_64-unknown-linux-gnu\release\taovm-tools
```

`--out <目录>` 可改输出位置，`--force` 只替换本工具自己的同名介质（存在
`manifest.json` 且包标识匹配才允许覆盖）。

## 离线验证

```powershell
# 验证 ISO（含同名 .iso.sha256、内部 SHA256SUMS、固定文件集合、ELF、模板无秘密字段）
cargo run --locked --offline -j 2 -p xtask -- linux-media verify `
  target\linux-media\TaoVM-Tools-0.1.0-linux-x64.iso

# 或验证规范目录
cargo run --locked --offline -j 2 -p xtask -- linux-media verify `
  target\linux-media\TaoVM-Tools-0.1.0-linux-x64

# 封装入口
pwsh -NoProfile -File packaging\linux\verify-media.ps1 `
  -Media target\linux-media\TaoVM-Tools-0.1.0-linux-x64.iso
```

在 Ubuntu 来宾只读挂载后，可用标准工具做独立内容校验：
`sha256sum -c SHA256SUMS`。外部 `.iso.sha256` 可用
`sha256sum -c TaoVM-Tools-0.1.0-linux-x64.iso.sha256` 核对镜像文件。

## 来宾终端配对与配置

`taovm-tools` 交互式入口只从控制终端无回显读取一次性配对码（`/dev/tty`），
提示语为简洁 ASCII `TaoVM pairing code (hidden input, Enter): `，避免 Linux 纯文本
控制台缺少 CJK 字库时显示乱码。配置从 stdin 读入且严格拒绝
`run_secret`/`token`/`pairing_code` 等秘密字段。
Linux 平台存储使用内核用户 keyring 的 TaoVM 专用槽位：

- 不可用（容器/seccomp/权限/内核禁用）时返回 `secure_store_unavailable`，在配对前
  阻断，绝不写明文或临时文件回退；
- 只操作 TaoVM 命名空间下按数据根与槽位哈希描述的 key，不枚举/读取现有密钥环，
  不读取用户密码、Secret Service 或账户数据库；
- 生命周期只保证同一内核启动、同一用户下的进程可见，不承诺跨重启持久化；重启后
  应在终端重新输入一次性配对码。`--agent` 依赖的 Linux 系统剪贴板与跨重启恢复
  尚未验证，因此本介质只声明交互式终端配对与只读诊断能力。

示例模板只使用 `peer_transport: "ubuntu_guestfwd"` 与固定端点
`peer: "10.0.2.100:47823"`（与任务 A 启动模板同步）；宿主只对本进程已登记受控的
Ubuntu Continue+Tools 运行代次按每次启动/重连重算 guestfwd（停止通道后同代次
重连仍保持，停机/失败清理/新代次/直连回退 Direct）。`guestfwd + restrict=on`
与固定端口时序尚未在真实 QEMU/来宾上验收，不得把模板存在当作网络可用。
Linux 执行器只从受信系统目录解析只读诊断程序，不信任 PATH/下载目录；
staging/download 目录必须为当前有效 uid 所有且 0700 的私有目录，并核对关键祖先
属于当前用户或 root、不可被组/其他用户改写（root 粘滞共享目录除外）；
`manifest.json` schema 2 记录动态 ELF 的解释器、系统库与最高 GLIBC 符号版本要求，
校验禁止 `DT_RPATH`/`DT_RUNPATH` 并核对 `DT_VERNEED`/`DT_VERNEEDNUM` 与
`.gnu.version_r` 一致；Linux keyring 探测使用固定探测 key，异常强杀后下次探测先
清理同一 key，不按进程累积。`--force` 只替换完整核验归属的本工具旧包，备份中断
会恢复旧三件套并拒绝任何外来同名对象。

## 接入边界

产品通过 `WorkbenchBackend` / `UbuntuInstallGateway` 的显式选择/取消/移除入口
保存每机选择记录，并在每次 Continue 启动前用共享校验库重新完整校验；仅当有效
配置同时启用 Tools 与 Ubuntu 受限通道且存在通过校验的显式选择时，才以独立固定
只读 CD-ROM `ide.2`（`tools-cd0`）挂载，启动顺序仍 `order=c` 且无 bootindex。
未选择、普通断网 Continue、试用与安装都不挂载 Tools；介质不自动执行、不自动
授权，仍需用户在来宾手动运行并在互通页主动配对。真实 Ubuntu 来宾上的挂载、
Rock Ridge 解析、网络隔离、配对与 keyring 生命周期仍未实机验证。

## 不在本目录范围

- 在 Windows 上安装/修改交叉编译器、WSL 或系统工具链；
- 代码签名、公证、网络下载、自动更新；
- 用户密码、密钥环、账户数据库、真实虚拟机或任何凭据/秘密打包。
