<!-- @author kongweiguang -->

# Linux Tools 只读介质接入说明（P12/P20 任务 B）

本文面向 Ubuntu `Continue` 启动、管理器与 UI 的接入与复核。当前仓库已把产物
完整校验抽到共享库 `taovm-linux-media`（xtask 与产品共用，产品不依赖 xtask），
并在 Ubuntu Continue 显式选择 Tools 只读 ISO 的公共入口与卡片中接入固定
Q35 独立只读 CD-ROM 盘位（`ide.2`）与 `tools-cd0`；未选择或普通断网 Continue/
试用/安装不挂载 Tools。真实 QEMU/来宾挂载、Rock Ridge 解析与网络隔离仍未实测。

## 1. 构建与产物

`cargo run --locked --offline -j 2 -p xtask -- linux-media` 支持：

```text
build  [--out <目录>] [--force]
       离线执行 cargo build --release --locked --offline -j 2 -p taovm-tools
       --target x86_64-unknown-linux-gnu，再打包（需要可用 Linux C 工具链或
       官方便携 Zig；缺工具链时失败，不自动安装）
pack   --binary <ELF 路径> [--version <版本>] [--out <目录>] [--force]
       用已有 Linux x86_64 ELF 生成产物；默认版本取 Cargo.toml
verify <介质目录|.iso>
       离线校验并打印版本、清单摘要、ISO 摘要与 unsigned 提示
```

输出位于 `--out`（默认 `target/linux-media`）：

```text
TaoVM-Tools-<版本>-linux-x64/                 规范目录
TaoVM-Tools-<版本>-linux-x64.iso              确定性 ISO 9660 + Rock Ridge
TaoVM-Tools-<版本>-linux-x64.iso.sha256       `<sha256>  <iso 文件名>` 旁挂摘要
```

`--force` 安全约束：仅允许替换能完整通过 `verify_directory` 且包标识为
`taovm-tools-linux-readonly` 的目录，并要求 ISO+旁挂摘要同时存在且能通过
`verify_iso` 证明归属；外来同名目录/ISO/旁挂摘要、只有旁挂摘要、链接/重解析点
或发布前新出现同名对象一律拒绝。备份或发布失败会恢复旧三件套并回滚新产物；
普通发布也不覆盖任何新出现对象。脚本封装见 `packaging/linux/build-media.ps1`
与 `packaging/linux/verify-media.ps1`。

## 2. 介质固定契约

根目录只允许六个文件（不得有子目录或额外文件）：

| 路径 | 角色 | 说明 |
|---|---|---|
| `taovm-tools` | `executable` | Linux x86_64 动态 ELF64 小端 EXEC/DYN（`e_machine=62`）；`PT_INTERP` 固定 `/lib64/ld-linux-x86-64.so.2`，`DT_NEEDED` 仅在受信系统库白名单内且含 `libc.so.6`，须有 `GLIBC_*` 符号版本声明 |
| `README.txt` | `documentation` | 离线校验/挂载点定位/私有目录/复制 ELF/配对/安全边界说明 |
| `tools-config.example.json` | `config_template` | `peer="10.0.2.100:47823"`、`peer_transport="ubuntu_guestfwd"`、占位 UUID、`exec` 只读诊断允许列表、`store.kind=platform` |
| `transfer-config.example.json` | `config_template` | 同上加 `transfer.staging_root/source_root/download_root` 与只读 `plan` |
| `manifest.json` | 元数据 | `schema=2`、包标识/版本/目标/格式、`signature=unsigned/no-signing-certificate`、`runtime` 动态运行时要求、逐文件角色/字节数/SHA-256 |
| `SHA256SUMS` | 元数据 | 四个载荷与 `manifest.json` 的 `sha256sum` 摘要表 |

示例 `manifest.json` 形状（字段均为必需，`deny_unknown_fields`）：

```json
{
  "schema": 2,
  "package": {
    "id": "taovm-tools-linux-readonly",
    "version": "0.1.0",
    "target": "x86_64-unknown-linux-gnu",
    "kind": "readonly-media",
    "format": "iso9660-rock-ridge"
  },
  "signature": { "status": "unsigned", "reason": "no-signing-certificate" },
  "runtime": {
    "interpreter": "/lib64/ld-linux-x86-64.so.2",
    "needed": ["ld-linux-x86-64.so.2", "libc.so.6", "libdl.so.2", "libpthread.so.0"],
    "glibc_max": "2.30"
  },
  "files": [
    { "path": "README.txt", "role": "documentation", "size": 1, "sha256": "<64 hex>" }
  ]
}
```

`verify` 规则：`.iso` 先核对同名 `.sha256`（必须与文件名和摘要一致），再解析
ISO 主卷描述符/根目录、Rock Ridge `NM` 名称与文件 extent；核对 PVD 标准字段
（日期 `813..881`、`file_structure_version=881`、卷标 `TAOVM_TOOLS`），按
`SHA256SUMS`、`manifest.json` 顺序核对固定集合、大小和摘要；目录直接按同一规则
核对。ELF 动态元数据（解释器、`DT_NEEDED`、禁止 `DT_RPATH`/`DT_RUNPATH`、
`DT_VERNEED` 指向 `.gnu.version_r` 的 `sh_addr`/偏移且 `DT_VERNEEDNUM` 等于实际
条目数、最高 `GLIBC_*` 版本）必须与清单 `runtime` 完全一致。模板严格校验 `peer`/`peer_transport` 固定值、平台存储、
诊断允许列表/禁止 shell、transfer 路径与 plan 字段/相对路径语义，并递归拒绝
`api_key`/`passphrase`/`token`/`password` 等键及秘密形状值。校验不执行介质内
二进制，也不验证发布者签名；通过只证明内容与清单一致，不证明发布者身份。

ISO 挂载后可用系统工具独立核对：
`sha256sum -c SHA256SUMS`（外部镜像文件用 `<iso>.sha256`）。介质文件名/卷标/
时间戳/记录顺序固定，同一 ELF+版本+模板重建应得到相同 ISO SHA-256。
介质不捆绑 glibc/动态加载器；来宾需满足 `manifest.runtime` 的最低 glibc/系统库。

## 3. 来宾配置与端点

配置从 stdin 传入，不含秘密，严格拒绝未知字段。模板路径为占位/示例，必须复制
到可写私有目录后再改 `machine_uuid`（示例固定私有路径见 README）：

- `peer_transport: "ubuntu_guestfwd"`：`parse_peer` 只允许回环或固定端点
  **`10.0.2.100:47823`**；旧 `guestfwd` 名、`10.0.2.2`、其他端口（如 54321）、
  其他 `10.0.2.x`、局域网/公网均拒绝。固定端点与宿主启动模板同步，宿主端口
  由 `GuestChannelService::prepare_listener` 预绑定并持久化，监听仅写
  `127.0.0.1`；Continue 显式选择经当前 schema 2 校验的 Tools 只读 ISO 时固定
  挂到 Q35 独立只读 `ide.2` CD-ROM。真实 QEMU `guestfwd + restrict=on` 映射、
  固定端口时序与真实来宾侧可达性仍未实测，不得据此宣称 Linux 来宾网络可用。
- `store.kind: "platform"`：Linux 使用内核当前用户 keyring 的 TaoVM 专用槽位
  （数据根命名空间与槽位哈希描述），不读取用户密码/现有密钥环/账户数据库，
  不落明文文件；`open` 通过固定描述 `taovm:guest-secret:v1:probe` 的 4096 字节
  探测 key（每次先清理上次强杀遗留的同一探测 key，最多残留一条、不按进程累积）
  完整验证 add/search/read/unlink 与当前配额，不可用/被拒绝/`EDQUOT` 时在配对前以
  `secure_store_unavailable`（退出码 2）失败。生命周期为当前内核启动同用户
  范围，跨重启不保留，需终端重新输入一次性配对码；后续运行中配额竞争/权限
  收紧仍 fail closed 为 `secure_store_failure`。
- `exec` 只读诊断模板默认允许 `uname/whoami/id/pwd/echo/df/uptime` 且禁止
  shell；Linux 执行器只从规范化后的 `/usr/bin`、`/bin`、`/usr/sbin`、`/sbin`
  解析程序，拒绝受信目录之外的绝对路径/改名符号链接，子进程 `PATH` 固定为
  受信目录，不使用 PATH/下载目录查找同名程序。
- `transfer` 模板显式给出 0700 私有示例路径
  `staging_root=/var/tmp/taovm-tools/staging`、
  `source_root=/var/tmp/taovm-tools/source`、
  `download_root=/var/tmp/taovm-tools/download` 与一个
  `open_data→list_share→receive_host→fetch_share→receive_host→close_data`
  验收计划；运行前需按 README 以当前用户创建并核对 0700 目录、确认所有者，
  并确认宿主共享挂载 0 中存在对应文件。staging/download 必须是当前有效 uid
  所有的 0700 非链接目录，其关键祖先只可属于当前用户或 root，除 root 粘滞目录
  外不得组/其他可写，直接父目录须属于当前用户或 root 粘滞共享目录；不满足时工具
  以 `transfer_directory_insecure` 拒绝。
- 一次性配对码只由交互式终端在 `/dev/tty` 无回显输入；不能写进配置、参数、
  环境变量、命令行或日志。提示语固定为简洁 ASCII `TaoVM pairing code
  (hidden input, Enter): `，避免 Linux 纯文本控制台中文乱码；只有本进程已登记
  受控的 Ubuntu Continue+Tools 运行代次使用串行 TLS 会话复用（每次启动/重连按
  共享 `(machine, generation)` 登记重算，停止通道后同代次重连仍为 guestfwd，
  停机/失败清理/新代次/普通直连/其它机器回退 Direct；准入 1、未认证空闲 120 秒总上限、
  首字节后含半包/丢弃记录/握手共用 handshake_timeout 总期限、停止与登记有界），
  直连保持原样；流对齐的协议拒绝、`PeerClosed` 与 TLS 握手期拒绝可同流重试，
  流不对齐或其它错误关闭 TCP 由 QEMU 重连，仍要求完整 TLS/配对校验。
  Linux `--agent` 依赖的系统剪贴板与跨重启恢复尚未
  验证，本契约不承诺其可用。

## 4. 产品整合接口与实测边界

### 4.1 共享校验与精确接口

- `crates/taovm-linux-media`（`taovm_linux_media`）是唯一打包/完整校验实现：
  `verify_iso_file_cancellable(path, cancelled) -> Result<Verification, VerifyIsoError>`
  只接受普通非链接 `.iso` 与旁挂 `.sha256`，按当前 `CURRENT_MANIFEST_SCHEMA = 2`
  完整验证；返回 `Verification { schema, version, manifest_sha256, iso_sha256,
  iso_size_bytes, signature_status, signature_reason }`，`UNSIGNED_SIGNATURE_NOTE`
  固定说明开发未签名、不证明发布者身份。`VerifyIsoError::Cancelled` 与
  `Rejected(String)` 分开，取消不会被误报成介质损坏。
- `taovm_install::ubuntu::select_tools_media(machine_dir, iso_path, cancel)` /
  `prepare_tools_media_selection` / `write_tools_media_selection` /
  `verify_selected_tools_media` / `read_tools_media` / `clear_tools_media` 负责按
  机器隔离的选择记录 `<machine>/ubuntu/tools-media.json`（schema 1，封存实际路径、
  大小、ISO/清单摘要、版本与 unsigned 状态）与启动前逐项复核；不复制 ISO、不执行
  介质、不写配对授权。准备与提交分离使 Manager 能在耗时哈希前后重新核对权限、
  取消与目录身份；`tools_media` 自身检查机器目录与 `ubuntu` 子目录均为真实目录，
  拒绝链接/重解析点。链接记录只移除链接本身不跟随目标；普通目录等特殊记录不可
  覆盖也不递归删除，状态入口的 `can_select_tools_media`/`can_clear_tools_media`
  与 `tools_media_storage_ready`/`tools_media_record_clearable` 保持一致。
- 目录身份与并发：`select_ubuntu_tools_media` / `clear_ubuntu_tools_media` /
  `ubuntu_status` 及 Continue 读取选择前都调用 `DataRoot::verify_machine_dir(id)`，
  拒绝链接/junction、无 marker 的外来目录或 marker 不匹配目录；写入/移除提交前
  再次复核 marker、活动权限与取消。`ubuntu_tools_media_locks` 按 `MachineId` 持有
  独立互斥锁，哈希期间不阻塞其他机器。
- 应用公共入口：`WorkbenchBackend` / `UbuntuInstallGateway` 提供
  `select_ubuntu_tools_media(id, iso_path)`、
  `select_ubuntu_tools_media_cancellable(id, iso_path, cancel)`、
  `clear_ubuntu_tools_media(id)`，结果经 `UbuntuInstallStatus.tools_media`
  （`UbuntuToolsMediaView`：文件名、大小、完整 ISO/清单 SHA-256、schema、版本、
  `unsigned` 与固定说明）、`tools_media_blocker`、`can_select_tools_media`、
  `can_clear_tools_media` 暴露。选择/清除/复核都不自动执行或自动授权；启动中或
  会话活动/未确认时拒绝修改；移除不删除用户 ISO，也不影响其他机器。
- 引擎/启动：`UbuntuStartRequest.tools_iso: Option<UbuntuToolsMediaSelection>`
  只在 Continue 且 `tools_host_port` 存在时接受；引擎写许可/建盘前重新完整校验
  并与记录逐项一致，再在 `UbuntuPlanInputs.tools_iso` 生成固定只读 CD-ROM：
  `-drive file=<tools.iso>,media=cdrom,format=raw,readonly=on,if=none,id=tools-cd0`
  与 `-device ide-cd,bus=ide.2,unit=0,drive=tools-cd0`；Q35 单系统盘保持 `ide.0`，
  安装介质 `ide.1`，启动顺序仍 `-boot order=c`，无 `bootindex`，禁止光盘引导/
  磁盘角色交换/换槽位。试用/安装/未启用通道或未选择时保持原断网/无 Tools 行为。
- UI：Ubuntu 卡片 `Tools 只读介质（显式选择）` 区展示上述完整摘要与未签名开发
  状态说明，提供选择/更换、移除、取消校验；Continue 确认框说明本次只读挂载、
  不从光盘引导、不自动执行/授权以及仍需手动运行 Tools 与主动配对。

### 4.2 已重跑与未验证

1. 已离线保留共享库全部 10 项校验/打包测试（xtask 72 项），并新增产品侧合成
   选择/隔离/取消/篡改/损坏记录/固定槽位/禁止引导/未签名展示回归；未执行真实
   QEMU 或真实来宾。
2. 早期已生成的真实交叉编译 ELF/只读 ISO（`target/linux-media-v5`）属于主控
   证据且不进补丁；本轮未重新构建、未执行 ELF、未运行 OVMF/Ubuntu 挂载。
3. 仍需由主控在隔离环境运行固定 `guestfwd + restrict=on` 探针与真实 Ubuntu
   来宾：验证 Rock Ridge 挂载、显式 Tools 选择后的只读卡盘/不从光盘引导、TLS
   配对、一次性码、`guest_exec`、共享文件取回/受限上传、网络阻断、撤销/断线/
   关机/重启清理与平台 keyring 生命周期。未验证前不得称真实 Ubuntu 运行态可用。
