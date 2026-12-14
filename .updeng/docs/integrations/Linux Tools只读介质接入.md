<!-- @author kongweiguang -->

# Linux Tools 只读介质接入说明（P12/P20 任务 B）

本文面向后续整合任务（例如把只读介质接入 Ubuntu `Continue` 启动模板）。
本仓库**尚未**修改 Ubuntu 启动引擎、管理器、UI 或控制面，也尚未实现第二只
只读光驱挂载；以下是可直接复用的产物接口、校验方式与配置契约。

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
  其他 `10.0.2.x`、局域网/公网均拒绝。固定端点与宿主启动模板同步，QEMU
  `guestfwd + restrict=on` 映射与固定端口时序尚未在真实来宾验证；后续整合
  必须让宿主固定端口与配置一致并保持监听仅写 `127.0.0.1`。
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
  环境变量、命令行或日志。Linux `--agent` 依赖的系统剪贴板与跨重启恢复尚未
  验证，本契约不承诺其可用。

## 4. 后续整合步骤与实测证据（未实现部分）

1. 已在保留旧 ELF/ISO（含 v3/v4）的前提下，基于 `048837c` candidateBridge 整合并
   用现有本地便携 Zig 0.17.1 在新目录完成真实 `x86_64-unknown-linux-gnu` release
   编译（`target/linux-rebuild-v5`）并在 `target/linux-media-v5` 生成、校验 schema 2
   只读 ISO；产物留在 `target/` 不入补丁，不提交 `.iso`。构建/校验命令见业务文档 §4。
2. 由 Ubuntu 启动任务在 `Continue` 固定模板中把该 ISO 以第二只只读 CD-ROM 挂载
   （安装/试用保持无网络、无第二介质），保持参数白名单校验；挂载点不固定，
   须按卷标 `TAOVM_TOOLS` 定位，并把工具复制到用户私有可执行目录（见 README.txt）。
3. 先完成 QEMU `guestfwd + restrict=on` 隔离探针与固定宿主监听端口
   `10.0.2.100:47823` 时序，再接入本契约端点；宿主仍只监听回环，不开放外网/局域网；
4. 在独立临时数据根新建 Ubuntu 来宾，通过交互式终端输入一次性配对码、验证
   平台安全存储可用、只读诊断允许列表与共享文件取回/受限上传，并保留断网与
   清理证据。本轮已生成真实 ELF 与校验通过的只读 ISO，且 Linux 目标测试二进制
   已 `--no-run` 编译链接通过；但未执行任何真实 VM/GUI/账户验收，也未在真实
   Linux 上运行 ELF、触发 keyring 或挂载 ISO。
