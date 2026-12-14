<!-- @author kongweiguang -->

# Linux Tools 与只读介质（P12/P20 任务 B）

本文只记录当前仓库已实现且有测试依据的行为。任务 B 的边界是来宾侧 Tools、
Linux 平台安全存储与只读介质制作/校验；**不修改 Ubuntu 启动引擎、管理器、
UI 或控制面**，第二只只读光驱接入与网络/授权接线由后续整合任务完成。

## 1. Linux `taovm-tools`

- 交互式入口仍从控制终端无回显读取一次性配对码（`rpassword` 直接打开
  `/dev/tty`），配置只从 stdin 读取且严格拒绝 `run_secret`/`token`/
  `pairing_code` 等秘密字段；没有终端会在认证前以
  `protected_input_required` 失败，不回退到可见输入、参数、环境变量或文件。
- `peer_transport` 仅新增并接受 `ubuntu_guestfwd`：除回环外只允许固定端点
  **`10.0.2.100:47823`**（与任务 A 启动模板同步，别名或端口不符一律拒绝）；
  旧的 `guestfwd` 配置名、`10.0.2.2`、其他 `10.0.2.x`/端口、局域网/公网/未指定
  地址均拒绝。工具不据此探测网络或宣称端点可达；QEMU `guestfwd + restrict=on`
  与固定宿主端口顺序仍需真实探针/验收。
- Linux 执行器只读诊断边界：`SystemRunner` 不再从环境 `PATH` 查找程序。Linux
  上只会在规范化后的固定受信目录 `/usr/bin`、`/bin`、`/usr/sbin`、`/sbin` 中解析
  允许列表的程序；显式绝对路径必须落在这些目录内且 canonical basename 与请求
  一致，指向目录外或改名的符号链接拒绝；子进程 `PATH` 固定为受信系统目录。
  因此可写下载目录/临时目录中的同名可执行文件不会被当作只读诊断运行。
- Linux 传输目录：staging 与 download 根目录必须非链接、是目录、uid 等于当前
  有效 uid 且权限位恰为 `0700`（允许额外粘滞位）；新建 staging 时以 0700 创建。
  同时沿绝对路径检查从根到最终目录的关键祖先：所有组件都必须是目录且无符号链接，
  所有者只能是当前用户或 root；除 root 所有的粘滞目录（如 `/tmp`、`/var/tmp`）
  外不得对组/其他用户可写；直接父目录必须属于当前用户或为 root 粘滞共享目录，
  `/var/tmp/taovm-tools` 被他用户预建、或权限含组/其他可写时均拒绝。当前有效
  uid 只解析 `/proc/self/status` 的 Uid 行，不访问账户数据库。任何不满足以
  `transfer_directory_insecure` 拒绝，不写入。source 根保持既有“必须是已存在
  目录”的约束。
- 权限/默认根目录：平台存储缺省根缺失或为空时明确失败；Linux 的
  `XDG_DATA_HOME` 为空按未设置处理并回退 `HOME/.local/share`，不会拼成相对
  `TaoVM/Tools`，避免改变 keyring 命名空间导致身份丢失。
- Linux 上 `TextAdapter::System` 没有系统剪贴板/锁屏适配，继续报告
  `adapter_unavailable`；`--agent` 后台入口依赖真实文本面与平台凭据恢复，
  本轮不把它声明为 Linux 可用。只读介质模板只覆盖交互式终端配对与只读诊断
  `exec` 允许列表（`uname`、`whoami`、`id`、`pwd`、`echo`、`df`、`uptime`；
  显式禁止 shell 解释器）。

## 2. Linux 平台安全存储

`taovm-secure-store` 在 `target_os = "linux"` 时用窄 `libc` syscall 适配器
调用内核 `add_key`/`keyctl`：

- 只操作 `KEY_SPEC_USER_KEYRING` 下描述以
  `taovm:guest-secret:v1:<数据根命名空间哈希>:<槽位哈希>` 开头的专用 `user` key；
  不枚举/读取现有 keyring 条目，不读取用户密码、Secret Service、gnome-keyring、
  KWallet 或账户数据库，不执行外部命令；
- `PlatformSecretStore::open` 的 `probe` 不只是取得 keyring 串：它用固定描述
  `taovm:guest-secret:v1:probe` 与 4096 字节临时载荷完整走 `add_key → search →
  read → unlink/invalidate`，验证 seccomp/LSM 未拦截写入、读取与删除且当前配额
  可容纳接近身份记录大小的载荷。每次探测先清理可能由上次强杀遗留的同一固定
  探测 key，因此正常无残留、异常强杀最多留下一条探测 key，后续探测可回收，不会
  按进程无限累积配额；若清理/探测仍失败，权限拒绝、`EDQUOT` 或内核不可用统一
  返回 `StoreError::Io { Unsupported }`，工具在配对前得到 `secure_store_unavailable`，
  绝不回退到文件或明文。探测 key 不落在任何正式槽位、无敏感内容。
- 数据根路径只参与域隔离的 SHA-256 命名空间哈希，不写入描述明文，也不在路径
  下创建或写入任何身份/密文/明文文件；
- 该存储的生命周期是当前内核启动与当前用户：同一开机内交互式终端与同用户
  进程共享，**不承诺跨重启持久化**；重启后 key 消失等价于身份缺失，需在终端
  重新输入一次性配对码。后续运行中权限收紧或配额被其他进程耗尽仍 fail closed
  （事件为 `secure_store_failure`，不写明文）；真实 Linux 来宾的跨进程可读性、
  配额与生命周期未实机验证。

## 3. 只读介质与离线校验

`packaging/linux/` 提供静态非秘密模板、使用说明与 PowerShell 入口；
`cargo xtask linux-media` 提供 `build`/`pack`/`verify`：

- 固定载荷集合为 `taovm-tools`、`README.txt`、
  `tools-config.example.json`、`transfer-config.example.json`；加上元数据
  `manifest.json`、`SHA256SUMS`，目录/ISO 中不得有任何额外文件或子目录；
- 两份模板固定 `peer = "10.0.2.100:47823"`、`peer_transport = "ubuntu_guestfwd"`、
  `store.kind = "platform"`，无秘密字段；诊断模板允许列表必须恰好是 Linux 只读
  诊断集合且禁止 shell；传输模板固定私有示例目录与只读 `plan`。xtask 按真实
  配置字段做严格 schema/类型/范围/路径校验并递归拒绝秘密键值与形状；真实
  `taovm-tools` 测试同时用产品 `CommandConfig` 解析两份模板并调用实际
  `parse_peer` 验证固定端点，拒绝旧 `guestfwd` 名称、错误端口和畸形 peer；
- `pack` 解析 ELF64 x86_64 的动态运行时元数据：要求 `PT_INTERP` 恰为
  `/lib64/ld-linux-x86-64.so.2`、`PT_DYNAMIC/DT_NEEDED` 只含受信系统库白名单
  （含 `libc.so.6`），拒绝声明 `DT_RPATH`/`DT_RUNPATH`，并解析 `.gnu.version_r`
  计算最高 `GLIBC_*` 符号版本；同时核对 `PT_DYNAMIC` 的 `DT_VERNEED` 指向该节的
  `sh_addr`/文件偏移且 `DT_VERNEEDNUM` 等于节内实际条目数，防止节表与动态段不一致。
  这些要求写入 `manifest.json`（schema 2）的 `runtime` 字段，`verify` 重新解析
  ELF 并与清单逐项比对。介质不捆绑 glibc/加载器，使用方须满足该运行时要求；
- 模板校验由 `pack` 与 `verify` 共用，拒绝坏 `peer`（如 `10.0.2.100:x:47823`）、
  旧传输名/旧端口、`api_key`/`passphrase` 等未知/秘密键、秘密形状字符串、plan
  额外字段、绝对/`..`路径、越界/非模板目录路径及 shell/非诊断允许列表；
- `pack` 生成固定时间戳/卷标 `TAOVM_TOOLS` 的确定性 ISO 9660 + Rock Ridge 镜像、
  规范目录、`manifest.json`、`SHA256SUMS` 与 `<iso>.sha256` 旁挂摘要。PVD 日期
  写在 ISO 9660 标准 `813..881`，`file_structure_version` 在 `881`；校验器核对
  这些字段与卷标/根目录/固定文件集合，同一输入重建得到相同 ISO 字节；
- `--force` 安全边界：仅当同名目录是完整通过校验的本工具旧包、ISO 与旁挂摘要
  能通过 `verify_iso` 证明归属时才允许替换；只有旁挂摘要、外来同名字节文件/
  目录/链接或新出现的同名对象一律拒绝。普通发布也拒绝任何同名对象。备份循环
  任一步失败会把已移走的旧三件套恢复（含模拟备份中断回归），发布失败回滚新
  产物且不删除外来对象；
- 校验通过只证明内容与清单/自洽 digest 一致，不证明发布者身份；介质固定
  `unsigned/no-signing-certificate`，没有签名或可信发布者声明。

## 4. 本轮检查与未验证边界

本分支以只读 `../candidateBridge`（`048837c`）为基线整合 p12media4，保留来宾文件
（`taovm-guest-files`）、受控应用助手（`apps` 中继/`--apps`）与命令通道等既有能力。
本轮在保留旧 `target/x86_64-unknown-linux-gnu`、`target/linux-media`、v3/v4 目录产物
的前提下，用现有本地便携 Zig 0.17.1（之前已核对官方 SHA-256，不再下载、不入库）
在**新目录**交叉编译并验证：`target/linux-rebuild-v5` 与
`target/linux-media-v5`。合并后 Linux 构建与 clippy 无 `taovm-platform-clipboard`
既有 warning；仅为候选基线新增的 `taovm-transfer` guest-files 代码补上 Windows /
测试专用导入与 `lookup` 的 cfg 归位，使 Linux 目标不再产生无用代码警告且不改变
行为。Linux 测试夹具显式给受信诊断文件 0755 执行位并新增非可执行文件拒绝断言，
避免真实 Linux 测试因默认 0644 夹具失败。

本机实跑（Windows x64，Rust 1.95，`--locked --offline -j 2`，
`CARGO_PROFILE_TEST_DEBUG=0`、`CARGO_INCREMENTAL=0`）：

- `cargo test -p xtask`：81 项通过，其中 Linux 介质 9 项（PVD 标准偏移、确定性
  重建、ELF 动态运行时/glibc 解析、拒绝 `DT_RPATH`/`DT_RUNPATH` 与
  `DT_VERNEED`/`DT_VERNEEDNUM` 节一致性、篡改/清单错配拒绝、严格模板契约、安全
  `--force` 边界与备份中断恢复等）；
- `cargo test -p taovm-tools`：70 项通过（61 项候选基线：含应用助手中继/受控文件
  配置与公平调度等；另含 Linux 新增：`ubuntu_guestfwd` 固定端点与 serde 名称、
  不可用安全存储 fail closed、缺省存储根缺失/空值、0700 私有目录模式、有效 uid
  解析与目录链所有者/祖先不可写校验、受信系统程序解析忽略外来 PATH/同名文件与
  非执行位拒绝、Linux 模板真实解析器验证）；
- `cargo test -p taovm-secure-store`（Windows）：6 项通过（Linux keyring 真机
  往返/探测用例随 Linux 编译，本轮仅交叉编译未在 Linux 运行）；
- Linux release 交叉编译：`target/linux-rebuild-v5/x86_64-unknown-linux-gnu/release/taovm-tools`
  为真实动态 ELF64 x86_64，大小 4,761,384 字节，SHA-256
  `073b1e0991b755abfb9301fef4a3ab6ff9549b45f1958fa2bc9d3a4475638ffe`；
  `linux-media pack/verify` 在 `target/linux-media-v5` 生成并校验真实 ELF 的
  只读 ISO（schema 2）：ISO 大小 4,818,944 字节、SHA-256
  `c86739986389075a4b2df896de8764b015abc7b21bc629e6b74ecccd6f98fbca`，
  清单 SHA-256 `ce6c067ab806c95c8a5f646dae787839bb416631fcc2b5198ed67c022540a528`；
  实际清单 runtime 记录 `interpreter=/lib64/ld-linux-x86-64.so.2`、
  `needed=[ld-linux-x86-64.so.2, libc.so.6, libdl.so.2, libpthread.so.0]`、
  `glibc_max=2.30`；目录与 ISO 校验均通过；
- Linux 目标测试二进制以 `cargo test --no-run --target x86_64-unknown-linux-gnu
  -p taovm-secure-store -p taovm-tools` 编译链接通过，未在 Linux 运行；
  `cargo clippy --target x86_64-unknown-linux-gnu --all-targets -p taovm-tools
  -p taovm-secure-store -p taovm-platform-clipboard -- -D warnings` 通过。
  同时修复了 `taovm-platform-clipboard` 在 Linux 下的未使用导入/死代码告警
  以及只在 Windows 有效的测试函数在 Linux 测试目标误编译问题，Linux release
  构建无告警。

未验证：真实 Linux 来宾上的 `taovm-tools` 交互式配对与 `/dev/tty` 输入、真实
内核 keyring 完整探测/往返/权限/容器拒绝/配额/重启生命周期、真实 Ubuntu 只读
挂载与 Rock Ridge 解析、第二只只读光驱接入、`guestfwd + restrict=on` 网络/
固定端点 10.0.2.100:47823 可达性、Linux 系统剪贴板/`--agent`、重启后重新配对
流程，以及任何真实虚拟机/GUI 验收。动态 ELF 的真实加载仅按 ELF 元数据与交叉
编译证据声明，未在 Linux 实际执行。
