<!-- @author kongweiguang -->

# Kerminal 链接与 SSH 连接接入（P14c）

本文说明如何在**不复制实现**的前提下接入连接区域：应用用例端口、报告契约、链接格式与错误码。适用于工作台之外的入口（CLI、MCP、未来的独立窗口）。

本版只读核对了 Kerminal 当前的公开外部启动文档与 `external_launch/parser.rs`：`kerminal://ssh` 查询参数白名单包含 `host`、`port`、`user`/`username`、`displayName`、`openSftp`/`open_sftp`，未知/重复参数与密码等秘密字段被拒绝；外部入口只创建临时目标，匹配已保存主机仅用于识别与提示，不继承凭据、不写入主机配置。TaoVM 只生成并接受 host/port/user 的最小规范子集，不传递私钥路径、保存连接或其它可选参数。

## 1. 可复用的用例

`taovm_application::SshConnectionService` 只依赖三个端口，构造时注入：

```rust
pub trait SshRecordStore: Send + Sync {
    fn load(&self, machine: MachineId) -> Result<Option<SshRecord>, StoreError>;
    fn save(&self, machine: MachineId, record: &SshRecord) -> Result<(), StoreError>;
}

pub trait SshServiceProbe: Send + Sync {
    fn probe(&self, endpoint: &SshEndpoint, cancel: &CancelToken) -> SshProbeOutcome;
}

pub trait Clock: Send + Sync {
    fn now(&self) -> Timestamp;
}

/// 只接收应用层严格校验后的 Kerminal 链接，平台适配器不得接收任意 URL 字符串。
pub trait KerminalLinkOpener: Send + Sync {
    fn open_kerminal_ssh(&self, link: &KerminalSshLink) -> Result<(), ServiceError>;
}
```

生产适配器在 `taovm-manager::ssh`：`SshRecordFile`（`<data-root>/ssh-connections/<uuid>.json`）与 `TcpSshProbe`（连接 + 读取首行的有界探测）。两者都可被替换，但不得放宽：记录不得保存密码/检测结果/登录确认；探测不得扫描网段或发送字节。

用例方法（全部返回 `SshConnectionView`，只读快照）：

| 方法 | 语义 | 关键约束 |
|---|---|---|
| `load(id, context)` | 读取配置并换算状态 | 不写文件、不连接 |
| `save(id, context, draft)` | 合并并保存表单 | 指纹替换需要两个独立确认 |
| `probe(id, context, draft, cancel)` | 保存 + 检测一次 | 来源未确认/网络不相容/关闭时不连接；取消不落盘 |
| `confirm(id, context, draft, confirmation)` | 记录用户确认 | 登录必须建立在本次会话的指纹匹配之上 |
| `open_in_kerminal(id, context, opener)` | 用户显式打开 Kerminal | 从已保存记录生成并严格校验链接后交给平台端口；不写记录、不探测、不改变会话事实；`Ok(())` 只表示系统受理请求 |

`SshConfirmation`：`Address`（仅来宾地址来源可用）、`FingerprintMatch`、`Login`、`ClearLogin`。
`WorkbenchBackend::open_kerminal_connection(id, opener)` 暴露同一用例给连接页；界面只能在用户点击「使用 Kerminal 打开」时调用，不能传入界面拼接的链接。

## 2. 上下文必须由装配层提供

```rust
SshConnectionContext::new(family, network)
    .with_launch_generation(verified_generation)   // 0 视为未知
    .with_reported_forwards(forwards)              // 只放“已确认”的报告
```

- `verified_generation` 只能来自**已确认**的运行会话（领域 `RunSession::is_verified`）。没有会话或未验证时传 `None`。
- `reported_forwards` 只能来自引擎的 `forward_report` 且状态为“已确认监听”的规则；每条必须由 `SshReportedForward::loopback(machine, generation, host_port)` 构造（内部固定 `127.0.0.1`，端口/代次为 0 时返回 `None`）。
- **不要**把当前配置、ACK 或“端口能连上”当作报告。NAT 来源的 `matches` 要求机器、代次、地址、端口同时一致。

## 3. 转发报告契约（接入前必须读）

`WorkbenchBackend::port_forward_report(id)` 返回 `PortForwardReportView`：

- `state`: `NotRequested` / `Confirmed` / `Observed` / `Unconfirmed` / `Invalidated`；
- `source`: 启动证据来源标签（本次运行会话 / 运行许可 / 安装阶段）；
- `rules[]`: `host_port`、`guest_port`、`listener_present`（真实独占绑定失败）、`qemu_reported`（目标 QEMU 自报）；
- `pid` + `process_start_time` + `generation`：归属证据；
- `facts[]` / `missing[]`：可证明的事实与缺失的条件；
- `detail`：给人看的原因。

接入方规则：

1. 规则只来自**启动证据**，不得用当前配置（包括待生效修改）重新拼装。
2. 只有 `Confirmed`（受控会话 + 端口占用 + QEMU 自报）可作为 NAT 来源证据；`Observed`（失去控制通道，仅启动证据 + 进程身份 + 端口占用）**不得**当作确认，只能在事实栏展示并保持“来源未确认”；两者都不得说“SSH 可登录”。
3. `missing` 必须原样展示（例如非 Windows 上的“无法查询监听归属”、无匹配行或多归属）；不要自己补一个“应该没问题”。Windows 的归属核对（系统 IPv4 监听表）只是一条现场事实，不能替代 QEMU 自报，也不能把重开后的 `Observed` 变成 `Confirmed`；
4. `Invalidated` 之后必须清空本会话的检测/指纹匹配/登录确认（应用层摘要已包含报告，重新 `load` 即可）。
5. `Unconfirmed` 时给出处理路径：刷新状态；仍无法证明则用「放弃未确认运行…」写回退出，或关闭后重启以恢复受控会话。
6. 安装阶段与重开后的报告最高只能到 `Observed`，**不得**用于确认来源；要恢复确认必须先恢复受控会话（关闭后重启该虚拟机）再检测。连接层也不提供“安装阶段转发”的确认构造函数。

## 4. 连接命令

```text
ssh -p <port> [-i '<私钥绝对路径>'] <user>@<host>
```

- 目标 shell 是 PowerShell 7：私钥路径用单引号引用、内部单引号翻倍，`$`、反引号、括号都成为字面量；
- 用户名白名单：字母/数字/`.`/`_`/`-`，不以 `-` 开头；
- 地址：NAT 固定 `127.0.0.1`；来宾地址只接受 IPv4 字面量（拒绝回环、未指定、广播）；
- 命令**只用于复制**，不得自动执行、不得自动粘贴。

## 5. Kerminal 链接与打开

```text
kerminal://ssh?host=<host>&port=<port>&user=<user>
```

- 三个参数按 RFC 3986 未保留字符集百分号编码；
- 不携带密码、私钥路径、密钥内容、`openSftp`、`displayName` 或任何未列出的参数；
- `KerminalSshLink::parse` 是唯一构造入口：只接受与生成器逐字一致的 canonical 形式，主机仅允许精确的 `127.0.0.1` 或规范来宾 IPv4（拒绝首尾空白、控制字符及其百分号编码包装），端口 1–65535，用户白名单通过；持久化记录复用同一规范主机检查；其它 scheme/action、未知/重复参数、userinfo、fragment、控制/空白字符和歧义编码全部以 `TAOVM_APP_SSH_REQUEST_REJECTED` 拒绝；
- 平台端口 `KerminalLinkOpener::open_kerminal_ssh` 只接收 `KerminalSshLink`，实现不得调用 shell 解释器或拼接参数；Windows 适配器使用 `ShellExecuteW` 将链接作为 `lpFile` 交给已注册的 `kerminal://` 处理程序，非 Windows 返回明确的 `TAOVM_APP_KERMINAL_OPEN_FAILED`；
- 该链接只是“交给系统默认处理程序打开”的公开入口，TaoVM 不检查 Kerminal 是否安装、不写协议注册表、不调用其私有 API；Kerminal 侧需要用户注册协议并在设置中启用外部启动与 Kerminal 来源；
- Kerminal 当前公开入口只创建临时目标，不支持保存连接，链接也不支持私钥路径；需要保存连接或指定私钥时由用户在 Kerminal 内完成，或复制连接页的标准 SSH 命令（含 PowerShell 7 单引号引用的 `-i`）；
- `Ok(())` 仅表示系统受理打开请求，界面必须提示“是否已打开或连接成功需在 Kerminal 中确认”，不得显示成已打开、已连接或已登录。

平台适配器与页面测试使用假 `KerminalLinkOpener`（只记录链接或返回模拟失败），不启动 Kerminal、终端或连接真实主机。

## 6. 引导步骤

`guide_steps(family)` 返回 macOS / Windows / Linux 的固定步骤：临时开启、持久开启、读取主机指纹。命令是库内常量，不拼接用户输入，TaoVM 不代为执行。把命令“发送到来宾终端”不属于本接口：它需要真实的来宾协作通道（Tools），当前版本没有接入。

## 7. 错误与状态码

| 场景 | 错误码 | 说明 |
|---|---|---|
| 地址/端口/用户/私钥/指纹非法，或指纹替换缺确认 | `TAOVM_APP_SSH_REQUEST_REJECTED` | 未写入任何更改 |
| 链接被篡改/非 canonical，或关闭/无合法入口时调用打开 | `TAOVM_APP_SSH_REQUEST_REJECTED` | 平台端口未被调用；不拼接原始输入到错误 |
| 平台未受理 Kerminal 链接打开（未接入、Shell 调用失败、处理程序未注册等） | `TAOVM_APP_KERMINAL_OPEN_FAILED` | 只代表打开请求未被系统受理；保留复制标准 SSH 命令回退 |
| 检测被取消 | `TAOVM_APP_CANCELLED` | 表单已保存，检测结果未写入 |
| 记录损坏 / 更高 schema | `TAOVM_APP_STORAGE_CORRUPT`（或适配器报告的存储码） | 不按旧结构猜测字段 |
| 记录读取/写入失败 | `TAOVM_APP_STORAGE` | 不得当作“已保存” |

转发报告的引擎侧失败（例如没有会话）映射为 `TAOVM_APP_ENGINE_UNVERIFIED` / `TAOVM_APP_ENGINE_FAILED`，界面显示原因而不是“没有转发”。

## 8. 接入检查清单

- [ ] 上下文里的代次来自已确认的受控会话（`machine.session().is_verified()`），不是导入记录或当前配置；
- [ ] 转发只取 `Confirmed`；`Observed`/`Unconfirmed`/`Invalidated` 未用于确认来源；
- [ ] `Observed` 的 `missing` 已原样展示，包括“机器/代次/监听归属/目标端口未核验”；
- [ ] 没有把“已观察到监听”写成“已确认”或“SSH 可用”；
- [ ] 表单提交后重新 `load` 视图，而不是本地拼装状态；
- [ ] 关闭状态不暴露命令/链接；
- [ ] 取消路径没有把检测结果写进记录；
- [ ] 没有把“端口应答”写成“SSH 已登录”；
- [ ] 没有把监听归属核对成功当成 QEMU 自报或来源确认（Windows 归属只补事实，`Observed` 仍是 `Observed`）；
- [ ] 没有把主机密钥比对自动化，也没有提供跳过确认的入口；
- [ ] 只有用户显式点击才调用平台打开端口；加载、保存、检测与确认不触发；
- [ ] 平台只接收 `KerminalSshLink` 类型，严格限制为 `kerminal` scheme、`ssh` action、canonical 的 host/port/user，无未知/重复参数、无 userinfo/fragment、无密码/私钥/保存参数；
- [ ] 平台适配器不通过 shell 字符串/命令行解释器启动，成功只显示为已交给系统默认处理程序，失败提示并保留复制标准 SSH 命令回退。
