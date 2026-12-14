<!-- @author kongweiguang -->

# TaoVM 来宾剪贴板与文件传输数据面（P13a/P14a）

本 crate 是 TaoVM workspace 的成员，只实现**认证通道之上**的剪贴板与文件传输
领域逻辑，供宿主侧与来宾侧共用。它不打开网络、不写系统剪贴板、不做 OS 挂载。

- 纯文本：中文、英文、多行、制表符、emoji；单帧内联上限 24 KiB。
- 可选图片（PNG）与文件：先经文件传输面进入会话暂存，再由剪贴板 offer 引用。
- 方向策略、多虚拟机焦点路由、会话 UUID、机器 UUID、运行代次隔离。
- 来源去重与回环抑制、发送确认回执、用户抢占、取消；剪贴板断开清理，
  共享挂载文件可跨连接恢复。
- 共享文件传输可在同一服务内跨连接恢复：仅同机器、同代次、同授权，且重新
  核对挂载权限、目标、尺寸与摘要；临时剪贴板附件不跨连接保留。
- 授权挂载：用户显式、一次性批准；默认只读；读写需单独批准。
- 受限共享目录：配置里的路径只是候选；目录真实身份（卷/索引/创建时间）
  与机器、授权版本绑定，替换目录后必须重新确认；只按挂载 UUID 与相对路径
  列举/访问，不把宿主路径写进通道。
- 文件：双向流式分块、SHA-256、排他提交、同名不覆盖、取消/中断/续传。
- 路径：只接受相对路径；逐段拒绝符号链接、目录联接与 Windows 重解析点。

不包含：命令执行、SSH、终端、真实系统剪贴板、OS 挂载、网络传输、虚拟机启动、
UI、目录递归传输、拖放事件本身。产品宿主默认**不声明**传输能力；P13b 只有在
显式注入窄文本适配器且就绪时才声明 `clipboard_text`，图片/文件能力仍未接入。

## 目录

```text
Cargo.toml           crate（edition 2024，rust-version 1.95）
src/lib.rs           窄导出 API 与安全边界
src/identity.rs      会话事实、机器 UUID、运行代次、能力名
src/limits.rs        资源上限与硬边界
src/policy.rs        方向与类型策略
src/focus.rs         焦点代次
src/dedup.rs         有界去重账本
src/digest.rs        SHA-256 与线格式
src/clipboard.rs     内容、回执、落点端口、进程内 MemoryClipboard
src/mount.rs         一次性批准、挂载注册表、只读默认
src/share.rs         共享台账、目录身份、列举、用户确认与撤销墓碑
src/path.rs          相对路径、链接/重解析点/硬链接拒绝、路径身份
src/win_file_identity.rs  Windows 句柄级身份与硬链接计数（单一 unsafe 例外）
src/transfer.rs      分块、摘要、暂存、排他提交、续传
src/recovery.rs      跨连接共享文件恢复记录（有界、身份绑定）
src/session.rs       TransferService 编排与清理
tests/               双服务、双真实目录的集成验收
```

契约与行为文档在仓库 `.updeng/docs/`：数据面行为见
`business/transfer-data-plane.md`，接线见 `integrations/transfer-channel.md` 与
`integrations/transfer-session.md`。

## 质量门禁

```powershell
cargo fmt --all -- --check
cargo clippy --offline -p taovm-transfer --all-targets -- -D warnings
cargo test --offline -p taovm-transfer
cargo test --offline -p taovm-transfer-session
```

## 最小用法

宿主与来宾各自创建服务，使用 P12 认证后的事实打开会话：

```rust,ignore
let service = TransferService::new(ServiceConfig {
    staging_root,
    limits: TransferLimits::default(),
})?;
let session = service.open_session(grant, SessionOptions::default())?;
```

发送文本：

```rust,ignore
let offer = host.send_text(host_session, "你好 👋\n第二行".to_owned())?;
// 通道发送 offer 帧
let receipt = guest.receive_clipboard(guest_session, offer, &mut clipboard_sink)?;
// 通道回传 receipt；宿主确认
let outcome = host.handle_receipt(host_session, receipt)?;
```

用户显式发送时可以调用 `send_text_explicit`：它只跳过“刚应用摘要”的回环
窗口（允许 A→B→A），能力、方向、焦点、长度上限与 pending 上限仍全部校验。

文件传输、附件引用与挂载批准见 `integrations/transfer-channel.md`。

## 关键约束

- `#![forbid(unsafe_code)]`；运行时输入不使用 `unwrap`/`expect`。
- 服务是单线程 `&mut self`，不内建 Tokio 运行时；通道层负责并发与超时。
- 暂存根必须由调用方创建且不是链接；服务只创建其下 `sessions/`、`recoverable/`
  与会话目录。
- 测试只使用 `tempfile` 临时目录、进程内合成内容与 `MemoryClipboard`；
  不访问用户目录、系统剪贴板、真实虚拟机、网络或外部命令。
- 当前数据面单元/集成测试（含 8 个共享目录集成用例）全部通过；另有
  `taovm-transfer-session` 的 26 个文本协调器单元测试与 14 个真 TLS 集成测试
  （其中 3 个覆盖共享目录列举、取回、写入、只读拒绝、撤销、能力门禁与取回续传）。
  跨连接恢复仅限同一 `TransferService` 生命周期，进程退出/`shutdown` 会清除
  恢复暂存，不实现跨进程持久化。恢复目录写入 `.taovm-owned` 所有权标记；
  启动只清理“UUID 目录 + 标记 + part”齐全的遗留目录，无标记内容保留。
- 未实现的能力不会伪装成可用：真实 OS 剪贴板写入、macOS 实机、目录递归传输、
  进程重启续传与 macOS 本地挂载均列在文档的未验证项中。共享目录目前是
  TaoVM Tools 的文件服务，不是 OS 挂载。
