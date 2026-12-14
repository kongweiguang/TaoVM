<!-- @author kongweiguang -->
# taovm-images（本地镜像识别与引用库）

TaoVM 的本地镜像识别与引用库，实现 **IPSW 主链与 ISO 链（Ubuntu、Windows 11）**。各链的读取器、元数据和信任链完全分开，只共享引用库的 SHA-256 内容身份与引用保护。它不依赖 UI、GPUI、Tokio、用户主目录或产品 `state.db`；调用方传入数据根与文件路径，并在自己的工作线程运行它。

产品接线：`taovm-manager::images` 是唯一打开本 crate 的适配器，通过 `taovm-application::WorkbenchBackend` 暴露给原生工作台与建机向导。UI 不链接本 crate；导入、哈希与 ZIP 解析都在 GPUI 后台执行器上运行。

## 范围

已实现：

- 从 IPSW 的 ZIP 内部读取根 `BuildManifest.plist`，不落盘解压。
- 从清单而不是文件名识别产品版本、Build、支持机型与适用架构。
- 从 Ubuntu ISO 的第 16 扇区主卷描述符、目录记录、`/.disk/info` 发布记录、casper 组件与 El Torito 启动目录识别版本、架构与 BIOS/UEFI；live 根文件系统要求每个 `CASPER/*.SQUASHFS` 组件是真实 SquashFS 4.0（魔数/版本/块大小/压缩号/表/长度），且总 `bytes_used` ≥ 1 MiB；存在 `casper/SHA256SUMS` 时按 Rock Ridge 名称核对组件覆盖（不重算摘要）。不按产品文件名硬编码，不挂载、不解压、不执行镜像。
- 从 Windows 11 ISO 的 `SOURCES/INSTALL.WIM` 或 `INSTALL.ESD` 读取 208 字节 WIM 头与未压缩 XML 资源（UTF-16LE/UTF-8，有界且支持 multi-extent 大 install.wim），解析版本/架构/版本列表；要求 UEFI 启动目录与 EFI 启动文件（`EFI/BOOT/BOOTX64.EFI` 或 `efisys.bin`），仅当全部镜像是 Windows 11 Client x86_64 时可绑定；EFI 证据不代表固件或 Secure Boot 已核验。ISO 永不匹配内置 Apple 参考记录。
- 按内容探测容器：ZIP→IPSW、第 16 扇区 `CD001`→ISO、gzip/xz/zstd/bzip2/7z/rar→明确拒绝。
- 限制 ZIP 条目数、条目名长度、路径穿越、重复条目、清单解压大小、压缩比、模型数量和字段长度。
- 限制 ISO 卷描述符数量、目录数、条目数、深度、目录字节、元数据大小与 WIM XML 字节；both-endian 字段必须一致，extent 必须位于声明卷内；multi-extent 文件要求同名分段连续、尾段闭合、目录不得多段。
- 支持 ZIP64（真实 25.6 GB UniversalMac IPSW 的中央目录偏移超过 4 GiB）。
- 流式 SHA-256，有界缓冲、进度回调、取消令牌；检测读取期间文件增长/缩短/身份变化。
- `ImageInspector` 契约与可序列化容器事实（`ImageFacts::{Ipsw, Iso}`）；旧 IPSW 行 JSON 形状不变。ISO 事实带 `facts_revision`（当前 3）、`rootfs` 证据与 `windows`（WIM/ESD）证据；旧版本写入的空架构/缺少根文件系统证据/缺少 Windows 事实的行会在重新导入同一路径时重新哈希、重新识别并修复共享内容行。
- 独立 `images/catalog.sqlite` 引用库：按 SHA-256 去重、重开持久化、移位重定位、仅移除引用、显式重新校验。
- 容忍损坏行：`list_references_tolerant` 返回健康引用与带 `ref_id` 的 `ReferenceIssue`，损坏行不会被静默丢弃，可按 id 移除。
- 跨库检查钩子：`ImportOptions::commit_check` 在替换事务内运行调用方检查；`remove_reference_checked` 在删除事务内运行同一类检查；`with_write_guard` 提供不含长哈希的短写锁，供“校验引用后写机器库”使用。
- 已有 catalog 打开前只读识别：SQLite 头部、TaoVM `application_id`、schema version 和精确表/索引/列/外键结构；匹配后才允许 WAL 和写入。
- 新 catalog 用同目录临时库完整初始化、fsync，再以 create-if-absent 硬链接原子发布；不会覆盖已存在的 catalog。
  临时库和失败副产物由 RAII 精确清理，正常/竞争/失败路径都不残留 `.catalog-init-*`。
- 拒绝已有空、外来、未来版本、损坏和链接 catalog；拒绝时不改头部/内容/模式，也不建立 WAL/SHM/journal sidecar。
- `images` 目录及其父级逐组件检查，拒绝 junction/符号链接；不使用 `create_dir_all` 追链接创建到别处。
- 默认不复制、不删除任何真实镜像；目录拒绝符号链接、Windows junction 和其他 reparse point。
- 区分未知来源、已计算摘要与通过期望摘要的可信校验；记录 `verified_at`；摘要不符直接拒绝且不写库。

未实现（按任务边界留给后续）：

- ISO 安装/启动与系统初始化（P20b 及后续）；ISO 下载自动入库仍只对 `.ipsw` 生效。
- Apple 签名、恢复服务器或 IPSW 官方来源校验；Ubuntu 官方 `SHA256SUMS` 内置记录与签名校验。`expected_sha256` 只表示调用方提供了可信期望值。
- 自动清理孤儿内容之外的任何文件操作；内容行清理仅发生在数据库内。
- 跨卷移动后的隐式重哈希。身份不一致时要求重新导入，避免后台任务静默全量哈希。

## 关键语义

| 概念 | 行为 |
|---|---|
| 未知来源 | `ImportOptions::origin` 默认 `ImageOrigin::Unknown`，不会因为导入成功自动升级。 |
| 已计算摘要 | 新路径首次导入一定流式计算全文件 SHA-256；`ImportOutcome::Imported { hash_computed: true }`。 |
| 通过可信校验 | 仅当调用方提供 `expected_sha256` 且流式摘要匹配时记录 `TrustState::TrustedDigest` 与 `verified_at`；即使同路径已有可信缓存，显式预期也必须重新全量哈希。不匹配返回 `DigestMismatch`。 |
| 文件变更 | 打开句柄的大小、修改时间、平台身份在读取前后不一致时返回 `FileChanged`；同一路径身份变化默认返回 `ExistingReferenceChanged`，需显式 `ReplaceReference`。 |
| 不重复全量哈希 | 同一规范化路径身份未变且未提供 `expected_sha256` 时返回 `ImportOutcome::Unchanged { hash_computed: false }`，复用已存摘要；这不是新的校验，`verified_at` 和 `origin` 都保持不变。 |
| 来源/路径变化 | 仅身份快路径不更新来源或信任；替换内容会重置为 `Unverified` 并清空 `verified_at`；重定位保留旧 `verified_at`，不刷新为新校验。 |
| 内容不信任路径 | 内容表以 `sha256` 唯一键；路径只是引用位置。显式 `verify_reference` 会重新流式计算并拒绝摘要不符。 |
| 仅移除引用 | `remove_reference` 只删 `image_references`；最后一个引用移除时只删内容元数据行，真实文件始终保留。`remove_reference_checked` 在同一个 `BEGIN IMMEDIATE` 事务内先调用调用方检查（例如机器 usage），拒绝则整笔回滚。 |
| 重定位 | `relocate_reference` 只接受文件身份匹配的新路径，不隐式哈希；不匹配返回 `RelocationIdentityMismatch`，调用方需重新导入。 |
| 数据库隔离 | 只接受文件名 `catalog.sqlite`；`<data-root>/images/catalog.sqlite` 由独立目录承载，拒绝 `state.db`，避免与 P04 冲突。 |
| 所有权标识 | 新库 `application_id = 0x5456494D`（`TVIM`），schema version `2`；只读识别不匹配即拒绝。 |
| 并发忙 | SQLite busy/locked 映射为 `ImageError::CatalogBusy`；唯一路径/摘要冲突映射为 `CatalogConflict`。两者都不写半条记录，调用方可刷新后重试。其他数据库错误保留为 `Catalog`。同路径并发导入在提交事务内重新读取路径，后写入者得到 `Unchanged`；同内容异身份会刷新 identity 与 last_seen_at。 |
| 跨库一致性 | `with_write_guard` 以独立连接 `BEGIN IMMEDIATE`，action 可以读 catalog 并写机器库；导入提交、重定位与检查事务共用同一写锁。长哈希在锁外执行。 |

`FileIdentity` 的 Windows 平台键使用创建时间、最后写入时间和属性，因为固定工具链上
`volume_serial_number`/`file_index` 仍不稳定；Unix 使用 `dev`/`ino`。它是最佳努力的文件身份，
不是内容证明。需要内容保证时使用 `expected_sha256` 或 `verify_reference`。

## 已有 catalog 的打开顺序

1. 文件名必须为 `catalog.sqlite`，父路径逐组件检查；`images` 或父级为链接时拒绝。
2. 已存在文件先用 link-checked 句柄读 100 字节 SQLite 头部：空文件、非 SQLite、
   `application_id` 不符、`user_version` 不是 2 时立即拒绝。
3. 通过头部检查后，用 `mode=ro&immutable=1` 的只读连接核对 `application_id`、版本、
   表/索引/列类型/主键标志和外键。该阶段不创建 WAL/SHM。
4. 只有全部匹配才以读写连接打开并启用 WAL。被拒绝的文件不会改成 WAL，也不会出现 sidecar。
5. 新库先在 `.catalog-init-*` 临时库中完成 schema、application_id、user_version 和 fsync，
   再用 `hard_link` 以 create-if-absent 语义发布。硬链接不覆盖已有文件。临时库由 RAII 句柄
   只清理本次 `create_new` 的精确路径及其 `-journal`/`-wal`/`-shm` 副产物；不扫描目录，
   身份不匹配（路径已被其他操作替换）时保留替换文件。文件系统必须支持硬链接（NTFS/APFS/ext4 等）。

## 资源边界

`IpswLimits::default()`：

| 限制 | 默认值 | 绝对上限 |
|---|---:|---:|
| ZIP 条目数 | 4,096 | 16,384 |
| 条目名长度 | 512 B | 4 KiB |
| BuildManifest 解压大小 | 64 MiB | 128 MiB |
| BuildManifest 压缩大小 | 16 MiB | 64 MiB |
| 压缩比 | 250:1 | 500:1 |
| 模型数量 | 512 | 4,096 |
| 单字段字符数 | 128 | 1,024 |

`IsoLimits::default()`：

| 限制 | 默认值 | 绝对上限 |
|---|---:|---:|
| 卷描述符扫描 | 16 | 32 |
| 目录数 | 512 | 4,096 |
| 总条目数 | 8,192 | 65,536 |
| 单目录条目数 | 1,024 | 8,192 |
| 目录深度 | 8 | 16 |
| 单目录字节 | 1 MiB | 4 MiB |
| `/.disk/info` 字节 | 8 KiB | 64 KiB |
| 单字段字符数 | 256 | 1,024 |
| El Torito 条目 | 16 | 64 |
| 镜像大小 | — | 64 GiB |

哈希缓冲默认 1 MiB，允许 4 KiB–8 MiB。ZIP 只读取根 `BuildManifest.plist`，其余条目只校验名称与数量。
ISO 只读取卷描述符、目录 extent、`/.disk/info` 与 El Torito 目录；大文件（内核、squashfs）只校验 extent 与长度，不读入内存。
清单解析与目录投影受各自上限约束；取消在每次有界读取前检查。

## 公开接口

```rust
use taovm_images::{
    ContainerKind, ImageCatalog, ImageFacts, ImageInspector, ImportOptions, ImageOrigin,
    Sha256Digest, detect_container,
};

// Detection chooses the reader; the caller never decides from a file name.
let inspector: &dyn ImageInspector = match detect_container(std::path::Path::new("image.iso"))? {
    ContainerKind::Zip => &taovm_images::IpswInspector,
    ContainerKind::Iso => &taovm_images::IsoInspector,
    ContainerKind::Unknown => return Err("not a supported container".into()),
};
let facts: ImageFacts = inspector.inspect(
    std::path::Path::new("image.iso"),
    &InspectOptions::default(),
    &mut (),
)?;

let mut catalog = ImageCatalog::open(std::path::Path::new("data-root"))?;
let options = ImportOptions {
    origin: ImageOrigin::LocalFile,
    expected_sha256: Some(Sha256Digest::from_hex("<64 hex>")?),
    ..ImportOptions::default()
};
let outcome = catalog.import_image(inspector, std::path::Path::new("image.iso"), &options, &mut ())?;
```

主要类型：

- `IpswInspector`、`IsoInspector` / `ImageInspector`：同步、对象安全，适合后台线程调用。
- `ImageMetadata`（IPSW）与 `IsoMetadata`（ISO）：`serde` 可序列化，字段只来自容器内容；`ImageFacts` 是两者的容器区分枚举。
- `detect_container`、`ContainerKind`：按首字节与第 16 扇区签名选择读取器；压缩容器返回 `CompressedImage`。
- `hash_file`、`HashOptions`、`HashReport`、`Sha256Digest`。
- `ImageCatalog`：`open`、`import_image`、`import_ipsw`、`list_references`、`list_references_tolerant`、`list_contents`、`find_reference_by_path`、
  `relocate_reference`、`remove_reference`、`remove_reference_checked`、`verify_reference`、`with_write_guard`。
- `CommitCheck`：在导入替换/移除事务内执行的调用方检查；`ReferenceIssue`：带 `ref_id` 的损坏行。
- `ProgressSink`、`FnProgress`、`CancelToken`、`IsoLimits`、`IpswLimits`。

## 产品接入方式

1. `crates/taovm-images` 已在 workspace `members` 中；版本、edition、serde/sha2/rusqlite 等依赖从
   workspace 继承，使用根 `Cargo.lock`。
2. `taovm-manager` 的 `ImageWorkspace` 把本 crate 的类型映射为 `taovm-application` 的
   `ImageRecord`/`ImageImportProgress`/`ImageBinding` 快照，并负责使用关系与移除保护。
3. UI 只调用 `WorkbenchBackend`；导入、扫描、重定位、校验与移除都在后台执行器运行。
4. `expected_sha256` 必须由调用方从可信来源取得；库无法判断期望值本身的来源。ISO 不使用内置 Apple 参考表。
5. 不把 `ImageFacts` 中的机型、版本/发布字符串直接拼进 HTML/日志而不转义；它们来自不可信内容，虽已做长度与字符校验。
6. 管理器按 `detect_container` 选择读取器；UI 不选择容器、不按扩展名分支。

## 示例

- `examples/quickstart.rs`：最小公开 API 示例（识别 + 一次导入）。
- `examples/inspect.rs`：带进度、重开与 JSON 证据的验证工具。两者都要求显式传入路径，不读取用户目录。

```powershell
cargo run -p taovm-images --example quickstart -- <image.ipsw> <data-root>
```

## 验证命令

```powershell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test -p taovm-images
```

本轮实测：`cargo test -p taovm-images` **117 passed，1 ignored**（真实 IPSW 测试默认忽略）；
本轮定向 fmt/clippy 以改写包为准（未跑全 workspace 门禁）。

真实 IPSW 只读识别（不哈希整文件）：

```powershell
$env:TAOVM_TEST_IPSW = '<UniversalMac_..._Restore.ipsw>'
cargo test -p taovm-images --test real_ipsw -- --ignored --nocapture
```

真实 Ubuntu ISO 验收（本轮未运行；读取整文件一次并写入隔离数据根）：

```powershell
# 只读元数据 + 一次全量哈希 + 重开快路径（IPSW 与 ISO 同一命令，按内容选读取器）
cargo run -p taovm-images --example inspect -- `
  --image '<ubuntu-24.04.3-desktop-amd64.iso>' `
  --catalog-dir '<isolated-temp-data-root>'

cargo run -p taovm-manager --example import_image -- `
  --image '<ubuntu-24.04.3-desktop-amd64.iso>' `
  --data-dir '<isolated-temp-data-root>' `
  --machine-name 'Ubuntu 验收机'
```

输出应包含 `"container":"iso"`、`"platform":"Ubuntu"`、正确的 `product_version`/`product_build`、`architectures` 与 `boot`；Linux 机器应创建成功。若要在真实 ISO 上重新核对官方 `SHA256SUMS`，用 `--expected-sha256 <hex>` 传入从官方页面取得的摘要；不匹配会拒绝入库。

产品装配的真实导入（同样命令可用于 IPSW/ISO；会流式计算一次整文件 SHA-256，使用隔离数据目录）：

```powershell
cargo run -p taovm-manager --example import_image -- `
  --image '<UniversalMac_..._Restore.ipsw>' `
  --data-dir '<isolated-temp-data-root>' `
  --machine-name 'macOS 验收机'
```

示例只读打开镜像，只写 `<isolated-temp-data-root>/images/catalog.sqlite`、`state.db` 与派生投影；创建的机器家族/架构来自真实绑定。

## 测试覆盖

- 合成 IPSW：正常元数据、文件名不可信、Intel/ARM/混合/未知机型、清单字段缺失、模型回退、Build 不一致警告、JSON 往返。
- 损坏输入：非 ZIP、截断 ZIP、缺失/重复 `BuildManifest.plist`、非法 XML、解压大小/压缩比/条目数/模型数超限。
- 安全边界：`..`、绝对路径、盘符、反斜杠、空组件、条目名超长、目录、Windows junction/符号链接。
- 哈希：标准向量、空文件、进度上界、取消、读取中增长、目录/缺失文件、摘要解析严格性。
- 引用库所有权：真实临时 SQLite 的外来库、空文件、非 SQLite、未来版本、损坏页、同名链接；
  逐个比较文件哈希/长度/只读属性/Windows 属性，检查没有 sidecar。
- 引用库目录：`images` junction、父级 junction 在创建前被拒绝，目标目录无新文件。
- 引用库事务：提交阶段取消回滚；并发双 worker 打开同一新库并导入不同文件，重开后两条引用完整。
- 临时库清理：空目录首次建库、并发竞争创建、正常关闭均无 `.catalog-init-*` 残留；
  写入失败的部分库和 sidecar 被清理；替换临时路径的他人文件不会被误删；发布失败不覆盖已有目标。
- 引用库语义：内容去重、重开、摘要不符拒绝、可信校验、取消/文件变化后无脏行、移位重定位、
  拒绝不同文件/目录/链接、仅移除引用、`state.db` 不被触碰、`verified_at` 不被身份快路径刷新、
  显式预期强制重算、替换内容重置信任、Unicode/空格路径重开。
- 返工新增：损坏行容忍列表与按 id 移除、检查拒绝时回滚、同路径双写收敛、写锁阻塞移除直到释放、
  导入/移除并发无孤儿内容、提交前 usage 检查、同内容异身份导入刷新身份、重定位路径冲突与事务串行。

- 合成 ISO（33 项集成测试）：卷描述符/目录记录/El Torito 校验、版本与架构只来自 `/.disk/info`、文件名不参与、arm64/UEFI、Ubuntu Server 拆分 squashfs、SquashFS 4.0 头/表/长度与 1 MiB 下限、无效组件/超长 `bytes_used`、`SHA256SUMS` 名称覆盖与不匹配、Rock Ridge `NM`、非 Ubuntu/非 UTF-8 降级、缺 casper、架构与 EFI 矛盾、截断/both-endian/坏启动目录/重复目录 extent 拒绝、条目/深度/元数据上限、预取消、同摘要去重与重开、期望摘要只记为非官方、ISO 不被 Apple 表升级；Windows 11 WIM/ESD 识别、EFISYS.BIN 证据、Windows 10/Server/arm64 不可绑定、BIOS-only+EFI 文件不可绑定（必须 El Torito EFI+文件）、损坏 WIM 降级不编造版本、multi-extent 跨段读取、WIM XML 上限拒绝、混合 Ubuntu/Windows 冲突不可绑定、严格 XML 结构边界（多根/嵌套/重复/注释/DOCTYPE 等）与 WIM 1.12 拒绝；标准 WIM 元数据（CREATIONTIME/LASTMODIFICATIONTIME 的 HIGHPART/LOWPART、LANGUAGES 的 LANGUAGE/DEFAULT、显示/版本附加字段与未知嵌套节点）安全跳过并成功识别绑定。
- 引用库 ISO：旧 `facts_revision` 空架构/无根文件系统记录重新导入时重新哈希+识别并修复内容行；两个同摘要引用同时修复。
- ISO 单元测试：发布记录语法、架构词映射、目录名规范化与跳过规则、both-endian 校验、El Torito 多分节解析与校验和。
- 容器探测：ZIP/ISO 按内容识别、gzip/xz/zstd/bzip2/7z 明确拒绝、未知内容不猜测。

测试产物写在系统临时目录下的 `taovm-images-tests/` 并保留；测试代码不调用删除操作。
真实 IPSW 测试默认 `ignored`，只由显式命令启用。

## 实机证据

2026-12-14 在 Windows 11 + Rust 1.95 上，对用户已有的
`UniversalMac_27.2.1_26B131_Restore.ipsw` 做过一次只读识别和一次全量哈希导入（P07a）。
本轮 P07b 按任务要求**没有再次全量校验大镜像**；只读元数据测试已在本产品 workspace 中重跑通过：

| 项目 | 结果 |
|---|---|
| 源文件大小 | 25,595,954,706 字节；运行前后大小与修改时间未变 |
| 清单 | 根 `BuildManifest.plist`，31,197,074 字节，1602 个 ZIP 条目 |
| 产品 / Build | `27.2.1` / `26B131` |
| 平台 / 架构 | `macOS` / `arm64`；包含 `Mac14,2`、`VirtualMac2,1` 等机型，无告警 |
| 清单 SHA-256 | `45be69d19a69efd09e7ccf75664e524117604dc8257a4e1a03e6462f952face2` |
| 整文件 SHA-256（P07a） | `233e85a09887579d47d0b195e7db72be7f204261059c6946f719acf6b300814f` |
| 上一轮首次导入 | `hash_computed=true`，`deduplicated=false`，release 构建约 14.49 秒 |
| 上一轮重开去重 | `kind=unchanged`，`hash_computed=false`，未再次全量哈希 |
| 上一轮库状态 | content 1 条、reference 1 条；`origin=local_file`、`trust=unverified` |

上一轮没有提供可信来源的整文件摘要，因此记录为“已计算但未做可信校验”，没有把本地导入包装成已验证。
catalog schema 为 v2（含 `verified_at`）；旧 v1 或旧 application_id 的库会被拒绝（`UnsupportedSchema` 或 `CatalogForeign`），不做隐式迁移。

## 依赖

与产品一致（workspace 继承）：

- `serde` 1 / `serde_json` 1
- `sha2` 0.10
- `thiserror` 2
- `zip` 7.x（`default-features = false`，仅 `deflate-flate2-zlib-rs`）
- `plist` 1.10（仅解析，不写 plist）
- `rusqlite` 0.43（`bundled`，与 P04 持久化选择一致）

`Cargo.lock` 使用产品根锁文件；不要把任何独立验证目录的锁文件带进本仓库。
