// @author kongweiguang

//! Architecture gate for the TaoVM workspace.
//!
//! The gate answers four questions with the graph Cargo actually resolved:
//! which workspace crates exist, which way dependencies point, whether a layer
//! keeps its allowed dependencies, and whether the GPUI snapshot is still exactly
//! the reviewed one. Rules are pure functions over [`WorkspaceModel`] so valid and
//! invalid graphs can be exercised without creating disposable Cargo workspaces.

use crate::metadata::{self, LockPackage, Metadata};
use std::{
    collections::{BTreeMap, BTreeSet},
    error::Error,
    fmt::Write as _,
    path::{Path, PathBuf},
};

pub const GPUI_PRE_VERSION: &str = "0.3.14";
pub const GPUI_KIT_VERSION: &str = "0.11.0";

const EXPECTED_MEMBERS: [&str; 30] = [
    "taovm-domain",
    "taovm-application",
    "taovm-infrastructure",
    "taovm-images",
    "taovm-download",
    "taovm-stambha",
    "taovm-console",
    "taovm-restore",
    "taovm-install",
    // P12/P20：Linux Tools 只读介质的共享打包/当前 schema 完整校验库。
    "taovm-linux-media",
    "taovm-host",
    // P12 guest channel: the protocol crate is shared by the guest tool and the
    // host adapter; the data-plane crates are guest-facing; `taovm-guest-host`
    // is the only crate allowed to open a listener.
    "guest-protocol",
    // P16 来宾命令与终端生命周期：规则、限额与审计脱敏单独成 crate，宿主与来宾
    // 共用同一份策略；它不打开套接字、不派生进程。
    "taovm-guest-exec",
    // P16 来宾受控根文件接口：规则、安全路径与宿主排队面；真实文件 I/O 只在来宾工具。
    "taovm-guest-files",
    "taovm-transfer",
    "taovm-transfer-session",
    "taovm-platform-clipboard",
    "taovm-tools",
    "taovm-guest-host",
    "taovm-secure-store",
    // P17b 应用通道：线协议、目录/会话规则与宿主能力报告分成三个 crate，视图只能
    // 经 `taovm-application` 的应用端口取状态。
    "taovm-apps-protocol",
    "taovm-apps",
    "taovm-apps-host",
    "taovm-manager",
    "taovm-control",
    "taovm-desktop",
    "taovm-cli",
    "taovm-mcp",
    "taovm-ui",
    "xtask",
];
const ALLOWED_WORKSPACE_EDGES: [(&str, &str); 74] = [
    ("taovm-desktop", "taovm-ui"),
    ("taovm-desktop", "taovm-manager"),
    ("taovm-desktop", "taovm-application"),
    ("taovm-desktop", "taovm-domain"),
    // P15b: the desktop process owns the local control host (settings page),
    // while the CLI and the MCP server are clients of the same channel. The
    // control plane is the only path an external process takes to the manager.
    ("taovm-desktop", "taovm-control"),
    ("taovm-control", "taovm-manager"),
    ("taovm-control", "taovm-application"),
    ("taovm-control", "taovm-domain"),
    ("taovm-cli", "taovm-control"),
    ("taovm-cli", "taovm-manager"),
    ("taovm-cli", "taovm-application"),
    ("taovm-mcp", "taovm-control"),
    ("taovm-mcp", "taovm-application"),
    ("taovm-manager", "taovm-application"),
    ("taovm-manager", "taovm-domain"),
    ("taovm-manager", "taovm-infrastructure"),
    ("taovm-manager", "taovm-host"),
    // The image library is a standalone adapter crate; only the assembly layer
    // may link it, so hashing and ZIP parsing cannot enter the view or a layer.
    ("taovm-manager", "taovm-images"),
    // The HTTPS downloader is another assembly-only adapter. Sockets and partial
    // files stay below the application layer; the UI consumes progress values.
    ("taovm-manager", "taovm-download"),
    // P08/P09 are adapters with hard safety boundaries. Only the assembly layer
    // may link them; the UI consumes plain application reports instead.
    ("taovm-manager", "taovm-stambha"),
    ("taovm-manager", "taovm-restore"),
    // P09d execution adapter: only the manager may drive real media/QEMU.
    ("taovm-manager", "taovm-install"),
    ("taovm-install", "taovm-restore"),
    ("taovm-install", "taovm-stambha"),
    ("taovm-install", "taovm-images"),
    // Linux Tools 只读介质必须复用共享校验器，不能在安装适配器复制解析器。
    ("taovm-install", "taovm-linux-media"),
    // 临时介质按文件句柄复用受审查的安全删除，而不是按可替换路径删除。
    ("taovm-install", "taovm-transfer"),
    // P17b：应用层消费已验证的 P17a 规则与能力报告，装配层是唯一可以选择适配器的
    // 地方；视图不直接链接这三个 crate。
    ("taovm-application", "taovm-apps"),
    ("taovm-application", "taovm-apps-protocol"),
    ("taovm-application", "taovm-apps-host"),
    ("taovm-application", "taovm-transfer"),
    ("taovm-manager", "taovm-apps"),
    ("taovm-manager", "taovm-apps-protocol"),
    ("taovm-manager", "taovm-apps-host"),
    // 规则 crate 只依赖线值；宿主状态 crate 的 dev-dependency 只用于合成端到端用例。
    ("taovm-apps", "taovm-apps-protocol"),
    ("taovm-apps-host", "taovm-apps-protocol"),
    ("taovm-apps-host", "taovm-apps"),
    // P10 console: only the P09 execution adapter may serve the UI, and it
    // does so through the same QMP client. The console crate never owns a
    // process or a second channel.
    ("taovm-install", "taovm-console"),
    // P09 reuses P07's BuildManifest reader and never copies IPSW parsing.
    ("taovm-restore", "taovm-images"),
    // P12: the assembly layer is the only place that knows both the application
    // port and the adapter that binds a listener. The UI never sees the adapter.
    ("taovm-manager", "taovm-guest-host"),
    ("taovm-manager", "taovm-transfer"),
    // Test-only loopback harness: the manager integration test drives a real
    // guest-protocol client against the product host adapter.
    ("taovm-manager", "guest-protocol"),
    ("taovm-manager", "taovm-transfer-session"),
    ("taovm-manager", "taovm-platform-clipboard"),
    ("taovm-desktop", "taovm-platform-clipboard"),
    ("taovm-ui", "taovm-application"),
    ("taovm-ui", "taovm-domain"),
    ("taovm-application", "taovm-domain"),
    ("taovm-infrastructure", "taovm-domain"),
    ("taovm-infrastructure", "taovm-application"),
    // The probe adapter implements the report contract; the dependency points at
    // the application layer, never at storage or the UI.
    ("taovm-host", "taovm-application"),
    // Guest tool: protocol plus the opt-in data plane, no storage or UI.
    ("taovm-tools", "guest-protocol"),
    // P16：来宾工具负责真实派生进程，因此只有它链接执行器端口所在的规则 crate。
    ("taovm-tools", "taovm-guest-exec"),
    // P17/P18：应用助手中继复用同一认证数据会话，只消费有界线值。
    ("taovm-tools", "taovm-apps-protocol"),
    ("taovm-tools", "taovm-guest-files"),
    ("taovm-tools", "taovm-transfer"),
    ("taovm-tools", "taovm-transfer-session"),
    ("taovm-tools", "taovm-platform-clipboard"),
    // 平台剪贴板只依赖接线端口，不依赖宿主/存储/UI。
    ("taovm-platform-clipboard", "taovm-transfer-session"),
    // Data plane wiring only depends on the authenticated session facts.
    ("taovm-transfer-session", "guest-protocol"),
    ("taovm-transfer-session", "taovm-transfer"),
    // The host adapter uses the protocol authority; it must never depend on the
    // application layer, storage, the UI or an engine. P13b adds the narrow
    // text data plane so the host can bridge a paired session to a single
    // clipboard adapter without duplicating the transfer state machine.
    ("taovm-guest-host", "guest-protocol"),
    // P16：宿主只排队与收敛状态，链接规则 crate 但没有任何执行器实现。
    ("taovm-guest-host", "taovm-guest-exec"),
    ("taovm-guest-host", "taovm-guest-files"),
    ("taovm-guest-host", "taovm-transfer"),
    // 来宾文件规则复用已审核的相对路径/文件身份原语，不复制跨平台判断。
    ("taovm-guest-files", "taovm-transfer"),
    ("taovm-guest-host", "taovm-transfer-session"),
    // P17/P18：应用助手中继把受限助手消息交给宿主状态机，不进入 UI/应用层；
    // 中继仍不打开第二个监听。
    ("taovm-guest-host", "taovm-apps-host"),
    ("taovm-guest-host", "taovm-apps-protocol"),
    // Platform keystore adapter shared by the host service and the guest tool.
    ("taovm-secure-store", "guest-protocol"),
    ("taovm-guest-host", "taovm-secure-store"),
    ("taovm-tools", "taovm-secure-store"),
    // Test-only edge: the `taovm-cli-for-test` example in the MCP package drives
    // the real CLI library so `cargo test` builds a fresh CLI without depending on
    // a separate `cargo build`. It is a dev-dependency and stays out of the shipped
    // MCP graph; the MCP binary must never call the CLI at runtime.
    ("taovm-mcp", "taovm-cli"),
    // xtask 只依赖纯介质库做命令转发；门禁仍不依赖 UI/管理器/执行器等被检查代码。
    ("xtask", "taovm-linux-media"),
];
/// Test-only workspace edges allowed exclusively as dev-dependencies.
///
/// Why separate from `ALLOWED_WORKSPACE_EDGES`: the production allowlist is keyed
/// only by package names. Putting a test edge there would also permit moving the
/// same dependency into `[dependencies]`, silently linking host adapters and the
/// loopback listener into the guest Tools binary. These edges must keep
/// `dependency.kind == "dev"` and never enter the shipped tools graph.
const DEV_ONLY_WORKSPACE_EDGES: [(&str, &str); 2] = [
    // P17/P18: the tools integration test re-enters the real Tools `--apps`
    // code path and drives the loopback TLS host service + app relay in tests.
    ("taovm-tools", "taovm-apps-host"),
    ("taovm-tools", "taovm-guest-host"),
];
const UI_OWNERS: [&str; 2] = ["taovm-desktop", "taovm-ui"];
const LAYER_CRATES: [&str; 3] = ["taovm-domain", "taovm-application", "taovm-infrastructure"];

/// Direct dependencies each layer is allowed to declare. This is stricter than
/// the edge rule: a new registry crate cannot be smuggled into the domain by a
/// manifest edit, and application code cannot reach into storage or an engine.
const ALLOWED_DIRECT_DEPENDENCIES: [(&str, &[&str]); 26] = [
    ("taovm-domain", &["serde", "uuid"]),
    (
        "taovm-application",
        &[
            "serde",
            "taovm-domain",
            // P17b：应用层直接消费 P17a 的规则、线值与宿主能力报告；这三条边是
            // 能力门禁的唯一来源，视图不得自行推导。
            "taovm-apps",
            "taovm-apps-protocol",
            "taovm-apps-host",
            // 受限共享目录：应用层使用已验证的授权台账/身份规则，不直接做
            // 文件 I/O；具体目录访问仍由宿主适配器经同一规则执行。
            "taovm-transfer",
            // 一次性确认请求标识；不是认证凭据。
            "uuid",
        ],
    ),
    (
        "taovm-images",
        &[
            "serde",
            "serde_json",
            "sha2",
            "thiserror",
            "zip",
            "plist",
            "rusqlite",
        ],
    ),
    // The download adapter owns its own HTTP/TLS stack and partial-file state.
    // `tokio` is a single-threaded transfer runtime created inside the call, not
    // a runtime the application or the view has to provide.
    (
        "taovm-download",
        &[
            "reqwest",
            "tokio",
            "sha2",
            "serde",
            "serde_json",
            "thiserror",
            "fs2",
        ],
    ),
    (
        "taovm-infrastructure",
        &[
            "fs2",
            "rusqlite",
            "serde",
            "serde_json",
            "taovm-domain",
            "taovm-application",
        ],
    ),
    (
        "taovm-manager",
        &[
            "serde",
            "serde_json",
            "taovm-domain",
            "taovm-application",
            "taovm-infrastructure",
            "taovm-host",
            "taovm-images",
            "taovm-download",
            "taovm-stambha",
            "taovm-restore",
            "taovm-install",
            // 来宾配对适配器只由装配层引入，应用层经端口调用。
            "taovm-guest-host",
            // P17b 应用适配器：只有装配层可以选生产通道或隔离夹具。
            "taovm-apps",
            "taovm-apps-protocol",
            "taovm-apps-host",
            // 文本数据面与共享适配器句柄；管理器不直接调用 OS 剪贴板。
            "taovm-transfer",
            "taovm-transfer-session",
            "taovm-platform-clipboard",
            // Managed copies stream and hash next to the catalog and keep a
            // free-space reserve; these stay adapter concerns, not layer deps.
            "sha2",
            "fs2",
            // 引擎终态回调按公开机器 id（uuid）废止授权；只是 id 类型，
            // 不带来加密、存储或平台能力。
            "uuid",
        ],
    ),
    // P17b：线协议是纯序列化，不带 I/O 或运行时；规则 crate 只依赖线值；
    // 宿主状态 crate 只读线上的事实（dev-dependency 只用于合成端到端用例）。
    ("taovm-apps-protocol", &["serde", "serde_json"]),
    ("taovm-apps", &["taovm-apps-protocol"]),
    (
        "taovm-apps-host",
        &["taovm-apps-protocol", "serde_json", "uuid"],
    ),
    // Runtime verification adapter: no UI, storage or platform crate. Process
    // identity uses `sysinfo`'s safe API instead of hand-written Win32 FFI.
    ("taovm-stambha", &["serde", "serde_json", "sha2", "sysinfo"]),
    // Restore adapter: reads P07's BuildManifest, owns only P09 recovery state.
    // `same-file` is a narrow file-object identity crate used by the
    // writable-disk hard-link check; it is not a general platform dependency.
    (
        "taovm-restore",
        &[
            "serde",
            "serde_json",
            "sha2",
            "uuid",
            "fs2",
            "same-file",
            "zip",
            "taovm-images",
        ],
    ),
    // The probe adapter has no UI, storage or platform dependency. Hashing is the
    // only non-application crate it needs.
    (
        "taovm-host",
        &["serde", "serde_json", "sha2", "taovm-application"],
    ),
    // Execution adapter: consumes P09/P08/P07 evidence and adds only serde_json
    // plus same-file/uuid for receipts and file identity. It has no UI/CLI entry.
    //
    // `serde` is a normal dependency since P10c: the normal-run launch permit is a
    // typed persisted record (`run-session.json`). Parsing it through
    // `serde_json::Value` by hand would make an identity field easy to mistype,
    // and this record is the only cross-process evidence that a QEMU child may
    // exist. The transfer dependency supplies handle-based temporary-media
    // cleanup without adding a UI dependency.
    (
        "taovm-install",
        &[
            "serde",
            "serde_json",
            "same-file",
            "uuid",
            "taovm-console",
            "taovm-images",
            "taovm-linux-media",
            "taovm-transfer",
            "taovm-restore",
            "taovm-stambha",
            // P20c：创建 Ubuntu 系统盘前必须以卷的真实可用空间判定，
            // 不能靠“看起来够大”就写盘；与磁盘锁复用同一实现。
            "fs2",
        ],
    ),
    // Linux Tools 只读介质库：只做确定性 ISO 生成与当前 schema 完整校验，
    // 不包含 UI、网络、进程执行或平台代码。
    (
        "taovm-linux-media",
        &["serde", "serde_json", "sha2", "toml"],
    ),
    // P12 protocol: cryptography is limited to reviewed implementations. This
    // crate never opens a listener by itself (the host adapter does), so it has
    // no platform package.
    (
        "guest-protocol",
        &[
            "chacha20poly1305",
            "hkdf",
            "hmac",
            "rcgen",
            "ring",
            "rustls",
            "serde",
            "serde_json",
            "sha2",
            "subtle",
            "thiserror",
            "time",
            "uuid",
            "x509-parser",
            "zeroize",
        ],
    ),
    // Data plane: pure state machine and limits. No network, no clipboard handle.
    // `windows-sys` is a target-scoped, narrow query for the stable directory/file
    // identity and hard-link count; the Unix path uses std metadata instead.
    (
        "taovm-transfer",
        &[
            "base64",
            "libc",
            "serde",
            "serde_json",
            "sha2",
            "subtle",
            "thiserror",
            "uuid",
            "windows-sys",
        ],
    ),
    // 来宾命令规则层：纯状态机、限额与审计脱敏。无网络、无平台专属依赖、无进程；
    // 真实执行器只在 `taovm-tools`，因此这条依赖不接受 `taovm-*` 适配器。
    (
        "taovm-guest-exec",
        &["serde", "serde_json", "thiserror", "uuid"],
    ),
    // 来宾文件规则层：分块摘要、安全路径与文件身份；不依赖网络/UI/进程。
    (
        "taovm-guest-files",
        &[
            "base64",
            "serde",
            "serde_json",
            "sha2",
            "taovm-transfer",
            "thiserror",
            "uuid",
        ],
    ),
    // Data plane wiring: authenticated facts in, bounded frames out.
    (
        "taovm-transfer-session",
        &[
            "guest-protocol",
            "serde",
            "serde_json",
            "taovm-transfer",
            "thiserror",
            "uuid",
        ],
    ),
    // Guest tool: no UI, no storage layer; platform keystore is shared with the
    // host adapter and contains no plaintext fallback. `rpassword` is the only
    // terminal helper: it opens the controlling tty so the one-time pairing code
    // never travels through stdin/stdout, config, arguments or environment.
    (
        "taovm-tools",
        &[
            "guest-protocol",
            "rpassword",
            "serde",
            "serde_json",
            "taovm-secure-store",
            "taovm-transfer",
            "taovm-transfer-session",
            "taovm-guest-exec",
            "taovm-apps-protocol",
            "taovm-guest-files",
            "taovm-platform-clipboard",
            "time",
            "uuid",
            "zeroize",
        ],
    ),
    // Host pairing adapter: the only crate that binds a loopback listener; the OS
    // keystore is used through taovm-secure-store, and fs2 provides the per-machine
    // owner lock that excludes offline revoke from a running channel.
    (
        "taovm-guest-host",
        &[
            "fs2",
            "guest-protocol",
            "serde_json",
            "sha2",
            "taovm-secure-store",
            "taovm-transfer",
            "taovm-transfer-session",
            "taovm-guest-exec",
            "taovm-apps-host",
            "taovm-apps-protocol",
            "taovm-guest-files",
            "uuid",
            "zeroize",
        ],
    ),
    // Platform clipboard: only the narrow adapter port plus the Windows PNG
    // codec used to convert system clipboard images; no UI/storage.
    (
        "taovm-platform-clipboard",
        &[
            "arboard",
            "clipboard-win",
            "image",
            "objc2-core-foundation",
            "objc2-core-graphics",
            "taovm-transfer-session",
            "windows-sys",
        ],
    ),
    // Platform keystore adapter; it must never depend on the UI or storage layers.
    // macOS uses the Security.framework generic-password API (only compiled on
    // macOS); Windows uses DPAPI; Linux uses the narrow libc keyctl/add_key
    // adapter for TaoVM-only kernel user-keyring entries. None has a plaintext fallback.
    (
        "taovm-secure-store",
        &[
            "guest-protocol",
            "libc",
            "security-framework",
            "security-framework-sys",
            "sha2",
            "windows-dpapi",
            "zeroize",
        ],
    ),
    // P15b control plane: protocol, DPAPI-protected secrets, named pipe and the
    // desktop host thread. It may call the manager/application use cases but has
    // no GPUI, no SQLite and no engine adapter of its own.
    (
        "taovm-control",
        &[
            // P16b 截图：一帧 RGB24 在管理器内编码成 PNG 并以 base64 放进
            // `screen_capture` 的应答。两个 crate 都只用于这个一次性的大负载，
            // 其它应答仍受 128 KiB 帧上限约束。
            "base64",
            "png",
            "getrandom",
            "hmac",
            "serde",
            "serde_json",
            "sha2",
            "subtle",
            "taovm-application",
            "taovm-domain",
            "taovm-manager",
            "tokio",
            "uuid",
            "zeroize",
            "windows-dpapi",
        ],
    ),
    // The CLI is an adapter: clap for the surface, tokio for the channel and the
    // manager only to host the headless entry. It never touches SQLite directly.
    // `base64` 只用于 `vm capture --out` 解开截图回执里的 PNG。
    (
        "taovm-cli",
        &[
            "base64",
            "clap",
            "serde_json",
            "sha2",
            "taovm-application",
            "taovm-control",
            "taovm-manager",
            "tokio",
        ],
    ),
    // The MCP server reuses the control client and speaks RMCP over stdio; it has
    // no lib target and no storage/engine dependency of its own.
    (
        "taovm-mcp",
        &[
            "clap",
            "rmcp",
            "serde_json",
            "taovm-application",
            "taovm-control",
            "tokio",
        ],
    ),
];

/// Imports that would put I/O, storage, an async runtime or UI into a layer that
/// must stay independent of them. Comments are stripped before matching, and the
/// scan reads all lines so a multiline `use` cannot hide a forbidden path.
const LAYER_FORBIDDEN_IMPORTS: [(&str, &[&str]); 3] = [
    (
        "taovm-domain",
        &[
            "std::fs",
            "std::process",
            "std::net",
            "std::time::SystemTime",
            "rusqlite",
            "tokio",
            "gpui",
            "taovm_application",
            "taovm_infrastructure",
            "taovm_images",
            "taovm_download",
        ],
    ),
    (
        "taovm-application",
        &[
            "std::fs",
            "std::process",
            "std::net",
            "rusqlite",
            "tokio",
            "gpui",
            "taovm_infrastructure",
            "taovm_images",
            "taovm_stambha",
            "taovm_restore",
            "taovm_download",
        ],
    ),
    (
        "taovm-infrastructure",
        &[
            "gpui",
            "taovm_ui",
            "taovm_desktop",
            "taovm-ui",
            "taovm-desktop",
        ],
    ),
];

/// Platform crates are reserved for the desktop adapter. Domain, application and
/// infrastructure must stay portable so the same logic runs on Windows and macOS.
const PLATFORM_PACKAGES: [&str; 9] = [
    "windows",
    "windows-sys",
    // DPAPI is a Windows-only keystore API; it belongs to the host adapter and
    // must never reach domain, application or infrastructure.
    "windows-dpapi",
    "objc2",
    "cocoa",
    "gtk",
    "gtk4",
    "x11",
    "wayland-client",
];
const EXPECTED_XTASK_ALIAS: &str = "run --locked -p xtask --";

/// 主控批准的单文件平台例外：窄 API `GetExtendedTcpTable`（P11d）、Windows
/// Shell Link COM（P19）、会话锁屏查询（P13c）、共享目录句柄身份（P14e）与
/// Linux 内核 keyring 系统调用（P12/P20）。
///
/// 为什么用源码扫描而不是只依赖 lint：workspace lint 已从 `forbid` 降为 `deny`，
/// 目的是让模块内的 `#![allow(unsafe_code)]` 生效；如果没有这条门禁，任何人都可以用
/// 同一个属性把例外搬到别的文件，而在清单里看不出来。扫描只认 `unsafe` 这个单词的
/// 语义用法，注释里提到它不算（文档要能解释边界）。
///
/// 例外是“这几个文件”，不是“这几个 crate”：同目录新增模块、或把
/// `#![allow(unsafe_code)]` 搬到别处，都会被下面的扫描拒绝。清单不允许通配符或
/// 目录，新增用途只能加一个具体路径，且该文件必须自己写 `#![allow(unsafe_code)]`
/// ——两项都改才算放行，不能靠放宽 workspace lint 隐式生效。
const CLIPBOARD_SESSION_SOURCE: &str = "crates/taovm-platform-clipboard/src/session.rs";

const APPROVED_UNSAFE_SOURCES: [&str; 5] = [
    "crates/taovm-install/src/listener_windows.rs",
    "crates/taovm-desktop/src/shell_link.rs",
    CLIPBOARD_SESSION_SOURCE,
    // 共享目录身份与硬链接计数只能经 `GetFileInformationByHandle(Ex)` 获得；
    // 该文件只做句柄级身份/硬链接查询、删除处置与已核验目录句柄的
    // 相对改名；不递归、不执行外部命令。
    "crates/taovm-transfer/src/win_file_identity.rs",
    // Linux 内核 keyring 没有稳定的安全包装 API；该文件只调用 libc syscall
    // add_key/keyctl 管理 TaoVM 专用槽位，不读用户密码或现有 keyring 条目。
    "crates/taovm-secure-store/src/linux_keyring.rs",
];

/// Linux keyring 例外只批准内核 keyctl/add_key 系统调用，不能借该文件夹带其他
/// FFI；门禁要求两个 syscall 符号都实际出现在代码里。
const APPROVED_KEYRING_SOURCE: &str = "crates/taovm-secure-store/src/linux_keyring.rs";
const APPROVED_KEYRING_APIS: [&str; 2] = ["SYS_add_key", "SYS_keyctl"];

/// 剪贴板会话例外的用途凭据：这两条公开 API 是该文件唯一被批准的 FFI。
///
/// 为什么在门禁里认 API 名称：文件级白名单只能说明“位置”被批准，不能说明
/// “用途”仍是会话状态查询。要求两条名称同时出现在**代码**里（注释与文档串
/// 不算），才能把例外钉在 WTS/CGSession 上；换成别的平台调用就该重新审核，
/// 而不是沿用旧许可。
const APPROVED_SESSION_APIS: [&str; 2] = [
    "WTSQuerySessionInformationW",
    "CGSessionCopyCurrentDictionary",
];

/// 剪贴板适配器的清单必须保持 `unsafe_code = "deny"`，而不是 `allow`。
///
/// 为什么单独检查：单文件例外靠模块内属性生效；如果清单把整 crate 改成
/// `allow`，`session.rs` 之外的模块就不再被编译器拒绝，门禁的“其余仍 deny”
/// 前提会被悄悄取消。
const CLIPBOARD_MANIFEST: &str = "crates/taovm-platform-clipboard/Cargo.toml";

/// 例外模块必须显式携带的属性；文件级扫描无法替代它。
const UNSAFE_ALLOW_ATTRIBUTE: &str = "#![allow(unsafe_code)]";

/// Packages that would pull a browser engine into the native shell. P03 does
/// not embed a WebView, so both direct and transitive appearances are failures.
const FORBIDDEN_PACKAGES: [&str; 7] = [
    "wry",
    "tao",
    "tauri",
    "webview2-com",
    "webview2-com-sys",
    "webkit2gtk",
    "gpui-webview",
];

/// The UI crate must stay platform-neutral. Platform APIs belong to desktop.
const UI_FORBIDDEN_DIRECT: [&str; 9] = PLATFORM_PACKAGES;

/// Imports the view layer must never contain. The probe adapter is a workspace
/// crate, so the dependency-edge rule alone would allow `taovm-ui -> taovm-host`.
/// This scan is the second lock: the view consumes the report contract from
/// `taovm-application` and cannot spawn a process or hash a file itself.
const UI_FORBIDDEN_IMPORTS: [&str; 10] = [
    "std::fs",
    "std::process",
    "std::net",
    "taovm_host",
    "taovm_images",
    "taovm_download",
    "taovm_stambha",
    "taovm_restore",
    "taovm_infrastructure",
    // P17b：视图只消费 `taovm_application::apps` 的状态；规则、线值与能力报告
    // 不允许被视图直接链接，否则界面会自己推导门禁。
    "taovm_apps",
];

/// Every package the reviewed snapshot consists of. Missing one is as much a
/// drift as finding the wrong version.
const REQUIRED_PINS: [(&str, &str); 7] = [
    ("gpui-pre", GPUI_PRE_VERSION),
    ("gpui-pre-platform", GPUI_PRE_VERSION),
    ("gpui-pre-macros", GPUI_PRE_VERSION),
    ("gpui-kit", GPUI_KIT_VERSION),
    ("gpui-kit-assets", GPUI_KIT_VERSION),
    ("gpui-base", GPUI_KIT_VERSION),
    ("gpui-component", GPUI_KIT_VERSION),
];

/// The hosts P03 promises to build. Linux support is a later milestone, so an
/// unsupported host must fail clearly instead of producing a shell nobody
/// validated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Host {
    WindowsX64,
    MacOsArm64,
}

/// Supported-host detection is compile-time; keeping it on the enum makes the
/// gate independent of registry or environment probing.
impl Host {
    /// Detect the compile host from the toolchain target, not from the OS name
    /// alone, so a 32-bit or ARM Windows build cannot silently pass.
    pub fn current() -> Result<Self, String> {
        if cfg!(all(target_os = "windows", target_arch = "x86_64")) {
            Ok(Self::WindowsX64)
        } else if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
            Ok(Self::MacOsArm64)
        } else {
            Err("P03 桌面基线仅支持 Windows x64 与 macOS Apple Silicon；\
                 当前平台尚未纳入验收，请使用受支持宿主。"
                .to_owned())
        }
    }

    /// Stable label for gate output and diagnostics.
    pub fn label(self) -> &'static str {
        match self {
            Self::WindowsX64 => "Windows x64",
            Self::MacOsArm64 => "macOS Apple Silicon",
        }
    }
}

/// A dependency as declared by one package.
#[derive(Debug, Clone)]
pub struct DependencyModel {
    pub package: String,
    pub key: String,
    pub kind: String,
    pub path: Option<PathBuf>,
}

/// A build target of a package.
#[derive(Debug, Clone)]
pub struct TargetModel {
    pub kind: Vec<String>,
    pub name: String,
    /// Cargo-declared source file. Kept so the `unsafe` gate can scan custom
    /// build scripts and targets outside the conventional source directories.
    pub src_path: PathBuf,
}

/// One package in the resolved graph.
#[derive(Debug, Clone)]
pub struct PackageModel {
    pub name: String,
    pub version: String,
    pub edition: String,
    pub manifest_path: PathBuf,
    pub source: Option<String>,
    pub targets: Vec<TargetModel>,
    pub dependencies: Vec<DependencyModel>,
    pub features: Vec<String>,
}

/// Everything the rules need, decoupled from Cargo's JSON shape.
#[derive(Debug, Clone)]
pub struct WorkspaceModel {
    pub root: PathBuf,
    pub packages: Vec<PackageModel>,
    pub members: BTreeSet<String>,
    pub resolved: BTreeSet<(String, String)>,
    pub lock: Vec<(String, String)>,
    pub host: Host,
}

/// Convert Cargo metadata into the gate's small model.
impl WorkspaceModel {
    /// Convert Cargo metadata into the gate's small model.
    ///
    /// Dependency aliases are resolved back to the package name here. Keeping
    /// the manifest key in `DependencyModel::key` lets error messages show what
    /// the author actually wrote without letting that key affect the verdict.
    pub fn from_metadata(metadata: &Metadata, lock: Vec<LockPackage>, host: Host) -> Self {
        let id_to_name: BTreeMap<String, String> = metadata
            .packages
            .iter()
            .map(|package| (package.id.clone(), package.name.clone()))
            .collect();
        let features: BTreeMap<String, Vec<String>> = metadata
            .resolve
            .as_ref()
            .map(|resolve| {
                resolve
                    .nodes
                    .iter()
                    .map(|node| (node.id.clone(), node.features.clone()))
                    .collect()
            })
            .unwrap_or_default();

        let members = metadata
            .workspace_members
            .iter()
            .filter_map(|id| id_to_name.get(id).cloned())
            .collect();

        let packages = metadata
            .packages
            .iter()
            .map(|package| PackageModel {
                name: package.name.clone(),
                version: package.version.clone(),
                edition: package.edition.clone(),
                manifest_path: package.manifest_path.clone(),
                source: package.source.clone(),
                targets: package
                    .targets
                    .iter()
                    .map(|target| TargetModel {
                        kind: target.kind.clone(),
                        name: target.name.clone(),
                        src_path: target.src_path.clone(),
                    })
                    .collect(),
                dependencies: package
                    .dependencies
                    .iter()
                    .map(|dependency| DependencyModel {
                        package: dependency.name.clone(),
                        key: dependency
                            .rename
                            .clone()
                            .unwrap_or_else(|| dependency.name.clone()),
                        kind: dependency
                            .kind
                            .clone()
                            .unwrap_or_else(|| "normal".to_owned()),
                        path: dependency.path.clone(),
                    })
                    .collect(),
                features: features.get(&package.id).cloned().unwrap_or_default(),
            })
            .collect();

        let resolved = metadata
            .packages
            .iter()
            .map(|package| (package.name.clone(), package.version.clone()))
            .collect();
        let lock = lock
            .into_iter()
            .map(|package| (package.name, package.version))
            .collect();

        Self {
            root: metadata.workspace_root.clone(),
            packages,
            members,
            resolved,
            lock,
            host,
        }
    }

    /// Find a package by package name, never by manifest key.
    fn package(&self, name: &str) -> Option<&PackageModel> {
        self.packages.iter().find(|package| package.name == name)
    }

    /// All versions of one package currently present in the resolve graph.
    fn resolved_versions(&self, name: &str) -> Vec<&str> {
        self.resolved
            .iter()
            .filter(|(package, _)| package == name)
            .map(|(_, version)| version.as_str())
            .collect()
    }
}

/// Run the architecture gate against the real workspace.
pub fn check(root: &Path) -> Result<(), Box<dyn Error>> {
    let host = Host::current()?;
    let metadata = metadata::load_metadata(root)?;
    let lock = metadata::load_lock(root)?;
    let model = WorkspaceModel::from_metadata(&metadata, lock, host);
    let mut violations = validate(&model);
    check_repository_files(&model, &mut violations);

    if !violations.is_empty() {
        let mut message = String::from("architecture check failed:\n");
        for violation in &violations {
            let _ = writeln!(message, "  - {violation}");
        }
        return Err(message.into());
    }

    println!("TaoVM architecture: ok");
    println!("  host: {}", model.host.label());
    println!(
        "  packages: {}",
        model.members.iter().cloned().collect::<Vec<_>>().join(", ")
    );
    println!("  pinned: gpui-pre {GPUI_PRE_VERSION}, gpui-kit {GPUI_KIT_VERSION}");
    Ok(())
}

/// Validate a model and return every violation instead of stopping at the
/// first one. A single run should give the author the complete repair list.
pub fn validate(model: &WorkspaceModel) -> Vec<String> {
    let mut violations = Vec::new();
    check_workspace_shape(model, &mut violations);
    check_targets(model, &mut violations);
    check_edges(model, &mut violations);
    check_direct_dependencies(model, &mut violations);
    check_layer_sources(model, &mut violations);
    check_ui_sources(model, &mut violations);
    check_paths(model, &mut violations);
    check_features(model, &mut violations);
    check_snapshot(model, &mut violations);
    violations
}

/// The member set is an allowlist: silently adding a crate would bypass the
/// phase plan and the "no empty crates" rule.
fn check_workspace_shape(model: &WorkspaceModel, violations: &mut Vec<String>) {
    let expected: BTreeSet<&str> = EXPECTED_MEMBERS.into_iter().collect();
    let expected_names: BTreeSet<String> = expected.iter().map(|name| (*name).to_owned()).collect();
    for member in model.members.difference(&expected_names) {
        violations.push(format!(
            "workspace 成员 `{member}` 未在本阶段允许清单中；新增 crate 需要先更新阶段计划与门禁"
        ));
    }
    for member in expected {
        if !model.members.contains(member) {
            violations.push(format!("缺少 workspace 成员 `{member}`"));
        }
    }

    for package in &model.packages {
        if !model.members.contains(&package.name) {
            continue;
        }
        if package.edition != "2024" {
            violations.push(format!(
                "`{}` 使用 edition `{}`，workspace 要求 2024",
                package.name, package.edition
            ));
        }
        if package.version != "0.1.0" {
            violations.push(format!(
                "`{}` 版本为 `{}`，workspace 统一为 0.1.0",
                package.name, package.version
            ));
        }
        if package.source.is_some() {
            violations.push(format!(
                "workspace 成员 `{}` 不应来自 registry 或 git",
                package.name
            ));
        }
    }
}

/// Only the desktop crate owns the executable; the UI crate is a library and
/// xtask is the gate executable.
fn check_targets(model: &WorkspaceModel, violations: &mut Vec<String>) {
    let has_kind = |name: &str, kind: &str| {
        model
            .package(name)
            .map(|package| {
                package
                    .targets
                    .iter()
                    .any(|target| target.kind.iter().any(|value| value == kind))
            })
            .unwrap_or(false)
    };

    if !has_kind("taovm-desktop", "bin") {
        violations.push("`taovm-desktop` 必须提供 bin target".to_owned());
    }
    if !has_kind("taovm-ui", "lib") {
        violations.push("`taovm-ui` 必须是 lib target".to_owned());
    }
    if has_kind("taovm-ui", "bin") {
        violations.push("`taovm-ui` 不应提供 bin target；原生窗口只由桌面入口拥有".to_owned());
    }
    if !has_kind("taovm-manager", "lib") {
        violations.push("`taovm-manager` 必须是 lib target".to_owned());
    }
    if has_kind("taovm-manager", "bin") {
        violations
            .push("`taovm-manager` 不应提供 bin target；入口保持 desktop/CLI/MCP 三处".to_owned());
    }
    if !has_kind("taovm-control", "lib") {
        violations.push("`taovm-control` 必须是 lib target".to_owned());
    }
    if has_kind("taovm-control", "bin") {
        violations.push(
            "`taovm-control` 不应提供 bin target；桌面、CLI 与 MCP 三处入口共享该库".to_owned(),
        );
    }
    // P15b entry points: the CLI exposes a lib (output rendering) and a bin; the
    // MCP adapter is a binary only and must not grow a second library copy of the
    // control protocol.
    if !has_kind("taovm-cli", "lib") || !has_kind("taovm-cli", "bin") {
        violations.push("`taovm-cli` 必须同时提供 lib 与 bin target".to_owned());
    }
    if !has_kind("taovm-mcp", "bin") {
        violations.push("`taovm-mcp` 必须提供 bin target".to_owned());
    }
    if has_kind("taovm-mcp", "lib") {
        violations
            .push("`taovm-mcp` 不应提供 lib target；控制协议由 taovm-control 共享".to_owned());
    }
    if !has_kind("xtask", "bin") {
        violations.push("`xtask` 必须提供 bin target".to_owned());
    }
    for name in [
        "taovm-domain",
        "taovm-application",
        "taovm-infrastructure",
        "taovm-images",
        "taovm-stambha",
        "taovm-restore",
        "taovm-install",
        "taovm-linux-media",
        "taovm-host",
        "guest-protocol",
        "taovm-guest-exec",
        "taovm-guest-files",
        "taovm-transfer",
        "taovm-transfer-session",
        "taovm-guest-host",
        "taovm-secure-store",
        "taovm-control",
        // P17b：三个应用 crate 都只提供 lib；真实 helper 运行在来宾侧，宿主不能
        // 因此获得一个额外的可执行入口。
        "taovm-apps-protocol",
        "taovm-apps",
        "taovm-apps-host",
    ] {
        if !has_kind(name, "lib") {
            violations.push(format!("`{name}` 必须是 lib target"));
        }
        if has_kind(name, "bin") {
            violations.push(format!(
                "`{name}` 不应提供 bin target；入口保持 desktop/CLI/MCP 三处"
            ));
        }
    }
    // The guest tool is the one extra entry point in the workspace: it ships into
    // the guest and must not be linkable as a library by the desktop layers.
    if !has_kind("taovm-tools", "bin") {
        violations.push("`taovm-tools` 必须提供 bin target".to_owned());
    }
    if has_kind("taovm-tools", "lib") {
        violations.push("`taovm-tools` 不应提供 lib target；宿主侧经端口调用".to_owned());
    }
}

/// Every GPUI-adjacent package belongs to the same boundary, not just the two
/// facade names. Package names are used here, so an alias like `ui_alias`
/// cannot route a non-UI crate around the rule.
fn is_gpui_family(name: &str) -> bool {
    name == "gpui" || name.starts_with("gpui-") || name.starts_with("gpui_")
}

/// Dependencies between workspace members are allowed only along the reviewed
/// direction. The package name is checked, so aliasing a dependency key cannot
/// make a reversed edge look legal.
fn check_edges(model: &WorkspaceModel, violations: &mut Vec<String>) {
    for package in &model.packages {
        if !model.members.contains(&package.name) {
            continue;
        }

        for dependency in &package.dependencies {
            let edge = (package.name.as_str(), dependency.package.as_str());
            let allowed = ALLOWED_WORKSPACE_EDGES.contains(&edge)
                || (dependency.kind == "dev" && DEV_ONLY_WORKSPACE_EDGES.contains(&edge));
            if model.members.contains(&dependency.package) && !allowed {
                violations.push(format!(
                    "workspace 依赖方向不允许：`{}` -> `{}`（声明键 `{}`，kind {}）",
                    package.name, dependency.package, dependency.key, dependency.kind
                ));
            }

            if is_gpui_family(&dependency.package) && !UI_OWNERS.contains(&package.name.as_str()) {
                violations.push(format!(
                    "`{}` 不得依赖 GPUI 家族包 `{}`（声明键 `{}`）；UI 依赖只允许出现在 taovm-ui/taovm-desktop",
                    package.name, dependency.package, dependency.key
                ));
            }

            if package.name == "taovm-ui"
                && UI_FORBIDDEN_DIRECT.contains(&dependency.package.as_str())
            {
                violations.push(format!(
                    "`taovm-ui` 直接依赖平台包 `{}`；平台适配应留在 taovm-desktop",
                    dependency.package
                ));
            }

            if LAYER_CRATES.contains(&package.name.as_str())
                && PLATFORM_PACKAGES.contains(&dependency.package.as_str())
            {
                violations.push(format!(
                    "`{}` 直接依赖平台包 `{}`；领域、应用与基础设施必须保持跨平台",
                    package.name, dependency.package
                ));
            }

            if FORBIDDEN_PACKAGES.contains(&dependency.package.as_str()) {
                violations.push(format!(
                    "`{}` 直接依赖 WebView 相关包 `{}`；P03 不引入 WebView",
                    package.name, dependency.package
                ));
            }
        }
    }

    for (name, _) in &model.resolved {
        if FORBIDDEN_PACKAGES.contains(&name.as_str()) {
            violations.push(format!(
                "解析图中出现 WebView 相关包 `{name}`；P03 不引入 WebView"
            ));
        }
    }
}

/// Direct dependencies are an allowlist per layer. The workspace-edge rule only
/// covers crates in this repository; this rule also stops a storage or async
/// runtime crate from entering the domain, or UI from entering any layer.
fn check_direct_dependencies(model: &WorkspaceModel, violations: &mut Vec<String>) {
    for (name, allowed) in ALLOWED_DIRECT_DEPENDENCIES {
        let Some(package) = model.package(name) else {
            continue;
        };
        for dependency in &package.dependencies {
            // Dev-dependencies are test scaffolding and never part of the shipped
            // production graph; normal and build dependencies stay allowlisted.
            if dependency.kind != "normal" {
                continue;
            }
            if !allowed.contains(&dependency.package.as_str()) {
                violations.push(format!(
                    "`{name}` 直接依赖 `{}`（声明键 `{}`）不在本层允许清单中；允许：{}",
                    dependency.package,
                    dependency.key,
                    allowed.join(", ")
                ));
            }
        }
    }
}

/// Read production sources and reject imports that cross a layer boundary.
/// Missing source directories are skipped so the pure unit tests can use a
/// synthetic model without creating files; the real gate always has them.
fn check_layer_sources(model: &WorkspaceModel, violations: &mut Vec<String>) {
    for (crate_name, forbidden) in LAYER_FORBIDDEN_IMPORTS {
        let Some(package) = model.package(crate_name) else {
            continue;
        };
        let Some(manifest_dir) = package.manifest_path.parent() else {
            continue;
        };
        let source_dir = manifest_dir.join("src");
        if !source_dir.is_dir() {
            continue;
        }
        for file in rust_sources(&source_dir) {
            let Ok(content) = std::fs::read_to_string(&file) else {
                violations.push(format!("`{crate_name}` 源码 `{}` 无法读取", file.display()));
                continue;
            };
            for message in layer_source_violations(crate_name, &content, forbidden) {
                violations.push(format!("{}（{}）", message, file.display()));
            }
        }
    }
}

/// Scan the view layer for direct I/O and probe-adapter imports.
///
/// The UI must go through `WorkbenchBackend`; a view that can call `std::process`
/// or `taovm_host` can block a frame on a child process. This rule is checked on
/// the real sources, so a future helper module cannot route around it.
fn check_ui_sources(model: &WorkspaceModel, violations: &mut Vec<String>) {
    let Some(package) = model.package("taovm-ui") else {
        return;
    };
    let Some(manifest_dir) = package.manifest_path.parent() else {
        return;
    };
    let source_dir = manifest_dir.join("src");
    if !source_dir.is_dir() {
        return;
    }
    for file in rust_sources(&source_dir) {
        let Ok(content) = std::fs::read_to_string(&file) else {
            violations.push(format!("`taovm-ui` 源码 `{}` 无法读取", file.display()));
            continue;
        };
        for message in layer_source_violations("taovm-ui", &content, &UI_FORBIDDEN_IMPORTS) {
            violations.push(format!("{}（{}）", message, file.display()));
        }
    }
}

/// Pure scanner used by the gate and its tests. Line comments and doc comments
/// are stripped first, so explaining a prohibited dependency in prose does not
/// fail the build; string literals are not parsed, which is acceptable for these
/// module paths.
fn layer_source_violations(crate_name: &str, content: &str, forbidden: &[&str]) -> Vec<String> {
    let mut violations = Vec::new();
    for (index, line) in content.lines().enumerate() {
        let code = strip_line_comment(line);
        if code.trim().is_empty() {
            continue;
        }
        for token in forbidden {
            if code.contains(token) {
                violations.push(format!(
                    "`{crate_name}` 第 {} 行导入了禁止的 `{token}`",
                    index + 1
                ));
            }
        }
    }
    violations
}

/// Strip a line comment before scanning. The gate only needs import paths; a
/// `//` inside a string would shorten that line, which is acceptable because the
/// scanned tokens never appear in ordinary literals.
fn strip_line_comment(line: &str) -> &str {
    match line.find("//") {
        Some(index) => &line[..index],
        None => line,
    }
}

/// List `.rs` files below a crate's `src`, sorted for deterministic messages.
fn rust_sources(directory: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    let Ok(entries) = std::fs::read_dir(directory) else {
        return files;
    };
    for entry in entries.filter_map(Result::ok) {
        let path = entry.path();
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if file_type.is_dir() {
            files.extend(rust_sources(&path));
        } else if file_type.is_file() && path.extension().is_some_and(|ext| ext == "rs") {
            files.push(path);
        }
    }
    files.sort();
    files
}

/// Path dependencies must stay inside this repository. Reference projects and
/// adjacent working copies are read-only references, never build inputs.
fn check_paths(model: &WorkspaceModel, violations: &mut Vec<String>) {
    for package in &model.packages {
        if package.source.is_none() && !package.manifest_path.starts_with(&model.root) {
            violations.push(format!(
                "包 `{}` 来自 workspace 之外的路径 `{}`；禁止引用相邻工程或参考源码",
                package.name,
                package.manifest_path.display()
            ));
        }
        for dependency in &package.dependencies {
            if let Some(path) = &dependency.path
                && !path.starts_with(&model.root)
            {
                violations.push(format!(
                    "`{}` 的依赖 `{}` 指向 workspace 之外的路径 `{}`",
                    package.name,
                    dependency.package,
                    path.display()
                ));
            }
        }
    }
}

/// Feature checks pin the parts of the snapshot that affect DPI and the
/// platform surface. `gpui-pre` always enables its Linux features; only the
/// Kit level is expected to remain free of x11/wayland on Windows/macOS.
fn check_features(model: &WorkspaceModel, violations: &mut Vec<String>) {
    if let Some(gpui_pre) = model.package("gpui-pre") {
        if !gpui_pre
            .features
            .iter()
            .any(|feature| feature == "font-kit")
        {
            violations.push("gpui-pre 未启用 font-kit，文本与 DPI 渲染依赖该特性".to_owned());
        }
        if model.host == Host::WindowsX64
            && !gpui_pre
                .features
                .iter()
                .any(|feature| feature == "windows-manifest")
        {
            violations.push(
                "gpui-pre 未启用 windows-manifest；Windows 高 DPI 清单由该特性嵌入".to_owned(),
            );
        }
    }

    if let Some(gpui_kit) = model.package("gpui-kit") {
        for required in ["component", "assets"] {
            if !gpui_kit.features.iter().any(|feature| feature == required) {
                violations.push(format!(
                    "gpui-kit 未启用 `{required}`；TaoVM 使用组件与图标资源包"
                ));
            }
        }
        for forbidden in ["x11", "wayland", "gpui-fast"] {
            if gpui_kit.features.iter().any(|feature| feature == forbidden) {
                violations.push(format!(
                    "gpui-kit 启用了 `{forbidden}`；P03 只保留 Windows/macOS 所需特性"
                ));
            }
        }
    }

    if let Some(desktop) = model.package("taovm-desktop")
        && !desktop
            .dependencies
            .iter()
            .any(|dependency| dependency.package == "gpui-kit")
    {
        violations.push("taovm-desktop 必须通过 gpui-kit 装配 UI".to_owned());
    }
}

/// Check the exact GPUI snapshot in both the resolve graph and the lockfile.
/// The lockfile is the reproducibility boundary; the resolve graph shows what
/// the build would actually use.
fn check_snapshot(model: &WorkspaceModel, violations: &mut Vec<String>) {
    for (name, version) in REQUIRED_PINS {
        if !model
            .resolved
            .contains(&(name.to_owned(), version.to_owned()))
        {
            let found = model.resolved_versions(name);
            let found = if found.is_empty() {
                "未解析".to_owned()
            } else {
                found.join(", ")
            };
            violations.push(format!("缺少固定依赖 `{name} {version}`（实际：{found}）"));
        }
    }

    if model.lock.is_empty() {
        violations.push(
            "Cargo.lock 缺失或没有 package 条目；快照版本必须可复现，请提交 Cargo.lock".to_owned(),
        );
    }

    for (name, version) in model.resolved.iter().chain(model.lock.iter()) {
        check_snapshot_version(name, version, violations);
    }

    let pre_versions: BTreeSet<&str> = model
        .resolved
        .iter()
        .chain(model.lock.iter())
        .filter(|(name, _)| name == "gpui-pre")
        .map(|(_, version)| version.as_str())
        .collect();
    if pre_versions.len() > 1 {
        violations.push(format!(
            "Cargo.lock/解析图包含多个 gpui-pre 版本：{}；同一工作区只能有一份快照",
            pre_versions.into_iter().collect::<Vec<_>>().join(", ")
        ));
    }
}

/// One package name/version must match the pinned family. This is split out so
/// both lock and resolved entries use exactly the same rule.
fn check_snapshot_version(name: &str, version: &str, violations: &mut Vec<String>) {
    if name == "gpui" {
        violations
            .push("检测到官方 `gpui` 包；TaoVM 只依赖 gpui-pre 快照，避免同名包混用".to_owned());
    }
    if name.starts_with("gpui-fast") {
        violations.push(format!(
            "检测到 `{name}`；P03 固定 GPUI Pre，不切换到 GPUI Fast"
        ));
    }
    // `gpui-pre-reqwest` is the HTTP client fork that keeps reqwest's own
    // version line; every other gpui-pre-* crate belongs to the UI snapshot.
    if name.starts_with("gpui-pre") && name != "gpui-pre-reqwest" && version != GPUI_PRE_VERSION {
        violations.push(format!(
            "`{name}` 版本为 `{version}`，要求 `{GPUI_PRE_VERSION}`"
        ));
    }
    if (name == "gpui-kit" || name.starts_with("gpui-kit-")) && version != GPUI_KIT_VERSION {
        violations.push(format!(
            "`{name}` 版本为 `{version}`，要求 `{GPUI_KIT_VERSION}`"
        ));
    }
    if (name == "gpui-base" || name == "gpui-component" || name.starts_with("gpui-component-"))
        && version != GPUI_KIT_VERSION
    {
        violations.push(format!(
            "`{name}` 版本为 `{version}`，要求 `{GPUI_KIT_VERSION}`"
        ));
    }
}

/// Configuration and source files the gate relies on. These are intentionally
/// small existence checks; compiling is `ci`'s job, not the gate's.
fn check_repository_files(model: &WorkspaceModel, violations: &mut Vec<String>) {
    for relative in [
        "Cargo.toml",
        "Cargo.lock",
        ".cargo/config.toml",
        "crates/domain/src/lib.rs",
        "crates/application/src/lib.rs",
        "crates/infrastructure/src/lib.rs",
        "crates/taovm-images/src/lib.rs",
        "crates/taovm-install/src/lib.rs",
        "crates/taovm-linux-media/src/lib.rs",
        "crates/taovm-download/src/lib.rs",
        "crates/taovm-host/src/lib.rs",
        "crates/guest-protocol/src/lib.rs",
        "crates/taovm-guest-exec/src/lib.rs",
        "crates/taovm-guest-files/src/lib.rs",
        "crates/taovm-transfer/src/lib.rs",
        "crates/taovm-transfer-session/src/lib.rs",
        "crates/taovm-platform-clipboard/src/lib.rs",
        "crates/taovm-platform-clipboard/src/session.rs",
        "crates/taovm-tools/src/main.rs",
        "crates/taovm-guest-host/src/lib.rs",
        "crates/taovm-secure-store/src/lib.rs",
        "crates/taovm-manager/src/lib.rs",
        "crates/taovm-control/src/lib.rs",
        "crates/taovm-cli/src/lib.rs",
        "crates/taovm-cli/src/main.rs",
        "crates/taovm-mcp/src/main.rs",
        "crates/taovm-mcp/examples/taovm-cli-for-test.rs",
        "crates/taovm-ui/src/lib.rs",
        "crates/taovm-desktop/src/main.rs",
        "xtask/src/main.rs",
    ] {
        let path = model.root.join(relative);
        let missing_or_empty = std::fs::metadata(&path)
            .map(|metadata| metadata.len() == 0)
            .unwrap_or(true);
        if missing_or_empty {
            violations.push(format!("缺少必要文件或文件为空：{relative}"));
        }
    }

    let manifest = std::fs::read_to_string(model.root.join("Cargo.toml")).unwrap_or_default();
    violations.extend(manifest_policy_violations(&manifest));

    let config = std::fs::read_to_string(model.root.join(".cargo/config.toml")).unwrap_or_default();
    violations.extend(cargo_config_violations(&config));
    check_unsafe_sources(model, violations);
}

/// 扫描本仓库工作区包的 Cargo 源，只允许白名单里的单文件平台模块使用 `unsafe`。
///
/// 为什么在架构门禁里做：`deny(unsafe_code)` 只能阻止“未显式放行”的代码，
/// 无法阻止有人在新文件顶部再写一行 `#![allow(unsafe_code)]`。这里把例外钉成
/// 固定路径清单，新增用途必须先改计划与这条规则。
///
/// 为什么不能直接从 `crates/` 递归：测试会在包根下生成临时副本（例如
/// `crates/taovm-stambha/tmp/tests/real-copy-*/...`），那不是本仓库的源，
/// 也不属于任何 Cargo target。扫描边界改为每个包的 `src/tests/examples/benches`
/// 子树加上 Cargo 声明的 `src_path`（build 脚本、自定义 target）。这样仍然覆盖
/// 真实产品模块、测试、examples、build 脚本、xtask 与嵌套源码；包根下其它目录
/// 不参与，也不需要按目录名“跳过 tmp”（`src/tmp` 里的真实源码仍会被扫到）。
fn check_unsafe_sources(model: &WorkspaceModel, violations: &mut Vec<String>) {
    let mut files = BTreeSet::new();
    for package in &model.packages {
        // 只扫本仓库的工作区包；注册表依赖与仓库外的路径不属于本仓库门禁。
        if package.source.is_some() || !package.manifest_path.starts_with(&model.root) {
            continue;
        }
        for root in project_source_roots(package) {
            files.extend(rust_source_files(&root));
        }
    }
    for file in files {
        if !file.starts_with(&model.root) {
            continue;
        }
        let relative = slash_path(&model.root, &file);
        let Ok(content) = std::fs::read_to_string(&file) else {
            violations.push(format!("源码 `{relative}` 无法读取"));
            continue;
        };
        violations.extend(unsafe_source_violations(&relative, &content));
    }
    // 白名单只圈定文件；这里再确认整个适配器 crate 仍用 `deny`，否则单文件
    // 例外的“其余仍拒绝”前提会失效。
    let manifest = std::fs::read_to_string(model.root.join(CLIPBOARD_MANIFEST)).unwrap_or_default();
    violations.extend(clipboard_manifest_violations(&manifest));
}

/// 一个包的 Cargo 源边界。
///
/// `src/tests/examples/benches` 覆盖常规模块与集成测试；每个 target 的
/// `src_path` 补齐 `build.rs`、自定义 bin/example/test 路径。返回的是扫描根，
/// 不是过滤器：根目录下的任意嵌套（包括名字叫 `tmp` 的目录）都仍属项目源码。
fn project_source_roots(package: &PackageModel) -> Vec<PathBuf> {
    let Some(manifest_dir) = package.manifest_path.parent() else {
        return Vec::new();
    };
    let mut roots = Vec::new();
    for directory in ["src", "tests", "examples", "benches"] {
        roots.push(manifest_dir.join(directory));
    }
    for target in &package.targets {
        if target.src_path.as_os_str().is_empty() {
            continue;
        }
        roots.push(target.src_path.clone());
    }
    roots
}

/// 把“目录根或单个已声明源文件”统一成 `.rs` 文件列表。
///
/// 为什么不只接受目录：`build.rs` 与自定义 target 是文件而不是目录，
/// `rust_sources` 对文件调用 `read_dir` 只会得到空列表，门禁会静默漏掉它们。
fn rust_source_files(path: &Path) -> Vec<PathBuf> {
    if path.is_file() {
        return if path.extension().is_some_and(|ext| ext == "rs") {
            vec![path.to_path_buf()]
        } else {
            Vec::new()
        };
    }
    rust_sources(path)
}

/// 纯函数：报告某个源码文件里越过例外的 `unsafe` 用法。
///
/// 只扫描去注释后的行；`PathUnsafe`、`path_unsafe` 这类标识符因大小写或下划线
/// 相邻不构成单词边界，不会被误报。
fn unsafe_source_violations(relative: &str, content: &str) -> Vec<String> {
    let approved = APPROVED_UNSAFE_SOURCES.contains(&relative);
    let mut violations = Vec::new();
    for (index, line) in content.lines().enumerate() {
        // 先去掉行注释，再遮住字符串/字符字面量：错误文本里写 “unsafe path”
        // 是给人看的说明，不是语言用法；不这样做规则会把正常文案当违规。
        let code = strip_literals(strip_line_comment(line));
        if !contains_word(&code, "unsafe") {
            continue;
        }
        if approved {
            continue;
        }
        violations.push(format!(
            "`{relative}` 第 {} 行使用 `unsafe`：只允许 {APPROVED_UNSAFE_SOURCES:?}（主控批准的窄 API 模块）",
            index + 1
        ));
    }
    if !approved {
        return violations;
    }
    if !content
        .lines()
        .any(|line| line.trim() == UNSAFE_ALLOW_ATTRIBUTE)
    {
        violations.push(format!(
            "`{relative}` 缺少 `{UNSAFE_ALLOW_ATTRIBUTE}`：例外必须显式写出，不能靠放宽 workspace lint 隐式生效"
        ));
    }
    // 用途凭据：例外批准的是会话锁屏查询，而不是任意平台调用。
    if relative == CLIPBOARD_SESSION_SOURCE {
        for api in APPROVED_SESSION_APIS {
            if !uses_approved_api(content, api) {
                violations.push(format!(
                    "`{relative}` 缺少已批准的会话查询 API `{api}`（代码里必须实际调用）：该例外只用于 WTS/CGSession 锁屏状态"
                ));
            }
        }
    }
    // Linux keyring 例外仅批准 add_key/keyctl 两个内核系统调用。
    if relative == APPROVED_KEYRING_SOURCE {
        for api in APPROVED_KEYRING_APIS {
            if !uses_approved_api(content, api) {
                violations.push(format!(
                    "`{relative}` 缺少已批准的 keyring API `{api}`（代码里必须实际调用）：该例外只用于 TaoVM 专用内核 keyring 槽位"
                ));
            }
        }
    }
    violations
}

/// 该文件是否在**代码**里调用某个已批准 API；注释与文档串不算。
///
/// 为什么不能直接 `content.contains`：例外审批的是“调用”，不是“提及”。
/// 注释里写一句“曾经用过 `CGSessionCopyCurrentDictionary`”或文档把它列为历史
/// 说明，都不能证明它还在调用；只认去掉注释、遮住字面量后的代码行，才能让
/// “换成别的平台调用”真的触发重新审核。
fn uses_approved_api(content: &str, api: &str) -> bool {
    content.lines().any(|line| {
        let code = strip_literals(strip_line_comment(line));
        contains_word(&code, api)
    })
}

/// 纯函数：剪贴板适配器清单必须保留逐 crate 的 `deny`，不能降成 `allow`。
///
/// 为什么看清单而不是源码：模块内属性只能在一个 crate 里生效；如果把 crate
/// 级 lint 改成 `allow`，新增的其它模块就能直接写 `unsafe`，而单文件门禁只能
/// 发现“白名单外出现 unsafe”这一种情况，无法阻止整 crate 放宽。
fn clipboard_manifest_violations(manifest: &str) -> Vec<String> {
    let value: toml::Value = match toml::from_str(manifest) {
        Ok(value) => value,
        Err(error) => {
            return vec![format!("`{CLIPBOARD_MANIFEST}` 无法解析为 TOML：{error}")];
        }
    };
    let declared = value
        .get("lints")
        .and_then(|lints| lints.get("rust"))
        .and_then(|rust| rust.get("unsafe_code"))
        .and_then(|lint| lint.as_str());
    match declared {
        Some("deny") => Vec::new(),
        Some(actual) => vec![format!(
            "`{CLIPBOARD_MANIFEST}` 的 `unsafe_code` 为 `{actual}`：只允许 `session.rs` 单文件例外，其余模块必须保持 `deny`"
        )],
        None => vec![format!(
            "`{CLIPBOARD_MANIFEST}` 缺少 `[lints.rust] unsafe_code = \"deny\"`：单文件例外不能靠 workspace 默认值隐式生效"
        )],
    }
}

/// 把字符串与字符字面量遮成空串，只保留代码骨架。
///
/// 为什么不用正则：xtask 不依赖额外 crate，而且这条规则只需区分“关键字的语言用法”
/// 与“说明文案里的同名单词”。生命周期 `'a` 没有闭合引号，按原字符保留，不会
/// 吞掉同一行后续代码。
fn strip_literals(line: &str) -> String {
    let characters: Vec<char> = line.chars().collect();
    let mut out = String::with_capacity(line.len());
    let mut index = 0;
    while index < characters.len() {
        match characters[index] {
            '"' => {
                out.push('"');
                index += 1;
                while index < characters.len() {
                    let value = characters[index];
                    index += 1;
                    if value == '\\' {
                        index += 1;
                    } else if value == '"' {
                        break;
                    }
                }
            }
            '\'' => {
                let escaped = characters.get(index + 1) == Some(&'\\');
                let close = if escaped {
                    characters.get(index + 3) == Some(&'\'')
                } else {
                    characters.get(index + 2) == Some(&'\'')
                };
                if close {
                    out.push('\'');
                    out.push('\'');
                    index += if escaped { 4 } else { 3 };
                } else {
                    out.push('\'');
                    index += 1;
                }
            }
            value => {
                out.push(value);
                index += 1;
            }
        }
    }
    out
}

/// 判断去注释后的代码行是否含独立单词，避免把 `PathUnsafe`/`path_unsafe`
/// 误当成语言关键字。
fn contains_word(code: &str, word: &str) -> bool {
    let mut start = 0;
    while let Some(found) = code[start..].find(word) {
        let begin = start + found;
        let end = begin + word.len();
        let before = code[..begin].chars().next_back();
        let after = code[end..].chars().next();
        let boundary = |character: Option<char>| {
            character.is_none_or(|value| !value.is_alphanumeric() && value != '_')
        };
        if boundary(before) && boundary(after) {
            return true;
        }
        start = end;
    }
    false
}

/// 相对仓库根的 `/` 分隔路径，用于稳定报错文本。
fn slash_path(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .components()
        .map(|component| component.as_os_str().to_string_lossy())
        .collect::<Vec<_>>()
        .join("/")
}

/// Parse the root manifest instead of searching for `[patch` text. Comments,
/// quoted dependency names and legal TOML whitespace must not trip the gate,
/// while a real patch/replace table must.
fn manifest_policy_violations(manifest: &str) -> Vec<String> {
    let value: toml::Value = match toml::from_str(manifest) {
        Ok(value) => value,
        Err(error) => return vec![format!("根 Cargo.toml 无法解析为 TOML：{error}")],
    };

    let mut violations = Vec::new();
    if value.get("patch").is_some() {
        violations.push("根 Cargo.toml 含 [patch] 表；P03 禁止改写依赖来源".to_owned());
    }
    if value.get("replace").is_some() {
        violations.push("根 Cargo.toml 含 [replace] 表；P03 禁止替换依赖".to_owned());
    }
    violations
}

/// Parse the Cargo config and compare the alias value as data. The previous
/// `contains` check accepted the alias in a comment and rejected harmless
/// whitespace; TOML parsing removes both false positives and false negatives.
fn cargo_config_violations(config: &str) -> Vec<String> {
    let value: toml::Value = match toml::from_str(config) {
        Ok(value) => value,
        Err(error) => return vec![format!("`.cargo/config.toml` 无法解析为 TOML：{error}")],
    };

    let alias = value
        .get("alias")
        .and_then(|alias| alias.get("xtask"))
        .and_then(|alias| alias.as_str());

    match alias {
        Some(EXPECTED_XTASK_ALIAS) => Vec::new(),
        Some(actual) => vec![format!(
            "`.cargo/config.toml` 的 xtask 别名为 `{actual}`，要求 `{EXPECTED_XTASK_ALIAS}`"
        )],
        None => vec!["`.cargo/config.toml` 缺少字符串形式的 xtask 别名".to_owned()],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build synthetic paths without touching the filesystem or launching Cargo.
    /// The gate tests path containment and ownership as pure data, so a stable
    /// in-repository prefix is enough and keeps failures reproducible.
    fn test_root() -> PathBuf {
        std::env::current_dir()
            .expect("test process needs a current directory")
            .join("target")
            .join("xtask-architecture-tests")
    }

    /// Mark third-party packages with a registry source so the path-containment
    /// rule only inspects local workspace packages, matching Cargo metadata.
    fn external(name: &str, version: &str, features: &[&str]) -> PackageModel {
        PackageModel {
            name: name.to_owned(),
            version: version.to_owned(),
            edition: "2024".to_owned(),
            manifest_path: test_root().join("registry").join(name).join("Cargo.toml"),
            source: Some("registry+https://github.com/rust-lang/crates.io-index".to_owned()),
            targets: vec![TargetModel {
                kind: vec!["lib".to_owned()],
                name: name.replace('-', "_"),
                src_path: test_root().join("registry").join(name).join("src/lib.rs"),
            }],
            dependencies: Vec::new(),
            features: features
                .iter()
                .map(|feature| (*feature).to_owned())
                .collect(),
        }
    }

    /// Build a workspace package with no registry source. This mirrors Cargo's
    /// metadata for a local path package and lets target and version rules be
    /// tested without building a temporary workspace.
    fn workspace_package(
        name: &str,
        dependencies: Vec<DependencyModel>,
        kinds: &[&str],
    ) -> PackageModel {
        PackageModel {
            name: name.to_owned(),
            version: "0.1.0".to_owned(),
            edition: "2024".to_owned(),
            manifest_path: test_root().join("crates").join(name).join("Cargo.toml"),
            source: None,
            targets: vec![TargetModel {
                kind: kinds.iter().map(|kind| (*kind).to_owned()).collect(),
                name: name.replace('-', "_"),
                src_path: test_root().join("crates").join(name).join("src/lib.rs"),
            }],
            dependencies,
            features: Vec::new(),
        }
    }

    /// Keep the package name and manifest alias separate. The gate must judge
    /// the package, while error messages still show the key the author wrote.
    fn dependency(package: &str, key: &str) -> DependencyModel {
        DependencyModel {
            package: package.to_owned(),
            key: key.to_owned(),
            kind: "normal".to_owned(),
            path: None,
        }
    }

    /// Dev-dependencies are test scaffolding, not shipped production edges; the
    /// allowlist must not reject a test-only serializer.
    fn dev_dependency(package: &str, key: &str) -> DependencyModel {
        DependencyModel {
            package: package.to_owned(),
            key: key.to_owned(),
            kind: "dev".to_owned(),
            path: None,
        }
    }

    /// A complete valid graph. Tests mutate one fact at a time so a failure
    /// names the rule under test rather than cascading shape errors.
    fn base_model() -> WorkspaceModel {
        let packages = vec![
            workspace_package(
                "taovm-domain",
                vec![dependency("serde", "serde"), dependency("uuid", "uuid")],
                &["lib"],
            ),
            workspace_package(
                "taovm-application",
                vec![
                    dependency("serde", "serde"),
                    dependency("taovm-domain", "domain"),
                    dependency("taovm-apps", "apps"),
                    dependency("taovm-apps-protocol", "apps_protocol"),
                    dependency("taovm-apps-host", "apps_host"),
                ],
                &["lib"],
            ),
            workspace_package(
                "taovm-infrastructure",
                vec![
                    dependency("rusqlite", "rusqlite"),
                    dependency("serde_json", "json"),
                    dependency("taovm-domain", "domain"),
                    dependency("taovm-application", "application"),
                ],
                &["lib"],
            ),
            workspace_package(
                "taovm-manager",
                vec![
                    dependency("serde", "serde"),
                    dependency("serde_json", "json"),
                    // P15b added the data-root instance lock; `fs2` is the same OS
                    // advisory-lock crate the per-machine locks already use.
                    dependency("fs2", "fs2"),
                    dependency("taovm-domain", "domain"),
                    dependency("taovm-application", "application"),
                    dependency("taovm-infrastructure", "infra"),
                    dependency("taovm-host", "host"),
                    dependency("taovm-images", "images"),
                    dependency("taovm-stambha", "stambha"),
                    dependency("taovm-restore", "restore"),
                    dependency("taovm-install", "install"),
                    dependency("taovm-guest-host", "guest_host"),
                    dependency("taovm-apps", "apps"),
                    dependency("taovm-apps-protocol", "apps_protocol"),
                    dependency("taovm-apps-host", "apps_host"),
                ],
                &["lib"],
            ),
            // P15b control plane: lib only, and the exact dependency set the real
            // `taovm-control/Cargo.toml` declares. The synthetic model must mirror
            // the shipped manifests, otherwise the target/dependency checks pass
            // here while the real gate fails.
            workspace_package(
                "taovm-control",
                vec![
                    dependency("base64", "base64"),
                    dependency("getrandom", "getrandom"),
                    dependency("hmac", "hmac"),
                    dependency("png", "png"),
                    dependency("serde", "serde"),
                    dependency("serde_json", "json"),
                    dependency("sha2", "sha2"),
                    dependency("subtle", "subtle"),
                    dependency("taovm-application", "application"),
                    dependency("taovm-domain", "domain"),
                    dependency("taovm-manager", "manager"),
                    dependency("tokio", "tokio"),
                    dependency("uuid", "uuid"),
                    dependency("zeroize", "zeroize"),
                    dependency("windows-dpapi", "windows-dpapi"),
                ],
                &["lib"],
            ),
            // The CLI ships a library for output formatting and a binary; the MCP
            // adapter is binary-only. These kinds are what `check_targets`
            // enforces on the real metadata.
            workspace_package(
                "taovm-cli",
                vec![
                    dependency("base64", "base64"),
                    dependency("clap", "clap"),
                    dependency("serde_json", "json"),
                    dependency("sha2", "sha2"),
                    dependency("taovm-application", "application"),
                    dependency("taovm-control", "control"),
                    dependency("taovm-manager", "manager"),
                    dependency("tokio", "tokio"),
                ],
                &["lib", "bin"],
            ),
            workspace_package(
                "taovm-mcp",
                vec![
                    dependency("clap", "clap"),
                    dependency("rmcp", "rmcp"),
                    dependency("serde_json", "json"),
                    dependency("taovm-application", "application"),
                    dependency("taovm-control", "control"),
                    dependency("tokio", "tokio"),
                    // Test-only example: the external test drives the real CLI
                    // library from a Cargo-built example; dev-dependencies stay
                    // out of the shipped MCP graph (the direct-dependency check
                    // skips them, the edge allowlist still applies).
                    dev_dependency("taovm-cli", "cli"),
                ],
                &["bin"],
            ),
            workspace_package(
                "guest-protocol",
                vec![
                    dependency("rustls", "rustls"),
                    dependency("rcgen", "rcgen"),
                    dependency("x509-parser", "x509"),
                    dependency("serde", "serde"),
                    dependency("serde_json", "json"),
                ],
                &["lib"],
            ),
            workspace_package(
                "taovm-transfer",
                vec![
                    dependency("base64", "base64"),
                    dependency("serde", "serde"),
                    dependency("uuid", "uuid"),
                ],
                &["lib"],
            ),
            workspace_package(
                "taovm-transfer-session",
                vec![
                    dependency("guest-protocol", "protocol"),
                    dependency("taovm-transfer", "transfer"),
                ],
                &["lib"],
            ),
            workspace_package(
                "taovm-tools",
                vec![
                    dependency("guest-protocol", "protocol"),
                    dependency("taovm-secure-store", "secure_store"),
                    dependency("taovm-transfer", "transfer"),
                    dependency("taovm-transfer-session", "transfer_session"),
                ],
                &["bin"],
            ),
            workspace_package(
                "taovm-guest-host",
                vec![
                    dependency("fs2", "fs2"),
                    dependency("guest-protocol", "protocol"),
                    dependency("taovm-secure-store", "secure_store"),
                ],
                &["lib"],
            ),
            workspace_package(
                "taovm-secure-store",
                vec![
                    dependency("guest-protocol", "protocol"),
                    dependency("libc", "libc"),
                    dependency("windows-dpapi", "dpapi"),
                ],
                &["lib"],
            ),
            workspace_package(
                "taovm-stambha",
                vec![
                    dependency("serde", "serde"),
                    dependency("serde_json", "json"),
                    dependency("sha2", "sha2"),
                    dependency("sysinfo", "sysinfo"),
                ],
                &["lib"],
            ),
            workspace_package(
                "taovm-restore",
                vec![
                    dependency("serde", "serde"),
                    dependency("serde_json", "json"),
                    dependency("sha2", "sha2"),
                    dependency("uuid", "uuid"),
                    dependency("fs2", "fs2"),
                    dependency("same-file", "same-file"),
                    dependency("zip", "zip"),
                    dependency("taovm-images", "images"),
                ],
                &["lib"],
            ),
            workspace_package(
                "taovm-install",
                vec![
                    dependency("serde_json", "json"),
                    dependency("same-file", "same-file"),
                    dependency("uuid", "uuid"),
                    dependency("taovm-images", "images"),
                    dependency("taovm-linux-media", "linux_media"),
                    dependency("taovm-restore", "restore"),
                    dependency("taovm-stambha", "stambha"),
                ],
                &["lib"],
            ),
            workspace_package(
                "taovm-linux-media",
                vec![
                    dependency("serde", "serde"),
                    dependency("serde_json", "json"),
                    dependency("sha2", "sha2"),
                    dependency("toml", "toml"),
                ],
                &["lib"],
            ),
            workspace_package(
                "taovm-images",
                vec![
                    dependency("serde", "serde"),
                    dependency("serde_json", "json"),
                    dependency("sha2", "sha2"),
                    dependency("thiserror", "thiserror"),
                    dependency("zip", "zip"),
                    dependency("plist", "plist"),
                    dependency("rusqlite", "rusqlite"),
                ],
                &["lib"],
            ),
            workspace_package(
                "taovm-host",
                vec![
                    dependency("serde", "serde"),
                    dependency("serde_json", "json"),
                    dependency("sha2", "sha2"),
                    dependency("taovm-application", "application"),
                ],
                &["lib"],
            ),
            workspace_package(
                "taovm-desktop",
                vec![
                    dependency("taovm-ui", "ui"),
                    dependency("gpui-pre", "gpui"),
                    dependency("gpui-kit", "gpui_kit"),
                ],
                &["bin"],
            ),
            workspace_package(
                "taovm-ui",
                vec![
                    dependency("gpui-pre", "gpui"),
                    dependency("gpui-kit", "kit_alias"),
                ],
                &["lib"],
            ),
            workspace_package(
                "taovm-apps-protocol",
                vec![
                    dependency("serde", "serde"),
                    dependency("serde_json", "json"),
                ],
                &["lib"],
            ),
            workspace_package(
                "taovm-apps",
                vec![dependency("taovm-apps-protocol", "protocol")],
                &["lib"],
            ),
            workspace_package(
                "taovm-apps-host",
                vec![dependency("taovm-apps-protocol", "protocol")],
                &["lib"],
            ),
            workspace_package(
                "taovm-guest-exec",
                vec![
                    dependency("serde", "serde"),
                    dependency("serde_json", "json"),
                    dependency("thiserror", "thiserror"),
                    dependency("uuid", "uuid"),
                ],
                &["lib"],
            ),
            workspace_package(
                "taovm-guest-files",
                vec![
                    dependency("base64", "base64"),
                    dependency("serde", "serde"),
                    dependency("serde_json", "json"),
                    dependency("sha2", "sha2"),
                    dependency("taovm-transfer", "taovm-transfer"),
                    dependency("thiserror", "thiserror"),
                    dependency("uuid", "uuid"),
                ],
                &["lib"],
            ),
            workspace_package("xtask", Vec::new(), &["bin"]),
            external(
                "gpui-pre",
                GPUI_PRE_VERSION,
                &["font-kit", "windows-manifest"],
            ),
            external("gpui-pre-platform", GPUI_PRE_VERSION, &[]),
            external("gpui-pre-macros", GPUI_PRE_VERSION, &[]),
            external("gpui-kit", GPUI_KIT_VERSION, &["component", "assets"]),
            external("gpui-kit-assets", GPUI_KIT_VERSION, &[]),
            external("gpui-base", GPUI_KIT_VERSION, &[]),
            external("gpui-component", GPUI_KIT_VERSION, &[]),
        ];

        WorkspaceModel {
            root: test_root(),
            packages,
            members: EXPECTED_MEMBERS.into_iter().map(str::to_owned).collect(),
            resolved: REQUIRED_PINS
                .into_iter()
                .map(|(name, version)| (name.to_owned(), version.to_owned()))
                .collect(),
            lock: REQUIRED_PINS
                .into_iter()
                .map(|(name, version)| (name.to_owned(), version.to_owned()))
                .collect(),
            host: Host::WindowsX64,
        }
    }

    /// Assert the expected violation is present and print the complete list on
    /// failure. This distinguishes a broken rule from an unrelated shape error
    /// that would otherwise make every negative test look the same.
    fn assert_violation(model: &WorkspaceModel, needle: &str) {
        let violations = validate(model);
        assert!(
            violations
                .iter()
                .any(|violation| violation.contains(needle)),
            "expected a violation containing {needle:?}, got: {violations:#?}"
        );
    }

    #[test]
    /// A commented-out patch section is documentation, not a dependency
    /// rewrite. The text-only gate used to reject this valid manifest.
    fn commented_patch_text_is_not_a_violation() {
        let manifest = r#"
# [patch.crates-io]
# gpui = { path = "../gpui" }
[package]
name = "taovm-ui"
version = "0.1.0"
"#;
        assert!(manifest_policy_violations(manifest).is_empty());
    }

    #[test]
    /// TOML permits whitespace in table headers; the parsed table must still be
    /// treated as a real patch, which the old `contains("[patch.")` missed.
    fn spaced_patch_table_is_rejected() {
        let manifest = r#"
[ package ]
name = "taovm-ui"
version = "0.1.0"
[ patch . crates-io ]
gpui = { path = "../gpui" }
"#;
        let violations = manifest_policy_violations(manifest);
        assert!(
            violations
                .iter()
                .any(|violation| violation.contains("[patch]")),
            "{violations:?}"
        );
    }

    #[test]
    /// `[replace]` has the same dependency-source effect and must be rejected
    /// semantically, not only when it matches one exact spelling.
    fn replace_table_is_rejected() {
        let manifest = r#"
[package]
name = "taovm-ui"
version = "0.1.0"
[ replace ]
"gpui-pre:0.3.14" = { path = "../gpui" }
"#;
        let violations = manifest_policy_violations(manifest);
        assert!(
            violations
                .iter()
                .any(|violation| violation.contains("[replace]")),
            "{violations:?}"
        );
    }

    #[test]
    /// 除了主控批准的单文件平台模块，其它源码出现 `unsafe` 一律阻断。
    ///
    /// 注释、文档与 `PathUnsafe`/`path_unsafe` 这类标识符不是语言用法，不能误报，
    /// 否则解释边界本身就会变成违规。
    fn unsafe_is_confined_to_the_approved_module() {
        let foreign = unsafe_source_violations(
            "crates/taovm-ui/src/lib.rs",
            "fn f() { unsafe { touch(); } }\n",
        );
        assert!(!foreign.is_empty(), "外部模块的 unsafe 应被拒绝");

        let commented = unsafe_source_violations(
            "crates/taovm-ui/src/lib.rs",
            "// unsafe 只在已批准模块内允许\n//! unsafe 不是这里的用法\n",
        );
        assert!(commented.is_empty(), "{commented:?}");

        let identifiers = unsafe_source_violations(
            "crates/taovm-stambha/src/error.rs",
            "Error::PathUnsafe { .. }\npath_unsafe\n",
        );
        assert!(identifiers.is_empty(), "{identifiers:?}");

        let messages = unsafe_source_violations(
            "crates/taovm-download/src/error.rs",
            "    #[error(\"unsafe download target {path}\")]\n",
        );
        assert!(messages.is_empty(), "{messages:?}");

        // 例外是“这一个文件”，不是“这个 crate”：同目录新增模块即使带 allow
        // 属性也必须被拒绝，新增用途只能走单独审查。P13c 的剪贴板适配器同样
        // 只有 `session.rs` 获准，`desktop.rs`/`lib.rs` 都不能自行开例外。
        let sibling = unsafe_source_violations(
            "crates/taovm-install/src/listener_helper.rs",
            "#![allow(unsafe_code)]\nunsafe { }\n",
        );
        assert!(!sibling.is_empty(), "新增模块必须单独审查：{sibling:?}");

        let clipboard_sibling = unsafe_source_violations(
            "crates/taovm-platform-clipboard/src/desktop.rs",
            "#![allow(unsafe_code)]\nunsafe { set_text(); }\n",
        );
        assert!(
            !clipboard_sibling.is_empty(),
            "剪贴板的其它模块必须保持拒绝：{clipboard_sibling:?}"
        );
        assert!(
            clipboard_sibling
                .iter()
                .all(|violation| violation.contains(CLIPBOARD_SESSION_SOURCE)),
            "拒绝信息必须点名唯一获准位置：{clipboard_sibling:?}"
        );
    }

    /// 回归主控 CI 的失败形状：扫描必须按 Cargo 源边界，而不是递归包根。
    ///
    /// 测试会在 `crates/taovm-stambha/tmp/tests/real-copy-*/...` 下生成第三方
    /// 源码副本；它不是本仓库的 Cargo 源，不能参与 `unsafe` 门禁。反过来，
    /// `src` 内嵌套的 `tmp`、`tests`/`examples`、声明过的 build 脚本与自定义
    /// target 都是真实项目源，必须继续被扫描。
    #[test]
    fn unsafe_scan_follows_cargo_sources_not_package_roots() {
        let root = test_root().join("unsafe-scan-fixture-v1");
        let install_dir = root.join("crates/taovm-install");
        // 剪贴板清单也会被门禁读取；固定写成 `deny`，让这个用例只关心扫描边界。
        std::fs::create_dir_all(root.join("crates/taovm-platform-clipboard"))
            .expect("create clipboard fixture dir");
        std::fs::write(
            root.join(CLIPBOARD_MANIFEST),
            "[lints.rust]\nunsafe_code = \"deny\"\n",
        )
        .expect("write clipboard manifest");
        let write = |relative: &str, content: &str| {
            let path = install_dir.join(relative);
            std::fs::create_dir_all(path.parent().expect("parent")).expect("create fixture dir");
            std::fs::write(&path, content).expect("write fixture");
        };
        write("src/lib.rs", "#![deny(unsafe_code)]\n");
        write(
            "src/listener_windows.rs",
            "#![allow(unsafe_code)]\nunsafe { }\n",
        );
        write("src/listener_helper.rs", "unsafe { }\n");
        write("src/nested/tmp/helper.rs", "unsafe { }\n");
        write("tests/support/mod.rs", "unsafe { }\n");
        write("examples/demo.rs", "unsafe { }\n");
        write("build.rs", "unsafe { }\n");
        write("tools/gen.rs", "unsafe { }\n");
        write(
            "tmp/tests/real-copy-1/licenses/cargo/objc2-foundation-0.3.2/src/copying.rs",
            "unsafe { }\n",
        );

        let install = PackageModel {
            name: "taovm-install".to_owned(),
            version: "0.1.0".to_owned(),
            edition: "2024".to_owned(),
            manifest_path: install_dir.join("Cargo.toml"),
            source: None,
            targets: vec![
                TargetModel {
                    kind: vec!["lib".to_owned()],
                    name: "taovm_install".to_owned(),
                    src_path: install_dir.join("src/lib.rs"),
                },
                TargetModel {
                    kind: vec!["custom-build".to_owned()],
                    name: "build-script-build".to_owned(),
                    src_path: install_dir.join("build.rs"),
                },
                TargetModel {
                    kind: vec!["bin".to_owned()],
                    name: "generate".to_owned(),
                    src_path: install_dir.join("tools/gen.rs"),
                },
            ],
            dependencies: Vec::new(),
            features: Vec::new(),
        };

        let xtask_dir = root.join("xtask");
        let xtask_source = xtask_dir.join("src/lib.rs");
        std::fs::create_dir_all(xtask_source.parent().expect("parent")).expect("xtask dir");
        std::fs::write(&xtask_source, "unsafe { }\n").expect("xtask source");
        let xtask = PackageModel {
            name: "xtask".to_owned(),
            version: "0.1.0".to_owned(),
            edition: "2024".to_owned(),
            manifest_path: xtask_dir.join("Cargo.toml"),
            source: None,
            targets: vec![TargetModel {
                kind: vec!["lib".to_owned()],
                name: "xtask".to_owned(),
                src_path: xtask_source.clone(),
            }],
            dependencies: Vec::new(),
            features: Vec::new(),
        };

        // 注册表来源的包即使副本落在仓库根下，也不属于本仓库门禁。
        let vendor_dir = root.join("vendor/objc2-foundation");
        let vendor_source = vendor_dir.join("src/lib.rs");
        std::fs::create_dir_all(vendor_source.parent().expect("parent")).expect("vendor dir");
        std::fs::write(&vendor_source, "unsafe { }\n").expect("vendor source");
        let vendor = PackageModel {
            name: "objc2-foundation".to_owned(),
            version: "0.3.2".to_owned(),
            edition: "2021".to_owned(),
            manifest_path: vendor_dir.join("Cargo.toml"),
            source: Some("registry+https://github.com/rust-lang/crates.io-index".to_owned()),
            targets: vec![TargetModel {
                kind: vec!["lib".to_owned()],
                name: "objc2_foundation".to_owned(),
                src_path: vendor_source,
            }],
            dependencies: Vec::new(),
            features: Vec::new(),
        };

        let mut model = base_model();
        model.root = root;
        model.packages = vec![install, xtask, vendor];
        let mut violations = Vec::new();
        check_unsafe_sources(&model, &mut violations);

        for expected in [
            "crates/taovm-install/src/listener_helper.rs",
            "crates/taovm-install/src/nested/tmp/helper.rs",
            "crates/taovm-install/tests/support/mod.rs",
            "crates/taovm-install/examples/demo.rs",
            "crates/taovm-install/build.rs",
            "crates/taovm-install/tools/gen.rs",
            "xtask/src/lib.rs",
        ] {
            assert!(
                violations
                    .iter()
                    .any(|violation| violation.contains(expected)),
                "missing violation for {expected}: {violations:#?}"
            );
        }
        assert!(
            violations
                .iter()
                .all(|violation| !violation.contains("tmp/tests/real-copy")),
            "runtime copies must not be scanned: {violations:#?}"
        );
        assert!(
            violations.iter().all(|violation| !violation
                .starts_with("`crates/taovm-install/src/listener_windows.rs`")),
            "the approved module must stay allowed: {violations:#?}"
        );
        assert!(
            violations
                .iter()
                .all(|violation| !violation.contains("vendor/objc2-foundation")),
            "registry sources must not be scanned: {violations:#?}"
        );
    }

    #[test]
    /// 例外必须是一个显式、可见的属性：把 `allow(unsafe_code)` 删掉后再靠放宽
    /// workspace lint 隐式编译，同样要让门禁失败。
    fn approved_module_requires_the_explicit_allow_attribute() {
        let without_attribute =
            unsafe_source_violations(APPROVED_UNSAFE_SOURCES[0], "unsafe extern \"system\" {}\n");
        assert!(
            without_attribute
                .iter()
                .any(|violation| violation.contains(UNSAFE_ALLOW_ATTRIBUTE)),
            "{without_attribute:?}"
        );

        let with_attribute = unsafe_source_violations(
            APPROVED_UNSAFE_SOURCES[0],
            "#![allow(unsafe_code)]\nunsafe extern \"system\" {}\n",
        );
        assert!(with_attribute.is_empty(), "{with_attribute:?}");

        // 第二个例外（Shell Link COM）同样要求显式属性；少写就失败。
        let shell_missing = unsafe_source_violations(
            APPROVED_UNSAFE_SOURCES[1],
            "unsafe { CoCreateInstance(); }\n",
        );
        assert!(
            shell_missing
                .iter()
                .any(|violation| violation.contains(UNSAFE_ALLOW_ATTRIBUTE)),
            "{shell_missing:?}"
        );
        let shell_ok = unsafe_source_violations(
            APPROVED_UNSAFE_SOURCES[1],
            "#![allow(unsafe_code)]\nunsafe { CoCreateInstance(); }\n",
        );
        assert!(shell_ok.is_empty(), "{shell_ok:?}");
        // 例外不随 crate 扩大：desktop 里另一个模块写 unsafe 仍然被拒绝。
        let desktop_sibling =
            unsafe_source_violations("crates/taovm-desktop/src/main.rs", "unsafe { }\n");
        assert!(!desktop_sibling.is_empty(), "{desktop_sibling:?}");
    }

    #[test]
    /// 剪贴板会话例外的用途凭据：只有同时出现 WTS 与 CGSession 两条公开 API，
    /// 才能证明这个文件的 `unsafe` 仍是锁屏状态查询。
    ///
    /// 为什么要这条测试：文件级白名单无法区分“同一文件里换了用途”。若只保留
    /// 一条平台调用（例如删掉 macOS 分支），下一个人就可能在余下位置写别的 FFI
    /// 而门禁仍然通过；缺任何一条都必须重新审核。
    fn clipboard_session_exception_must_stay_wts_cgsession() {
        let content = "#![allow(unsafe_code)]\n\
WTSQuerySessionInformationW();\nCGSessionCopyCurrentDictionary();\nunsafe { }\n";
        assert!(
            unsafe_source_violations(CLIPBOARD_SESSION_SOURCE, content).is_empty(),
            "两条 API 都在时应当放行"
        );

        let missing_cgsession =
            "#![allow(unsafe_code)]\nWTSQuerySessionInformationW();\nunsafe { }\n";
        let violations = unsafe_source_violations(CLIPBOARD_SESSION_SOURCE, missing_cgsession);
        assert!(
            violations
                .iter()
                .any(|violation| violation.contains("CGSessionCopyCurrentDictionary")),
            "缺少 CGSession 必须阻断：{violations:?}"
        );

        let missing_wts = "#![allow(unsafe_code)]\nCGSessionCopyCurrentDictionary();\nunsafe { }\n";
        let violations = unsafe_source_violations(CLIPBOARD_SESSION_SOURCE, missing_wts);
        assert!(
            violations
                .iter()
                .any(|violation| violation.contains("WTSQuerySessionInformationW")),
            "缺少 WTS 必须阻断：{violations:?}"
        );
    }

    #[test]
    /// 只在注释/文档里提到 API 不能满足用途凭据：例外审批的是调用，不是提及。
    ///
    /// 为什么单独钉这条：旧实现用 `content.contains(api)`，把 API 名写进注释或
    /// 文档串也能“通过”，等于把“文件里换了用途”的风险留在了门禁里。
    fn clipboard_session_api_credentials_must_be_code_not_comments() {
        // 整个固件必须写在同一物理行：行级扫描会把多行字符串里单独成行的
        // `unsafe` 当成真实用法，那是门禁自己的限制，不能让测试踩中。
        let comments_only = "#![allow(unsafe_code)]\n// 曾经调用 WTSQuerySessionInformationW 与 CGSessionCopyCurrentDictionary\n/// 文档：`WTSQuerySessionInformationW`、`CGSessionCopyCurrentDictionary`\nunsafe { }\n";
        let violations = unsafe_source_violations(CLIPBOARD_SESSION_SOURCE, comments_only);
        assert!(
            violations
                .iter()
                .filter(|violation| violation.contains("缺少已批准的会话查询 API"))
                .count()
                == 2,
            "注释里的 API 名不能当作调用：{violations:?}"
        );

        // 字符串字面量里的同名文本也只是说明，不是调用。
        let literal_only =
            "#![allow(unsafe_code)]\nlet note = \"WTSQuerySessionInformationW\";\nunsafe { }\n";
        let violations = unsafe_source_violations(CLIPBOARD_SESSION_SOURCE, literal_only);
        assert!(
            violations
                .iter()
                .any(|violation| violation.contains("WTSQuerySessionInformationW")),
            "字符串字面量不能代替调用：{violations:?}"
        );
    }

    #[test]
    /// 适配器清单必须保留逐 crate 的 `deny`；改成 `allow` 或省略都算放宽例外。
    fn clipboard_manifest_must_keep_deny() {
        let deny = "[lints.rust]\nunsafe_code = \"deny\"\n";
        assert!(clipboard_manifest_violations(deny).is_empty());

        let allow = "[lints.rust]\nunsafe_code = \"allow\"\n";
        assert!(
            clipboard_manifest_violations(allow)
                .iter()
                .any(|violation| violation.contains("allow")),
            "allow 必须被拒绝"
        );

        let missing = "[package]\nname = \"taovm-platform-clipboard\"\n";
        assert!(
            clipboard_manifest_violations(missing)
                .iter()
                .any(|violation| violation.contains("unsafe_code")),
            "缺少声明必须被拒绝"
        );
    }

    #[test]
    /// The alias has to be present as TOML data; mentioning it in a comment
    /// must not satisfy the gate anymore.
    fn commented_xtask_alias_is_rejected() {
        let config = r#"
# [alias]
# xtask = "run --locked -p xtask --"
[build]
incremental = false
"#;
        let violations = cargo_config_violations(config);
        assert!(
            violations
                .iter()
                .any(|violation| violation.contains("缺少")),
            "{violations:?}"
        );
    }

    #[test]
    /// Legal whitespace around the assignment must not change the parsed alias
    /// value; this is the false-negative side of the old text check.
    fn xtask_alias_with_legal_whitespace_passes() {
        let config = r#"
[ alias ]
xtask   =   "run --locked -p xtask --"
"#;
        assert!(cargo_config_violations(config).is_empty());
    }

    #[test]
    /// A different alias value is still a real failure.
    fn wrong_xtask_alias_is_rejected() {
        let config = r#"
[alias]
xtask = "run -p other --"
"#;
        let violations = cargo_config_violations(config);
        assert!(
            violations
                .iter()
                .any(|violation| violation.contains("run -p other")),
            "{violations:?}"
        );
    }

    #[test]
    /// UI owners may use the lower-level family packages directly; the rule is
    /// about who is allowed to cross the boundary, not about hiding internals.
    fn ui_package_may_depend_on_gpui_family() {
        let mut model = base_model();
        let ui = model
            .packages
            .iter_mut()
            .find(|package| package.name == "taovm-ui")
            .expect("ui package");
        ui.dependencies
            .push(dependency("gpui-component", "component_alias"));
        assert!(validate(&model).is_empty(), "{:#?}", validate(&model));
    }

    #[test]
    /// Every member of the GPUI family is reserved for UI owners, including
    /// internal component/base/platform packages and the official `gpui` crate.
    fn non_ui_package_cannot_depend_on_gpui_family() {
        for package in ["gpui", "gpui-pre-platform", "gpui-component", "gpui-base"] {
            let mut model = base_model();
            let xtask = model
                .packages
                .iter_mut()
                .find(|package| package.name == "xtask")
                .expect("xtask package");
            xtask
                .dependencies
                .push(dependency(package, "convenient_alias"));
            assert_violation(&model, "不得依赖 GPUI 家族包");
        }
    }

    #[test]
    /// The allowlisted graph must be green before negative cases can be
    /// trusted; otherwise every test fails for the same unrelated reason.
    fn valid_workspace_passes() {
        assert!(
            validate(&base_model()).is_empty(),
            "{:#?}",
            validate(&base_model())
        );
    }

    #[test]
    /// Our real manifest renames `gpui-kit` to `kit_alias`; the gate must judge
    /// the package, not the key, or a rename could evade the ownership rule.
    fn aliased_dependency_key_is_resolved_by_package_name() {
        let model = base_model();
        assert!(
            model
                .packages
                .iter()
                .find(|package| package.name == "taovm-ui")
                .expect("ui package")
                .dependencies
                .iter()
                .any(|dependency| dependency.package == "gpui-kit"
                    && dependency.key == "kit_alias")
        );
        assert!(validate(&model).is_empty());
    }

    #[test]
    /// A UI crate depending back on its desktop entry would invert the planned
    /// layering and create a build cycle at the next refactor.
    fn reversed_workspace_edge_is_rejected() {
        let mut model = base_model();
        let ui = model
            .packages
            .iter_mut()
            .find(|package| package.name == "taovm-ui")
            .expect("ui package");
        ui.dependencies.push(dependency("taovm-desktop", "desktop"));
        assert_violation(&model, "`taovm-ui` -> `taovm-desktop`");
    }

    #[test]
    /// The same reversed edge under an innocuous alias must still be rejected;
    /// this is the alias half of the wrong-direction regression.
    fn alias_cannot_hide_reversed_edge() {
        let mut model = base_model();
        let ui = model
            .packages
            .iter_mut()
            .find(|package| package.name == "taovm-ui")
            .expect("ui package");
        ui.dependencies
            .push(dependency("taovm-desktop", "harmless_ui_part"));
        assert_violation(&model, "声明键 `harmless_ui_part`");
    }

    #[test]
    /// The gate must not depend on the code it checks; xtask consuming the UI
    /// would make architecture checks available only after a UI build.
    fn xtask_cannot_depend_on_ui() {
        let mut model = base_model();
        let xtask = model
            .packages
            .iter_mut()
            .find(|package| package.name == "xtask")
            .expect("xtask package");
        xtask.dependencies.push(dependency("taovm-ui", "ui"));
        assert_violation(&model, "`xtask` -> `taovm-ui`");
    }

    #[test]
    /// Official `gpui` and `gpui-pre` share a crate name namespace; mixing
    /// them would compile against two incompatible UI runtimes.
    fn official_gpui_package_is_rejected() {
        let mut model = base_model();
        model
            .resolved
            .insert(("gpui".to_owned(), "0.2.2".to_owned()));
        model.lock.push(("gpui".to_owned(), "0.2.2".to_owned()));
        assert_violation(&model, "官方 `gpui` 包");
    }

    #[test]
    /// GPUI Fast is a different backend with different platform wiring; P03
    /// pinned Pre and must not drift onto Fast through a feature update.
    fn gpui_fast_is_rejected() {
        let mut model = base_model();
        model
            .resolved
            .insert(("gpui-fast".to_owned(), "0.1.19".to_owned()));
        assert_violation(&model, "gpui-fast");
    }

    #[test]
    /// A lockfile containing an older snapshot is a reproducibility failure
    /// even if the fresh resolve graph happens to select the pinned version.
    fn wrong_snapshot_version_is_rejected() {
        let mut model = base_model();
        model.lock.push(("gpui-pre".to_owned(), "0.3.9".to_owned()));
        assert_violation(&model, "`gpui-pre` 版本为 `0.3.9`");
        assert_violation(&model, "多个 gpui-pre 版本");
    }

    /// The image crate is an adapter, not a layer: the domain and application must
    /// not link it, so a future edit cannot put ZIP/SQLite inspection in a view or
    /// in the configuration model.
    #[test]
    fn image_crate_cannot_enter_the_layers() {
        let mut model = base_model();
        let domain = model
            .packages
            .iter_mut()
            .find(|package| package.name == "taovm-domain")
            .expect("domain package");
        domain
            .dependencies
            .push(dependency("taovm-images", "images"));
        assert_violation(&model, "`taovm-domain` -> `taovm-images`");

        let mut model = base_model();
        let ui = model
            .packages
            .iter_mut()
            .find(|package| package.name == "taovm-ui")
            .expect("ui package");
        ui.dependencies
            .push(dependency("taovm-images", "images_alias"));
        assert_violation(&model, "`taovm-ui` -> `taovm-images`");
    }

    #[test]
    /// A UI or layer source importing the image adapter directly must fail even if
    /// the manifest dependency was not added; the source scan is the second lock.
    fn ui_source_cannot_import_the_image_adapter() {
        let violations = layer_source_violations(
            "taovm-ui",
            "use taovm_images::ImageCatalog;",
            &UI_FORBIDDEN_IMPORTS,
        );
        assert!(violations.iter().any(|line| line.contains("taovm_images")));
    }

    #[test]
    /// Icons are required for every visible control; losing the assets package
    /// would make the shell compile while rendering blank glyphs.
    fn missing_assets_package_is_rejected() {
        let mut model = base_model();
        model
            .resolved
            .remove(&("gpui-kit-assets".to_owned(), GPUI_KIT_VERSION.to_owned()));
        model.lock.retain(|(name, _)| name != "gpui-kit-assets");
        assert_violation(&model, "`gpui-kit-assets 0.11.0`");
    }

    #[test]
    /// P03 is a native shell; a direct WebView dependency must fail before a
    /// future refactor quietly embeds a browser engine.
    fn webview_dependency_is_rejected() {
        let mut model = base_model();
        let ui = model
            .packages
            .iter_mut()
            .find(|package| package.name == "taovm-ui")
            .expect("ui package");
        ui.dependencies.push(dependency("wry", "wry"));
        assert_violation(&model, "WebView 相关包 `wry`");
    }

    #[test]
    /// Adjacent projects and reference source trees are read-only references.
    /// A path dependency outside this repository must not build.
    fn outside_path_dependency_is_rejected() {
        let mut model = base_model();
        let outside = test_root().parent().expect("parent").join("other-project");
        model.packages.push(PackageModel {
            name: "shared-ui".to_owned(),
            version: "0.1.0".to_owned(),
            edition: "2024".to_owned(),
            manifest_path: outside.join("Cargo.toml"),
            source: None,
            targets: vec![TargetModel {
                kind: vec!["lib".to_owned()],
                name: "shared_ui".to_owned(),
                src_path: outside.join("src/lib.rs"),
            }],
            dependencies: Vec::new(),
            features: Vec::new(),
        });
        let ui = model
            .packages
            .iter_mut()
            .find(|package| package.name == "taovm-ui")
            .expect("ui package");
        ui.dependencies.push(DependencyModel {
            package: "shared-ui".to_owned(),
            key: "shared".to_owned(),
            kind: "normal".to_owned(),
            path: Some(outside),
        });
        assert_violation(&model, "workspace 之外的路径");
    }

    #[test]
    /// Adding a crate is a phase decision, not an incidental manifest edit.
    fn unexpected_workspace_member_is_rejected() {
        let mut model = base_model();
        model.members.insert("taovm-runtime-api".to_owned());
        assert_violation(&model, "`taovm-runtime-api` 未在本阶段允许清单中");
    }

    #[test]
    /// The probe adapter belongs to the assembly side; the view consumes only the
    /// application contract so it cannot spawn a process inside a render.
    fn ui_cannot_depend_on_the_probe_adapter() {
        let mut model = base_model();
        let ui = model
            .packages
            .iter_mut()
            .find(|package| package.name == "taovm-ui")
            .expect("ui package");
        ui.dependencies.push(dependency("taovm-host", "host"));
        assert_violation(&model, "`taovm-ui` -> `taovm-host`");
    }

    #[test]
    /// A probe binary would bypass the application contract and give the entry
    /// points a second, unaudited launch path.
    fn probe_adapter_must_stay_lib_only() {
        let mut model = base_model();
        let host = model
            .packages
            .iter_mut()
            .find(|package| package.name == "taovm-host")
            .expect("host package");
        host.targets = vec![TargetModel {
            kind: vec!["bin".to_owned()],
            name: "taovm_host".to_owned(),
            src_path: test_root().join("crates/taovm-host/src/main.rs"),
        }];
        assert_violation(&model, "`taovm-host` 必须是 lib target");
        assert_violation(&model, "`taovm-host` 不应提供 bin target");
    }

    #[test]
    /// The UI source scan is the second lock behind the dependency edge: even if
    /// a manifest edit slipped through, direct I/O imports fail the gate.
    fn ui_sources_must_not_import_io_or_the_probe_adapter() {
        for token in [
            "std::fs",
            "std::process",
            "std::net",
            "taovm_host",
            "taovm_infrastructure",
        ] {
            let violations = layer_source_violations(
                "taovm-ui",
                &format!("use {token};\n"),
                &UI_FORBIDDEN_IMPORTS,
            );
            assert!(!violations.is_empty(), "应拒绝 {token}");
        }
        assert!(
            layer_source_violations(
                "taovm-ui",
                "use taovm_application::host::HostReport;\n",
                &UI_FORBIDDEN_IMPORTS
            )
            .is_empty()
        );
        assert!(
            layer_source_violations(
                "taovm-ui",
                "        // std::fs is documented here as forbidden\n",
                &UI_FORBIDDEN_IMPORTS
            )
            .is_empty()
        );
    }

    #[test]
    /// The domain must stay free of storage; a direct rusqlite dependency is the
    /// shortest path to IO in what should be a pure model.
    fn domain_storage_dependency_is_rejected() {
        let mut model = base_model();
        let domain = model
            .packages
            .iter_mut()
            .find(|package| package.name == "taovm-domain")
            .expect("domain package");
        domain.dependencies.push(dependency("rusqlite", "sqlite"));
        assert_violation(&model, "`taovm-domain` 直接依赖 `rusqlite`");
    }

    /// Dev-dependencies are allowed inside a layer; only the shipped normal/build
    /// graph must stay inside the allowlist.
    #[test]
    fn dev_dependency_is_not_a_layer_violation() {
        let mut model = base_model();
        let domain = model
            .packages
            .iter_mut()
            .find(|package| package.name == "taovm-domain")
            .expect("domain package");
        domain
            .dependencies
            .push(dev_dependency("serde_json", "json"));
        assert!(validate(&model).is_empty(), "{:#?}", validate(&model));
    }

    /// Test-only edges for the tools integration harness must stay dev-only;
    /// promoting either edge to a normal/build dependency must fail the gate.
    #[test]
    fn dev_only_workspace_edges_reject_normal_and_build_dependencies() {
        let mut model = base_model();
        let tools = model
            .packages
            .iter_mut()
            .find(|package| package.name == "taovm-tools")
            .expect("tools package");
        tools
            .dependencies
            .push(dev_dependency("taovm-apps-host", "apps_host"));
        tools
            .dependencies
            .push(dev_dependency("taovm-guest-host", "guest_host"));
        assert!(validate(&model).is_empty(), "{:#?}", validate(&model));

        for (package, key) in [
            ("taovm-apps-host", "apps_host"),
            ("taovm-guest-host", "guest_host"),
        ] {
            for kind in ["normal", "build"] {
                let mut model = base_model();
                let tools = model
                    .packages
                    .iter_mut()
                    .find(|package| package.name == "taovm-tools")
                    .expect("tools package");
                let mut dependency = dependency(package, key);
                dependency.kind = kind.to_owned();
                tools.dependencies.push(dependency);
                assert_violation(&model, &format!("`taovm-tools` -> `{package}`"));
            }
        }
    }

    /// `same-file` is a narrow file-object identity dependency for the restore
    /// adapter. The positive case is the base model; adding it to another layer
    /// must still fail, so the allowlist change cannot open other crates.
    #[test]
    fn same_file_is_limited_to_the_restore_adapter() {
        let model = base_model();
        assert!(validate(&model).is_empty(), "{:#?}", validate(&model));

        for crate_name in ["taovm-application", "taovm-stambha"] {
            let mut model = base_model();
            let package = model
                .packages
                .iter_mut()
                .find(|package| package.name == crate_name)
                .expect("package");
            package
                .dependencies
                .push(dependency("same-file", "same-file"));
            assert_violation(&model, &format!("`{crate_name}` 直接依赖 `same-file`"));
        }
    }

    #[test]
    /// Application code must go through ports; depending on infrastructure would
    /// make the in-memory tests and a future CLI build require SQLite.
    fn application_cannot_depend_on_infrastructure() {
        let mut model = base_model();
        let application = model
            .packages
            .iter_mut()
            .find(|package| package.name == "taovm-application")
            .expect("application package");
        application
            .dependencies
            .push(dependency("taovm-infrastructure", "infra"));
        assert_violation(&model, "`taovm-application` -> `taovm-infrastructure`");
    }

    #[test]
    /// The domain cannot depend back on the application that orchestrates it.
    fn domain_cannot_depend_on_application() {
        let mut model = base_model();
        let domain = model
            .packages
            .iter_mut()
            .find(|package| package.name == "taovm-domain")
            .expect("domain package");
        domain
            .dependencies
            .push(dependency("taovm-application", "app"));
        assert_violation(&model, "`taovm-domain` -> `taovm-application`");
    }

    /// P05 consumes the same use cases as CLI/MCP; downward edges from UI to the
    /// application API and domain types are allowed, storage is still not.
    #[test]
    fn ui_may_use_the_shared_application_api() {
        let mut model = base_model();
        let ui = model
            .packages
            .iter_mut()
            .find(|package| package.name == "taovm-ui")
            .expect("ui package");
        ui.dependencies.push(dependency("taovm-application", "app"));
        ui.dependencies.push(dependency("taovm-domain", "domain"));
        assert!(validate(&model).is_empty(), "{:#?}", validate(&model));
    }

    #[test]
    /// UI skips the application boundary at its peril; the graph has no edge from
    /// UI to storage.
    fn ui_cannot_depend_on_infrastructure() {
        let mut model = base_model();
        let ui = model
            .packages
            .iter_mut()
            .find(|package| package.name == "taovm-ui")
            .expect("ui package");
        ui.dependencies
            .push(dependency("taovm-infrastructure", "infra"));
        assert_violation(&model, "`taovm-ui` -> `taovm-infrastructure`");
    }

    #[test]
    /// Layers must stay portable; a Windows-only crate in the application would
    /// block macOS builds.
    fn layer_platform_dependency_is_rejected() {
        let mut model = base_model();
        let application = model
            .packages
            .iter_mut()
            .find(|package| package.name == "taovm-application")
            .expect("application package");
        application
            .dependencies
            .push(dependency("windows", "win32"));
        assert_violation(&model, "平台包 `windows`");
    }

    #[test]
    /// The scan reads every line, so a multiline import cannot hide storage.
    fn multiline_import_is_scanned() {
        let content = "use crate::{\n    std::fs::File,\n    serde::Serialize,\n};\n";
        let violations = layer_source_violations("taovm-domain", content, &["std::fs"]);
        assert_eq!(violations.len(), 1, "{violations:#?}");
        assert!(violations[0].contains("std::fs"));
    }

    #[test]
    /// Prose that explains a prohibited dependency is not an import.
    fn commented_import_is_not_a_violation() {
        let content = "// use std::fs::File;\n/// never import std::fs here\nfn ok() {}\n";
        assert!(layer_source_violations("taovm-domain", content, &["std::fs"]).is_empty());
    }

    #[test]
    /// The UI library must stay renderable inside the desktop binary; a second
    /// executable would bypass the single-window startup path.
    fn ui_binary_target_is_rejected() {
        let mut model = base_model();
        let ui = model
            .packages
            .iter_mut()
            .find(|package| package.name == "taovm-ui")
            .expect("ui package");
        ui.targets.push(TargetModel {
            kind: vec!["bin".to_owned()],
            name: "taovm-ui-bin".to_owned(),
            src_path: test_root().join("crates/taovm-ui/src/main.rs"),
        });
        assert_violation(&model, "`taovm-ui` 不应提供 bin target");
    }
}
