// @author kongweiguang

//! Windows x64 离线分发包的生成与校验（P21 本地分发）。
//!
//! 为什么生成与校验放在 xtask：目标机只保证有 PowerShell，安装/回退/卸载必须由
//! `packaging/windows` 的脚本独立完成；而“清单与哈希”这一侧需要与安装侧**独立**
//! 实现，两边对同一个 `manifest.json` 的判定才能互为对照。Rust 侧负责生成、预检
//! 和归档读取，PowerShell 侧负责落盘安装，任一边的路径或摘要规则出错都会在测试
//! 里表现为两侧结论不一致，而不是“安装成功但内容不对”。
//!
//! 关键约束：
//! - 本轮没有签名授权，工具只产出 `unsigned` 状态；代码里没有任何“声称已签名”的
//!   开关，避免把未签名的开发包写成可信发布物。未签名包必须显式 `--allow-unsigned`
//!   才能通过校验，安装脚本同理。
//! - 包内所有路径、版本号与构建标识都在这里校验一次：清单是不可信输入，路径穿越
//!   或注入文件必须在发布前和安装前都被拒绝。
//! - ZIP 只写 stored 条目并固定时间戳，同样的输入产生逐字节相同的归档，“重建后
//!   哈希不变”因此本身可当作一次校验；不压缩是为了不引入第二个压缩实现，代价是
//!   归档偏大，对离线拷贝三个可执行文件来说可以接受。
//! - 生成过程不联网、不读用户数据、不写注册表；唯一写入位置是 `--out` 指定的目录。

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    env,
    error::Error,
    ffi::OsStr,
    fs,
    io::{self, Read, Seek, SeekFrom, Write as _},
    path::{Path, PathBuf},
    process::Command,
};

/// 包标识。安装侧按这个值判断“这是 TaoVM 的 Windows 包”，它同时出现在清单里，
/// 因此改名不会被旧安装器误认。
const PACKAGE_ID: &str = "taovm-windows-x64";
/// 本轮只验证 x64 MSVC 产物；其它架构（含 Windows ARM64）没有构建与真机依据，
/// 不在包内声明，避免用交叉编译冒充平台支持。
const TARGET_TRIPLE: &str = "x86_64-pc-windows-msvc";
/// 清单格式版本。字段变化必须递增，否则旧安装器会静默忽略不认识的字段。
const MANIFEST_SCHEMA: u32 = 1;
const MANIFEST_NAME: &str = "manifest.json";
const SUMS_NAME: &str = "SHA256SUMS";
const INSTALL_NOTE: &str = "payload/share/INSTALL.txt";
/// 构建标识长度（清单 SHA-256 的前缀）。16 个十六进制字符在单机并排安装的规模下
/// 冲突概率可以忽略，同时短到能当目录名。
const BUILD_ID_LEN: usize = 16;
/// 走产品入口的三个可执行文件。`taovm-tools` 是 macOS 来宾工具，不随 Windows
/// 宿主包分发。
const BINARIES: [&str; 3] = ["taovm-desktop.exe", "taovm-cli.exe", "taovm-mcp.exe"];
/// 随包分发的安装脚本。安装后它们也在构建目录里，离线回退/卸载不依赖仓库。
const TOOL_SCRIPTS: [&str; 5] = [
    "TaoVmPackage.psm1",
    "install-user.ps1",
    "rollback-user.ps1",
    "uninstall-user.ps1",
    "verify-package.ps1",
];
/// 清单本身被限制在 1 MiB 内：包只有个位数文件，超大清单一定是伪造或损坏。
const MAX_METADATA_BYTES: u64 = 1024 * 1024;
/// 必需载荷路径集合：清单必须**恰好**列出这九个文件。
///
/// 为什么不“以清单为全集”：清单与摘要表可以一起被改写；没有独立的必需清单时，
/// 删掉 `tools/rollback-user.ps1` 再重写清单仍会得到一个“校验通过”的包，用户装完
/// 才发现不能回退。安装侧按同一集合校验，新增/删除文件必须同时改两侧。
const REQUIRED_PAYLOAD: [&str; 9] = [
    "payload/bin/taovm-cli.exe",
    "payload/bin/taovm-desktop.exe",
    "payload/bin/taovm-mcp.exe",
    "payload/share/INSTALL.txt",
    "tools/TaoVmPackage.psm1",
    "tools/install-user.ps1",
    "tools/rollback-user.ps1",
    "tools/uninstall-user.ps1",
    "tools/verify-package.ps1",
];

type Outcome<T> = Result<T, String>;

/// 子命令入口。`lib::run` 只把参数转发进来，实际解析与校验都在本模块，便于单测。
pub fn run(root: &Path, arguments: &[String]) -> Result<(), Box<dyn Error>> {
    let Some((command, rest)) = arguments.split_first() else {
        print_help();
        return Ok(());
    };

    match command.as_str() {
        "pack" => pack(root, rest).map_err(Into::into),
        "build" => build(root, rest).map_err(Into::into),
        "verify" => verify(rest).map_err(Into::into),
        "help" | "--help" | "-h" => {
            print_help();
            Ok(())
        }
        other => Err(format!("未知子命令 `{other}`；可用：pack、build、verify、help").into()),
    }
}

/// 稳定的命令面。刻意不提供“一键发布”或“签名”，因为这两件事都需要仓库外授权。
fn print_help() {
    println!("cargo xtask windows-package <子命令>");
    println!("  build  [--version <版本>] [--out <目录>] [--force]");
    println!("         离线执行 cargo build --release 并打包（仅 Windows 主机）");
    println!("  pack   [--version <版本>] [--binaries <目录>] [--out <目录>] [--force]");
    println!("         用已有可执行文件生成包目录、确定性 ZIP 与摘要旁挂文件");
    println!("  verify <包目录|.zip> [--allow-unsigned]");
    println!("         校验清单、摘要、注入文件与签名状态；不等于签名验证");
    println!("  help   显示本说明");
}

/// 解析后的参数。所有未知、重复或缺少取值的参数都直接报错：打包命令一旦“尽力
/// 猜测”，就可能把错误的二进制或错误的输出目录当成意图。
#[derive(Debug, Default)]
struct Arguments {
    positional: Vec<String>,
    options: BTreeMap<String, String>,
    switches: BTreeSet<String>,
}

impl Arguments {
    fn parse(input: &[String], option_names: &[&str], switch_names: &[&str]) -> Outcome<Self> {
        let mut parsed = Arguments::default();
        let mut index = 0;
        while index < input.len() {
            let token = &input[index];
            if let Some(rest) = token.strip_prefix("--") {
                let (name, inline) = match rest.split_once('=') {
                    Some((name, value)) => (name, Some(value.to_owned())),
                    None => (rest, None),
                };
                let flag = format!("--{name}");
                if switch_names.contains(&flag.as_str()) {
                    if inline.is_some() {
                        return Err(format!("`{flag}` 不接受取值"));
                    }
                    if !parsed.switches.insert(flag.clone()) {
                        return Err(format!("`{flag}` 重复出现"));
                    }
                } else if option_names.contains(&flag.as_str()) {
                    let value = match inline {
                        Some(value) => value,
                        None => {
                            index += 1;
                            input
                                .get(index)
                                .cloned()
                                .ok_or_else(|| format!("`{flag}` 需要一个取值"))?
                        }
                    };
                    if value.is_empty() {
                        return Err(format!("`{flag}` 不能为空"));
                    }
                    if parsed.options.insert(flag.clone(), value).is_some() {
                        return Err(format!("`{flag}` 重复出现"));
                    }
                } else {
                    let mut allowed: Vec<&str> = option_names.to_vec();
                    allowed.extend_from_slice(switch_names);
                    return Err(format!(
                        "未知参数 `{token}`；本子命令允许：{}",
                        allowed.join("、")
                    ));
                }
            } else if token.starts_with('-') && token.len() > 1 {
                return Err(format!("未知参数 `{token}`"));
            } else {
                parsed.positional.push(token.clone());
            }
            index += 1;
        }
        Ok(parsed)
    }

    fn option(&self, name: &str) -> Option<&str> {
        self.options.get(name).map(String::as_str)
    }

    fn switch(&self, name: &str) -> bool {
        self.switches.contains(name)
    }
}

/// 生成包并输出报告。默认输入是 `target/release`，这样“先构建再打包”不需要重复
/// 传路径；测试与主控也可以用 `--binaries` 指向任意已构建目录。
fn pack(root: &Path, arguments: &[String]) -> Outcome<()> {
    let parsed = Arguments::parse(
        arguments,
        &["--version", "--binaries", "--out"],
        &["--force"],
    )?;
    if !parsed.positional.is_empty() {
        return Err(format!(
            "pack 不接受位置参数：{}",
            parsed.positional.join(" ")
        ));
    }

    let version = parsed
        .option("--version")
        .map(str::to_owned)
        .unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_owned());
    validate_version(&version)?;
    let binaries = parsed
        .option("--binaries")
        .map(PathBuf::from)
        .unwrap_or_else(|| root.join("target").join("release"));
    let out = parsed
        .option("--out")
        .map(PathBuf::from)
        .unwrap_or_else(|| root.join("target").join("windows-package"));

    let artifacts = pack_artifacts(root, &binaries, &out, &version, parsed.switch("--force"))?;
    report(&artifacts);
    Ok(())
}

/// 离线构建 + 打包。只允许在 Windows 主机执行：产物目标的真机依据只有 Windows
/// x64，本轮没有交叉编译或其它架构的验收证据。
fn build(root: &Path, arguments: &[String]) -> Outcome<()> {
    let parsed = Arguments::parse(arguments, &["--version", "--out"], &["--force"])?;
    if !parsed.positional.is_empty() {
        return Err(format!(
            "build 不接受位置参数：{}",
            parsed.positional.join(" ")
        ));
    }
    if !cfg!(windows) {
        return Err(format!(
            "离线打包只在 Windows 主机上执行（产物目标 {TARGET_TRIPLE}）；非 Windows 主机没有真机依据"
        ));
    }

    let version = parsed
        .option("--version")
        .map(str::to_owned)
        .unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_owned());
    validate_version(&version)?;

    let cargo = env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    println!(
        "==> {} build --release --locked --offline -p taovm-desktop -p taovm-cli -p taovm-mcp",
        cargo.to_string_lossy()
    );
    let status = Command::new(&cargo)
        .current_dir(root)
        .args([
            "build",
            "--release",
            "--locked",
            "--offline",
            "-p",
            "taovm-desktop",
            "-p",
            "taovm-cli",
            "-p",
            "taovm-mcp",
        ])
        .status()
        .map_err(|error| format!("无法启动 cargo build：{error}"))?;
    if !status.success() {
        return Err(format!(
            "cargo build 失败（{status}）；未打包任何内容。离线构建要求依赖已在本机缓存"
        ));
    }

    let binaries = root.join("target").join("release");
    let out = parsed
        .option("--out")
        .map(PathBuf::from)
        .unwrap_or_else(|| root.join("target").join("windows-package"));
    let artifacts = pack_artifacts(root, &binaries, &out, &version, parsed.switch("--force"))?;
    report(&artifacts);
    Ok(())
}

/// 校验已有包。目录与 `.zip` 走同一套清单判断；`.zip` 另外必须通过摘要旁挂文件
/// 校验，且只接受本工具写出的 stored 条目，遇到压缩、加密或 data descriptor 一律
/// 报错，避免用通用解压器猜测内容。
fn verify(arguments: &[String]) -> Outcome<()> {
    let parsed = Arguments::parse(arguments, &[], &["--allow-unsigned"])?;
    let [target] = parsed.positional.as_slice() else {
        return Err("verify 需要且只接受一个包目录或 .zip 路径".to_owned());
    };

    let verification = verify_target(Path::new(target), parsed.switch("--allow-unsigned"))?;
    println!("TaoVM 离线包校验通过");
    println!("  来源      {}", target);
    println!("  版本      {}", verification.version);
    println!(
        "  清单摘要  {}（构建标识 {}）",
        verification.manifest_sha256, verification.build_id
    );
    println!(
        "  文件      {} 个，共 {} 字节",
        verification.files, verification.bytes
    );
    println!(
        "  签名      {}（{}）",
        verification.signature.status, verification.signature.reason
    );
    println!("注意：校验通过只说明内容与清单一致，不证明发布者身份。");
    Ok(())
}

/// 一次成功生成的产物。`verification` 来自**发布前对暂存目录**的自检，归档生成
/// 后还会再校验一次，两次清单摘要必须相同。
#[derive(Debug)]
struct Artifacts {
    directory: PathBuf,
    archive: PathBuf,
    sidecar: PathBuf,
    archive_sha256: String,
    verification: Verification,
}

/// 只打印路径与摘要，不打印用户目录或凭据：这些输出会进入验收记录。
fn report(artifacts: &Artifacts) {
    println!("TaoVM Windows x64 离线包已生成");
    println!("  目录      {}", artifacts.directory.display());
    println!("  归档      {}", artifacts.archive.display());
    println!("  归档摘要  {}", artifacts.archive_sha256);
    println!("  摘要文件  {}", artifacts.sidecar.display());
    println!(
        "  清单摘要  {}（构建标识 {}）",
        artifacts.verification.manifest_sha256, artifacts.verification.build_id
    );
    println!(
        "  文件      {} 个，共 {} 字节",
        artifacts.verification.files, artifacts.verification.bytes
    );
    println!(
        "  签名      {}（{}）",
        artifacts.verification.signature.status, artifacts.verification.signature.reason
    );
    println!("校验：cargo xtask windows-package verify <包目录或 .zip> --allow-unsigned");
}

// ---------------------------------------------------------------------------
// 清单
// ---------------------------------------------------------------------------

/// 分发包清单。字段顺序即 JSON 顺序，因此序列化结果是确定的。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Manifest {
    schema: u32,
    package: PackageIdentity,
    payload: Vec<PayloadEntry>,
    signature: SignatureStatus,
}

/// 包的自我描述。`layout` 固定为并排安装：同一台机器可以同时存在多个构建，
/// 切换只改激活指针，不覆盖任何已安装内容。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct PackageIdentity {
    id: String,
    version: String,
    target: String,
    kind: String,
    layout: String,
}

/// 一个被清单覆盖的文件。路径使用正斜杠相对路径，安装侧按同样的规则校验。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct PayloadEntry {
    path: String,
    size: u64,
    sha256: String,
}

/// 签名状态。本轮只有 `unsigned`；真实的 Authenticode 签名需要证书与授权，
/// 属于发布阶段，工具不会伪造一个“已验证”的状态。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct SignatureStatus {
    status: String,
    reason: String,
    detail: String,
}

/// 校验结果。`build_id` 是清单摘要前缀，安装目录用它做内容寻址名字。
#[derive(Debug, Clone)]
struct Verification {
    manifest_sha256: String,
    build_id: String,
    version: String,
    files: usize,
    bytes: u64,
    signature: SignatureStatus,
}

/// 生成阶段唯一允许的签名状态。抽成函数是为了让“无法声称已签名”变成代码事实：
/// 没有参数、没有环境变量能改成别的值。
fn unsigned_signature() -> SignatureStatus {
    SignatureStatus {
        status: "unsigned".to_owned(),
        reason: "no-signing-certificate".to_owned(),
        detail: "开发版未签名：未获得代码签名凭据授权；完整性校验不能证明发布者身份".to_owned(),
    }
}

/// 校验清单的结构与语义。清单来自文件系统或归档，必须当作不可信输入处理。
fn validate_manifest(manifest: &Manifest) -> Outcome<()> {
    if manifest.schema != MANIFEST_SCHEMA {
        return Err(format!(
            "清单 schema 为 {}，本工具只支持 {MANIFEST_SCHEMA}",
            manifest.schema
        ));
    }
    if manifest.package.id != PACKAGE_ID {
        return Err(format!(
            "清单包标识为 `{}`，要求 `{PACKAGE_ID}`",
            manifest.package.id
        ));
    }
    if manifest.package.target != TARGET_TRIPLE {
        return Err(format!(
            "清单目标为 `{}`，要求 `{TARGET_TRIPLE}`",
            manifest.package.target
        ));
    }
    if manifest.package.kind != "user" {
        return Err(format!(
            "清单安装类型为 `{}`，要求 `user`（用户级安装）",
            manifest.package.kind
        ));
    }
    if manifest.package.layout != "side-by-side" {
        return Err(format!(
            "清单布局为 `{}`，要求 `side-by-side`（并排安装）",
            manifest.package.layout
        ));
    }
    validate_version(&manifest.package.version)?;
    if manifest.signature.status.trim().is_empty() || manifest.signature.reason.trim().is_empty() {
        return Err("清单签名状态或原因为空".to_owned());
    }
    if manifest.payload.is_empty() {
        return Err("清单没有任何文件".to_owned());
    }

    let mut seen = BTreeSet::new();
    for entry in &manifest.payload {
        validate_package_path(&entry.path)?;
        if entry.size == 0 {
            return Err(format!("清单文件大小为 0：{}", entry.path));
        }
        if !is_sha256_hex(&entry.sha256) {
            return Err(format!("清单文件摘要不是 SHA-256：{}", entry.path));
        }
        if !seen.insert(entry.path.as_str()) {
            return Err(format!("清单重复记录文件：{}", entry.path));
        }
    }
    // 必需文件集合是契约：少一个（例如回退脚本）就不能回退，多一个就是未规定的文件。
    for required in REQUIRED_PAYLOAD {
        if !seen.contains(required) {
            return Err(format!(
                "清单缺少必需文件：{required}（包内文件集合是固定契约，不能靠改写清单去掉组件）"
            ));
        }
    }
    for path in &seen {
        if !REQUIRED_PAYLOAD.contains(path) {
            return Err(format!(
                "清单含未规定的文件：{path}（本版本只接受固定文件集合）"
            ));
        }
    }
    Ok(())
}

/// 版本号同时用于归档名、安装目录名与状态记录，因此两侧必须用同一条规则：
/// 只允许字母、数字与 `.`、`-`、`+`、`_`，首字符必须是字母或数字（与 PowerShell 侧
/// `Assert-TaoVmVersion` 一致），不得含 `..`。首字符限制不能少：`-1`、`_x` 能被
/// Rust 侧打进包，却会被安装侧拒绝，变成一个永远装不上的包。
fn validate_version(version: &str) -> Outcome<()> {
    if version.is_empty() || version.len() > 32 {
        return Err(format!("版本号长度必须在 1..=32 之间：`{version}`"));
    }
    if !version
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'+' | b'_'))
    {
        return Err(format!(
            "版本号只允许字母、数字与 `.`、`-`、`+`、`_`：`{version}`"
        ));
    }
    let first = version.as_bytes()[0];
    if !first.is_ascii_alphanumeric() {
        return Err(format!(
            "版本号必须以字母或数字开头（不许以 `.`、`-`、`+`、`_` 开头）：`{version}`"
        ));
    }
    if version.contains("..") {
        return Err(format!("版本号不能包含 `..`：`{version}`"));
    }
    Ok(())
}

/// 包内路径只允许 `payload/…` 与 `tools/…`。拒绝反斜杠、盘符、相对片段与控制
/// 字符，安装侧再按同样规则校验一次：清单不能成为写出安装根之外的手段。
fn validate_package_path(path: &str) -> Outcome<()> {
    if path.is_empty() || path.len() > 200 {
        return Err(format!("包内路径长度非法：`{path}`"));
    }
    if path.contains('\\') || path.contains(':') || path.bytes().any(|byte| byte < 0x20) {
        return Err(format!("包内路径含非法字符：`{path}`"));
    }
    let prefix = path.split_once('/').map(|(prefix, _)| prefix).unwrap_or("");
    if !matches!(prefix, "payload" | "tools") {
        return Err(format!("包内路径必须以 payload/ 或 tools/ 开头：`{path}`"));
    }
    for segment in path.split('/') {
        if let Err(reason) = validate_path_segment(segment) {
            return Err(format!("包内路径含非法片段：`{path}`（{reason}）"));
        }
    }
    Ok(())
}

/// 单个路径片段的规则。
///
/// Windows 会静默去掉片段结尾的空格与点：`.. ` 等价于 `..`，`x.` 与 `x` 指向同一个
/// 文件，`.. .` 之类的组合也能被归一化。只按字面比较 `.`/`..` 拦不住这种穿越与
/// 重名混淆，所以在片段层面直接拒绝尾点、尾空格、非法字符与保留设备名。
fn validate_path_segment(segment: &str) -> Result<(), &'static str> {
    if segment.is_empty() {
        return Err("为空片段");
    }
    if segment == "." || segment == ".." {
        return Err("是相对路径片段");
    }
    if segment.ends_with('.') || segment.ends_with(' ') {
        return Err("以点或空格结尾，Windows 会改写它");
    }
    if segment
        .chars()
        .any(|character| matches!(character, '<' | '>' | '"' | '|' | '?' | '*'))
    {
        return Err("含 Windows 不允许的字符");
    }
    if segment.chars().any(char::is_control) {
        return Err("含控制字符");
    }
    if is_reserved_device_name(segment) {
        return Err("是 Windows 保留设备名");
    }
    Ok(())
}

/// Windows 保留设备名（大小写不敏感，带扩展名也算）。叫 `CON` 或 `NUL.txt` 的文件
/// 在 Win32 上不可作为普通文件创建，放进包里只会让安装在中途失败。
fn is_reserved_device_name(segment: &str) -> bool {
    let stem = segment
        .split('.')
        .next()
        .unwrap_or(segment)
        .to_ascii_uppercase();
    if matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL") {
        return true;
    }
    let bytes = stem.as_bytes();
    bytes.len() == 4
        && (stem.starts_with("COM") || stem.starts_with("LPT"))
        && bytes[3].is_ascii_digit()
        && bytes[3] != b'0'
}

// ---------------------------------------------------------------------------
// 打包
// ---------------------------------------------------------------------------

/// 生成包目录、归档与摘要旁挂文件。
///
/// 顺序固定为：检查目标 → 暂存整套产物（目录 + 归档 + 旁挂摘要）→ 目录自检 →
/// 归档自检（含旁挂摘要）→ 一次性发布。整套产物在暂存里全部做完并校验通过后才
/// 动输出目录，发布阶段只剩同卷改名，因此“归档路径被目录占用/磁盘满/写归档失败”
/// 都不会动到上一次的可用包。
fn pack_artifacts(
    root: &Path,
    binaries: &Path,
    out: &Path,
    version: &str,
    force: bool,
) -> Outcome<Artifacts> {
    let name = format!("TaoVM-{version}-windows-x64");
    let directory = out.join(&name);
    let archive_name = format!("{name}.zip");
    let archive = out.join(&archive_name);
    let sidecar = sidecar_path(&archive);

    check_destination(&directory, &archive, &sidecar, force)?;
    fs::create_dir_all(out)
        .map_err(|error| format!("无法创建输出目录 `{}`: {error}", out.display()))?;

    let staging_root = create_staging(out)?;
    let mut guard = StagingGuard::new(staging_root.clone());
    let staged_directory = staging_root.join(&name);
    let staged_archive = staging_root.join(&archive_name);
    let staged_sidecar = sidecar_path(&staged_archive);

    stage_package(root, binaries, &staged_directory, version)?;
    let files = collect_package_files(&staged_directory)?;
    let manifest = build_manifest(&staged_directory, &files, version)?;
    write_metadata(
        &staged_directory.join(MANIFEST_NAME),
        &manifest_json(&manifest)?,
    )?;
    let manifest_sha256 = hash_file(&staged_directory.join(MANIFEST_NAME))?.1;
    write_metadata(
        &staged_directory.join(SUMS_NAME),
        &sums_text(&manifest_sha256),
    )?;

    // 目录自检：暂存目录必须已经通过即将用于安装的同一套判断。
    let staged = verify_source(&Source::Directory(staged_directory.clone()), true)?;

    // 归档与旁挂摘要也在暂存里生成并校验：内容、旁挂文件名与摘要必须三者自洽。
    let archive_entries = collect_package_files(&staged_directory)?;
    write_archive(&staged_archive, &staged_directory, &archive_entries)?;
    let archive_sha256 = hash_file(&staged_archive)?.1;
    write_metadata(
        &staged_sidecar,
        &format!("{archive_sha256}  {archive_name}\n"),
    )?;
    let archived = verify_target(&staged_archive, true)?;
    if archived.manifest_sha256 != staged.manifest_sha256 {
        return Err(format!(
            "归档内清单摘要（{}）与目录（{}）不一致；归档不可用",
            archived.manifest_sha256, staged.manifest_sha256
        ));
    }

    publish_artifacts(out, &name, &staging_root)?;
    // 发布把暂存里的三个产物都改名走了，此时只剩空壳目录；一并清掉，避免输出目录
    // 里看起来像“还有一次未完成的打包”。
    let _ = fs::remove_dir_all(&staging_root);
    guard.disarm();

    Ok(Artifacts {
        directory,
        archive,
        sidecar,
        archive_sha256,
        verification: staged,
    })
}

/// 目标已存在时的**检查**（不删除、不改名任何东西）。
///
/// 默认拒绝覆盖：打包脚本不应该在用户目录里“猜”哪一份是上一次的产物。`--force`
/// 只允许替换**本工具自己的**包目录（存在 `manifest.json` 且包标识匹配），避免把
/// 无关目录当成输出删掉；归档或旁挂摘要的位置被目录（或包目录的位置被文件）占用时，
/// 直接拒绝而不去清理——那不是本工具的产物。
fn check_destination(directory: &Path, archive: &Path, sidecar: &Path, force: bool) -> Outcome<()> {
    if !directory.exists() && !archive.exists() && !sidecar.exists() {
        return Ok(());
    }
    if !force {
        return Err(format!(
            "输出已存在（例如 `{}`）；换一个 --out 或显式加 --force 覆盖",
            directory.display()
        ));
    }

    if directory.exists() {
        if !directory.is_dir() {
            return Err(format!("输出路径不是目录：`{}`", directory.display()));
        }
        let manifest_path = directory.join(MANIFEST_NAME);
        let manifest = fs::read_to_string(&manifest_path)
            .ok()
            .and_then(|text| serde_json::from_str::<Manifest>(&text).ok());
        match manifest {
            Some(manifest) if manifest.package.id == PACKAGE_ID => {}
            _ => {
                return Err(format!(
                    "`{}` 不是本工具生成的包目录（缺少 {PACKAGE_ID} 清单）；拒绝 --force 删除",
                    directory.display()
                ));
            }
        }
    }
    for (path, label) in [(archive, "归档"), (sidecar, "摘要旁挂")] {
        if path.exists() && !path.is_file() {
            return Err(format!(
                "{label}输出路径已被占用且不是文件：`{}`；请先自行移走它（--force 只替换本工具写出的产物）",
                path.display()
            ));
        }
    }
    Ok(())
}

/// 把整套暂存产物（目录、归档、旁挂摘要）发布到输出目录。
///
/// 调用前 `check_destination` 已确认旧产物要么不存在、要么是本工具自己的形状，
/// 且暂存侧已全部校验通过。发布分两步：先把旧产物改名进备份目录，再把新产物
/// 改名到位；任何一步失败都把已移走的旧产物移回、已就位的新产物撤掉，因此
/// “发布中途失败”不会比发布前更差。
fn publish_artifacts(out: &Path, name: &str, staging_root: &Path) -> Outcome<()> {
    let archive_name = format!("{name}.zip");
    let slots: [(PathBuf, PathBuf); 3] = [
        (staging_root.join(name), out.join(name)),
        (staging_root.join(&archive_name), out.join(&archive_name)),
        (
            sidecar_path(&staging_root.join(&archive_name)),
            sidecar_path(&out.join(&archive_name)),
        ),
    ];
    let backup_root = out.join(format!(".previous-{name}-{}", std::process::id()));
    if backup_root.exists() {
        fs::remove_dir_all(&backup_root).map_err(|error| {
            format!(
                "无法清理上一次的备份目录 `{}`: {error}",
                backup_root.display()
            )
        })?;
    }

    let mut backups: Vec<Option<PathBuf>> = Vec::with_capacity(slots.len());
    for (index, (_, target)) in slots.iter().enumerate() {
        if !target.exists() {
            backups.push(None);
            continue;
        }
        let backup = backup_root.join(format!("old-{index}"));
        let moved = fs::create_dir_all(&backup_root).and_then(|()| fs::rename(target, &backup));
        if let Err(error) = moved {
            restore_backups(&slots, &backups);
            return Err(format!(
                "无法把旧产物 `{}` 移到备份：{error}；已恢复原状",
                target.display()
            ));
        }
        backups.push(Some(backup));
    }

    for (index, (staged, target)) in slots.iter().enumerate() {
        if let Err(error) = fs::rename(staged, target) {
            for (_, placed) in slots.iter().take(index) {
                let _ = remove_path(placed);
            }
            restore_backups(&slots, &backups);
            return Err(format!(
                "无法发布 `{}`: {error}；已恢复上一次的产物",
                target.display()
            ));
        }
    }

    if backup_root.exists() {
        let _ = fs::remove_dir_all(&backup_root);
    }
    Ok(())
}

/// 把备份里的旧产物移回原位。尽力而为：调用方随后会把原始错误返回给用户。
fn restore_backups(slots: &[(PathBuf, PathBuf)], backups: &[Option<PathBuf>]) {
    for ((_, target), backup) in slots.iter().zip(backups.iter()) {
        if let Some(backup) = backup {
            let _ = fs::rename(backup, target);
        }
    }
}

/// 删掉一个已就位的新产物（文件或目录），用于发布中途失败的撤除。
fn remove_path(path: &Path) -> io::Result<()> {
    if path.is_dir() {
        fs::remove_dir_all(path)
    } else {
        fs::remove_file(path)
    }
}

/// 创建本次暂存目录。用进程号加序号保证并发或崩溃残留都不会被复用。
fn create_staging(out: &Path) -> Outcome<PathBuf> {
    for attempt in 0..100u32 {
        let candidate = out.join(format!(".staging-{}-{attempt}", std::process::id()));
        match fs::create_dir(&candidate) {
            Ok(()) => return Ok(candidate),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => {
                return Err(format!(
                    "无法创建暂存目录 `{}`: {error}",
                    candidate.display()
                ));
            }
        }
    }
    Err(format!(
        "无法在 `{}` 内创建暂存目录（已存在过多残留）",
        out.display()
    ))
}

/// 失败时清理暂存目录；发布成功后解除，避免把成品删掉。
struct StagingGuard {
    path: PathBuf,
    armed: bool,
}

impl StagingGuard {
    fn new(path: PathBuf) -> Self {
        StagingGuard { path, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for StagingGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}

/// 把二进制与安装脚本复制进暂存目录，并生成安装说明。
///
/// 先复制再对**暂存副本**计算摘要：清单因此描述的是即将发布的内容，而不是源目录
/// 的某一时刻，避免“校验和源文件、发布另一个文件”。
fn stage_package(root: &Path, binaries: &Path, staging: &Path, version: &str) -> Outcome<()> {
    let bin_dir = staging.join("payload").join("bin");
    let share_dir = staging.join("payload").join("share");
    let tools_dir = staging.join("tools");
    for directory in [&bin_dir, &share_dir, &tools_dir] {
        fs::create_dir_all(directory)
            .map_err(|error| format!("无法创建 `{}`: {error}", directory.display()))?;
    }

    for name in BINARIES {
        let source = binaries.join(name);
        require_pe_binary(&source)?;
        copy_file(&source, &bin_dir.join(name))?;
    }

    let tools_source = root.join("packaging").join("windows");
    for name in TOOL_SCRIPTS {
        let source = tools_source.join(name);
        require_regular_file(&source)?;
        copy_file(&source, &tools_dir.join(name))?;
    }

    write_metadata(
        &staging.join(INSTALL_NOTE),
        &install_note(version, &unsigned_signature()),
    )
}

/// 可执行文件的最低检查：存在、非空、以 `MZ` 开头。这里刻意不解析 PE 结构——
/// 真正的依据是 release 构建本身；本检查只拦住“错目录/错文件/空文件”。
fn require_pe_binary(path: &Path) -> Outcome<()> {
    require_regular_file(path)?;
    let mut file =
        fs::File::open(path).map_err(|error| format!("无法打开 `{}`: {error}", path.display()))?;
    let mut magic = [0u8; 2];
    file.read_exact(&mut magic)
        .map_err(|_| format!("`{}` 不是可执行文件（读取 PE 头失败）", path.display()))?;
    if &magic != b"MZ" {
        return Err(format!(
            "`{}` 不是 Windows 可执行文件（缺少 MZ 头）",
            path.display()
        ));
    }
    Ok(())
}

/// 普通文件且不是链接/重解析点。包目录里的链接会让“哈希一个文件、复制另一个
/// 文件”成为可能，因此一律拒绝。
fn require_regular_file(path: &Path) -> Outcome<()> {
    let metadata = fs::symlink_metadata(path)
        .map_err(|error| format!("无法读取 `{}`: {error}", path.display()))?;
    if metadata.file_type().is_symlink() || is_reparse_point(&metadata) {
        return Err(format!("`{}` 是链接或重解析点，拒绝打包", path.display()));
    }
    if !metadata.is_file() {
        return Err(format!("`{}` 不是普通文件", path.display()));
    }
    if metadata.len() == 0 {
        return Err(format!("`{}` 是空文件", path.display()));
    }
    Ok(())
}

/// 枚举包目录内所有普通文件（相对路径、正斜杠、按字节排序）。
fn collect_package_files(root: &Path) -> Outcome<Vec<String>> {
    let mut paths = Vec::new();
    walk_files(root, &mut Vec::new(), &mut paths)?;
    paths.sort();
    Ok(paths)
}

/// 递归遍历，拒绝链接与特殊文件，并按字节序稳定输出。
fn walk_files(root: &Path, relative: &mut Vec<String>, output: &mut Vec<String>) -> Outcome<()> {
    let directory = to_os_path(root, relative);
    let mut children = Vec::new();
    for entry in fs::read_dir(&directory)
        .map_err(|error| format!("无法读取目录 `{}`: {error}", directory.display()))?
    {
        let entry =
            entry.map_err(|error| format!("无法枚举 `{}`: {error}", directory.display()))?;
        let name = entry
            .file_name()
            .to_str()
            .ok_or_else(|| format!("`{}` 内含非 UTF-8 文件名", directory.display()))?
            .to_owned();
        children.push((name, entry.path()));
    }
    children.sort();

    for (name, path) in children {
        let metadata = fs::symlink_metadata(&path)
            .map_err(|error| format!("无法读取 `{}`: {error}", path.display()))?;
        if metadata.file_type().is_symlink() || is_reparse_point(&metadata) {
            return Err(format!(
                "包目录内不允许链接或重解析点：`{}`",
                path.display()
            ));
        }
        relative.push(name);
        if metadata.is_dir() {
            walk_files(root, relative, output)?;
        } else if metadata.is_file() {
            output.push(relative.join("/"));
        } else {
            return Err(format!("包目录内含特殊文件：`{}`", path.display()));
        }
        relative.pop();
    }
    Ok(())
}

/// 按暂存目录的真实字节生成清单。写入顺序与路径排序一致，保证确定性。
fn build_manifest(staging: &Path, files: &[String], version: &str) -> Outcome<Manifest> {
    let mut payload = Vec::with_capacity(files.len());
    for relative in files {
        validate_package_path(relative)?;
        let (size, sha256) = hash_file(&to_os_path(staging, std::slice::from_ref(relative)))?;
        payload.push(PayloadEntry {
            path: relative.clone(),
            size,
            sha256,
        });
    }
    Ok(Manifest {
        schema: MANIFEST_SCHEMA,
        package: PackageIdentity {
            id: PACKAGE_ID.to_owned(),
            version: version.to_owned(),
            target: TARGET_TRIPLE.to_owned(),
            kind: "user".to_owned(),
            layout: "side-by-side".to_owned(),
        },
        payload,
        signature: unsigned_signature(),
    })
}

/// 清单 JSON。固定两空格缩进并以换行结尾，方便人工核对，也保证字节确定。
fn manifest_json(manifest: &Manifest) -> Outcome<String> {
    let mut text = serde_json::to_string_pretty(manifest)
        .map_err(|error| format!("无法序列化清单：{error}"))?;
    text.push('\n');
    Ok(text)
}

fn sums_text(manifest_sha256: &str) -> String {
    format!("{manifest_sha256}  {MANIFEST_NAME}\n")
}

/// 安装说明写进包内，因此离线拷贝后仍能看到签名状态、回退与卸载方式。
///
/// 这里的每条命令都必须能直接跑通：未签名包的校验/安装/回退都要 `-AllowUnsigned`，
/// 只写“运行 rollback-user.ps1”会让用户照做就失败。
fn install_note(version: &str, signature: &SignatureStatus) -> String {
    format!(
        "TaoVM {version} · Windows x64 离线包\n\
         \n\
         本目录是已校验的 TaoVM 程序文件，不含运行时、固件、镜像、虚拟磁盘或凭据。\n\
         离线归档（.zip）需要与 .zip.sha256 摘要旁挂文件一并复制，校验时会核对它。\n\
         安装到当前用户（不需要管理员，不写注册表，不改 PATH）：\n\
         \x20 powershell -NoProfile -ExecutionPolicy Bypass -File tools\\install-user.ps1 -AllowUnsigned\n\
         \n\
         回退到上一个已安装构建（同样要显式接受未签名开发版）：\n\
         \x20 powershell -NoProfile -ExecutionPolicy Bypass -File tools\\rollback-user.ps1 -AllowUnsigned\n\
         \n\
         卸载程序并保留用户数据：\n\
         \x20 powershell -NoProfile -ExecutionPolicy Bypass -File tools\\uninstall-user.ps1\n\
         \n\
         签名状态：{}（{}）。\n\
         {}\n",
        signature.status, signature.reason, signature.detail
    )
}

// ---------------------------------------------------------------------------
// 包来源：目录或 stored-only ZIP
// ---------------------------------------------------------------------------

/// 一个可校验的包来源。目录用于仓库内预检，归档用于分发后的离线校验。
enum Source {
    Directory(PathBuf),
    Archive(PathBuf, Vec<ArchiveEntry>),
}

/// 包内一个条目：相对路径、声明大小、以及归档内的序号。
struct SourceEntry {
    path: String,
    size: u64,
    index: usize,
}

impl Source {
    fn open(path: &Path) -> Outcome<Self> {
        let metadata = fs::metadata(path)
            .map_err(|error| format!("无法读取包路径 `{}`: {error}", path.display()))?;
        if metadata.is_dir() {
            return Ok(Source::Directory(path.to_path_buf()));
        }
        if metadata.is_file() {
            let is_zip = path
                .extension()
                .and_then(OsStr::to_str)
                .map(|extension| extension.eq_ignore_ascii_case("zip"))
                .unwrap_or(false);
            if !is_zip {
                return Err(format!("只接受包目录或 .zip：`{}`", path.display()));
            }
            let entries = read_archive_index(path)?;
            return Ok(Source::Archive(path.to_path_buf(), entries));
        }
        Err(format!("包路径既不是目录也不是文件：`{}`", path.display()))
    }

    fn entries(&self) -> Outcome<Vec<SourceEntry>> {
        match self {
            Source::Directory(root) => {
                let mut entries = Vec::new();
                for (index, path) in collect_package_files(root)?.into_iter().enumerate() {
                    let metadata =
                        fs::symlink_metadata(to_os_path(root, std::slice::from_ref(&path)))
                            .map_err(|error| format!("无法读取 `{path}`: {error}"))?;
                    entries.push(SourceEntry {
                        path,
                        size: metadata.len(),
                        index,
                    });
                }
                Ok(entries)
            }
            Source::Archive(_, archive_entries) => Ok(archive_entries
                .iter()
                .enumerate()
                .map(|(index, entry)| SourceEntry {
                    path: entry.name.clone(),
                    size: entry.size,
                    index,
                })
                .collect()),
        }
    }

    /// 读取小文件（清单与摘要）。上限防止伪造的超大清单耗尽内存。
    fn read_metadata(&self, entry: &SourceEntry) -> Outcome<Vec<u8>> {
        if entry.size > MAX_METADATA_BYTES {
            return Err(format!(
                "`{}` 大小为 {} 字节，超过元数据上限 {MAX_METADATA_BYTES}",
                entry.path, entry.size
            ));
        }
        match self {
            Source::Directory(root) => {
                let bytes = fs::read(to_os_path(root, std::slice::from_ref(&entry.path)))
                    .map_err(|error| format!("无法读取 `{}`: {error}", entry.path))?;
                if bytes.len() as u64 != entry.size {
                    return Err(format!(
                        "`{}` 在读取期间发生变化（列出 {} 字节，读到 {} 字节）",
                        entry.path,
                        entry.size,
                        bytes.len()
                    ));
                }
                Ok(bytes)
            }
            Source::Archive(path, entries) => {
                let archive_entry = entries
                    .get(entry.index)
                    .ok_or_else(|| format!("归档缺少条目 `{}`", entry.path))?;
                let mut reader = open_archive_entry(path, archive_entry)?;
                let mut buffer = Vec::new();
                reader
                    .read_to_end(&mut buffer)
                    .map_err(|error| format!("无法读取归档条目 `{}`: {error}", entry.path))?;
                if buffer.len() as u64 != archive_entry.size {
                    return Err(format!(
                        "归档条目 `{}` 长度不符（声明 {}，实际 {}）",
                        entry.path,
                        archive_entry.size,
                        buffer.len()
                    ));
                }
                Ok(buffer)
            }
        }
    }

    /// 流式计算一个条目的摘要，不把整个文件读进内存。
    fn hash_entry(&self, entry: &SourceEntry) -> Outcome<(u64, String)> {
        match self {
            Source::Directory(root) => {
                hash_file(&to_os_path(root, std::slice::from_ref(&entry.path)))
            }
            Source::Archive(path, entries) => {
                let archive_entry = entries
                    .get(entry.index)
                    .ok_or_else(|| format!("归档缺少条目 `{}`", entry.path))?;
                hash_reader(open_archive_entry(path, archive_entry)?)
                    .map_err(|error| format!("读取归档条目 `{}` 失败：{error}", entry.path))
            }
        }
    }
}

/// 校验一个包来源并返回报告。
///
/// 判定顺序：清单与摘要互相印证 → 清单结构与路径合法 → 签名状态 → 每个文件的
/// 大小与摘要 → 有无清单未记录的文件。先做完整性再做签名判断，这样“内容被改”
/// 不会被报成“没加 --allow-unsigned”。
fn verify_source(source: &Source, allow_unsigned: bool) -> Outcome<Verification> {
    let entries = source.entries()?;
    let mut available: BTreeMap<&str, &SourceEntry> = BTreeMap::new();
    for entry in &entries {
        if available.insert(entry.path.as_str(), entry).is_some() {
            return Err(format!("包内存在重复路径：{}", entry.path));
        }
    }

    let manifest_entry = available
        .get(MANIFEST_NAME)
        .ok_or_else(|| format!("包缺少 {MANIFEST_NAME}"))?;
    let sums_entry = available
        .get(SUMS_NAME)
        .ok_or_else(|| format!("包缺少 {SUMS_NAME}"))?;

    let manifest_bytes = source.read_metadata(manifest_entry)?;
    let manifest_sha256 = hash_bytes(&manifest_bytes);
    let sums = parse_sums(&source.read_metadata(sums_entry)?)?;
    match sums.get(MANIFEST_NAME) {
        Some(recorded) if recorded == &manifest_sha256 => {}
        Some(recorded) => {
            return Err(format!(
                "{MANIFEST_NAME} 摘要不匹配：{SUMS_NAME} 记录 {recorded}，实际 {manifest_sha256}；包已被修改"
            ));
        }
        None => return Err(format!("{SUMS_NAME} 缺少 {MANIFEST_NAME} 一行")),
    }

    let manifest: Manifest = serde_json::from_slice(&manifest_bytes)
        .map_err(|error| format!("无法解析 {MANIFEST_NAME}: {error}"))?;
    validate_manifest(&manifest)?;

    // 只有 unsigned 可以被接受；任何其它状态都不在本工具的验证能力之内。
    if manifest.signature.status != "unsigned" {
        return Err(format!(
            "不支持的签名状态 `{}`：本工具只识别 unsigned（真实签名属于发布阶段）",
            manifest.signature.status
        ));
    }
    if !allow_unsigned {
        return Err(format!(
            "包为未签名开发版（{}）：{}；确认来源可信后加 --allow-unsigned 重试",
            manifest.signature.reason, manifest.signature.detail
        ));
    }

    let mut expected: BTreeSet<&str> = BTreeSet::new();
    expected.insert(MANIFEST_NAME);
    expected.insert(SUMS_NAME);
    for entry in &manifest.payload {
        expected.insert(entry.path.as_str());
    }
    for path in available.keys() {
        if !expected.contains(path) {
            return Err(format!(
                "包内存在清单未记录的文件：{path}（可能被注入或清单过期）"
            ));
        }
    }

    let mut files = 0usize;
    let mut bytes = 0u64;
    for entry in &manifest.payload {
        let source_entry = available
            .get(entry.path.as_str())
            .ok_or_else(|| format!("清单列出的文件缺失：{}", entry.path))?;
        if source_entry.size != entry.size {
            return Err(format!(
                "文件大小不符：{}（清单 {}，实际 {}）",
                entry.path, entry.size, source_entry.size
            ));
        }
        let (read, digest) = source.hash_entry(source_entry)?;
        if read != entry.size {
            return Err(format!(
                "文件长度不符：{}（清单 {}，读取到 {read}）",
                entry.path, entry.size
            ));
        }
        if digest != entry.sha256 {
            return Err(format!(
                "文件哈希不符：{}（清单 {}，实际 {digest}）",
                entry.path, entry.sha256
            ));
        }
        files += 1;
        bytes += read;
    }

    Ok(Verification {
        build_id: manifest_sha256[..BUILD_ID_LEN].to_owned(),
        version: manifest.package.version,
        manifest_sha256,
        files,
        bytes,
        signature: manifest.signature,
    })
}

/// 归档摘要旁挂文件的路径约定：`<归档路径>.sha256`（与 pack 写出的一致）。
fn sidecar_path(archive: &Path) -> PathBuf {
    let mut name = archive.as_os_str().to_os_string();
    name.push(".sha256");
    PathBuf::from(name)
}

/// 校验 `.zip` 的摘要旁挂文件，返回归档的实际 SHA-256。
///
/// 旁挂摘要防的是归档字节被改、复制不完整或与另一个包的摘要错配。Rust 侧必须像
/// 安装侧一样检查它：否则删掉旁挂文件、或只改 ZIP 的注释/中央目录字段（清单与
/// 载荷仍自洽）时，两边会给出相反的结论。
fn check_archive_sidecar(archive: &Path) -> Outcome<String> {
    let sidecar = sidecar_path(archive);
    let text = fs::read_to_string(&sidecar).map_err(|error| match error.kind() {
        io::ErrorKind::NotFound => format!(
            "归档缺少摘要旁挂文件 `{}`（请与 .zip 一并复制）",
            sidecar.display()
        ),
        _ => format!("无法读取摘要旁挂文件 `{}`: {error}", sidecar.display()),
    })?;
    let mut lines = text
        .lines()
        .map(|line| line.trim_end_matches('\r'))
        .filter(|line| !line.trim().is_empty());
    let line = lines
        .next()
        .ok_or_else(|| format!("摘要旁挂文件为空：`{}`", sidecar.display()))?;
    if lines.next().is_some() {
        return Err(format!("摘要旁挂文件应只有一行：`{}`", sidecar.display()));
    }
    let (digest, name) = line.split_once("  ").ok_or_else(|| {
        format!(
            "摘要旁挂文件格式应为 `<sha256>  <归档名>`：`{}`",
            sidecar.display()
        )
    })?;
    if !is_sha256_hex(digest) {
        return Err(format!(
            "摘要旁挂文件的摘要不是 SHA-256：`{}`",
            sidecar.display()
        ));
    }
    let archive_name = archive
        .file_name()
        .and_then(OsStr::to_str)
        .ok_or_else(|| "归档文件名不是 UTF-8".to_owned())?;
    if name != archive_name {
        return Err(format!(
            "摘要旁挂文件记录的文件名 `{name}` 与归档 `{archive_name}` 不一致"
        ));
    }
    let actual = hash_file(archive)?.1;
    if !actual.eq_ignore_ascii_case(digest) {
        return Err(format!(
            "归档摘要不匹配：旁挂文件记录 {}，实际 {actual}；归档已被修改或复制不完整",
            digest.to_ascii_lowercase()
        ));
    }
    Ok(actual)
}

/// 校验一个包目标（目录或 `.zip`）。归档额外要求摘要旁挂文件，目录不需要。
///
/// 生成、预检与冒烟都用这个入口，保证“归档必须带旁挂摘要”只有一处定义。
fn verify_target(target: &Path, allow_unsigned: bool) -> Outcome<Verification> {
    let source = Source::open(target)?;
    if matches!(source, Source::Archive(..)) {
        check_archive_sidecar(target)?;
    }
    verify_source(&source, allow_unsigned)
}

/// 解析 `sha256sum` 风格摘要表。只允许记录 `manifest.json`：多写别的条目意味着
/// 有人希望某个文件的完整性结论来自另一份文件，而不是清单本身。
fn parse_sums(bytes: &[u8]) -> Outcome<BTreeMap<String, String>> {
    let text = std::str::from_utf8(bytes).map_err(|_| format!("{SUMS_NAME} 不是 UTF-8 文本"))?;
    let mut table = BTreeMap::new();
    for (index, line) in text.lines().enumerate() {
        let line = line.trim_end_matches('\r');
        if line.trim().is_empty() {
            continue;
        }
        let (digest, name) = line
            .split_once("  ")
            .ok_or_else(|| format!("{SUMS_NAME} 第 {} 行格式错误：{line}", index + 1))?;
        if !is_sha256_hex(digest) {
            return Err(format!(
                "{SUMS_NAME} 第 {} 行摘要不是 SHA-256：{digest}",
                index + 1
            ));
        }
        if name != MANIFEST_NAME {
            return Err(format!(
                "{SUMS_NAME} 含未预期条目 `{name}`；只允许记录 {MANIFEST_NAME}"
            ));
        }
        if table
            .insert(name.to_owned(), digest.to_ascii_lowercase())
            .is_some()
        {
            return Err(format!("{SUMS_NAME} 重复记录 {MANIFEST_NAME}"));
        }
    }
    Ok(table)
}

// ---------------------------------------------------------------------------
// ZIP
// ---------------------------------------------------------------------------

/// 归档内的一个条目。只记录本工具写出的 stored 条目所需字段。
#[derive(Debug, Clone)]
struct ArchiveEntry {
    name: String,
    size: u64,
    local_offset: u64,
}

/// ZIP 固定时间戳（1980-01-01 00:00）。固定它才能让同样的输入产生同样的归档。
const ZIP_DOS_DATE: u16 = 0x0021;
const ZIP_DOS_TIME: u16 = 0x0000;
const ZIP_LOCAL_HEADER: u32 = 0x0403_4b50;
const ZIP_CENTRAL_HEADER: u32 = 0x0201_4b50;
const ZIP_END_OF_CENTRAL_DIRECTORY: u32 = 0x0605_4b50;
/// UTF-8 名称标志位。路径全是 ASCII，但显式声明可以让非 ASCII 名称也不会
/// 被解压器按本地代码页曲解。
const ZIP_FLAG_UTF8: u16 = 0x0800;
const ZIP_METHOD_STORED: u16 = 0;

/// 写出一份确定性归档。
///
/// 条目按传入名称顺序写入（调用方已排序），全部 stored、固定时间戳、无目录条目、
/// 无 extra 字段，因此同样的文件集合得到逐字节相同的 ZIP。先写临时文件再改名，
/// 失败时不会留下可被当作成品的半截归档。
fn write_archive(output: &Path, root: &Path, names: &[String]) -> Outcome<()> {
    let temporary = output.with_extension("zip.tmp");
    let mut file = fs::File::create(&temporary)
        .map_err(|error| format!("无法创建 `{}`: {error}", temporary.display()))?;

    let mut entries: Vec<(String, u32, u64, u64)> = Vec::with_capacity(names.len());
    let mut offset = 0u64;
    for name in names {
        let source = to_os_path(root, std::slice::from_ref(name));
        let metadata =
            fs::symlink_metadata(&source).map_err(|error| format!("无法读取 `{name}`: {error}"))?;
        if !metadata.is_file() {
            return Err(format!("归档只能包含普通文件：{name}"));
        }
        let size = metadata.len();
        if size > u32::MAX as u64 {
            return Err(format!("`{name}` 超过 4 GiB，当前归档格式不支持"));
        }
        let crc = crc32_file(&source)?;
        let name_bytes = name.as_bytes();
        let name_len =
            u16::try_from(name_bytes.len()).map_err(|_| format!("归档条目名过长：{name}"))?;

        let mut header = Vec::with_capacity(30 + name_bytes.len());
        push_u32(&mut header, ZIP_LOCAL_HEADER);
        push_u16(&mut header, 20);
        push_u16(&mut header, ZIP_FLAG_UTF8);
        push_u16(&mut header, ZIP_METHOD_STORED);
        push_u16(&mut header, ZIP_DOS_TIME);
        push_u16(&mut header, ZIP_DOS_DATE);
        push_u32(&mut header, crc);
        push_u32(&mut header, size as u32);
        push_u32(&mut header, size as u32);
        push_u16(&mut header, name_len);
        push_u16(&mut header, 0);
        header.extend_from_slice(name_bytes);
        file.write_all(&header)
            .map_err(|error| format!("写入归档失败：{error}"))?;

        let mut source_file =
            fs::File::open(&source).map_err(|error| format!("无法打开 `{name}`: {error}"))?;
        let copied = io::copy(&mut source_file, &mut file)
            .map_err(|error| format!("写入归档条目 `{name}` 失败：{error}"))?;
        if copied != size {
            return Err(format!("归档条目 `{name}` 写入长度不符"));
        }

        entries.push((name.clone(), crc, size, offset));
        offset += 30 + name_bytes.len() as u64 + size;
    }

    let central_offset = offset;
    let mut central = Vec::new();
    for (name, crc, size, local_offset) in &entries {
        let name_bytes = name.as_bytes();
        let name_len =
            u16::try_from(name_bytes.len()).map_err(|_| format!("归档条目名过长：{name}"))?;
        push_u32(&mut central, ZIP_CENTRAL_HEADER);
        push_u16(&mut central, 20);
        push_u16(&mut central, 20);
        push_u16(&mut central, ZIP_FLAG_UTF8);
        push_u16(&mut central, ZIP_METHOD_STORED);
        push_u16(&mut central, ZIP_DOS_TIME);
        push_u16(&mut central, ZIP_DOS_DATE);
        push_u32(&mut central, *crc);
        push_u32(&mut central, *size as u32);
        push_u32(&mut central, *size as u32);
        push_u16(&mut central, name_len);
        push_u16(&mut central, 0);
        push_u16(&mut central, 0);
        push_u16(&mut central, 0);
        push_u16(&mut central, 0);
        push_u32(&mut central, 0);
        push_u32(
            &mut central,
            u32::try_from(*local_offset)
                .map_err(|_| "归档偏移超过 4 GiB，当前归档格式不支持".to_owned())?,
        );
        central.extend_from_slice(name_bytes);
    }
    file.write_all(&central)
        .map_err(|error| format!("写入归档中央目录失败：{error}"))?;

    let total = central_offset + central.len() as u64;
    if total > u32::MAX as u64 {
        return Err("归档总大小超过 4 GiB，当前归档格式不支持".to_owned());
    }
    let count =
        u16::try_from(entries.len()).map_err(|_| "归档条目过多，当前归档格式不支持".to_owned())?;
    let mut end = Vec::with_capacity(22);
    push_u32(&mut end, ZIP_END_OF_CENTRAL_DIRECTORY);
    push_u16(&mut end, 0);
    push_u16(&mut end, 0);
    push_u16(&mut end, count);
    push_u16(&mut end, count);
    push_u32(&mut end, central.len() as u32);
    push_u32(&mut end, central_offset as u32);
    push_u16(&mut end, 0);
    file.write_all(&end)
        .map_err(|error| format!("写入归档结束记录失败：{error}"))?;
    file.sync_all()
        .map_err(|error| format!("无法冲刷归档：{error}"))?;
    drop(file);

    fs::rename(&temporary, output).map_err(|error| {
        format!(
            "无法发布归档 `{}`: {error}；临时文件保留在 `{}`",
            output.display(),
            temporary.display()
        )
    })
}

/// 读取归档索引。只接受本工具写出的形状：无压缩、无加密、无 data descriptor、
/// 无 Zip64、无目录条目。宁可拒绝，也不用通用解压逻辑“尽量打开”。
fn read_archive_index(path: &Path) -> Outcome<Vec<ArchiveEntry>> {
    let mut file =
        fs::File::open(path).map_err(|error| format!("无法打开 `{}`: {error}", path.display()))?;
    let length = file
        .metadata()
        .map_err(|error| format!("无法读取 `{}` 大小: {error}", path.display()))?
        .len();
    if length < 22 {
        return Err(format!("`{}` 太小，不是 ZIP 归档", path.display()));
    }

    let tail_length = std::cmp::min(length, 22 + 65_535);
    file.seek(SeekFrom::Start(length - tail_length))
        .map_err(|error| format!("无法定位归档结尾：{error}"))?;
    let mut tail = vec![0u8; tail_length as usize];
    file.read_exact(&mut tail)
        .map_err(|error| format!("无法读取归档结尾：{error}"))?;

    let mut end_offset = None;
    for offset in (0..=tail.len() - 22).rev() {
        if le_u32(&tail, offset) == Ok(ZIP_END_OF_CENTRAL_DIRECTORY) {
            let comment = le_u16(&tail, offset + 20)? as usize;
            if offset + 22 + comment == tail.len() {
                end_offset = Some(offset);
                break;
            }
        }
    }
    let end_offset = end_offset.ok_or_else(|| format!("`{}` 缺少 ZIP 结束记录", path.display()))?;

    if le_u16(&tail, end_offset + 4)? != 0
        || le_u16(&tail, end_offset + 6)? != 0
        || le_u16(&tail, end_offset + 8)? != le_u16(&tail, end_offset + 10)?
    {
        return Err("归档是分卷 ZIP 或条目计数不一致；不支持".to_owned());
    }
    let count = le_u16(&tail, end_offset + 10)?;
    let central_size = le_u32(&tail, end_offset + 12)? as u64;
    let central_offset = le_u32(&tail, end_offset + 16)? as u64;
    if count == u16::MAX || central_size == u32::MAX as u64 || central_offset == u32::MAX as u64 {
        return Err("归档使用 Zip64 扩展；本工具不支持".to_owned());
    }
    if central_offset + central_size > length {
        return Err("归档中央目录越界，文件可能被截断".to_owned());
    }
    if central_size > MAX_METADATA_BYTES * 16 {
        return Err("归档中央目录异常大；拒绝解析".to_owned());
    }

    file.seek(SeekFrom::Start(central_offset))
        .map_err(|error| format!("无法定位归档中央目录：{error}"))?;
    let mut central = vec![0u8; central_size as usize];
    file.read_exact(&mut central)
        .map_err(|error| format!("无法读取归档中央目录：{error}"))?;

    let mut entries: Vec<ArchiveEntry> = Vec::with_capacity(count as usize);
    let mut position = 0usize;
    let mut names = BTreeSet::new();
    for _ in 0..count {
        if le_u32(&central, position)? != ZIP_CENTRAL_HEADER {
            return Err("归档中央目录记录签名错误".to_owned());
        }
        let flags = le_u16(&central, position + 8)?;
        let method = le_u16(&central, position + 10)?;
        let compressed = le_u32(&central, position + 20)? as u64;
        let size = le_u32(&central, position + 24)? as u64;
        let name_len = le_u16(&central, position + 28)? as usize;
        let extra_len = le_u16(&central, position + 30)? as usize;
        let comment_len = le_u16(&central, position + 32)? as usize;
        let local_offset = le_u32(&central, position + 42)? as u64;
        let name_start = position + 46;
        let name_end = name_start
            .checked_add(name_len)
            .ok_or_else(|| "归档条目名长度溢出".to_owned())?;
        if name_end > central.len() {
            return Err("归档中央目录条目名越界".to_owned());
        }
        let raw_name = std::str::from_utf8(&central[name_start..name_end])
            .map_err(|_| "归档条目名不是 UTF-8".to_owned())?;
        // ZIP 规范要求正斜杠，但 .NET Framework（PowerShell 5.1）与部分 Windows
        // 压缩工具会写反斜杠。归一化后再做同一套校验：`..`、盘符与绝对路径仍会被
        // 拒绝，所以接受两种分隔符不会放松路径边界。
        let name = raw_name.replace('\\', "/");

        if method != ZIP_METHOD_STORED {
            return Err(format!(
                "归档条目 `{name}` 使用压缩方法 {method}；本工具只接受不压缩条目"
            ));
        }
        if flags & 0x0001 != 0 || flags & 0x0040 != 0 {
            return Err(format!("归档条目 `{name}` 已加密；不支持"));
        }
        if flags & 0x0008 != 0 {
            return Err(format!("归档条目 `{name}` 使用 data descriptor；不支持"));
        }
        if compressed != size {
            return Err(format!(
                "归档条目 `{name}` 压缩与原始大小不一致；不是 stored 条目"
            ));
        }
        if size > u32::MAX as u64 {
            return Err(format!("归档条目 `{name}` 超过 4 GiB；不支持"));
        }
        if name.ends_with('/') {
            return Err(format!("归档含目录条目 `{name}`；本工具不接受"));
        }
        validate_package_path(&name).or_else(|_| {
            if name == MANIFEST_NAME || name == SUMS_NAME {
                Ok(())
            } else {
                Err(format!("归档条目名不合法：`{name}`"))
            }
        })?;
        if !names.insert(name.clone()) {
            return Err(format!("归档存在重复条目：`{name}`"));
        }

        entries.push(ArchiveEntry {
            name,
            size,
            local_offset,
        });
        position = name_end + extra_len + comment_len;
        if position > central.len() {
            return Err("归档中央目录越界".to_owned());
        }
    }

    Ok(entries)
}

/// 打开一个 stored 归档条目并返回其字节流。会再次核对本地头，防止中央目录与
/// 本地头被分别改写。
fn open_archive_entry(path: &Path, entry: &ArchiveEntry) -> Outcome<impl Read> {
    let mut file =
        fs::File::open(path).map_err(|error| format!("无法打开 `{}`: {error}", path.display()))?;
    file.seek(SeekFrom::Start(entry.local_offset))
        .map_err(|error| format!("无法定位归档条目 `{}`: {error}", entry.name))?;
    let mut header = [0u8; 30];
    file.read_exact(&mut header)
        .map_err(|error| format!("无法读取归档条目头 `{}`: {error}", entry.name))?;
    if le_u32(&header, 0)? != ZIP_LOCAL_HEADER {
        return Err(format!("归档条目 `{}` 本地头签名错误", entry.name));
    }
    if le_u16(&header, 8)? != ZIP_METHOD_STORED {
        return Err(format!("归档条目 `{}` 不是 stored 条目", entry.name));
    }
    let name_len = le_u16(&header, 26)? as u64;
    let extra_len = le_u16(&header, 28)? as u64;
    let mut name = vec![0u8; name_len as usize];
    file.read_exact(&mut name)
        .map_err(|error| format!("无法读取归档条目名 `{}`: {error}", entry.name))?;
    let local_name = std::str::from_utf8(&name)
        .map_err(|_| format!("归档条目 `{}` 的本地头名称不是 UTF-8", entry.name))?;
    // 与中央目录同样归一化：反斜杠只当作分隔符，不代表路径可以穿越。
    if local_name.replace('\\', "/") != entry.name {
        return Err(format!(
            "归档条目 `{}` 本地头名称与中央目录不一致",
            entry.name
        ));
    }
    file.seek(SeekFrom::Current(extra_len as i64))
        .map_err(|error| format!("无法定位归档条目数据 `{}`: {error}", entry.name))?;
    Ok(file.take(entry.size))
}

// ---------------------------------------------------------------------------
// 摘要与字节工具
// ---------------------------------------------------------------------------

/// 流式读取并计算 SHA-256，返回（字节数，小写十六进制摘要）。
fn hash_file(path: &Path) -> Outcome<(u64, String)> {
    let file =
        fs::File::open(path).map_err(|error| format!("无法读取 `{}`: {error}", path.display()))?;
    hash_reader(file)
}

fn hash_reader(reader: impl Read) -> Outcome<(u64, String)> {
    let mut reader = reader;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 128 * 1024];
    let mut total = 0u64;
    loop {
        let read = reader
            .read(&mut buffer)
            .map_err(|error| format!("读取失败：{error}"))?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
        total += read as u64;
    }
    Ok((total, hex_lower(&hasher.finalize())))
}

fn hash_bytes(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex_lower(&hasher.finalize())
}

/// 手写十六进制而不是 `format!`：`unused_must_use` 为 deny，逐字节查表更直接。
fn hex_lower(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        text.push(DIGITS[(byte >> 4) as usize] as char);
        text.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    text
}

fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// CRC-32（IEEE）只用于让通用解压器接受归档；真正的完整性依据是清单里的
/// SHA-256。两者都在写入时计算，读取时只需 SHA-256。
fn crc32_file(path: &Path) -> Outcome<u32> {
    let table = crc32_table();
    let mut file =
        fs::File::open(path).map_err(|error| format!("无法读取 `{}`: {error}", path.display()))?;
    let mut crc = 0xffff_ffffu32;
    let mut buffer = vec![0u8; 128 * 1024];
    loop {
        let read = file
            .read(&mut buffer)
            .map_err(|error| format!("读取 `{}` 失败：{error}", path.display()))?;
        if read == 0 {
            break;
        }
        for byte in &buffer[..read] {
            crc = (crc >> 8) ^ table[((crc ^ u32::from(*byte)) & 0xff) as usize];
        }
    }
    Ok(!crc)
}

fn crc32_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    for (index, slot) in table.iter_mut().enumerate() {
        let mut value = index as u32;
        for _ in 0..8 {
            value = if value & 1 != 0 {
                0xedb8_8320 ^ (value >> 1)
            } else {
                value >> 1
            };
        }
        *slot = value;
    }
    table
}

fn push_u16(buffer: &mut Vec<u8>, value: u16) {
    buffer.extend_from_slice(&value.to_le_bytes());
}

fn push_u32(buffer: &mut Vec<u8>, value: u32) {
    buffer.extend_from_slice(&value.to_le_bytes());
}

fn le_u16(data: &[u8], offset: usize) -> Outcome<u16> {
    let slice = data
        .get(offset..offset + 2)
        .ok_or_else(|| "归档结构越界".to_owned())?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn le_u32(data: &[u8], offset: usize) -> Outcome<u32> {
    let slice = data
        .get(offset..offset + 4)
        .ok_or_else(|| "归档结构越界".to_owned())?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

/// 把正斜杠相对路径段还原成平台路径。分段拼接而不是字符串替换，避免把文件名里
/// 的反斜杠或盘符当成新的路径层。
fn to_os_path(root: &Path, relative: &[String]) -> PathBuf {
    let mut path = root.to_path_buf();
    for segment in relative {
        path.push(segment);
    }
    path
}

/// 先写同目录临时文件再改名：写入失败不会留下“看起来正常”的半个清单。
fn write_metadata(path: &Path, text: &str) -> Outcome<()> {
    let temporary = path.with_extension(format!("tmp-{}", std::process::id()));
    fs::write(&temporary, text.as_bytes())
        .map_err(|error| format!("无法写入 `{}`: {error}", temporary.display()))?;
    fs::rename(&temporary, path).map_err(|error| format!("无法发布 `{}`: {error}", path.display()))
}

fn copy_file(source: &Path, destination: &Path) -> Outcome<()> {
    fs::copy(source, destination).map(|_| ()).map_err(|error| {
        format!(
            "无法复制 `{}` -> `{}`: {error}",
            source.display(),
            destination.display()
        )
    })
}

fn is_reparse_point(_metadata: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        _metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    }
    #[cfg(not(windows))]
    {
        false
    }
}

// ---------------------------------------------------------------------------
// 测试
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static TEMP_COUNTER: AtomicUsize = AtomicUsize::new(0);

    /// 测试只写系统临时目录，并且每个用例独占一个根：不碰已安装程序、注册表、
    /// 真实用户数据，也不会因为并发运行互相覆盖。
    struct TempRoot {
        path: PathBuf,
    }

    impl TempRoot {
        fn new(label: &str) -> Self {
            let unique = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = env::temp_dir().join(format!(
                "taovm-xtask-windows-package-{label}-{}-{unique}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).expect("测试临时根应可创建");
            TempRoot { path }
        }

        fn join(&self, relative: &str) -> PathBuf {
            self.path.join(relative)
        }
    }

    impl Drop for TempRoot {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn repo_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("xtask 应位于仓库根目录下")
            .to_path_buf()
    }

    /// 造三个带 `MZ` 头的假可执行文件：打包器只检查 PE 头，因此不必构建真实
    /// release 产物（本轮禁止完整 release 构建）。
    fn fake_binaries(root: &TempRoot) -> PathBuf {
        let directory = root.join("bin");
        fs::create_dir_all(&directory).expect("假二进制目录");
        for name in BINARIES {
            let mut bytes = b"MZ".to_vec();
            bytes.extend_from_slice(name.as_bytes());
            bytes.resize(4096, 0x5a);
            fs::write(directory.join(name), bytes).expect("假二进制写入");
        }
        directory
    }

    fn pack_fixture(root: &TempRoot, out_name: &str, version: &str) -> Artifacts {
        let binaries = fake_binaries(root);
        pack_artifacts(
            &repo_root(),
            &binaries,
            &root.join(out_name),
            version,
            false,
        )
        .expect("夹具包应生成成功")
    }

    /// 复制一份包目录用于篡改，避免破坏夹具本体。
    fn copy_directory(source: &Path, destination: &Path) {
        fs::create_dir_all(destination).expect("目标目录");
        for entry in fs::read_dir(source).expect("读取源目录").flatten() {
            let target = destination.join(entry.file_name());
            if entry.path().is_dir() {
                copy_directory(&entry.path(), &target);
            } else {
                fs::copy(entry.path(), target).expect("复制文件");
            }
        }
    }

    fn read_json(path: &Path) -> Manifest {
        serde_json::from_str(&fs::read_to_string(path).expect("读取清单")).expect("解析清单")
    }

    fn write_json(path: &Path, manifest: &Manifest) {
        fs::write(path, manifest_json(manifest).expect("序列化清单")).expect("写回清单");
    }

    fn rewrite_sums(root: &Path) {
        let digest = hash_file(&root.join(MANIFEST_NAME)).expect("清单摘要").1;
        fs::write(root.join(SUMS_NAME), sums_text(&digest)).expect("写回摘要");
    }

    #[test]
    /// SHA-256 是整套完整性判定的基础。用 FIPS 180-4 的公开向量做一次金丝雀，
    /// 确保我们算的确实是 SHA-256，而不是某个长度相同的东西。
    fn hash_matches_published_vectors() {
        assert_eq!(
            hash_bytes(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hash_bytes(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    /// CRC-32 是给通用解压器看的，写错会让用户拿到“打不开的包”。用标准向量固定。
    fn crc32_matches_the_standard_vector() {
        let root = TempRoot::new("crc");
        let path = root.join("vector.bin");
        fs::write(&path, b"123456789").expect("写入向量");
        assert_eq!(crc32_file(&path).expect("CRC"), 0xcbf4_3926);
    }

    #[test]
    /// 打包两次必须得到逐字节相同的清单、摘要与归档：这是“重建后哈希不变”的
    /// 基础，也是确定性 ZIP 写法的回归检查。
    fn packing_is_deterministic() {
        let root = TempRoot::new("deterministic");
        let first = pack_fixture(&root, "out-a", "0.1.0");
        let second = pack_fixture(&root, "out-b", "0.1.0");

        assert_eq!(
            fs::read(first.directory.join(MANIFEST_NAME)).expect("清单 A"),
            fs::read(second.directory.join(MANIFEST_NAME)).expect("清单 B")
        );
        assert_eq!(
            fs::read(first.directory.join(SUMS_NAME)).expect("摘要 A"),
            fs::read(second.directory.join(SUMS_NAME)).expect("摘要 B")
        );
        assert_eq!(
            fs::read(&first.archive).expect("归档 A"),
            fs::read(&second.archive).expect("归档 B"),
            "同样的输入应产生同样的归档字节"
        );
        assert_eq!(first.archive_sha256, second.archive_sha256);
        assert_eq!(
            first.verification.manifest_sha256,
            second.verification.manifest_sha256
        );
    }

    #[test]
    /// 生成的包目录、归档与旁挂摘要必须都能通过同一套校验，且构建标识是清单
    /// 摘要前缀、签名状态是未签名。
    fn generated_package_verifies_as_directory_and_archive() {
        let root = TempRoot::new("generated");
        let artifacts = pack_fixture(&root, "out", "0.1.0");

        let from_directory = verify_target(&artifacts.directory, true).expect("目录校验");
        let from_archive = verify_target(&artifacts.archive, true).expect("归档校验（含旁挂摘要）");
        assert_eq!(from_directory.manifest_sha256, from_archive.manifest_sha256);
        assert_eq!(from_directory.build_id, from_archive.build_id);
        assert_eq!(from_directory.build_id.len(), BUILD_ID_LEN);
        assert_eq!(
            from_directory.build_id,
            from_directory.manifest_sha256[..BUILD_ID_LEN]
        );
        assert_eq!(from_directory.signature.status, "unsigned");
        assert!(!from_directory.signature.reason.is_empty());
        assert_eq!(
            from_directory.files,
            BINARIES.len() + TOOL_SCRIPTS.len() + 1
        );

        let note = fs::read_to_string(artifacts.directory.join(INSTALL_NOTE)).expect("安装说明");
        assert!(note.contains("0.1.0"), "安装说明应写明版本：{note}");
        assert!(note.contains("未签名"), "安装说明应写明签名状态：{note}");
        assert!(note.contains("install-user.ps1 -AllowUnsigned"));
        // 安装说明里的回退命令必须能直接跑通：未签名包的回退同样要求显式确认。
        assert!(
            note.contains("rollback-user.ps1 -AllowUnsigned"),
            "安装说明的回退命令缺少 -AllowUnsigned：{note}"
        );
        assert!(note.contains("uninstall-user.ps1\n"));
        assert!(
            note.contains(".zip.sha256"),
            "安装说明应提醒旁挂摘要：{note}"
        );

        let sidecar = fs::read_to_string(&artifacts.sidecar).expect("旁挂摘要");
        assert!(sidecar.starts_with(&artifacts.archive_sha256));
        assert!(sidecar.contains("TaoVM-0.1.0-windows-x64.zip"));
    }

    #[test]
    /// 必需载荷集合必须与打包器实际写出的组件一致；两边一旦漂移，包会自证“缺文件”
    /// 或安装侧会拒绝自己生成的包。
    fn required_payload_matches_the_components_the_packer_writes() {
        let mut expected: Vec<String> = BINARIES
            .iter()
            .map(|name| format!("payload/bin/{name}"))
            .collect();
        expected.push(INSTALL_NOTE.to_owned());
        expected.extend(TOOL_SCRIPTS.iter().map(|name| format!("tools/{name}")));
        expected.sort();
        let mut required: Vec<String> = REQUIRED_PAYLOAD
            .iter()
            .map(|path| (*path).to_owned())
            .collect();
        required.sort();
        assert_eq!(required, expected);
    }

    #[test]
    /// 未签名包需要显式接受：默认拒绝并说明原因，加开关后才通过。这条路径是
    /// “不把未签名开发包当可信发布物”的唯一入口。
    fn unsigned_package_requires_explicit_acceptance() {
        let root = TempRoot::new("unsigned");
        let artifacts = pack_fixture(&root, "out", "0.1.0");
        let source = Source::Directory(artifacts.directory.clone());

        let refusal = verify_source(&source, false).expect_err("未签名包默认应被拒绝");
        assert!(
            refusal.contains("未签名"),
            "拒绝原因应说明未签名：{refusal}"
        );
        assert!(refusal.contains("--allow-unsigned"));
        verify_source(&source, true).expect("显式接受后应通过");
    }

    #[test]
    /// 改一个字节的载荷必须被点名拒绝；这验证的是“清单描述真实内容”，而不是
    /// 只验证清单自身内部一致。
    fn tampered_payload_is_rejected() {
        let root = TempRoot::new("tamper-payload");
        let artifacts = pack_fixture(&root, "out", "0.1.0");
        let copy = root.join("copy");
        copy_directory(&artifacts.directory, &copy);

        let target = copy.join("payload").join("bin").join("taovm-cli.exe");
        let mut bytes = fs::read(&target).expect("读取载荷");
        bytes[16] ^= 0xff;
        fs::write(&target, bytes).expect("写回载荷");

        let error = verify_source(&Source::Directory(copy), true).expect_err("篡改应被拒绝");
        assert!(error.contains("哈希不符"), "错误应指向哈希：{error}");
        assert!(
            error.contains("taovm-cli.exe"),
            "错误应点名被改的文件：{error}"
        );
    }

    #[test]
    /// 改清单里的摘要而不改文件：摘要表与清单互相印证，必须报“清单摘要不匹配”。
    fn tampered_manifest_is_rejected_by_the_sums_file() {
        let root = TempRoot::new("tamper-manifest");
        let artifacts = pack_fixture(&root, "out", "0.1.0");
        let copy = root.join("copy");
        copy_directory(&artifacts.directory, &copy);

        let manifest_path = copy.join(MANIFEST_NAME);
        let mut manifest = read_json(&manifest_path);
        manifest.payload[0].sha256 = "0".repeat(64);
        write_json(&manifest_path, &manifest);

        let error = verify_source(&Source::Directory(copy), true).expect_err("清单篡改应被拒绝");
        assert!(
            error.contains("摘要不匹配"),
            "错误应说明摘要表与清单不一致：{error}"
        );
    }

    #[test]
    /// 往包里塞一个清单没记录的文件必须被拒绝：注入的可执行文件不能搭车安装。
    fn injected_file_is_rejected() {
        let root = TempRoot::new("injected");
        let artifacts = pack_fixture(&root, "out", "0.1.0");
        let copy = root.join("copy");
        copy_directory(&artifacts.directory, &copy);
        fs::write(
            copy.join("payload").join("bin").join("extra.dll"),
            b"MZ-injected",
        )
        .expect("注入文件");

        let error = verify_source(&Source::Directory(copy), true).expect_err("注入应被拒绝");
        assert!(
            error.contains("未记录的文件"),
            "错误应说明存在未记录文件：{error}"
        );
        assert!(error.contains("extra.dll"));
    }

    #[test]
    /// 清单里的路径穿越在结构校验阶段就被拒绝，安装侧不必先解包才能发现。
    fn path_traversal_in_manifest_is_rejected() {
        let root = TempRoot::new("traversal");
        let artifacts = pack_fixture(&root, "out", "0.1.0");
        let copy = root.join("copy");
        copy_directory(&artifacts.directory, &copy);

        let manifest_path = copy.join(MANIFEST_NAME);
        let mut manifest = read_json(&manifest_path);
        manifest.payload[0].path = "payload/../../escape.exe".to_owned();
        write_json(&manifest_path, &manifest);
        rewrite_sums(&copy);

        let error = verify_source(&Source::Directory(copy), true).expect_err("路径穿越应被拒绝");
        assert!(
            error.contains("非法片段"),
            "错误应说明路径片段非法：{error}"
        );
    }

    #[test]
    /// `SHA256SUMS` 只允许记录清单本身；多记一个文件意味着把完整性判断移交给
    /// 另一份可被同样改写的东西。
    fn sums_with_unexpected_entries_are_rejected() {
        let error =
            parse_sums(format!("{}  payload/bin/taovm-cli.exe\n", "a".repeat(64)).as_bytes())
                .expect_err("未预期条目应被拒绝");
        assert!(error.contains("未预期条目"), "{error}");
        let duplicated = parse_sums(
            format!(
                "{digest}  manifest.json\n{digest}  manifest.json\n",
                digest = "b".repeat(64)
            )
            .as_bytes(),
        )
        .expect_err("重复条目应被拒绝");
        assert!(duplicated.contains("重复记录"), "{duplicated}");
    }

    #[test]
    /// 归档条目被改成“压缩”或带 data descriptor 时必须拒绝：本工具只认识自己
    /// 写出的形状，通用解压语义会让校验结论变得不可预期。
    fn archive_with_a_compressed_entry_is_rejected() {
        let root = TempRoot::new("archive-method");
        let artifacts = pack_fixture(&root, "out", "0.1.0");
        let copy = root.join("TaoVM-0.1.0-windows-x64.zip");
        fs::copy(&artifacts.archive, &copy).expect("复制归档");

        let mut bytes = fs::read(&copy).expect("读取归档");
        let position = find_signature(&bytes, ZIP_CENTRAL_HEADER).expect("中央目录签名");
        bytes[position + 10] = 8; // 把 stored 改成 deflate
        fs::write(&copy, bytes).expect("写回归档");

        let error = Source::open(&copy).err().expect("打开归档时应拒绝压缩条目");
        assert!(error.contains("压缩方法"), "{error}");
    }

    #[test]
    /// 归档被截断时必须明确拒绝，而不是读出半个包。
    fn truncated_archive_is_rejected() {
        let root = TempRoot::new("archive-truncated");
        let artifacts = pack_fixture(&root, "out", "0.1.0");
        let copy = root.join("short.zip");
        let bytes = fs::read(&artifacts.archive).expect("读取归档");
        fs::write(&copy, &bytes[..bytes.len() / 2]).expect("写回截断归档");

        let error = Source::open(&copy).err().expect("截断归档应被拒绝");
        assert!(
            error.contains("结束记录") || error.contains("越界"),
            "错误应说明归档不完整：{error}"
        );
    }

    #[test]
    /// `--force` 只能在确认目标是本工具生成的包目录时替换；无关目录必须拒绝，
    /// 避免一个打包命令把用户数据当输出删掉。
    fn force_never_deletes_a_foreign_directory() {
        let root = TempRoot::new("force-foreign");
        let out = root.join("out");
        let destination = out.join("TaoVM-0.1.0-windows-x64");
        fs::create_dir_all(&destination).expect("外部目录");
        fs::write(destination.join("keep.txt"), b"user data").expect("写入标记");

        let error = pack_artifacts(&repo_root(), &fake_binaries(&root), &out, "0.1.0", true)
            .expect_err("--force 不应删除无关目录");
        assert!(error.contains("不是本工具生成的包目录"), "{error}");
        assert!(
            destination.join("keep.txt").is_file(),
            "无关目录必须原样保留"
        );
    }

    #[test]
    /// 默认拒绝覆盖既有产物，并提示不要猜；显式 `--force` 才替换自己的包。
    fn existing_output_requires_force() {
        let root = TempRoot::new("existing");
        let out = root.join("out");
        let first = pack_artifacts(&repo_root(), &fake_binaries(&root), &out, "0.1.0", false)
            .expect("首次打包");
        let error = pack_artifacts(&repo_root(), &fake_binaries(&root), &out, "0.1.0", false)
            .expect_err("重复打包应要求 --force");
        assert!(error.contains("--force"), "{error}");

        let second = pack_artifacts(&repo_root(), &fake_binaries(&root), &out, "0.1.0", true)
            .expect("--force 应替换自己的包");
        assert_eq!(
            first.verification.manifest_sha256,
            second.verification.manifest_sha256
        );
        let leftover = fs::read_dir(&out)
            .expect("输出目录可读")
            .flatten()
            .filter(|entry| {
                let name = entry.file_name().to_string_lossy().into_owned();
                name.starts_with(".staging-") || name.starts_with(".previous-")
            })
            .count();
        assert_eq!(leftover, 0, "成功后不应留下暂存或备份目录");
    }

    /// `--force` 重新打包失败时不能把上一次可用的包弄丢：旧目录、归档与旁挂摘要
    /// 在整套新产物全部校验通过前都不动。
    #[test]
    fn failed_force_repack_keeps_the_previous_package() {
        let root = TempRoot::new("force-failure");
        let out = root.join("out");
        let first = pack_artifacts(&repo_root(), &fake_binaries(&root), &out, "0.1.0", false)
            .expect("首次打包");
        let old_zip = fs::read(&first.archive).expect("旧归档");
        let old_sidecar = fs::read(&first.sidecar).expect("旧旁挂摘要");

        let broken = fake_binaries(&root);
        fs::remove_file(broken.join("taovm-cli.exe")).expect("删除 cli");
        let error = pack_artifacts(&repo_root(), &broken, &out, "0.1.0", true)
            .expect_err("缺少入口时 --force 重打应失败");
        assert!(error.contains("taovm-cli.exe"), "{error}");

        let verification = verify_target(&first.directory, true).expect("失败后旧包应保持完整");
        assert_eq!(
            verification.manifest_sha256,
            first.verification.manifest_sha256
        );
        verify_target(&first.archive, true).expect("失败后旧归档与旁挂摘要应保持完整");
        assert_eq!(fs::read(&first.archive).expect("旧归档"), old_zip);
        assert_eq!(fs::read(&first.sidecar).expect("旧旁挂摘要"), old_sidecar);
        let leftovers = fs::read_dir(&out)
            .expect("输出目录可读")
            .flatten()
            .filter(|entry| {
                let name = entry.file_name().to_string_lossy().into_owned();
                name.starts_with(".staging-") || name.starts_with(".previous-")
            })
            .count();
        assert_eq!(leftovers, 0, "失败后不应留下暂存或备份目录");
    }

    #[test]
    /// `--force` 遇到“归档路径已被一个目录占用”时必须拒绝且不动旧包：旧目录、
    /// 旧旁挂摘要与那个占用目录都保持原样（不能因为一次重打包去清理异物）。
    fn occupied_archive_path_keeps_the_previous_package() {
        let root = TempRoot::new("occupied-archive");
        let out = root.join("out");
        let first = pack_artifacts(&repo_root(), &fake_binaries(&root), &out, "0.1.0", false)
            .expect("首次打包");
        let old_sidecar = fs::read(&first.sidecar).expect("旧旁挂摘要");

        fs::remove_file(&first.archive).expect("移走旧归档");
        fs::create_dir_all(&first.archive).expect("占用归档路径");
        fs::write(first.archive.join("occupied.txt"), b"foreign").expect("写入标记");

        let error = pack_artifacts(&repo_root(), &fake_binaries(&root), &out, "0.1.0", true)
            .expect_err("归档路径被目录占用时应拒绝");
        assert!(error.contains("已被占用"), "{error}");

        let verification = verify_target(&first.directory, true).expect("旧包目录仍应完整可校验");
        assert_eq!(
            verification.manifest_sha256,
            first.verification.manifest_sha256
        );
        assert_eq!(fs::read(&first.sidecar).expect("旧旁挂摘要"), old_sidecar);
        assert!(
            first.archive.join("occupied.txt").is_file(),
            "占用的目录不应被清理"
        );
        let leftovers = fs::read_dir(&out)
            .expect("输出目录可读")
            .flatten()
            .filter(|entry| {
                let name = entry.file_name().to_string_lossy().into_owned();
                name.starts_with(".staging-") || name.starts_with(".previous-")
            })
            .count();
        assert_eq!(leftovers, 0);
    }

    #[test]
    /// 删掉随包脚本（例如回退脚本）再重写清单与摘要：清单自洽，但必需文件集合缺
    /// 一项，必须拒绝——否则用户装完才发现不能回退。
    fn required_component_cannot_be_dropped_by_rewriting_the_manifest() {
        let root = TempRoot::new("required");
        let artifacts = pack_fixture(&root, "out", "0.1.0");
        let copy = root.join("copy");
        copy_directory(&artifacts.directory, &copy);

        fs::remove_file(copy.join("tools").join("rollback-user.ps1")).expect("删除回退脚本");
        let manifest_path = copy.join(MANIFEST_NAME);
        let mut manifest = read_json(&manifest_path);
        manifest
            .payload
            .retain(|entry| entry.path != "tools/rollback-user.ps1");
        write_json(&manifest_path, &manifest);
        rewrite_sums(&copy);

        let error = verify_target(&copy, true).expect_err("缺必需文件应被拒绝");
        assert!(error.contains("缺少必需文件"), "{error}");
        assert!(error.contains("tools/rollback-user.ps1"), "{error}");
    }

    #[test]
    /// 清单里塞进规定以外的文件（即使文件真实存在、摘要正确）也必须拒绝：文件
    /// 集合是固定契约，不能靠重写清单扩张。
    fn unexpected_payload_entry_is_rejected() {
        let root = TempRoot::new("unexpected-entry");
        let artifacts = pack_fixture(&root, "out", "0.1.0");
        let copy = root.join("copy");
        copy_directory(&artifacts.directory, &copy);
        let extra = copy.join("payload").join("bin").join("extra.dll");
        fs::write(&extra, b"MZ-extra").expect("写入额外文件");
        let (size, sha256) = hash_file(&extra).expect("计算摘要");
        let manifest_path = copy.join(MANIFEST_NAME);
        let mut manifest = read_json(&manifest_path);
        manifest.payload.push(PayloadEntry {
            path: "payload/bin/extra.dll".to_owned(),
            size,
            sha256,
        });
        manifest
            .payload
            .sort_by(|left, right| left.path.cmp(&right.path));
        write_json(&manifest_path, &manifest);
        rewrite_sums(&copy);

        let error = verify_target(&copy, true).expect_err("未规定文件应被拒绝");
        assert!(error.contains("未规定的文件"), "{error}");
    }

    #[test]
    /// 归档校验必须核对 `.zip.sha256`：删掉旁挂文件、只改 ZIP 的中央目录字段（清单
    /// 与载荷仍自洽）都要拒绝；这正是一次“内容校验过、归档校验不过”的回归。
    fn archive_sidecar_is_required_and_checked() {
        let root = TempRoot::new("sidecar");
        let artifacts = pack_fixture(&root, "out", "0.1.0");

        let bare = root.join("bare");
        fs::create_dir_all(&bare).expect("目录");
        let bare_zip = bare.join("TaoVM-0.1.0-windows-x64.zip");
        fs::copy(&artifacts.archive, &bare_zip).expect("复制归档");
        let error = verify_target(&bare_zip, true).expect_err("缺旁挂摘要应被拒绝");
        assert!(error.contains("旁挂文件"), "{error}");

        let edited = root.join("edited");
        fs::create_dir_all(&edited).expect("目录");
        let edited_zip = edited.join("TaoVM-0.1.0-windows-x64.zip");
        let mut bytes = fs::read(&artifacts.archive).expect("读取归档");
        let position = find_signature(&bytes, ZIP_CENTRAL_HEADER).expect("中央目录签名");
        bytes[position + 4] ^= 0x01; // version made by：不改条目与内容
        fs::write(&edited_zip, &bytes).expect("写回归档");
        fs::copy(
            &artifacts.sidecar,
            edited.join("TaoVM-0.1.0-windows-x64.zip.sha256"),
        )
        .expect("复制旁挂摘要");

        // 清单与载荷本身仍自洽（证明拒绝确实来自旁挂摘要，而不是内容校验失败）。
        verify_source(&Source::open(&edited_zip).expect("打开归档"), true)
            .expect("只改中央目录版本字节时内容仍自洽");
        let error = verify_target(&edited_zip, true).expect_err("归档字节被改应被拒绝");
        assert!(error.contains("归档摘要不匹配"), "{error}");

        let renamed = root.join("renamed");
        fs::create_dir_all(&renamed).expect("目录");
        let renamed_zip = renamed.join("other.zip");
        fs::copy(&artifacts.archive, &renamed_zip).expect("复制归档");
        fs::write(
            renamed.join("other.zip.sha256"),
            format!(
                "{}  TaoVM-0.1.0-windows-x64.zip\n",
                artifacts.archive_sha256
            ),
        )
        .expect("写旁挂摘要");
        let error = verify_target(&renamed_zip, true).expect_err("旁挂文件名不符应被拒绝");
        assert!(error.contains("不一致"), "{error}");
    }

    #[test]
    /// 安装侧会拒绝的版本号不能被打成包：`--version -1` 必须在打包阶段就失败，
    /// 而不是产出一个永远装不上的归档。
    fn pack_rejects_versions_the_installer_would_refuse() {
        let root = TempRoot::new("bad-version-pack");
        let out = root.join("out");
        for version in ["-1", "_x", "+1"] {
            let error = pack_artifacts(&repo_root(), &fake_binaries(&root), &out, version, false)
                .expect_err("安装侧会拒绝的版本号不应能打包");
            assert!(error.contains("版本号"), "{error}");
            assert!(
                !out.join(format!("TaoVM-{version}-windows-x64")).exists(),
                "失败后不应留下包目录：{version}"
            );
        }
    }

    #[test]
    /// 缺少 PE 头的文件不能进包：最常见的事故是把 debug 产物或占位文件当 release。
    fn non_pe_binary_is_rejected() {
        let root = TempRoot::new("non-pe");
        let binaries = fake_binaries(&root);
        fs::write(binaries.join("taovm-cli.exe"), b"#!/bin/sh\n").expect("坏文件");

        let error = pack_artifacts(&repo_root(), &binaries, &root.join("out"), "0.1.0", false)
            .expect_err("非 PE 文件应被拒绝");
        assert!(error.contains("MZ"), "{error}");
    }

    #[test]
    /// 缺少任何入口可执行文件都必须报错，而不是产出只含两个程序的包。
    fn missing_binary_is_rejected() {
        let root = TempRoot::new("missing-binary");
        let binaries = fake_binaries(&root);
        fs::remove_file(binaries.join("taovm-mcp.exe")).expect("删除 mcp");

        let error = pack_artifacts(&repo_root(), &binaries, &root.join("out"), "0.1.0", false)
            .expect_err("缺少入口应被拒绝");
        assert!(error.contains("taovm-mcp.exe"), "{error}");
    }

    #[test]
    /// 版本号与包内路径是安装目录名的输入，任何分隔符或相对片段都必须拒绝。
    fn version_and_path_validation_rejects_unsafe_values() {
        for version in [
            "",
            "..",
            "0.1.0/../x",
            "0.1.0 x",
            "0.1.0\\x",
            "a".repeat(33).as_str(),
            // 首字符必须是字母或数字：PowerShell 侧同样拒绝，两侧规则必须一致，
            // 否则 Rust 能打出永远装不上的包（例如 `-1`、`_x`）。
            "-1",
            "_x",
            "+1",
            ".1",
            "-0.1.0",
            "0.1..0",
        ] {
            assert!(
                validate_version(version).is_err(),
                "版本号 `{version}` 不应通过"
            );
        }
        for version in ["0.1.0", "0.1.0-beta.1", "1.2.3+build_7", "1"] {
            validate_version(version).expect("合法版本号应通过");
        }

        for path in [
            "",
            "../manifest.json",
            "payload/../../escape.exe",
            "payload\\bin\\taovm-cli.exe",
            "C:/payload/x.exe",
            "payload//x.exe",
            "/payload/x.exe",
            "docs/x.txt",
            "payload/./x.exe",
            // Windows 会静默去掉片段结尾的空格与点：`.. ` 等价 `..`，`x.` 等价 `x`。
            "payload/bin/.. /x.exe",
            "payload/bin/.. . /x.exe",
            "payload/bin/taovm-cli.exe ",
            "payload/bin/taovm-cli.exe.",
            "payload/bin/ . /x.exe",
            // 保留设备名与 Windows 不允许的字符。
            "payload/CON",
            "payload/nul.txt",
            "payload/bin/COM1",
            "payload/bin/a<b>.exe",
            "payload/bin/a|b.exe",
            "payload/bin/a?b.exe",
        ] {
            assert!(
                validate_package_path(path).is_err(),
                "路径 `{path}` 不应通过"
            );
        }
        for path in [
            "payload/bin/taovm-cli.exe",
            "payload/share/INSTALL.txt",
            "tools/install-user.ps1",
        ] {
            validate_package_path(path).expect("合法包内路径应通过");
        }
    }

    #[test]
    /// 安装侧脚本是最容易被“顺手改一下”的部分。这里把禁止的能力钉成静态规则：
    /// 不写注册表、不联网、不建计划任务、不写本机绝对用户路径。
    fn packaging_scripts_avoid_registry_network_and_user_paths() {
        let directory = repo_root().join("packaging").join("windows");
        for name in TOOL_SCRIPTS {
            let path = directory.join(name);
            assert!(
                path.is_file(),
                "缺少随包脚本 `{}`；打包会失败",
                path.display()
            );
            let text = fs::read_to_string(&path).expect("脚本应是 UTF-8");
            assert!(
                text.len() > 512,
                "`{name}` 只有 {} 字节，疑似占位文件",
                text.len()
            );
            let lowered = text.to_ascii_lowercase();
            for forbidden in [
                "hklm:",
                "hkcu:",
                "registry::",
                "reg add",
                "reg.exe",
                "new-itemproperty",
                "set-itemproperty",
                "schtasks",
                "new-service",
                "setx ",
                "netsh ",
                "invoke-webrequest",
                "invoke-restmethod",
                "downloadstring",
                "start-bitstransfer",
                "c:\\users\\",
            ] {
                assert!(
                    !lowered.contains(forbidden),
                    "`{name}` 含被禁止的能力 `{forbidden}`；安装脚本必须只做用户级文件操作"
                );
            }
        }
    }

    #[test]
    /// 归档读取只接受 `.zip`；其它文件类型应给出明确提示，而不是尝试解析。
    fn verify_rejects_unknown_source_types() {
        let root = TempRoot::new("unknown-source");
        let path = root.join("package.txt");
        fs::write(&path, b"not a package").expect("写入文本");
        let error = Source::open(&path).err().expect("非 zip 应被拒绝");
        assert!(error.contains("只接受包目录或 .zip"), "{error}");
    }

    /// 在字节流里找第一个签名位置：测试用，避免为了改一个字段引入解析器。
    fn find_signature(bytes: &[u8], signature: u32) -> Option<usize> {
        let needle = signature.to_le_bytes();
        bytes
            .windows(needle.len())
            .position(|window| window == needle)
    }

    /// 把归档里每个条目名里的 `/` 换成 `\`，模拟 PowerShell 5.1 与部分 Windows
    /// 压缩工具写出的归档。长度不变，因此只改名字字节，不动其它结构。
    fn rewrite_separators_to_backslash(bytes: &mut [u8]) {
        let mut end = None;
        for offset in (0..=bytes.len() - 22).rev() {
            if le_u32(bytes, offset).unwrap() == ZIP_END_OF_CENTRAL_DIRECTORY {
                let comment = le_u16(bytes, offset + 20).unwrap() as usize;
                if offset + 22 + comment == bytes.len() {
                    end = Some(offset);
                    break;
                }
            }
        }
        let end = end.expect("归档结束记录");
        let count = le_u16(bytes, end + 10).unwrap();
        let mut position = le_u32(bytes, end + 16).unwrap() as usize;
        for _ in 0..count {
            let name_len = le_u16(bytes, position + 28).unwrap() as usize;
            let extra_len = le_u16(bytes, position + 30).unwrap() as usize;
            let comment_len = le_u16(bytes, position + 32).unwrap() as usize;
            let local_offset = le_u32(bytes, position + 42).unwrap() as usize;
            for byte in &mut bytes[position + 46..position + 46 + name_len] {
                if *byte == b'/' {
                    *byte = b'\\';
                }
            }
            let local_name_len = le_u16(bytes, local_offset + 26).unwrap() as usize;
            for byte in &mut bytes[local_offset + 30..local_offset + 30 + local_name_len] {
                if *byte == b'/' {
                    *byte = b'\\';
                }
            }
            position += 46 + name_len + extra_len + comment_len;
        }
    }

    #[test]
    /// PowerShell 5.1 的 `Compress-Archive` 用反斜杠写条目名。两侧校验都必须接受
    /// 这种归档，否则用户重建的离线包会在安装时被误判为非法。
    fn archive_entry_names_may_use_backslash_separators() {
        let root = TempRoot::new("backslash");
        let artifacts = pack_fixture(&root, "out", "0.1.0");
        let copy = root.join("backslash.zip");
        let mut bytes = fs::read(&artifacts.archive).expect("读取归档");
        rewrite_separators_to_backslash(&mut bytes);
        fs::write(&copy, &bytes).expect("写回归档");

        let verification = verify_source(&Source::open(&copy).expect("打开归档"), true)
            .expect("反斜杠分隔符应被接受");
        assert_eq!(
            verification.manifest_sha256,
            artifacts.verification.manifest_sha256
        );
    }

    #[test]
    /// 反斜杠只当分隔符：用反斜杠拼出的穿越路径仍必须被拒绝。
    fn backslash_separators_do_not_allow_traversal() {
        assert!(validate_package_path("payload/..\\escape.exe").is_err());
        assert!(validate_package_path("payload\\..\\escape.exe").is_err());
    }
}
