// @author kongweiguang
//!
//! TaoVM Tools Linux 只读介质的生成与离线校验（P12/P20）。
//!
//! 设计约束：
//! - 只产出只读 ISO 9660 + Rock Ridge 介质，不修改 Ubuntu 启动引擎、管理器或 UI；
//! - 固定文件集合、固定卷标与固定时间戳，同一 ELF/版本/模板重复制作得到逐字节
//!   相同的 ISO，因此“重建后哈希不变”可独立作为一次校验；
//! - 介质不含秘密：配置模板递归拒绝秘密字段，清单不含构建时间、用户名或绝对路径；
//! - 校验同时覆盖旁挂摘要、ISO 内部 SHA256SUMS、manifest、固定集合、ELF 目标
//!   架构与配置模板；未签名状态如实写 `unsigned`，校验不冒充发布者身份验证；
//! - 不联网、不安装工具链、不挂载镜像、不执行介质内二进制；唯一写入位置是
//!   `--out` 指定的目录（默认 `target/linux-media`）。
//!
//! 本 crate 同时供 xtask 与产品启动路径复用：`verify_iso_file_cancellable`
//! 是产品选择/启动前必须调用的同一份当前 schema 完整校验；产品 crate 不依赖
//! xtask，xtask 只做命令转发。

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    env,
    error::Error,
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    process::Command,
    time::{SystemTime, UNIX_EPOCH},
};

/// 介质包标识；`--force` 只允许替换同一标识的旧目录，避免误删同名目录。
const PACKAGE_ID: &str = "taovm-tools-linux-readonly";
/// 本轮只产出 Linux x86_64（Ubuntu amd64 来宾）工具介质，不声明其他架构。
const TARGET_TRIPLE: &str = "x86_64-unknown-linux-gnu";
/// 清单格式版本；字段不兼容变化时必须递增（v2 增加动态运行时依赖字段）。
const MANIFEST_SCHEMA: u32 = 2;
const MANIFEST_NAME: &str = "manifest.json";
const SUMS_NAME: &str = "SHA256SUMS";
const TOOL_NAME: &str = "taovm-tools";
const README_NAME: &str = "README.txt";
const TOOLS_TEMPLATE: &str = "tools-config.example.json";
const TRANSFER_TEMPLATE: &str = "transfer-config.example.json";
const MAX_METADATA_BYTES: u64 = 1024 * 1024;
const MAX_BINARY_BYTES: u64 = 128 * 1024 * 1024;
const MAX_ISO_BYTES: u64 = MAX_BINARY_BYTES + 16 * 1024 * 1024;
const SECTOR_SIZE: usize = 2048;

/// 固定文件角色集合；清单不能通过删掉一个必需文件再改写清单来“校验通过”。
const REQUIRED_FILES: [(&str, &str); 4] = [
    (README_NAME, "documentation"),
    (TOOL_NAME, "executable"),
    (TOOLS_TEMPLATE, "config_template"),
    (TRANSFER_TEMPLATE, "config_template"),
];

/// Rock Ridge 恢复的名字与严格 ISO 9660 8.3 文件标识符的固定映射。
/// 使用 8.3 基本名 + Rock Ridge `NM` 同时兼容只认 ISO 9660 与认 Rock Ridge 的挂载器。
const ISO_FILE_NAMES: [(&str, &str); 6] = [
    (README_NAME, "README.TXT;1"),
    (SUMS_NAME, "SHA256SU.TXT;1"),
    (MANIFEST_NAME, "MANIFEST.JSN;1"),
    (TOOL_NAME, "TAOVMTOO.BIN;1"),
    (TOOLS_TEMPLATE, "TOOLSCFG.JSN;1"),
    (TRANSFER_TEMPLATE, "TRANCFG.JSN;1"),
];

const ISO_VOLUME_ID: &str = "TAOVM_TOOLS";
/// ISO 记录时间固定为 2026-01-01 00:00:00 UTC；不随构建时间变化。
const RECORD_DATE: [u8; 7] = [126, 1, 1, 0, 0, 0, 0];
const PVD_DATE: &[u8; 17] = b"2026010100000000\0";
/// 与任务 A 同步的固定 Ubuntu guestfwd 端点和传输名；模板与真实工具解析必须一致。
const UBUNTU_GUESTFWD_PEER: &str = "10.0.2.100:47823";
const UBUNTU_GUESTFWD_TRANSPORT: &str = "ubuntu_guestfwd";
/// 动态 ELF 允许使用的 glibc x86_64 解释器与系统库白名单；介质不捆绑它们。
const LINUX_INTERPRETER: &str = "/lib64/ld-linux-x86-64.so.2";
const LINUX_ALLOWED_NEEDED: [&str; 8] = [
    "libc.so.6",
    "libgcc_s.so.1",
    "libm.so.6",
    "libdl.so.2",
    "libpthread.so.0",
    "librt.so.1",
    "ld-linux-x86-64.so.2",
    "libutil.so.1",
];

pub type Outcome<T> = Result<T, String>;

/// 当前 Linux Tools 只读介质的清单 schema；schema 不兼容时必须递增，产品选择与
/// 启动前校验都只接受这一版本。
pub const CURRENT_MANIFEST_SCHEMA: u32 = MANIFEST_SCHEMA;

/// 校验结果中的固定未签名提示；由校验器在验证完成后返回，产品只展示此事实，
/// 不把介质自报的字段当成发布者身份。
pub const UNSIGNED_SIGNATURE_NOTE: &str = "未签名开发介质（unsigned / no-signing-certificate）；完整性校验只证明包内文件与固定 schema 一致，不证明发布者身份";

/// 校验 ISO 时的取消状态与拒绝原因分开，避免把用户取消当成介质损坏。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyIsoError {
    /// 调用方的取消令牌已置位；此时没有写入或授权副作用。
    Cancelled,
    /// 文件、旁挂摘要、ISO 结构、清单 schema 或固定文件内容校验失败。
    Rejected(String),
}

impl std::fmt::Display for VerifyIsoError {
    /// 保留底层拒绝文本，方便 CLI 与产品错误直接显示同一原因。
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Cancelled => formatter.write_str("验证已取消"),
            Self::Rejected(reason) => formatter.write_str(reason),
        }
    }
}

impl std::error::Error for VerifyIsoError {}

/// 子命令入口；`lib::run` 只转发参数，解析/校验都在本模块以便单测覆盖。
/// 顶层命令入口；跨 crate 调用兼容保留原名称。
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

/// 稳定命令面；不提供网络、安装工具链、签名或自动挂载。
fn print_help() {
    println!("cargo xtask linux-media <子命令>");
    println!("  build  [--out <目录>] [--force]");
    println!("         离线构建 taovm-tools Linux 目标并打包只读 ISO（需要可用交叉工具链）");
    println!("  pack   --binary <taovm-tools 路径> [--version <版本>] [--out <目录>] [--force]");
    println!("         用已有 Linux x86_64 ELF 生成确定性 ISO 与摘要旁挂文件");
    println!("  verify <介质目录|.iso>");
    println!("         校验旁挂摘要、内部清单、固定文件集合、ELF 与模板无秘密字段");
    println!("  help   显示本说明");
}

/// 解析后的参数；未知、重复或缺少取值立即失败，不猜测用户意图。
#[derive(Debug, Default)]
struct Arguments {
    positional: Vec<String>,
    options: BTreeMap<String, String>,
    switches: BTreeSet<String>,
}

impl Arguments {
    /// 解析 `--option value` / `--option=value` 与布尔开关；仅允许白名单。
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

    /// 取可选取值参数。
    fn option(&self, name: &str) -> Option<&str> {
        self.options.get(name).map(String::as_str)
    }

    /// 取布尔开关。
    fn switch(&self, name: &str) -> bool {
        self.switches.contains(name)
    }
}

/// `pack` 子命令：用已有 ELF 生成目录、确定性 ISO 与旁挂摘要。
fn pack(root: &Path, arguments: &[String]) -> Outcome<()> {
    let parsed = Arguments::parse(arguments, &["--version", "--binary", "--out"], &["--force"])?;
    if !parsed.positional.is_empty() {
        return Err("pack 不接受位置参数；用 --binary <路径> 指定 ELF".to_owned());
    }
    let binary_arg = parsed
        .option("--binary")
        .ok_or_else(|| "pack 需要 --binary <taovm-tools ELF 路径>".to_owned())?;
    let binary = PathBuf::from(binary_arg);
    let version = match parsed.option("--version") {
        Some(version) => version.to_owned(),
        None => workspace_version(root)?,
    };
    validate_version(&version)?;
    let out = parsed
        .option("--out")
        .map(PathBuf::from)
        .unwrap_or_else(|| root.join("target").join("linux-media"));
    let artifacts = pack_artifacts(root, &binary, &out, &version, parsed.switch("--force"))?;
    report(&artifacts);
    Ok(())
}

/// `build` 子命令：离线调用 Cargo 构建 Linux 目标，再走同一打包/校验路径。
///
/// 不安装任何工具链；缺少 C 交叉编译器/链接器/sysroot 时 Cargo 的真实错误原样
/// 返回，并明确说明没有生成新介质。
fn build(root: &Path, arguments: &[String]) -> Outcome<()> {
    let parsed = Arguments::parse(arguments, &["--version", "--out"], &["--force"])?;
    if !parsed.positional.is_empty() {
        return Err("build 不接受位置参数".to_owned());
    }
    let version = match parsed.option("--version") {
        Some(version) => version.to_owned(),
        None => workspace_version(root)?,
    };
    validate_version(&version)?;
    let out = parsed
        .option("--out")
        .map(PathBuf::from)
        .unwrap_or_else(|| root.join("target").join("linux-media"));
    let cargo = env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    println!(
        "==> {:?} build --release --locked --offline -j 2 -p taovm-tools --target {TARGET_TRIPLE}",
        cargo
    );
    let status = Command::new(&cargo)
        .current_dir(root)
        .args([
            "build",
            "--release",
            "--locked",
            "--offline",
            "-j",
            "2",
            "-p",
            "taovm-tools",
            "--target",
            TARGET_TRIPLE,
        ])
        .env("CARGO_INCREMENTAL", "0")
        .status()
        .map_err(|error| format!("无法启动 cargo 构建 Linux Tools：{error}"))?;
    if !status.success() {
        return Err(format!(
            "Linux 目标构建失败（{status}）：需要可用的 x86_64-unknown-linux-gnu C 编译器/链接器与 sysroot（例如 x86_64-linux-gnu-gcc）；不会自动安装工具链，也未生成新介质"
        ));
    }
    let binary = root
        .join("target")
        .join(TARGET_TRIPLE)
        .join("release")
        .join(TOOL_NAME);
    let artifacts = pack_artifacts(root, &binary, &out, &version, parsed.switch("--force"))?;
    report(&artifacts);
    Ok(())
}

/// `verify` 子命令：校验介质目录或 ISO 文件，返回摘要报告并如实提示未签名。
fn verify(arguments: &[String]) -> Outcome<()> {
    let parsed = Arguments::parse(arguments, &[], &[])?;
    if parsed.positional.len() != 1 {
        return Err("verify 需要且只接受一个介质目录或 .iso 路径".to_owned());
    }
    let target = Path::new(&parsed.positional[0]);
    let verification = verify_target(target)?;
    println!("TaoVM Tools Linux 只读介质校验通过");
    println!("  版本      {}", verification.version);
    println!("  清单摘要  {}", verification.manifest_sha256);
    if let Some(digest) = &verification.iso_sha256 {
        println!("  ISO 摘要  {digest}");
    }
    println!("  签名状态  unsigned（未签名开发介质；校验只证明内容与清单一致，不证明发布者身份）");
    Ok(())
}

/// 打包产物路径与报告信息。
#[derive(Debug)]
struct Artifacts {
    directory: PathBuf,
    iso: PathBuf,
    iso_sha256: String,
    verification: Verification,
}

/// 输出打包结果；不打印任何构建机绝对路径之外的用户环境信息。
fn report(artifacts: &Artifacts) {
    println!("TaoVM Tools Linux 只读介质已生成");
    println!("  目录      {}", artifacts.directory.display());
    println!("  ISO       {}", artifacts.iso.display());
    println!("  ISO 摘要  {}", artifacts.iso_sha256);
    println!("  版本      {}", artifacts.verification.version);
    println!("  清单摘要  {}", artifacts.verification.manifest_sha256);
    println!("  签名状态  unsigned（未签名开发介质；校验不证明发布者身份）");
    println!("校验：cargo run --locked --offline -j 2 -p xtask -- linux-media verify <目录或.iso>");
}

/// 清单反序列化结构；字段集合固定，未知字段直接拒绝。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Manifest {
    schema: u32,
    package: PackageIdentity,
    signature: SignatureStatus,
    runtime: RuntimeRequirements,
    files: Vec<PayloadEntry>,
}

/// 动态 ELF 的来宾运行时要求；与 ELF 实际 PT_INTERP/DT_NEEDED/version need 一致。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct RuntimeRequirements {
    interpreter: String,
    needed: Vec<String>,
    glibc_max: String,
}

/// 介质身份；不含构建时间、用户名或主机路径。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct PackageIdentity {
    id: String,
    version: String,
    target: String,
    kind: String,
    format: String,
}

/// 逐文件清单项。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct PayloadEntry {
    path: String,
    role: String,
    size: u64,
    sha256: String,
}

/// 未签名状态；不提供伪造“已签名”的开关。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct SignatureStatus {
    status: String,
    reason: String,
}

/// 校验结果摘要；字段全部来自实际读取/计算的字节与已校验 schema。
///
/// 产品只向用户展示这里的 `iso_sha256`/`manifest_sha256`/`version` 与固定
/// `unsigned` 状态，不能把文件名、卷标或清单里未经验证的字段当发布者身份。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verification {
    pub schema: u32,
    pub version: String,
    pub manifest_sha256: String,
    pub iso_sha256: Option<String>,
    /// 实际读取并参与 ISO 摘要计算的字节数；仅 ISO 校验时存在。
    pub iso_size_bytes: Option<u64>,
    pub signature_status: String,
    pub signature_reason: String,
}

/// 生成并发布介质三件套：规范目录、ISO 与旁挂摘要。
///
/// 先在同一次暂存中生成、逐项校验（目录与 ISO），再一次性发布；失败不覆盖旧包。
fn pack_artifacts(
    root: &Path,
    binary: &Path,
    out: &Path,
    version: &str,
    force: bool,
) -> Outcome<Artifacts> {
    validate_version(version)?;
    require_elf_binary(binary)?;
    let name = format!("TaoVM-Tools-{version}-linux-x64");
    let directory = out.join(&name);
    let iso = out.join(format!("{name}.iso"));
    let sidecar = sidecar_path(&iso);
    preflight_existing_targets(&directory, &iso, &sidecar, force)?;

    fs::create_dir_all(out)
        .map_err(|error| format!("无法创建输出目录 `{}`: {error}", out.display()))?;
    let staging_root = unique_staging(out)?;
    let _guard = StagingGuard {
        path: Some(staging_root.clone()),
    };
    let staged_directory = staging_root.join(&name);
    let staged_iso = staging_root.join(format!("{name}.iso"));
    let staged_sidecar = sidecar_path(&staged_iso);

    stage_package_directory(root, binary, &staged_directory, version)?;
    let verify_directory = verify_directory(&staged_directory)?;

    let iso_entries = collect_iso_entries(&staged_directory)?;
    let iso_bytes = write_iso(&iso_entries)?;
    write_file_synced(&staged_iso, &iso_bytes)?;
    let iso_sha256 = hash_bytes(&iso_bytes);
    let iso_name = staged_iso
        .file_name()
        .and_then(|value| value.to_str())
        .ok_or_else(|| "ISO 文件名不是 UTF-8".to_owned())?;
    write_file_synced(
        &staged_sidecar,
        format!("{iso_sha256}  {iso_name}\n").as_bytes(),
    )?;

    let verify_iso = verify_iso(&staged_iso)?;
    if verify_iso.manifest_sha256 != verify_directory.manifest_sha256
        || verify_iso.version != verify_directory.version
    {
        return Err("ISO 与规范目录的清单摘要不一致".to_owned());
    }

    publish_artifacts(out, &name, &staging_root, &directory, &iso, &sidecar, force)?;

    Ok(Artifacts {
        directory,
        iso,
        iso_sha256,
        verification: verify_iso,
    })
}

/// 暂存守卫：失败时为本次唯一暂存目录收尾，不触碰 `out` 中其他文件。
struct StagingGuard {
    path: Option<PathBuf>,
}

impl Drop for StagingGuard {
    /// 未发布成功时只删除本次创建的暂存目录。
    fn drop(&mut self) {
        if let Some(path) = self.path.take() {
            let _ = fs::remove_dir_all(path);
        }
    }
}

/// 创建本次唯一的暂存目录（同卷 rename 需要与输出目录位于同一卷）。
fn unique_staging(out: &Path) -> Outcome<PathBuf> {
    let mut attempt = 0u32;
    loop {
        let unique = unique_suffix();
        let candidate = out.join(format!(".linux-media-stage-{unique}-{attempt}"));
        match fs::create_dir(&candidate) {
            Ok(()) => return Ok(candidate),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                attempt += 1;
                if attempt > 32 {
                    return Err("无法创建唯一暂存目录".to_owned());
                }
            }
            Err(error) => {
                return Err(format!(
                    "无法创建暂存目录 `{}`: {error}",
                    candidate.display()
                ));
            }
        }
    }
}

/// 进程内唯一后缀，仅用于暂存/备份临时目录，不进入清单或 ISO。
fn unique_suffix() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    format!("{}-{nanos:x}", std::process::id())
}

/// 校验并复制固定文件、生成清单与 SHA256SUMS。
///
/// 对暂存副本计算摘要，保证清单描述的是即将发布的字节；任何模板/ELF 不合法
/// 都在写 ISO 前失败。
fn stage_package_directory(
    root: &Path,
    binary: &Path,
    staging: &Path,
    version: &str,
) -> Outcome<()> {
    fs::create_dir_all(staging)
        .map_err(|error| format!("无法创建介质暂存目录 `{}`: {error}", staging.display()))?;
    let packaging = root.join("packaging").join("linux");
    let readme = packaging.join(README_NAME);
    let tools_template = packaging.join(TOOLS_TEMPLATE);
    let transfer_template = packaging.join(TRANSFER_TEMPLATE);
    for source in [&readme, &tools_template, &transfer_template] {
        require_regular_file(source)?;
    }
    copy_file(binary, &staging.join(TOOL_NAME))?;
    copy_file(&readme, &staging.join(README_NAME))?;
    copy_file(&tools_template, &staging.join(TOOLS_TEMPLATE))?;
    copy_file(&transfer_template, &staging.join(TRANSFER_TEMPLATE))?;

    let runtime =
        validate_elf_bytes(&fs::read(staging.join(TOOL_NAME)).map_err(|error| error.to_string())?)?;
    validate_template_file(&staging.join(TOOLS_TEMPLATE), TemplateKind::Tools)?;
    validate_template_file(&staging.join(TRANSFER_TEMPLATE), TemplateKind::Transfer)?;

    let mut files = Vec::new();
    for (path, role) in REQUIRED_FILES {
        let (size, sha256) = hash_file(&staging.join(path))?;
        files.push(PayloadEntry {
            path: path.to_owned(),
            role: role.to_owned(),
            size,
            sha256,
        });
    }
    let manifest = Manifest {
        schema: MANIFEST_SCHEMA,
        package: PackageIdentity {
            id: PACKAGE_ID.to_owned(),
            version: version.to_owned(),
            target: TARGET_TRIPLE.to_owned(),
            kind: "readonly-media".to_owned(),
            format: "iso9660-rock-ridge".to_owned(),
        },
        signature: unsigned_signature(),
        runtime,
        files,
    };
    let manifest_text = manifest_json(&manifest)?;
    let manifest_sha256 = hash_bytes(manifest_text.as_bytes());
    write_file_synced(&staging.join(MANIFEST_NAME), manifest_text.as_bytes())?;

    let mut sums = BTreeMap::new();
    for (path, _) in REQUIRED_FILES {
        sums.insert(path.to_owned(), hash_file(&staging.join(path))?.1);
    }
    sums.insert(MANIFEST_NAME.to_owned(), manifest_sha256);
    let mut sums_text = String::new();
    for (path, digest) in sums {
        sums_text.push_str(&format!("{digest}  {path}\n"));
    }
    write_file_synced(&staging.join(SUMS_NAME), sums_text.as_bytes())?;
    Ok(())
}

/// 固定的未签名状态。
fn unsigned_signature() -> SignatureStatus {
    SignatureStatus {
        status: "unsigned".to_owned(),
        reason: "no-signing-certificate".to_owned(),
    }
}

/// 清单 JSON：两空格缩进 + 换行，字段顺序固定，确保重建字节一致。
fn manifest_json(manifest: &Manifest) -> Outcome<String> {
    let mut text = serde_json::to_string_pretty(manifest)
        .map_err(|error| format!("无法序列化清单：{error}"))?;
    text.push('\n');
    Ok(text)
}

/// 读取目标路径的 symlink_metadata，但把链接/重解析点当成拒绝覆盖的对象。
///
/// `Path::exists()` 会漏掉悬空链接，且无法区分目录、文件与链接；这里统一用
/// `symlink_metadata` 检查所有同名对象，避免 `--force` 或普通发布误覆盖链接。
fn existing_target(path: &Path) -> Outcome<Option<fs::Metadata>> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || is_reparse_point(&metadata) {
                return Err(format!(
                    "目标 `{}` 是链接或重解析点，拒绝覆盖",
                    path.display()
                ));
            }
            Ok(Some(metadata))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(format!("无法检查目标 `{}`: {error}", path.display())),
    }
}

/// 在打包前/发布前检查同名目标：普通模式要求三者都不存在；`--force` 只允许
/// 替换能被本工具清单/摘要完整证明归属的旧包（目录、ISO、旁挂摘要三者一致）。
fn preflight_existing_targets(
    directory: &Path,
    iso: &Path,
    sidecar: &Path,
    force: bool,
) -> Outcome<()> {
    let directory_meta = existing_target(directory)?;
    let iso_meta = existing_target(iso)?;
    let sidecar_meta = existing_target(sidecar)?;
    if !force {
        if directory_meta.is_some() || iso_meta.is_some() || sidecar_meta.is_some() {
            let existing = [directory, iso, sidecar]
                .into_iter()
                .find(|path| fs::symlink_metadata(path).is_ok())
                .unwrap_or(directory);
            return Err(format!(
                "目标 `{}` 已存在；确认替换本工具生成的旧介质时加 --force",
                existing.display()
            ));
        }
        return Ok(());
    }

    if let Some(metadata) = &directory_meta {
        if !metadata.is_dir() {
            return Err(format!(
                "目标 `{}` 已存在但不是本工具生成的目录，拒绝覆盖",
                directory.display()
            ));
        }
        require_owned_directory(directory)?;
    }
    match (&iso_meta, &sidecar_meta) {
        (None, Some(_)) => Err(format!(
            "目标 `{}` 只有旁挂摘要而没有可核对的 ISO，无法证明归属，拒绝覆盖",
            sidecar.display()
        )),
        (Some(metadata), _) => {
            if !metadata.is_file() {
                return Err(format!(
                    "目标 `{}` 不是普通 ISO 文件，拒绝覆盖",
                    iso.display()
                ));
            }
            if let Some(sidecar_metadata) = &sidecar_meta
                && !sidecar_metadata.is_file()
            {
                return Err(format!(
                    "目标 `{}` 不是普通摘要文件，拒绝覆盖",
                    sidecar.display()
                ));
            }
            verify_iso(iso)
                .map_err(|error| format!("目标 ISO 不是可核验的本工具旧介质，拒绝覆盖：{error}"))?;
            Ok(())
        }
        (None, None) => Ok(()),
    }
}

/// 回滚已经移动的备份：只在原位置仍为空时恢复，绝不删除新出现的同名对象。
fn restore_backups(backups: &mut Vec<(PathBuf, PathBuf)>) {
    for (original, backup) in backups.drain(..).rev() {
        if matches!(fs::symlink_metadata(&original), Err(error) if error.kind() == std::io::ErrorKind::NotFound)
        {
            let _ = fs::rename(&backup, &original);
        }
    }
}

/// 回滚本次已经发布到目标位置的新产物：移回暂存路径，保留失败现场供暂存守卫处理。
fn rollback_published(published: &mut Vec<(PathBuf, PathBuf)>) {
    for (original, staged) in published.drain(..).rev() {
        let _ = fs::rename(&original, &staged);
    }
}

/// 删除本工具本次创建的备份副本；仅在发布成功后调用。
fn remove_owned_backups(backups: Vec<(PathBuf, PathBuf)>) {
    for (_, backup) in backups {
        let _ = fs::remove_file(&backup);
        let _ = fs::remove_dir_all(&backup);
    }
}

/// 把暂存目录发布到输出位置；普通模式不覆盖任何新出现对象；`--force` 仅替换
/// 已完整核验归属的旧三件套，并在任一步失败（含备份中断）时恢复旧产物。
fn publish_artifacts(
    out: &Path,
    name: &str,
    staging_root: &Path,
    directory: &Path,
    iso: &Path,
    sidecar: &Path,
    force: bool,
) -> Outcome<()> {
    let layout = PublishLayout {
        name,
        staging_root,
        directory,
        iso,
        sidecar,
    };
    publish_artifacts_inner(out, &layout, force, None)
}

/// 发布路径集合；单独成结构避免发布实现参数过多，并保证三件套总是一起传递。
struct PublishLayout<'a> {
    name: &'a str,
    staging_root: &'a Path,
    directory: &'a Path,
    iso: &'a Path,
    sidecar: &'a Path,
}

/// 发布实现；`fail_backup_at` 仅测试注入，用来验证备份循环中断时旧产物能恢复。
fn publish_artifacts_inner(
    out: &Path,
    layout: &PublishLayout<'_>,
    force: bool,
    fail_backup_at: Option<usize>,
) -> Outcome<()> {
    let name = layout.name;
    let staging_root = layout.staging_root;
    let directory = layout.directory;
    let iso = layout.iso;
    let sidecar = layout.sidecar;
    let staged_directory = staging_root.join(name);
    let staged_iso = staging_root.join(format!("{name}.iso"));
    let staged_sidecar = sidecar_path(&staged_iso);
    let targets = [
        (directory.to_path_buf(), staged_directory),
        (iso.to_path_buf(), staged_iso),
        (sidecar.to_path_buf(), staged_sidecar),
    ];
    preflight_existing_targets(directory, iso, sidecar, force)?;

    if !force {
        let mut published = Vec::new();
        for (original, staged) in &targets {
            match existing_target(original) {
                Ok(Some(_)) => {
                    rollback_published(&mut published);
                    return Err(format!(
                        "目标 `{}` 在发布前出现同名对象，拒绝覆盖",
                        original.display()
                    ));
                }
                Ok(None) => {}
                Err(error) => {
                    rollback_published(&mut published);
                    return Err(error);
                }
            }
            if let Err(error) = fs::rename(staged, original) {
                rollback_published(&mut published);
                return Err(format!("无法发布 `{}`：{error}", original.display()));
            }
            published.push((original.clone(), staged.clone()));
        }
        return Ok(());
    }

    let backup_token = unique_suffix();
    let mut backups: Vec<(PathBuf, PathBuf)> = Vec::new();
    for (index, (original, _)) in targets.iter().enumerate() {
        let exists = match existing_target(original) {
            Ok(metadata) => metadata.is_some(),
            Err(error) => {
                restore_backups(&mut backups);
                return Err(error);
            }
        };
        if exists {
            if fail_backup_at == Some(index) {
                restore_backups(&mut backups);
                return Err("模拟备份中断：旧产物已恢复".to_owned());
            }
            let backup = out.join(format!(".linux-media-old-{backup_token}-{index}"));
            if let Err(error) = fs::rename(original, &backup) {
                restore_backups(&mut backups);
                return Err(format!("无法备份旧产物 `{}`：{error}", original.display()));
            }
            backups.push((original.clone(), backup));
        }
    }
    // 备份完成后、发布前再次确认没有新出现的同名对象；若有则恢复旧备份。
    for (original, _) in &targets {
        match existing_target(original) {
            Ok(Some(_)) => {
                restore_backups(&mut backups);
                return Err(format!(
                    "备份后出现同名对象 `{}`，拒绝覆盖",
                    original.display()
                ));
            }
            Ok(None) => {}
            Err(error) => {
                restore_backups(&mut backups);
                return Err(error);
            }
        }
    }

    let mut published = Vec::new();
    for (original, staged) in &targets {
        match existing_target(original) {
            Ok(Some(_)) => {
                rollback_published(&mut published);
                restore_backups(&mut backups);
                return Err(format!(
                    "发布前出现同名对象 `{}`，拒绝覆盖",
                    original.display()
                ));
            }
            Ok(None) => {}
            Err(error) => {
                rollback_published(&mut published);
                restore_backups(&mut backups);
                return Err(error);
            }
        }
        if let Err(error) = fs::rename(staged, original) {
            rollback_published(&mut published);
            restore_backups(&mut backups);
            return Err(format!("无法发布 `{}`：{error}", original.display()));
        }
        published.push((original.clone(), staged.clone()));
    }
    remove_owned_backups(backups);
    Ok(())
}

/// 校验目标：目录直接校验，`.iso` 同时校验旁挂摘要与镜像内部文件。
///
/// CLI 的目录入口保留给 xtask 的构建/强制替换归属检查；产品只调用
/// [`verify_iso_file_cancellable`]，不能拿规范目录当可挂载介质。
pub fn verify_target(target: &Path) -> Outcome<Verification> {
    let metadata = fs::symlink_metadata(target)
        .map_err(|error| format!("无法读取 `{}`: {error}", target.display()))?;
    if metadata.file_type().is_symlink() || is_reparse_point(&metadata) {
        return Err(format!("`{}` 是链接或重解析点，拒绝校验", target.display()));
    }
    if metadata.is_dir() {
        verify_directory(target)
    } else if metadata.is_file() {
        if target
            .extension()
            .is_some_and(|extension| extension.eq_ignore_ascii_case("iso"))
        {
            verify_iso(target)
        } else {
            Err(format!("`{}` 不是目录或 .iso 文件", target.display()))
        }
    } else {
        Err(format!("`{}` 不是普通文件或目录", target.display()))
    }
}

/// 校验规范目录：只允许固定文件集合（含清单与摘要），逐字节核对摘要。
///
/// 供 xtask 的 `--force` 归属证明与 `verify` 子命令复用；产品只接受 `.iso`，
/// 不通过目录绕过旁挂摘要与 ISO 结构检查。
pub fn verify_directory(directory: &Path) -> Outcome<Verification> {
    let metadata = fs::symlink_metadata(directory)
        .map_err(|error| format!("无法读取目录 `{}`: {error}", directory.display()))?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() || is_reparse_point(&metadata) {
        return Err(format!("`{}` 不是普通目录", directory.display()));
    }
    let mut expected: BTreeSet<String> = REQUIRED_FILES
        .iter()
        .map(|(path, _)| (*path).to_owned())
        .collect();
    expected.insert(MANIFEST_NAME.to_owned());
    expected.insert(SUMS_NAME.to_owned());

    let mut files = BTreeMap::new();
    for entry in fs::read_dir(directory)
        .map_err(|error| format!("无法读取目录 `{}`: {error}", directory.display()))?
    {
        let entry =
            entry.map_err(|error| format!("无法枚举 `{}`: {error}", directory.display()))?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| "介质目录内含非 UTF-8 文件名".to_owned())?;
        if !expected.contains(&name) {
            return Err(format!("介质目录含固定集合之外的文件 `{name}`"));
        }
        let path = entry.path();
        let file_metadata = fs::symlink_metadata(&path)
            .map_err(|error| format!("无法读取 `{}`: {error}", path.display()))?;
        if file_metadata.file_type().is_symlink()
            || is_reparse_point(&file_metadata)
            || !file_metadata.is_file()
        {
            return Err(format!("`{}` 不是普通文件", path.display()));
        }
        let limit = if name == TOOL_NAME {
            MAX_BINARY_BYTES
        } else {
            MAX_METADATA_BYTES
        };
        files.insert(name, read_limited(&path, limit)?);
    }
    for missing in expected {
        if !files.contains_key(&missing) {
            return Err(format!("介质目录缺少固定文件 `{missing}`"));
        }
    }
    verify_materialized(&files)
}

/// 校验 ISO：核对 `.iso.sha256` 旁挂摘要、ISO 9660/Rock Ridge 与内部固定文件。
///
/// 这是产品与 xtask 共用的完整校验核心；任何一步失败都拒绝，ISO 本身只读，
/// 不执行介质内 ELF，也不把清单自称的签名/身份当成已验证事实。
fn verify_iso(path: &Path) -> Outcome<Verification> {
    verify_iso_core(path, &|| false).map_err(|error| error.to_string())
}

/// 产品公共入口：只接受普通、非链接的 `.iso` 文件，并按当前 schema 完整校验。
///
/// 与 xtask `verify` 共用同一解析器；`cancelled` 在读取与提取边界检查，取消
/// 返回独立的 `Cancelled`，不会把取消误报成介质损坏。
///
/// 为什么要求旁挂 `.sha256`：它让用户可以用外部 `sha256sum -c` 核对同一份
/// 字节；但旁挂摘要只是待核对声明，最终仍以本函数重新计算的 ISO 摘要与包内
/// `SHA256SUMS`/`manifest.json`/ELF/模板的全部固定规则为准，不信任文件自报身份。
pub fn verify_iso_file_cancellable<F>(
    path: &Path,
    cancelled: F,
) -> Result<Verification, VerifyIsoError>
where
    F: Fn() -> bool,
{
    if cancelled() {
        return Err(VerifyIsoError::Cancelled);
    }
    let metadata = fs::symlink_metadata(path).map_err(|error| {
        VerifyIsoError::Rejected(format!(
            "无法读取 Tools 只读 ISO `{}`：{error}",
            path.display()
        ))
    })?;
    if metadata.file_type().is_symlink() || is_reparse_point(&metadata) {
        return Err(VerifyIsoError::Rejected(format!(
            "`{}` 是链接或重解析点，拒绝作为 Tools 只读 ISO",
            path.display()
        )));
    }
    if !metadata.is_file() {
        return Err(VerifyIsoError::Rejected(format!(
            "`{}` 不是普通 ISO 文件",
            path.display()
        )));
    }
    if !path
        .extension()
        .is_some_and(|extension| extension.eq_ignore_ascii_case("iso"))
    {
        return Err(VerifyIsoError::Rejected(format!(
            "`{}` 不是 .iso 文件",
            path.display()
        )));
    }
    verify_iso_core(path, &cancelled)
}

/// 共享的 ISO 校验实现；调用方负责文件类型/扩展名入口检查。
fn verify_iso_core<F>(path: &Path, cancelled: &F) -> Result<Verification, VerifyIsoError>
where
    F: Fn() -> bool,
{
    if cancelled() {
        return Err(VerifyIsoError::Cancelled);
    }
    let metadata = fs::symlink_metadata(path).map_err(|error| {
        VerifyIsoError::Rejected(format!("无法读取 `{}`：{error}", path.display()))
    })?;
    if metadata.file_type().is_symlink() || is_reparse_point(&metadata) || !metadata.is_file() {
        return Err(VerifyIsoError::Rejected(format!(
            "`{}` 不是普通文件",
            path.display()
        )));
    }
    let bytes = read_limited(path, MAX_ISO_BYTES).map_err(VerifyIsoError::Rejected)?;
    if cancelled() {
        return Err(VerifyIsoError::Cancelled);
    }
    let iso_name = path
        .file_name()
        .and_then(|value| value.to_str())
        .ok_or_else(|| VerifyIsoError::Rejected("ISO 文件名不是 UTF-8".to_owned()))?;
    let iso_sha256 = hash_bytes(&bytes);
    let sidecar = sidecar_path(path);
    let sidecar_metadata = fs::symlink_metadata(&sidecar).map_err(|error| {
        VerifyIsoError::Rejected(format!(
            "缺少或无法读取摘要旁挂文件 `{}`：{error}",
            sidecar.display()
        ))
    })?;
    if sidecar_metadata.file_type().is_symlink()
        || is_reparse_point(&sidecar_metadata)
        || !sidecar_metadata.is_file()
    {
        return Err(VerifyIsoError::Rejected(format!(
            "摘要旁挂文件 `{}` 不是普通文件",
            sidecar.display()
        )));
    }
    if sidecar_metadata.len() > MAX_METADATA_BYTES {
        return Err(VerifyIsoError::Rejected(format!(
            "摘要旁挂文件 `{}` 超过大小上限",
            sidecar.display()
        )));
    }
    let sidecar_text = fs::read_to_string(&sidecar).map_err(|error| {
        VerifyIsoError::Rejected(format!(
            "缺少或无法读取摘要旁挂文件 `{}`：{error}",
            sidecar.display()
        ))
    })?;
    let recorded = parse_sidecar(&sidecar_text, iso_name).map_err(VerifyIsoError::Rejected)?;
    if recorded != iso_sha256 {
        return Err(VerifyIsoError::Rejected(format!(
            "ISO 摘要不匹配：旁挂文件记录 {recorded}，实际 {iso_sha256}"
        )));
    }
    if cancelled() {
        return Err(VerifyIsoError::Cancelled);
    }
    let files = extract_iso_files(&bytes).map_err(VerifyIsoError::Rejected)?;
    if cancelled() {
        return Err(VerifyIsoError::Cancelled);
    }
    let mut verification = verify_materialized(&files).map_err(VerifyIsoError::Rejected)?;
    verification.iso_sha256 = Some(iso_sha256);
    verification.iso_size_bytes = Some(bytes.len() as u64);
    Ok(verification)
}

/// 共享校验：清单、SHA256SUMS、固定集合、ELF 头与模板无秘密字段。
fn verify_materialized(files: &BTreeMap<String, Vec<u8>>) -> Outcome<Verification> {
    let mut expected: BTreeSet<String> = REQUIRED_FILES
        .iter()
        .map(|(path, _)| (*path).to_owned())
        .collect();
    expected.insert(MANIFEST_NAME.to_owned());
    expected.insert(SUMS_NAME.to_owned());
    let actual: BTreeSet<String> = files.keys().cloned().collect();
    if actual != expected {
        let missing: Vec<_> = expected.difference(&actual).cloned().collect();
        let extra: Vec<_> = actual.difference(&expected).cloned().collect();
        return Err(format!(
            "固定文件集合不一致：缺少 {missing:?}，多出 {extra:?}"
        ));
    }

    let manifest_bytes = files
        .get(MANIFEST_NAME)
        .ok_or_else(|| "缺少 manifest.json".to_owned())?;
    if manifest_bytes.len() as u64 > MAX_METADATA_BYTES {
        return Err("manifest.json 超过大小上限".to_owned());
    }
    let manifest: Manifest = serde_json::from_slice(manifest_bytes)
        .map_err(|error| format!("manifest.json 无法解析：{error}"))?;
    validate_manifest(&manifest)?;
    let manifest_sha256 = hash_bytes(manifest_bytes);

    let sums_bytes = files
        .get(SUMS_NAME)
        .ok_or_else(|| "缺少 SHA256SUMS".to_owned())?;
    let sums_text =
        std::str::from_utf8(sums_bytes).map_err(|_| "SHA256SUMS 不是 UTF-8 文本".to_owned())?;
    let sums = parse_sums(sums_text)?;
    let mut expected_sums: BTreeSet<String> = REQUIRED_FILES
        .iter()
        .map(|(path, _)| (*path).to_owned())
        .collect();
    expected_sums.insert(MANIFEST_NAME.to_owned());
    if sums.keys().cloned().collect::<BTreeSet<_>>() != expected_sums {
        return Err("SHA256SUMS 条目集合与固定文件集合不一致".to_owned());
    }
    for (path, recorded) in &sums {
        let bytes = files
            .get(path)
            .ok_or_else(|| format!("SHA256SUMS 引用了不存在的文件 `{path}`"))?;
        let actual = hash_bytes(bytes);
        if &actual != recorded {
            return Err(format!(
                "`{path}` 摘要不匹配：SHA256SUMS 记录 {recorded}，实际 {actual}"
            ));
        }
    }
    if sums.get(MANIFEST_NAME) != Some(&manifest_sha256) {
        return Err("manifest.json 摘要与 SHA256SUMS 不一致".to_owned());
    }

    for (path, role) in REQUIRED_FILES {
        let bytes = files
            .get(path)
            .ok_or_else(|| format!("缺少必需文件 `{path}`"))?;
        let entry = manifest
            .files
            .iter()
            .find(|entry| entry.path == path)
            .ok_or_else(|| format!("清单缺少必需文件 `{path}`"))?;
        if entry.role != role {
            return Err(format!(
                "`{path}` 角色不匹配：清单为 {}，要求 {role}",
                entry.role
            ));
        }
        if entry.size != bytes.len() as u64 {
            return Err(format!(
                "`{path}` 大小不匹配：清单 {}，实际 {}",
                entry.size,
                bytes.len()
            ));
        }
        let digest = hash_bytes(bytes);
        if entry.sha256 != digest {
            return Err(format!(
                "`{path}` 摘要与清单不匹配：清单 {}，实际 {digest}",
                entry.sha256
            ));
        }
    }
    let binary = files
        .get(TOOL_NAME)
        .ok_or_else(|| "缺少 taovm-tools".to_owned())?;
    let runtime = validate_elf_bytes(binary)?;
    if runtime != manifest.runtime {
        return Err(
            "taovm-tools 动态运行时要求（解释器/DT_NEEDED/glibc 版本）与 manifest.runtime 不一致"
                .to_owned(),
        );
    }
    validate_template_bytes(
        files
            .get(TOOLS_TEMPLATE)
            .ok_or_else(|| "缺少 tools 配置模板".to_owned())?,
        TemplateKind::Tools,
    )?;
    validate_template_bytes(
        files
            .get(TRANSFER_TEMPLATE)
            .ok_or_else(|| "缺少 transfer 配置模板".to_owned())?,
        TemplateKind::Transfer,
    )?;
    if files.get(README_NAME).is_none_or(|bytes| bytes.is_empty()) {
        return Err("README.txt 为空".to_owned());
    }
    Ok(Verification {
        schema: manifest.schema,
        version: manifest.package.version,
        manifest_sha256,
        iso_sha256: None,
        iso_size_bytes: None,
        signature_status: manifest.signature.status,
        signature_reason: manifest.signature.reason,
    })
}

/// 校验清单身份、版本、未签名状态与文件条目集合；清单是不可信输入。
fn validate_manifest(manifest: &Manifest) -> Outcome<()> {
    if manifest.schema != MANIFEST_SCHEMA {
        return Err(format!("不支持的清单 schema：{}", manifest.schema));
    }
    if manifest.package.id != PACKAGE_ID {
        return Err(format!("包标识不匹配：{}", manifest.package.id));
    }
    if manifest.package.target != TARGET_TRIPLE {
        return Err(format!("目标平台不匹配：{}", manifest.package.target));
    }
    if manifest.package.kind != "readonly-media" || manifest.package.format != "iso9660-rock-ridge"
    {
        return Err("介质类型或格式声明不合法".to_owned());
    }
    validate_version(&manifest.package.version)?;
    if manifest.signature.status != "unsigned"
        || manifest.signature.reason != "no-signing-certificate"
    {
        return Err("介质必须如实声明为 unsigned/no-signing-certificate".to_owned());
    }
    validate_runtime_requirements(&manifest.runtime)?;
    let expected: BTreeMap<&str, &str> = REQUIRED_FILES.into_iter().collect();
    if manifest.files.len() != expected.len() {
        return Err("清单文件数量与固定集合不一致".to_owned());
    }
    let mut seen = BTreeSet::new();
    for entry in &manifest.files {
        if !seen.insert(entry.path.clone()) {
            return Err(format!("清单含重复条目 `{}`", entry.path));
        }
        let Some(required_role) = expected.get(entry.path.as_str()) else {
            return Err(format!("清单含固定集合之外的文件 `{}`", entry.path));
        };
        if entry.role != *required_role {
            return Err(format!("`{}` 的角色不合法", entry.path));
        }
        if !is_sha256_hex(&entry.sha256) {
            return Err(format!("`{}` 的 sha256 格式不合法", entry.path));
        }
        if entry.size == 0
            || (entry.path == TOOL_NAME && entry.size > MAX_BINARY_BYTES)
            || (entry.path != TOOL_NAME && entry.size > MAX_METADATA_BYTES)
        {
            return Err(format!("`{}` 的大小超出允许范围", entry.path));
        }
    }
    Ok(())
}

/// 校验 manifest 中记录的动态运行时要求：固定 glibc 解释器、受信系统库白名单、
/// 含 libc.so.6，且 glibc 最低版本字段形状合法。
fn validate_runtime_requirements(runtime: &RuntimeRequirements) -> Outcome<()> {
    if runtime.interpreter != LINUX_INTERPRETER {
        return Err(format!(
            "manifest.runtime.interpreter 必须为 {LINUX_INTERPRETER}"
        ));
    }
    if runtime.needed.is_empty() {
        return Err("manifest.runtime.needed 不能为空".to_owned());
    }
    let mut previous: Option<&str> = None;
    for library in &runtime.needed {
        if !LINUX_ALLOWED_NEEDED.contains(&library.as_str()) {
            return Err(format!("不支持的动态库依赖 `{library}`"));
        }
        if previous.is_some_and(|value| value >= library.as_str()) {
            return Err("manifest.runtime.needed 必须按字典序升序且不重复".to_owned());
        }
        previous = Some(library.as_str());
    }
    if !runtime.needed.iter().any(|library| library == "libc.so.6") {
        return Err("动态 ELF 必须声明 libc.so.6".to_owned());
    }
    parse_glibc_version(&runtime.glibc_max)
        .ok_or_else(|| format!("manifest.runtime.glibc_max 不合法：{}", runtime.glibc_max))?;
    Ok(())
}

/// 解析 `major.minor[.patch]` 形式的 glibc 最低版本要求。
fn parse_glibc_version(value: &str) -> Option<(u32, u32, u32)> {
    let parts: Vec<&str> = value.split('.').collect();
    if !(2..=3).contains(&parts.len()) {
        return None;
    }
    if parts
        .iter()
        .any(|part| part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()))
    {
        return None;
    }
    let major = parts[0].parse::<u32>().ok()?;
    let minor = parts[1].parse::<u32>().ok()?;
    let patch = if parts.len() == 3 {
        parts[2].parse::<u32>().ok()?
    } else {
        0
    };
    Some((major, minor, patch))
}

/// 解析 `sha256sum` 风格摘要表；拒绝重复、未知格式与额外条目。
fn parse_sums(text: &str) -> Outcome<BTreeMap<String, String>> {
    let mut sums = BTreeMap::new();
    for line in text.lines() {
        if line.is_empty() {
            return Err("SHA256SUMS 不允许空行".to_owned());
        }
        let (digest, path) = line
            .split_once("  ")
            .ok_or_else(|| format!("SHA256SUMS 行格式无效：`{line}`"))?;
        if !is_sha256_hex(digest) {
            return Err(format!("SHA256SUMS 摘要格式无效：`{digest}`"));
        }
        if path.is_empty() || path.contains('/') || path.contains('\\') {
            return Err(format!("SHA256SUMS 路径不合法：`{path}`"));
        }
        if sums.insert(path.to_owned(), digest.to_owned()).is_some() {
            return Err(format!("SHA256SUMS 含重复条目 `{path}`"));
        }
    }
    Ok(sums)
}

/// 解析外部旁挂摘要：严格 `<sha256>  <ISO 文件名>` 一行。
fn parse_sidecar(text: &str, expected_name: &str) -> Outcome<String> {
    let line = text.lines().next().unwrap_or("");
    if text.lines().count() != 1 {
        return Err("摘要旁挂文件必须恰好一行".to_owned());
    }
    let (digest, name) = line
        .split_once("  ")
        .ok_or_else(|| "摘要旁挂文件格式应为 `<sha256>  <归档名>`".to_owned())?;
    if !is_sha256_hex(digest) {
        return Err("摘要旁挂文件的 sha256 格式无效".to_owned());
    }
    if name != expected_name {
        return Err(format!(
            "摘要旁挂文件名不匹配：记录 `{name}`，实际 `{expected_name}`"
        ));
    }
    Ok(digest.to_owned())
}

/// 读取 little-endian u16 并检查范围。
fn read_u16(bytes: &[u8], offset: usize, what: &str) -> Outcome<u16> {
    let slice = bytes
        .get(
            offset
                ..offset
                    .checked_add(2)
                    .ok_or_else(|| format!("{what} 偏移溢出"))?,
        )
        .ok_or_else(|| format!("{what} 越界"))?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

/// 读取 little-endian u32 并检查范围。
fn read_u32(bytes: &[u8], offset: usize, what: &str) -> Outcome<u32> {
    let slice = bytes
        .get(
            offset
                ..offset
                    .checked_add(4)
                    .ok_or_else(|| format!("{what} 偏移溢出"))?,
        )
        .ok_or_else(|| format!("{what} 越界"))?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

/// 读取 little-endian u64 并检查范围。
fn read_u64(bytes: &[u8], offset: usize, what: &str) -> Outcome<u64> {
    let slice = bytes
        .get(
            offset
                ..offset
                    .checked_add(8)
                    .ok_or_else(|| format!("{what} 偏移溢出"))?,
        )
        .ok_or_else(|| format!("{what} 越界"))?;
    Ok(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

/// 读取以 NUL 结尾的 UTF-8 字符串；只在给定缓冲区范围内扫描。
fn read_c_string(buffer: &[u8], offset: usize, what: &str) -> Outcome<String> {
    let tail = buffer
        .get(offset..)
        .ok_or_else(|| format!("{what} 字符串偏移越界"))?;
    let end = tail
        .iter()
        .position(|byte| *byte == 0)
        .ok_or_else(|| format!("{what} 字符串缺少 NUL 结尾"))?;
    String::from_utf8(tail[..end].to_vec()).map_err(|_| format!("{what} 不是 UTF-8 字符串"))
}

/// 把虚拟地址映射到文件偏移；只接受落在 PT_LOAD 文件范围内且非空的地址。
fn vaddr_to_file_offset(loads: &[(u64, u64, u64, u64)], address: u64) -> Option<usize> {
    for (vaddr, memsz, file_offset, filesz) in loads {
        let Some(delta) = address.checked_sub(*vaddr) else {
            continue;
        };
        if delta < *filesz && delta < *memsz {
            let offset = file_offset.checked_add(delta)?;
            return usize::try_from(offset).ok();
        }
    }
    None
}

/// 解析 ELF64 x86_64 的动态运行时要求：PT_INTERP、DT_NEEDED 与 `.gnu.version_r`
/// 中的最高 GLIBC 符号版本。
///
/// 只接受固定的 glibc x86_64 解释器和系统库白名单，拒绝未知依赖或缺失版本元数据，
/// 避免把错架构/错 libc/被替换的动态依赖当作可运行产物。解析只读字节，不执行 ELF。
fn validate_elf_bytes(bytes: &[u8]) -> Outcome<RuntimeRequirements> {
    if bytes.len() < 64 {
        return Err("taovm-tools 过短，不是 ELF64 可执行文件".to_owned());
    }
    if &bytes[0..4] != b"\x7fELF" {
        return Err("taovm-tools 缺少 ELF 魔数（不是 Linux ELF）".to_owned());
    }
    if bytes[4] != 2 || bytes[5] != 1 || bytes[6] != 1 {
        return Err("taovm-tools 不是 ELF64 little-endian 版本 1".to_owned());
    }
    let e_type = read_u16(bytes, 16, "ELF e_type")?;
    if !matches!(e_type, 2 | 3) {
        return Err(format!("taovm-tools ELF 类型不是 EXEC/DYN：{e_type}"));
    }
    let e_machine = read_u16(bytes, 18, "ELF e_machine")?;
    if e_machine != 62 {
        return Err(format!(
            "taovm-tools ELF machine 不是 x86_64（62）：{e_machine}"
        ));
    }
    let e_version = read_u32(bytes, 20, "ELF e_version")?;
    if e_version != 1 {
        return Err("taovm-tools ELF e_version 不是 1".to_owned());
    }
    let e_phoff = usize::try_from(read_u64(bytes, 32, "ELF e_phoff")?)
        .map_err(|_| "ELF e_phoff 过大".to_owned())?;
    let e_shoff = usize::try_from(read_u64(bytes, 40, "ELF e_shoff")?)
        .map_err(|_| "ELF e_shoff 过大".to_owned())?;
    let e_ehsize = read_u16(bytes, 52, "ELF e_ehsize")?;
    let e_phentsize = read_u16(bytes, 54, "ELF e_phentsize")? as usize;
    let e_phnum = read_u16(bytes, 56, "ELF e_phnum")? as usize;
    let e_shentsize = read_u16(bytes, 58, "ELF e_shentsize")? as usize;
    let e_shnum = read_u16(bytes, 60, "ELF e_shnum")? as usize;
    if e_ehsize < 64 || e_phentsize < 56 || e_phnum == 0 {
        return Err("taovm-tools 缺少合法程序头".to_owned());
    }
    let ph_end = e_phoff
        .checked_add(
            e_phentsize
                .checked_mul(e_phnum)
                .ok_or_else(|| "程序头大小溢出".to_owned())?,
        )
        .ok_or_else(|| "程序头偏移溢出".to_owned())?;
    if ph_end > bytes.len() {
        return Err("程序头表越界".to_owned());
    }

    let mut loads: Vec<(u64, u64, u64, u64)> = Vec::new();
    let mut interpreter: Option<String> = None;
    let mut dynamic: Option<(usize, usize)> = None;
    for index in 0..e_phnum {
        let offset = e_phoff + index * e_phentsize;
        let p_type = read_u32(bytes, offset, "程序头 p_type")?;
        let p_offset = read_u64(bytes, offset + 8, "程序头 p_offset")?;
        let p_vaddr = read_u64(bytes, offset + 16, "程序头 p_vaddr")?;
        let p_filesz = read_u64(bytes, offset + 32, "程序头 p_filesz")?;
        let p_memsz = read_u64(bytes, offset + 40, "程序头 p_memsz")?;
        let file_offset =
            usize::try_from(p_offset).map_err(|_| "程序头 p_offset 过大".to_owned())?;
        let file_size = usize::try_from(p_filesz).map_err(|_| "程序头 p_filesz 过大".to_owned())?;
        let end = file_offset
            .checked_add(file_size)
            .ok_or_else(|| "程序头范围溢出".to_owned())?;
        if p_type != 0 && end > bytes.len() {
            return Err("程序头段范围越界".to_owned());
        }
        match p_type {
            1 => {
                if p_memsz < p_filesz {
                    return Err("PT_LOAD p_memsz 小于 p_filesz".to_owned());
                }
                loads.push((p_vaddr, p_memsz, p_offset, p_filesz));
            }
            2 => {
                if file_size < 16 || !file_size.is_multiple_of(16) {
                    return Err("PT_DYNAMIC 大小不合法".to_owned());
                }
                dynamic = Some((file_offset, file_size));
            }
            3 => {
                if interpreter.is_some() {
                    return Err("ELF 含多个 PT_INTERP".to_owned());
                }
                let raw = &bytes[file_offset..end];
                let trimmed = raw.strip_suffix(&[0]).unwrap_or(raw);
                let path = std::str::from_utf8(trimmed)
                    .map_err(|_| "PT_INTERP 不是 UTF-8".to_owned())?
                    .to_owned();
                interpreter = Some(path);
            }
            _ => {}
        }
    }
    let interpreter = interpreter
        .ok_or_else(|| "动态 ELF 缺少 PT_INTERP（介质要求 glibc 动态链接）".to_owned())?;
    if interpreter != LINUX_INTERPRETER {
        return Err(format!(
            "不支持的 ELF 动态解释器 `{interpreter}`，要求 {LINUX_INTERPRETER}"
        ));
    }
    let (dynamic_offset, dynamic_size) =
        dynamic.ok_or_else(|| "动态 ELF 缺少 PT_DYNAMIC".to_owned())?;
    if loads.is_empty() {
        return Err("动态 ELF 缺少 PT_LOAD".to_owned());
    }

    let mut needed_offsets = Vec::new();
    let mut strtab_vaddr: Option<u64> = None;
    let mut strsz: Option<u64> = None;
    let mut verneed_vaddr: Option<u64> = None;
    let mut verneed_num: Option<u64> = None;
    for chunk in bytes[dynamic_offset..dynamic_offset + dynamic_size].chunks_exact(16) {
        let tag = i64::from_le_bytes([
            chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7],
        ]);
        let value = u64::from_le_bytes([
            chunk[8], chunk[9], chunk[10], chunk[11], chunk[12], chunk[13], chunk[14], chunk[15],
        ]);
        match tag {
            0 => break,
            1 => needed_offsets.push(value),
            5 => strtab_vaddr = Some(value),
            10 => strsz = Some(value),
            // DT_RPATH(15)/DT_RUNPATH(29) 可改变库解析搜索路径，介质 ELF 禁止声明。
            15 | 29 => {
                return Err("动态 ELF 禁止 DT_RPATH/DT_RUNPATH".to_owned());
            }
            // DT_VERNEED(0x6ffffffe)/DT_VERNEEDNUM(0x6fffffff) 必须与节表一致。
            0x6fff_fffe => verneed_vaddr = Some(value),
            0x6fff_ffff => verneed_num = Some(value),
            _ => {}
        }
    }
    let strtab_vaddr = strtab_vaddr.ok_or_else(|| "PT_DYNAMIC 缺少 DT_STRTAB".to_owned())?;
    let strsz = strsz.ok_or_else(|| "PT_DYNAMIC 缺少 DT_STRSZ".to_owned())?;
    if strsz == 0 || strsz > MAX_METADATA_BYTES {
        return Err("DT_STRSZ 不合法".to_owned());
    }
    let strtab_file = vaddr_to_file_offset(&loads, strtab_vaddr)
        .ok_or_else(|| "DT_STRTAB 无法映射到 PT_LOAD".to_owned())?;
    let strtab_end = strtab_file
        .checked_add(usize::try_from(strsz).map_err(|_| "DT_STRSZ 过大".to_owned())?)
        .filter(|end| *end <= bytes.len())
        .ok_or_else(|| "DT_STRTAB 范围越界".to_owned())?;
    let dynstr = &bytes[strtab_file..strtab_end];
    let mut needed = Vec::new();
    for offset in needed_offsets {
        let offset = usize::try_from(offset).map_err(|_| "DT_NEEDED 偏移过大".to_owned())?;
        if offset >= dynstr.len() {
            return Err("DT_NEEDED 偏移超出 DT_STRTAB".to_owned());
        }
        needed.push(read_c_string(dynstr, offset, "DT_NEEDED")?);
    }
    needed.sort();
    needed.dedup();
    if !needed.iter().any(|library| library == "libc.so.6") {
        return Err("动态 ELF 的 DT_NEEDED 缺少 libc.so.6".to_owned());
    }
    for library in &needed {
        if !LINUX_ALLOWED_NEEDED.contains(&library.as_str()) {
            return Err(format!("不支持的动态库依赖 `{library}`"));
        }
    }
    let verneed_vaddr = verneed_vaddr.ok_or_else(|| "PT_DYNAMIC 缺少 DT_VERNEED".to_owned())?;
    let verneed_num = verneed_num.ok_or_else(|| "PT_DYNAMIC 缺少 DT_VERNEEDNUM".to_owned())?;
    if verneed_num == 0 {
        return Err("DT_VERNEEDNUM 不能为 0".to_owned());
    }

    // 解析 `.gnu.version_r`（SHT_GNU_verneed）取得实际引用的最高 GLIBC 符号版本。
    // 必须同时核对动态段的 DT_VERNEED/DT_VERNEEDNUM 指向该节及其条目数，防止
    // 伪造节表与动态加载器实际使用的元数据不一致。
    if e_shoff == 0 || e_shentsize < 64 || e_shnum == 0 {
        return Err("动态 ELF 缺少节表，无法核对 glibc 符号版本".to_owned());
    }
    let sh_end = e_shoff
        .checked_add(
            e_shentsize
                .checked_mul(e_shnum)
                .ok_or_else(|| "节表大小溢出".to_owned())?,
        )
        .ok_or_else(|| "节表偏移溢出".to_owned())?;
    if sh_end > bytes.len() {
        return Err("节表越界".to_owned());
    }
    let mut sections = Vec::with_capacity(e_shnum);
    for index in 0..e_shnum {
        let offset = e_shoff + index * e_shentsize;
        let sh_type = read_u32(bytes, offset + 4, "节头 sh_type")?;
        let sh_addr = read_u64(bytes, offset + 16, "节头 sh_addr")?;
        let sh_offset = usize::try_from(read_u64(bytes, offset + 24, "节头 sh_offset")?)
            .map_err(|_| "节头 sh_offset 过大".to_owned())?;
        let sh_size = usize::try_from(read_u64(bytes, offset + 32, "节头 sh_size")?)
            .map_err(|_| "节头 sh_size 过大".to_owned())?;
        let sh_link = read_u32(bytes, offset + 40, "节头 sh_link")? as usize;
        sections.push((sh_type, sh_offset, sh_size, sh_link, sh_addr));
    }
    let mut glibc_max: Option<(u32, u32, u32)> = None;
    let mut verneed_sections = 0usize;
    let mut verneed_entries = 0usize;
    for (sh_type, sh_offset, sh_size, sh_link, sh_addr) in &sections {
        if *sh_type != 0x6fff_fffe {
            continue;
        }
        verneed_sections += 1;
        if verneed_sections > 1 {
            return Err("动态 ELF 含多个 SHT_GNU_verneed 节".to_owned());
        }
        if *sh_addr != verneed_vaddr
            || vaddr_to_file_offset(&loads, verneed_vaddr) != Some(*sh_offset)
        {
            return Err("DT_VERNEED 与 .gnu.version_r 节地址/偏移不一致".to_owned());
        }
        let verneed = bytes
            .get(
                *sh_offset
                    ..sh_offset
                        .checked_add(*sh_size)
                        .ok_or_else(|| "verneed 越界".to_owned())?,
            )
            .ok_or_else(|| "verneed 节范围越界".to_owned())?;
        let linked = sections
            .get(*sh_link)
            .ok_or_else(|| "verneed sh_link 指向不存在的字符串表".to_owned())?;
        if linked.0 != 3 {
            return Err("verneed sh_link 不是 SHT_STRTAB".to_owned());
        }
        let strtab = bytes
            .get(
                linked.1
                    ..linked
                        .1
                        .checked_add(linked.2)
                        .ok_or_else(|| "版本字符串表越界".to_owned())?,
            )
            .ok_or_else(|| "版本字符串表范围越界".to_owned())?;
        let mut base = 0usize;
        let mut advance = 0usize;
        while base.checked_add(16).is_some_and(|end| end <= verneed.len()) {
            advance += 1;
            if advance > verneed.len() {
                return Err("verneed 条目循环".to_owned());
            }
            let vn_cnt = read_u16(verneed, base + 2, "verneed vn_cnt")? as usize;
            let vn_aux = read_u32(verneed, base + 8, "verneed vn_aux")? as usize;
            let vn_next = read_u32(verneed, base + 12, "verneed vn_next")? as usize;
            let mut aux = base
                .checked_add(vn_aux)
                .ok_or_else(|| "verneed aux 溢出".to_owned())?;
            for _ in 0..vn_cnt {
                if aux.checked_add(16).is_none_or(|end| end > verneed.len()) {
                    return Err("vernaux 条目越界".to_owned());
                }
                let vna_name = read_u32(verneed, aux + 8, "vernaux vna_name")? as usize;
                let vna_next = read_u32(verneed, aux + 12, "vernaux vna_next")? as usize;
                let name = read_c_string(strtab, vna_name, "glibc 版本名")?;
                if let Some(version) = name.strip_prefix("GLIBC_") {
                    let parsed = parse_glibc_version(version)
                        .ok_or_else(|| format!("无法解析 glibc 符号版本 `{name}`"))?;
                    if glibc_max.is_none_or(|current| parsed > current) {
                        glibc_max = Some(parsed);
                    }
                }
                if vna_next == 0 {
                    break;
                }
                aux = aux
                    .checked_add(vna_next)
                    .ok_or_else(|| "vernaux 链接溢出".to_owned())?;
            }
            if vn_next == 0 {
                break;
            }
            base = base
                .checked_add(vn_next)
                .ok_or_else(|| "verneed 链接溢出".to_owned())?;
        }
        verneed_entries = verneed_entries
            .checked_add(advance)
            .ok_or_else(|| "verneed 条目数溢出".to_owned())?;
    }
    if verneed_sections != 1 {
        return Err("动态 ELF 必须恰有一个 SHT_GNU_verneed 节".to_owned());
    }
    if verneed_entries as u64 != verneed_num {
        return Err(format!(
            "DT_VERNEEDNUM({verneed_num}) 与 .gnu.version_r 条目数({verneed_entries})不一致"
        ));
    }
    let (major, minor, patch) =
        glibc_max.ok_or_else(|| "动态 ELF 未找到 GLIBC_* 符号版本声明".to_owned())?;
    let glibc_max = if patch > 0 {
        format!("{major}.{minor}.{patch}")
    } else {
        format!("{major}.{minor}")
    };
    Ok(RuntimeRequirements {
        interpreter,
        needed,
        glibc_max,
    })
}

/// 模板类型，决定额外检查哪些显式字段。
#[derive(Debug, Clone, Copy)]
enum TemplateKind {
    Tools,
    Transfer,
}

/// Linux 只读诊断模板允许列表；与真实 taovm-tools 的 ExecPolicy 输入完全一致。
const TEMPLATE_DIAGNOSTIC_PROGRAMS: [&str; 7] =
    ["uname", "whoami", "id", "pwd", "echo", "df", "uptime"];
const TEMPLATE_STAGING_ROOT: &str = "/var/tmp/taovm-tools/staging";
const TEMPLATE_SOURCE_ROOT: &str = "/var/tmp/taovm-tools/source";
const TEMPLATE_DOWNLOAD_ROOT: &str = "/var/tmp/taovm-tools/download";

/// 校验磁盘上的配置模板。
fn validate_template_file(path: &Path, kind: TemplateKind) -> Outcome<()> {
    let bytes = read_limited(path, MAX_METADATA_BYTES)?;
    validate_template_bytes(&bytes, kind)
}

/// 校验模板 JSON：按真实 taovm-tools 配置字段做严格 schema 检查，拒绝未知字段与
/// 秘密形状，并核对固定 `ubuntu_guestfwd` 端点、`10.0.2.100:47823`、平台存储、
/// 只读诊断白名单与文件传输计划字段/路径语义。
///
/// 为什么不能只查前缀/op 名称：伪造介质可以塞入 `10.0.2.100:x:47823`、额外
/// plan 字段或任意秘密键值；这里逐层验证键集合、类型、范围和路径，并对所有字符串
/// 值与键做秘密形状拒绝，确保离线校验与真实配置解析边界一致。
fn validate_template_bytes(bytes: &[u8], kind: TemplateKind) -> Outcome<()> {
    let value: serde_json::Value =
        serde_json::from_slice(bytes).map_err(|error| format!("配置模板不是合法 JSON：{error}"))?;
    let object = value
        .as_object()
        .ok_or_else(|| "配置模板根节点必须是对象".to_owned())?;
    let allowed_top = [
        "peer",
        "peer_transport",
        "machine_uuid",
        "heartbeat_interval_ms",
        "heartbeat_timeout_ms",
        "heartbeat_count",
        "idle_ms",
        "reconnect_attempts",
        "renew_identity_days",
        "reset_guest_identity",
        "host_fingerprint",
        "transfer",
        "exec",
        "agent",
        "store",
    ];
    validate_object_keys(object, &allowed_top, "配置模板")?;
    if object.get("peer").and_then(|value| value.as_str()) != Some(UBUNTU_GUESTFWD_PEER) {
        return Err(format!("配置模板的 peer 必须恰为 {UBUNTU_GUESTFWD_PEER}"));
    }
    if object
        .get("peer_transport")
        .and_then(|value| value.as_str())
        != Some(UBUNTU_GUESTFWD_TRANSPORT)
    {
        return Err(format!(
            "配置模板的 peer_transport 必须恰为 {UBUNTU_GUESTFWD_TRANSPORT}"
        ));
    }
    let machine_uuid = require_str(object, "machine_uuid", "配置模板")?;
    if !is_placeholder_uuid(machine_uuid) {
        return Err("配置模板的 machine_uuid 必须是明确的占位 UUID".to_owned());
    }
    validate_heartbeat_object(object)?;
    if let Some(days) = object.get("renew_identity_days")
        && !days
            .as_u64()
            .is_some_and(|value| (1..=3650).contains(&value))
    {
        return Err("配置模板 renew_identity_days 超出范围".to_owned());
    }
    if let Some(flag) = object.get("reset_guest_identity")
        && !flag.is_boolean()
    {
        return Err("配置模板 reset_guest_identity 必须是布尔值".to_owned());
    }
    if let Some(fingerprint) = object.get("host_fingerprint") {
        let value = fingerprint
            .as_str()
            .ok_or_else(|| "配置模板 host_fingerprint 必须是字符串".to_owned())?;
        if !is_sha256_hex(value) {
            return Err("配置模板 host_fingerprint 必须是 64 位十六进制".to_owned());
        }
    }
    let store = object
        .get("store")
        .and_then(|value| value.as_object())
        .ok_or_else(|| "配置模板缺少 store 对象".to_owned())?;
    validate_object_keys(store, &["kind"], "store")?;
    if store.get("kind").and_then(|value| value.as_str()) != Some("platform") {
        return Err("配置模板必须使用 store.kind = platform，不得预设 memory/明文".to_owned());
    }
    if let Some(agent) = object.get("agent") {
        let agent = agent
            .as_object()
            .ok_or_else(|| "配置模板 agent 必须是对象".to_owned())?;
        validate_agent_object(agent)?;
    }
    match kind {
        TemplateKind::Tools => {
            if object.contains_key("transfer") {
                return Err("tools 模板不得包含 transfer（请使用 transfer 模板）".to_owned());
            }
            let exec = object
                .get("exec")
                .and_then(|value| value.as_object())
                .ok_or_else(|| "tools 模板必须显式配置 exec 允许列表".to_owned())?;
            validate_exec_object(exec)?;
        }
        TemplateKind::Transfer => {
            if object.contains_key("exec") {
                return Err("transfer 模板不得包含 exec（请使用 tools 模板）".to_owned());
            }
            let transfer = object
                .get("transfer")
                .and_then(|value| value.as_object())
                .ok_or_else(|| "transfer 模板缺少 transfer 对象".to_owned())?;
            validate_transfer_object(transfer)?;
        }
    }
    reject_secret_like_values(&value, "$")?;
    Ok(())
}

/// 拒绝对象中出现白名单之外的字段；同时拒绝任何秘密形状键名（即使将来误加白名单）。
fn validate_object_keys(
    object: &serde_json::Map<String, serde_json::Value>,
    allowed: &[&str],
    context: &str,
) -> Outcome<()> {
    for key in object.keys() {
        if is_secret_like_key(key) {
            return Err(format!("{context} 含秘密字段 `{key}`，拒绝打包"));
        }
        if !allowed.contains(&key.as_str()) {
            return Err(format!("{context} 含未知字段 `{key}`"));
        }
    }
    Ok(())
}

/// 判断键名是否像秘密字段；用于在严格 schema 之外再挡一层秘密键。
fn is_secret_like_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    lower.contains("secret")
        || lower.contains("password")
        || lower.contains("passphrase")
        || lower.contains("token")
        || lower.contains("api_key")
        || lower.contains("apikey")
        || lower.contains("credential")
        || lower.contains("private_key")
        || lower == "key_hex"
}

/// 递归拒绝所有字符串值里的秘密形状（私钥块、常见令牌、显式密码赋值或超长十六进制）。
///
/// 模板的合法字符串只应是固定端点/占位 UUID/程序名/示例路径/op 名；一旦出现
/// 秘密形状立即拒绝，避免通过 `send_text` 等字段或伪造路径夹带用户秘密。
fn reject_secret_like_values(value: &serde_json::Value, path: &str) -> Outcome<()> {
    match value {
        serde_json::Value::Object(object) => {
            for (key, child) in object {
                if is_secret_like_key(key) {
                    return Err(format!("配置模板在 {path}.{key} 含秘密字段，拒绝打包"));
                }
                reject_secret_like_values(child, &format!("{path}.{key}"))?;
            }
        }
        serde_json::Value::Array(items) => {
            for (index, child) in items.iter().enumerate() {
                reject_secret_like_values(child, &format!("{path}[{index}]"))?;
            }
        }
        serde_json::Value::String(text) => {
            let lower = text.to_ascii_lowercase();
            let allow_hex = path.ends_with(".host_fingerprint");
            let has_hex_secret = !allow_hex
                && text.split(|ch: char| !ch.is_ascii_hexdigit()).any(|run| {
                    run.len() >= 32
                        && run.bytes().all(|byte| {
                            byte.is_ascii_digit()
                                || (b'a'..=b'f').contains(&byte.to_ascii_lowercase())
                        })
                });
            if lower.contains("secret")
                || lower.contains("password")
                || lower.contains("passphrase")
                || lower.contains("bearer ")
                || lower.contains("api_key")
                || lower.contains("apikey")
                || lower.contains("private key")
                || text.contains("-----BEGIN")
                || text.starts_with("sk-")
                || text.starts_with("ghp_")
                || text.starts_with("AKIA")
                || has_hex_secret
            {
                return Err(format!("配置模板在 {path} 含疑似秘密值，拒绝打包"));
            }
        }
        _ => {}
    }
    Ok(())
}

/// 取必填字符串字段。
fn require_str<'a>(
    object: &'a serde_json::Map<String, serde_json::Value>,
    field: &str,
    context: &str,
) -> Outcome<&'a str> {
    object
        .get(field)
        .and_then(|value| value.as_str())
        .ok_or_else(|| format!("{context} 缺少字符串字段 {field}"))
}

/// 取必填无符号整数字段并检查上界。
fn require_u64_field(
    object: &serde_json::Map<String, serde_json::Value>,
    field: &str,
    context: &str,
) -> Outcome<u64> {
    object
        .get(field)
        .and_then(|value| value.as_u64())
        .ok_or_else(|| format!("{context} 缺少无符号整数字段 {field}"))
}

/// 校验心跳/重连基础字段类型与 taovm-tools 同一边界。
fn validate_heartbeat_object(object: &serde_json::Map<String, serde_json::Value>) -> Outcome<()> {
    let interval = require_u64_field(object, "heartbeat_interval_ms", "配置模板")?;
    let timeout = require_u64_field(object, "heartbeat_timeout_ms", "配置模板")?;
    if !(50..=300_000).contains(&interval) || timeout <= interval || timeout > 300_000 {
        return Err("配置模板 heartbeat 间隔/超时超出允许范围".to_owned());
    }
    let count = require_u64_field(object, "heartbeat_count", "配置模板")?;
    if count > u64::from(u32::MAX) {
        return Err("配置模板 heartbeat_count 超出范围".to_owned());
    }
    let _idle = require_u64_field(object, "idle_ms", "配置模板")?;
    let reconnect = require_u64_field(object, "reconnect_attempts", "配置模板")?;
    if reconnect > u64::from(u32::MAX) {
        return Err("配置模板 reconnect_attempts 超出范围".to_owned());
    }
    Ok(())
}

/// 校验 exec 模板对象：只读诊断允许列表精确匹配、显式禁止 shell、无未知字段。
fn validate_exec_object(object: &serde_json::Map<String, serde_json::Value>) -> Outcome<()> {
    validate_object_keys(
        object,
        &[
            "allowed_programs",
            "allow_shell_interpreters",
            "max_polls",
            "idle_ms",
        ],
        "exec",
    )?;
    if object
        .get("allow_shell_interpreters")
        .and_then(|value| value.as_bool())
        != Some(false)
    {
        return Err("tools 模板必须显式拒绝 shell 解释器".to_owned());
    }
    let allowed: Vec<&str> = object
        .get("allowed_programs")
        .and_then(|value| value.as_array())
        .ok_or_else(|| "tools 模板缺少 exec.allowed_programs".to_owned())?
        .iter()
        .map(|entry| {
            entry
                .as_str()
                .ok_or_else(|| "allowed_programs 只能是字符串".to_owned())
        })
        .collect::<Outcome<Vec<_>>>()?;
    if allowed != TEMPLATE_DIAGNOSTIC_PROGRAMS {
        return Err(format!(
            "tools 模板允许列表必须恰好是 {TEMPLATE_DIAGNOSTIC_PROGRAMS:?}，实际 {allowed:?}"
        ));
    }
    if let Some(max_polls) = object.get("max_polls")
        && max_polls
            .as_u64()
            .is_none_or(|value| value > u64::from(u32::MAX))
    {
        return Err("tools 模板 exec.max_polls 不合法".to_owned());
    }
    if let Some(idle_ms) = object.get("idle_ms")
        && !idle_ms.is_u64()
    {
        return Err("tools 模板 exec.idle_ms 不合法".to_owned());
    }
    Ok(())
}

/// 校验 transfer 模板对象：显式私有示例路径、严格 plan 字段和相对路径语义。
fn validate_transfer_object(object: &serde_json::Map<String, serde_json::Value>) -> Outcome<()> {
    validate_object_keys(
        object,
        &["staging_root", "source_root", "download_root", "plan"],
        "transfer",
    )?;
    for (field, expected) in [
        ("staging_root", TEMPLATE_STAGING_ROOT),
        ("source_root", TEMPLATE_SOURCE_ROOT),
        ("download_root", TEMPLATE_DOWNLOAD_ROOT),
    ] {
        if require_str(object, field, "transfer 模板")? != expected {
            return Err(format!("transfer 模板的 {field} 必须恰为 {expected}"));
        }
    }
    let plan = object
        .get("plan")
        .and_then(|value| value.as_array())
        .ok_or_else(|| "transfer 模板缺少 plan".to_owned())?;
    if plan.is_empty() {
        return Err("transfer 模板 plan 不能为空".to_owned());
    }
    for (index, entry) in plan.iter().enumerate() {
        validate_transfer_plan_entry(entry)
            .map_err(|error| format!("transfer 模板 plan[{index}] {error}"))?;
    }
    Ok(())
}

/// 校验单条 plan：只允许参考模板使用的公开操作，字段集合和类型严格匹配。
fn validate_transfer_plan_entry(entry: &serde_json::Value) -> Outcome<()> {
    let object = entry.as_object().ok_or_else(|| "必须是对象".to_owned())?;
    let op = require_str(object, "op", "plan 条目")?;
    match op {
        "open_data" | "close_data" | "receive_host" => {
            validate_object_keys(object, &["op"], op)?;
        }
        "list_share" => {
            validate_object_keys(object, &["op", "mount_index", "path"], op)?;
            require_mount_index(object)?;
            if let Some(path) = object.get("path") {
                let path = path
                    .as_str()
                    .ok_or_else(|| "list_share.path 必须是字符串".to_owned())?;
                validate_relative_plan_path(path)?;
            }
        }
        "fetch_share" => {
            validate_object_keys(object, &["op", "mount_index", "path"], op)?;
            require_mount_index(object)?;
            let path = require_str(object, "path", "fetch_share")?;
            if path.is_empty() {
                return Err("fetch_share.path 不能为空".to_owned());
            }
            validate_relative_plan_path(path)?;
        }
        other => {
            return Err(format!(
                "不允许的模板操作 `{other}`（只允许只读列举/取回计划）"
            ));
        }
    }
    Ok(())
}

/// 校验 plan 的挂载序号为非负 u32。
fn require_mount_index(object: &serde_json::Map<String, serde_json::Value>) -> Outcome<()> {
    let index = require_u64_field(object, "mount_index", "plan")?;
    if index > u64::from(u32::MAX) {
        return Err("mount_index 超出范围".to_owned());
    }
    Ok(())
}

/// 校验 plan 相对路径：无绝对路径、无 `..`/`.`/空段、无反斜杠/控制字符/Windows 非法字符。
fn validate_relative_plan_path(path: &str) -> Outcome<()> {
    if path.is_empty() || path.len() > 4096 {
        return Err("相对路径长度不合法".to_owned());
    }
    if path.starts_with('/')
        || path.contains('\\')
        || path
            .chars()
            .any(|ch| ch.is_control() || matches!(ch, '<' | '>' | ':' | '"' | '|' | '?' | '*'))
    {
        return Err("路径必须是合法相对路径".to_owned());
    }
    for segment in path.split('/') {
        if segment.is_empty()
            || matches!(segment, "." | "..")
            || segment.ends_with('.')
            || segment.ends_with(' ')
        {
            return Err("路径包含不允许的片段".to_owned());
        }
    }
    Ok(())
}

/// 校验可选 agent 段：字段与 taovm-tools 的 AgentConfig 一样严格且有界。
fn validate_agent_object(object: &serde_json::Map<String, serde_json::Value>) -> Outcome<()> {
    validate_object_keys(
        object,
        &[
            "max_attempts",
            "retry_window_ms",
            "slow_retry_ms",
            "approval_poll_ms",
            "approval_poll_max_ms",
            "backoff_ms",
            "poll_ms",
            "max_ticks",
        ],
        "agent",
    )?;
    let get = |field: &str, default: u64, range: std::ops::RangeInclusive<u64>| -> Outcome<u64> {
        let value = match object.get(field) {
            Some(value) => value
                .as_u64()
                .ok_or_else(|| format!("agent.{field} 必须是非负整数"))?,
            None => default,
        };
        if !range.contains(&value) {
            return Err(format!("agent.{field} 超出允许范围"));
        }
        Ok(value)
    };
    let _ = get("max_attempts", 12, 1..=20)?;
    let _ = get("retry_window_ms", 30_000, 1_000..=600_000)?;
    let _ = get("slow_retry_ms", 30_000, 1_000..=300_000)?;
    let approval_poll = get("approval_poll_ms", 1_000, 100..=5_000)?;
    let approval_max = get("approval_poll_max_ms", 5_000, 100..=10_000)?;
    if approval_max < approval_poll || approval_max >= 60_000 {
        return Err("agent.approval_poll_max_ms 必须不小于初值且严格小于 60 秒".to_owned());
    }
    let _ = get("backoff_ms", 200, 50..=5_000)?;
    let _ = get("poll_ms", 250, 50..=5_000)?;
    if let Some(ticks) = object.get("max_ticks")
        && !ticks
            .as_u64()
            .is_some_and(|value| (1..=1_000_000).contains(&value))
    {
        return Err("agent.max_ticks 超出允许范围".to_owned());
    }
    Ok(())
}

/// 占位 UUID 只接受明确的 `00000000-...` 形状；避免模板默默带入真实机器身份。
fn is_placeholder_uuid(value: &str) -> bool {
    value == "00000000-0000-4000-8000-000000000000"
}
/// 读取暂存目录的完整固定文件集合用于 ISO 写入；顺序按固定映射排序保证确定性。
fn collect_iso_entries(directory: &Path) -> Outcome<Vec<IsoEntry>> {
    let mut entries = Vec::new();
    let mut sorted = ISO_FILE_NAMES;
    sorted.sort_by_key(|(name, _)| *name);
    for (name, iso_name) in sorted {
        let path = directory.join(name);
        let metadata = fs::symlink_metadata(&path)
            .map_err(|error| format!("无法读取 `{}`: {error}", path.display()))?;
        if !metadata.is_file() || metadata.file_type().is_symlink() {
            return Err(format!("`{}` 不是普通文件", path.display()));
        }
        let limit = if name == TOOL_NAME {
            MAX_BINARY_BYTES
        } else {
            MAX_METADATA_BYTES
        };
        entries.push(IsoEntry {
            name: name.to_owned(),
            iso_name: iso_name.to_owned(),
            data: read_limited(&path, limit)?,
        });
    }
    Ok(entries)
}

/// ISO 写入条目。
struct IsoEntry {
    name: String,
    iso_name: String,
    data: Vec<u8>,
}

/// 生成确定性 ISO 9660 + Rock Ridge 镜像。
///
/// 布局固定：系统区 16 扇区、PVD@16、终止符@17、L/M 路径表@18/19、根目录@20、
/// 文件数据随后；时间戳、卷标、inode 与记录顺序均固定。只支持平面根目录集合，
/// 因为介质固定集合没有子目录；额外目录会在目录校验阶段先被拒绝。
fn write_iso(entries: &[IsoEntry]) -> Outcome<Vec<u8>> {
    if entries.len() > 64 {
        return Err("固定文件集合超过平面根目录上限".to_owned());
    }
    let root_dir_lba: u32 = 20;
    let path_table_lba_l: u32 = 18;
    let path_table_lba_m: u32 = 19;

    // 先按固定顺序计算每条目录记录长度并确定根目录需要多少扇区；目录记录长度
    // 与 extent 数值无关，因此之后填入真实文件 LBA 不会改变布局大小。
    let mut placeholder_records = Vec::new();
    placeholder_records.push(build_dir_record(
        &[0],
        root_dir_lba,
        0,
        true,
        None,
        0,
        true,
    )?);
    placeholder_records.push(build_dir_record(
        &[1],
        root_dir_lba,
        0,
        true,
        None,
        0,
        false,
    )?);
    for (index, entry) in entries.iter().enumerate() {
        placeholder_records.push(build_dir_record(
            entry.iso_name.as_bytes(),
            0,
            0,
            false,
            Some(&entry.name),
            (index + 2) as u32,
            false,
        )?);
    }
    let placeholder_root = pack_directory_records(&placeholder_records);
    let root_dir_size = placeholder_root.len() as u32;
    let root_dir_sectors = (root_dir_size as usize).div_ceil(SECTOR_SIZE);

    let mut file_lba = root_dir_lba + root_dir_sectors as u32;
    let mut extents = Vec::with_capacity(entries.len());
    for entry in entries {
        let sectors = entry.data.len().div_ceil(SECTOR_SIZE) as u32;
        extents.push((file_lba, entry.data.len() as u32));
        file_lba += sectors;
    }
    let total_sectors = file_lba;

    let mut records = Vec::new();
    records.push(build_dir_record(
        &[0],
        root_dir_lba,
        root_dir_size,
        true,
        None,
        0,
        true,
    )?);
    records.push(build_dir_record(
        &[1],
        root_dir_lba,
        root_dir_size,
        true,
        None,
        0,
        false,
    )?);
    for (index, entry) in entries.iter().enumerate() {
        let (lba, size) = extents[index];
        records.push(build_dir_record(
            entry.iso_name.as_bytes(),
            lba,
            size,
            false,
            Some(&entry.name),
            (index + 2) as u32,
            false,
        )?);
    }
    let root_dir = pack_directory_records(&records);
    if root_dir.len() != root_dir_size as usize {
        return Err("根目录记录布局大小不一致".to_owned());
    }

    let mut image = vec![0u8; total_sectors as usize * SECTOR_SIZE];

    // PVD
    let mut pvd = [0u8; SECTOR_SIZE];
    pvd[0] = 1;
    pvd[1..6].copy_from_slice(b"CD001");
    pvd[6] = 1;
    write_padded(&mut pvd[8..40], b"TAOVM");
    write_padded(&mut pvd[40..72], ISO_VOLUME_ID.as_bytes());
    push_both_u32_at(&mut pvd, 80, total_sectors).map_err(|_| "写入 PVD 卷大小失败".to_owned())?;
    push_both_u16_at(&mut pvd, 120, 1)?;
    push_both_u16_at(&mut pvd, 124, 1)?;
    push_both_u16_at(&mut pvd, 128, SECTOR_SIZE as u16)?;
    push_both_u32_at(&mut pvd, 132, 10)?;
    pvd[140..144].copy_from_slice(&path_table_lba_l.to_le_bytes());
    pvd[144..148].copy_from_slice(&0u32.to_le_bytes());
    pvd[148..152].copy_from_slice(&path_table_lba_m.to_be_bytes());
    pvd[152..156].copy_from_slice(&0u32.to_be_bytes());
    let pvd_root = build_pvd_root_record(root_dir_lba, root_dir_size)?;
    if pvd_root.len() != 34 {
        return Err("PVD 根目录记录长度异常".to_owned());
    }
    pvd[156..190].copy_from_slice(&pvd_root);
    write_padded(&mut pvd[190..318], b"TAOVM");
    write_padded(&mut pvd[318..446], b"TAOVM");
    write_padded(&mut pvd[446..574], b"TaoVM Tools");
    write_padded(&mut pvd[574..702], b"TaoVM Linux Read-Only Media");
    // ISO 9660 PVD：版权/摘要/书目文件标识各 37 字节（702..813），随后四个
    // 17 字节日期位于 813..881，file_structure_version 在 881；不能用 260 字节
    // 字段把日期推到 1482 的旧布局。
    pvd[702..739].fill(b' ');
    pvd[739..776].fill(b' ');
    pvd[776..813].fill(b' ');
    pvd[813..830].copy_from_slice(PVD_DATE);
    pvd[830..847].copy_from_slice(PVD_DATE);
    pvd[847..864].copy_from_slice(PVD_DATE);
    pvd[864..881].copy_from_slice(PVD_DATE);
    pvd[881] = 1;
    pvd[882] = 0;
    image[16 * SECTOR_SIZE..17 * SECTOR_SIZE].copy_from_slice(&pvd);

    // 卷描述符终止符
    let mut terminator = [0u8; SECTOR_SIZE];
    terminator[0] = 255;
    terminator[1..6].copy_from_slice(b"CD001");
    terminator[6] = 1;
    image[17 * SECTOR_SIZE..18 * SECTOR_SIZE].copy_from_slice(&terminator);

    // 根路径表（L 小端 / M 大端），各 10 字节，其余填零。
    let mut path_table = vec![0u8; SECTOR_SIZE];
    path_table[0] = 1;
    path_table[2..6].copy_from_slice(&root_dir_lba.to_le_bytes());
    path_table[6..8].copy_from_slice(&1u16.to_le_bytes());
    path_table[8] = 0;
    image[18 * SECTOR_SIZE..19 * SECTOR_SIZE].copy_from_slice(&path_table);
    let mut path_table_m = vec![0u8; SECTOR_SIZE];
    path_table_m[0] = 1;
    path_table_m[2..6].copy_from_slice(&root_dir_lba.to_be_bytes());
    path_table_m[6..8].copy_from_slice(&1u16.to_be_bytes());
    path_table_m[8] = 0;
    image[19 * SECTOR_SIZE..20 * SECTOR_SIZE].copy_from_slice(&path_table_m);

    image[20 * SECTOR_SIZE..20 * SECTOR_SIZE + root_dir.len()].copy_from_slice(&root_dir);
    for (entry, (lba, size)) in entries.iter().zip(extents) {
        let start = lba as usize * SECTOR_SIZE;
        image[start..start + size as usize].copy_from_slice(&entry.data);
    }
    Ok(image)
}

/// 把目录记录按扇区边界打包；记录不能跨扇区，跨扇区前补零。
fn pack_directory_records(records: &[Vec<u8>]) -> Vec<u8> {
    let mut output = Vec::new();
    for record in records {
        let offset = output.len() % SECTOR_SIZE;
        if offset + record.len() > SECTOR_SIZE {
            let pad = SECTOR_SIZE - offset;
            output.extend(std::iter::repeat_n(0u8, pad));
        }
        output.extend_from_slice(record);
    }
    let remainder = output.len() % SECTOR_SIZE;
    if remainder != 0 {
        output.extend(std::iter::repeat_n(0u8, SECTOR_SIZE - remainder));
    }
    output
}

/// 构造一条 ISO 9660 目录记录，并附加 Rock Ridge `RR`/`PX`/`TF`/`NM` 系统区。
///
/// `root_dot_sp` 仅根目录的 `.` 记录为 true：SUSP 要求 SP 校验项只出现一次，
/// 用来声明后续系统区使用 Rock Ridge 解释。权限固定为只读（目录 0555、普通文件
/// 0444、可执行工具 0555），让挂载后的介质本身按只读语义呈现。
fn build_dir_record(
    iso_ident: &[u8],
    extent_lba: u32,
    data_len: u32,
    is_dir: bool,
    rock_ridge_name: Option<&str>,
    inode: u32,
    root_dot_sp: bool,
) -> Outcome<Vec<u8>> {
    if iso_ident.is_empty() || iso_ident.len() > 255 {
        return Err("ISO 文件标识长度非法".to_owned());
    }
    let mut record = Vec::with_capacity(180);
    record.push(0); // 记录长度占位
    record.push(0); // 扩展属性记录长度
    push_both_u32(&mut record, extent_lba);
    push_both_u32(&mut record, data_len);
    record.extend_from_slice(&RECORD_DATE);
    record.push(if is_dir { 0x02 } else { 0 });
    record.push(0); // 文件单元大小
    record.push(0); // 交错间隔
    push_both_u16(&mut record, 1);
    record.push(iso_ident.len() as u8);
    record.extend_from_slice(iso_ident);
    if iso_ident.len().is_multiple_of(2) {
        record.push(0); // 文件标识后补齐到偶数长度
    }

    let mut system_use = Vec::new();
    if root_dot_sp {
        // SUSP SP：长度 7，校验字节 BE EF，跳过 0。
        system_use.extend_from_slice(&[b'S', b'P', 7, 1, 0xBE, 0xEF, 0]);
    }
    let has_nm = rock_ridge_name.is_some();
    let rr_flags = 0x01 | 0x80 | if has_nm { 0x08 } else { 0x00 };
    // Rock Ridge RR 标志位：PX(0x01) + TF(0x80) + 可选 NM(0x08)。
    system_use.extend_from_slice(&[b'R', b'R', 5, 1, rr_flags]);
    // PX：mode/nlink/uid/gid/inode 均为 both-endian u32，共 44 字节。
    system_use.extend_from_slice(&[b'P', b'X', 44, 1]);
    let mode = if is_dir {
        0o040555u32
    } else if rock_ridge_name == Some(TOOL_NAME) {
        0o100555u32
    } else {
        0o100444u32
    };
    let nlink = if is_dir { 2u32 } else { 1u32 };
    push_both_u32(&mut system_use, mode);
    push_both_u32(&mut system_use, nlink);
    push_both_u32(&mut system_use, 0); // uid
    push_both_u32(&mut system_use, 0); // gid
    push_both_u32(&mut system_use, inode);
    // TF：创建/修改/访问三个 7 字节时间戳，共 5 + 21 = 26 字节。
    system_use.extend_from_slice(&[b'T', b'F', 26, 1, 0x0E]);
    system_use.extend_from_slice(&RECORD_DATE);
    system_use.extend_from_slice(&RECORD_DATE);
    system_use.extend_from_slice(&RECORD_DATE);
    if let Some(name) = rock_ridge_name {
        let bytes = name.as_bytes();
        if bytes.is_empty() || bytes.len() > 250 {
            return Err("Rock Ridge 名称长度非法".to_owned());
        }
        let length = (5 + bytes.len()) as u8;
        system_use.extend_from_slice(&[b'N', b'M', length, 1, 0]);
        system_use.extend_from_slice(bytes);
    }
    record.extend_from_slice(&system_use);
    if record.len() % 2 != 0 {
        record.push(0); // ISO 目录记录总长度必须为偶数
    }
    if record.len() > 255 {
        return Err("ISO 目录记录超过 255 字节".to_owned());
    }
    record[0] = record.len() as u8;
    Ok(record)
}

/// 构造主卷描述符中的 34 字节根目录记录（不带 Rock Ridge 系统区）。
fn build_pvd_root_record(extent_lba: u32, data_len: u32) -> Outcome<Vec<u8>> {
    let mut record = Vec::with_capacity(34);
    record.push(34);
    record.push(0);
    push_both_u32(&mut record, extent_lba);
    push_both_u32(&mut record, data_len);
    record.extend_from_slice(&RECORD_DATE);
    record.push(0x02); // 目录
    record.push(0);
    record.push(0);
    push_both_u16(&mut record, 1);
    record.push(1);
    record.push(0);
    if record.len() != 34 {
        return Err("PVD 根目录记录长度异常".to_owned());
    }
    Ok(record)
}

/// 从 ISO 镜像提取根目录固定文件集合；拒绝目录条目、重复名与越界 extent。
fn extract_iso_files(image: &[u8]) -> Outcome<BTreeMap<String, Vec<u8>>> {
    if image.len() < 22 * SECTOR_SIZE
        || !image.len().is_multiple_of(SECTOR_SIZE)
        || image.len() as u64 > MAX_ISO_BYTES
    {
        return Err("ISO 大小不是合法扇区整数倍或过小/过大".to_owned());
    }
    let block_size = read_both_u16(&image[16 * SECTOR_SIZE + 128..16 * SECTOR_SIZE + 132])?;
    if block_size as usize != SECTOR_SIZE {
        return Err(format!("不支持的 ISO 逻辑块大小：{block_size}"));
    }
    let volume_sectors = read_both_u32(&image[16 * SECTOR_SIZE + 80..16 * SECTOR_SIZE + 88])?;
    if volume_sectors as usize * SECTOR_SIZE != image.len() {
        return Err("ISO 卷大小字段与实际文件长度不一致".to_owned());
    }
    let pvd = &image[16 * SECTOR_SIZE..17 * SECTOR_SIZE];
    if &pvd[1..6] != b"CD001" || pvd[0] != 1 || pvd[6] != 1 {
        return Err("缺少合法的主卷描述符".to_owned());
    }
    if pvd[881] != 1 || pvd[882] != 0 {
        return Err("PVD file_structure_version 必须为 1 且保留字节为 0".to_owned());
    }
    for (label, range) in [
        ("创建", 813..830),
        ("修改", 830..847),
        ("失效", 847..864),
        ("生效", 864..881),
    ] {
        if &pvd[range] != PVD_DATE.as_slice() {
            return Err(format!("PVD {label}日期字段位置或内容不符合固定规范"));
        }
    }
    if &image[17 * SECTOR_SIZE + 1..17 * SECTOR_SIZE + 6] != b"CD001"
        || image[17 * SECTOR_SIZE] != 255
    {
        return Err("缺少卷描述符终止符".to_owned());
    }
    let expected_volume = padded_identifier(ISO_VOLUME_ID);
    if image[16 * SECTOR_SIZE + 40..16 * SECTOR_SIZE + 72] != expected_volume[..] {
        return Err("ISO 卷标不是 TAOVM_TOOLS".to_owned());
    }
    let root_record = &image[16 * SECTOR_SIZE + 156..16 * SECTOR_SIZE + 190];
    if root_record[0] != 34
        || root_record[25] & 0x02 == 0
        || root_record[32] != 1
        || root_record[33] != 0
    {
        return Err("PVD 根目录记录不合法".to_owned());
    }
    let root_lba = read_both_u32(&root_record[2..10])?;
    let root_size = read_both_u32(&root_record[10..18])? as usize;
    if root_size == 0 || !root_size.is_multiple_of(SECTOR_SIZE) {
        return Err("根目录长度不合法".to_owned());
    }
    let start = root_lba as usize * SECTOR_SIZE;
    let end = start
        .checked_add(root_size)
        .filter(|end| *end <= image.len())
        .ok_or_else(|| "根目录 extent 越界".to_owned())?;
    let root = &image[start..end];
    let mut files = BTreeMap::new();
    let mut offset = 0usize;
    while offset < root.len() {
        let sector_end = offset + SECTOR_SIZE;
        let mut position = offset;
        while position < sector_end {
            let length = root[position] as usize;
            if length == 0 {
                break;
            }
            if length < 34 || position + length > sector_end {
                return Err("目录记录长度非法或跨扇区".to_owned());
            }
            let record = &root[position..position + length];
            position += length;
            let flags = record[25];
            let ident_len = record[32] as usize;
            if ident_len == 0 || 33 + ident_len > record.len() {
                return Err("目录记录文件标识非法".to_owned());
            }
            let ident = &record[33..33 + ident_len];
            if ident == [0] || ident == [1] {
                continue;
            }
            if flags & 0x02 != 0 {
                return Err("介质根目录不允许包含子目录".to_owned());
            }
            if flags & 0x80 != 0 {
                return Err("介质文件不允许 multi-extent".to_owned());
            }
            let extent = read_both_u32(&record[2..10])? as usize * SECTOR_SIZE;
            let size = read_both_u32(&record[10..18])? as usize;
            let data_end = extent
                .checked_add(size)
                .filter(|end| *end <= image.len())
                .ok_or_else(|| "文件 extent 越界".to_owned())?;
            let name = rock_ridge_name(record, ident_len)?;
            if files.contains_key(&name) {
                return Err(format!("ISO 含重复文件名 `{name}`"));
            }
            files.insert(name, image[extent..data_end].to_vec());
        }
        offset = sector_end;
    }

    let mut expected = BTreeSet::new();
    for (name, _) in ISO_FILE_NAMES {
        expected.insert(name.to_owned());
    }
    let actual: BTreeSet<String> = files.keys().cloned().collect();
    if actual != expected {
        return Err(format!(
            "ISO 根目录文件集合与固定集合不一致：实际 {actual:?}"
        ));
    }
    Ok(files)
}

/// 从目录记录的 Rock Ridge `NM` 项恢复文件名；缺失或使用续片时报错。
fn rock_ridge_name(record: &[u8], ident_len: usize) -> Outcome<String> {
    let mut position = 33 + ident_len;
    if ident_len.is_multiple_of(2) {
        position += 1;
    }
    if position > record.len() {
        return Err("目录记录系统区偏移越界".to_owned());
    }
    let mut name = Vec::new();
    while position + 4 <= record.len() {
        let entry_len = record[position + 2] as usize;
        if entry_len < 4 || position + entry_len > record.len() {
            break;
        }
        let entry = &record[position..position + entry_len];
        if &entry[0..2] == b"NM" {
            if entry[4] != 0 {
                return Err("不支持分段 Rock Ridge 文件名".to_owned());
            }
            name.extend_from_slice(&entry[5..]);
        }
        position += entry_len;
    }
    if name.is_empty() {
        return Err("ISO 文件缺少 Rock Ridge NM 名称".to_owned());
    }
    String::from_utf8(name).map_err(|_| "ISO 文件名不是 UTF-8".to_owned())
}

/// 读取 both-endian u16 并确认两半相等。
fn read_both_u16(bytes: &[u8]) -> Outcome<u16> {
    if bytes.len() < 4 {
        return Err("both-endian u16 长度不足".to_owned());
    }
    let little = u16::from_le_bytes([bytes[0], bytes[1]]);
    let big = u16::from_be_bytes([bytes[2], bytes[3]]);
    if little != big {
        return Err("both-endian u16 两半不一致".to_owned());
    }
    Ok(little)
}

/// 读取 both-endian u32 并确认两半相等。
fn read_both_u32(bytes: &[u8]) -> Outcome<u32> {
    if bytes.len() < 8 {
        return Err("both-endian u32 长度不足".to_owned());
    }
    let little = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let big = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    if little != big {
        return Err("both-endian u32 两半不一致".to_owned());
    }
    Ok(little)
}

/// 向缓冲区写 both-endian u16。
fn push_both_u16(output: &mut Vec<u8>, value: u16) {
    output.extend_from_slice(&value.to_le_bytes());
    output.extend_from_slice(&value.to_be_bytes());
}

/// 向缓冲区写 both-endian u32。
fn push_both_u32(output: &mut Vec<u8>, value: u32) {
    output.extend_from_slice(&value.to_le_bytes());
    output.extend_from_slice(&value.to_be_bytes());
}

/// 在固定偏移写 both-endian u16（PVD 字段）。
fn push_both_u16_at(output: &mut [u8], offset: usize, value: u16) -> Outcome<()> {
    if offset + 4 > output.len() {
        return Err("PVD 字段越界".to_owned());
    }
    output[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
    output[offset + 2..offset + 4].copy_from_slice(&value.to_be_bytes());
    Ok(())
}

/// 在固定偏移写 both-endian u32（PVD 字段）。
fn push_both_u32_at(output: &mut [u8], offset: usize, value: u32) -> Outcome<()> {
    if offset + 8 > output.len() {
        return Err("PVD 字段越界".to_owned());
    }
    output[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    output[offset + 4..offset + 8].copy_from_slice(&value.to_be_bytes());
    Ok(())
}

/// 把 ASCII 标识写入定长空格填充字段。
fn write_padded(field: &mut [u8], value: &[u8]) {
    field.fill(b' ');
    let length = value.len().min(field.len());
    field[..length].copy_from_slice(&value[..length]);
}

/// 32 字节空格填充的 ISO 卷标识比较用值。
fn padded_identifier(value: &str) -> [u8; 32] {
    let mut field = [b' '; 32];
    let bytes = value.as_bytes();
    let length = bytes.len().min(32);
    field[..length].copy_from_slice(&bytes[..length]);
    field
}

/// 读取工作区版本号；只读 `Cargo.toml`，与打包内容无关。
fn workspace_version(root: &Path) -> Outcome<String> {
    let manifest_path = root.join("Cargo.toml");
    let text = fs::read_to_string(&manifest_path)
        .map_err(|error| format!("无法读取 `{}`: {error}", manifest_path.display()))?;
    let value: toml::Value =
        toml::from_str(&text).map_err(|error| format!("无法解析 Cargo.toml：{error}"))?;
    value
        .get("workspace")
        .and_then(|workspace| workspace.get("package"))
        .and_then(|package| package.get("version"))
        .and_then(|version| version.as_str())
        .map(str::to_owned)
        .ok_or_else(|| "Cargo.toml 缺少 [workspace.package].version".to_owned())
}

/// 版本号只允许字母数字开头、由字母数字与 `._-` 组成，长度有界；避免路径注入。
fn validate_version(version: &str) -> Outcome<()> {
    let valid = !version.is_empty()
        && version.len() <= 64
        && version
            .chars()
            .next()
            .is_some_and(|ch| ch.is_ascii_alphanumeric())
        && version
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-'));
    if valid {
        Ok(())
    } else {
        Err(format!("版本号不合法：`{version}`"))
    }
}

/// 校验目标二进制：普通非空文件、非链接、大小受限且符合 ELF 头。
fn require_elf_binary(path: &Path) -> Outcome<()> {
    require_regular_file(path)?;
    let bytes = read_limited(path, MAX_BINARY_BYTES)?;
    validate_elf_bytes(&bytes).map(|_| ())
}

/// 普通非空文件且不是链接/重解析点。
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

/// 复制普通文件并保留精确字节；不复制元数据中的用户名/时间。
fn copy_file(source: &Path, destination: &Path) -> Outcome<()> {
    require_regular_file(source)?;
    let bytes =
        fs::read(source).map_err(|error| format!("无法读取 `{}`: {error}", source.display()))?;
    write_file_synced(destination, &bytes)
}

/// 读取文件并施加字节上限，防止伪造介质触发无界分配。
fn read_limited(path: &Path, limit: u64) -> Outcome<Vec<u8>> {
    let metadata = fs::symlink_metadata(path)
        .map_err(|error| format!("无法读取 `{}`: {error}", path.display()))?;
    if metadata.file_type().is_symlink() || is_reparse_point(&metadata) || !metadata.is_file() {
        return Err(format!("`{}` 不是普通文件", path.display()));
    }
    if metadata.len() > limit {
        return Err(format!("`{}` 超过大小上限 {limit} 字节", path.display()));
    }
    fs::read(path).map_err(|error| format!("无法读取 `{}`: {error}", path.display()))
}

/// 写文件并 fsync 到介质，避免发布时只得到页缓存中的半成品。
fn write_file_synced(path: &Path, bytes: &[u8]) -> Outcome<()> {
    let mut file = fs::File::create(path)
        .map_err(|error| format!("无法写入 `{}`: {error}", path.display()))?;
    file.write_all(bytes)
        .map_err(|error| format!("写入 `{}` 失败：{error}", path.display()))?;
    file.sync_all()
        .map_err(|error| format!("同步 `{}` 失败：{error}", path.display()))
}

/// 计算文件大小与 SHA-256。
fn hash_file(path: &Path) -> Outcome<(u64, String)> {
    let mut file =
        fs::File::open(path).map_err(|error| format!("无法打开 `{}`: {error}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut total = 0u64;
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let read = file
            .read(&mut buffer)
            .map_err(|error| format!("读取 `{}` 失败：{error}", path.display()))?;
        if read == 0 {
            break;
        }
        total += read as u64;
        hasher.update(&buffer[..read]);
    }
    Ok((total, hex_lower(&hasher.finalize())))
}

/// 计算内存字节的 SHA-256。
fn hash_bytes(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex_lower(&hasher.finalize())
}

/// 小写十六进制编码。
fn hex_lower(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(DIGITS[(byte >> 4) as usize] as char);
        output.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    output
}

/// SHA-256 十六进制格式检查。
fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// 摘要旁挂路径 `<archive>.sha256`。
fn sidecar_path(archive: &Path) -> PathBuf {
    let mut os = archive.as_os_str().to_os_string();
    os.push(".sha256");
    PathBuf::from(os)
}

/// `--force` 只允许替换能完整通过本工具校验且包标识匹配的旧目录，
/// 避免同名普通目录或仅伪造 manifest 的目录被误删。
fn require_owned_directory(directory: &Path) -> Outcome<()> {
    let metadata = existing_target(directory)?.ok_or_else(|| {
        format!(
            "目标目录 `{}` 不存在，无法证明归属，拒绝覆盖",
            directory.display()
        )
    })?;
    if !metadata.is_dir() {
        return Err(format!("目标 `{}` 不是目录，拒绝覆盖", directory.display()));
    }
    let manifest_path = directory.join(MANIFEST_NAME);
    let text = fs::read_to_string(&manifest_path).map_err(|_| {
        format!(
            "目标目录 `{}` 已存在但不是 TaoVM Linux 介质（缺少可读 manifest.json），拒绝覆盖",
            directory.display()
        )
    })?;
    let manifest: Manifest = serde_json::from_str(&text).map_err(|_| {
        format!(
            "目标目录 `{}` 的 manifest.json 无法解析，拒绝覆盖",
            directory.display()
        )
    })?;
    if manifest.package.id != PACKAGE_ID {
        return Err(format!(
            "目标目录 `{}` 的包标识不是 {PACKAGE_ID}，拒绝覆盖",
            directory.display()
        ));
    }
    verify_directory(directory).map_err(|error| {
        format!(
            "目标目录 `{}` 未通过完整旧包校验，拒绝覆盖：{error}",
            directory.display()
        )
    })?;
    Ok(())
}

/// Windows 重解析点检查（仅 Windows 编译）；链接/重解析点会让“校验一个文件、
/// 复制另一个文件”成为可能，因此统一拒绝。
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

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// 隔离临时目录：只用于本模块测试，结束时自动删除。
    struct TempRoot {
        path: PathBuf,
    }

    impl TempRoot {
        /// 在系统临时目录创建唯一根目录。
        fn new(label: &str) -> Self {
            let path = env::temp_dir().join(format!(
                "taovm-xtask-linux-media-{label}-{}",
                unique_suffix()
            ));
            fs::create_dir_all(&path).unwrap();
            Self { path }
        }
    }

    impl Drop for TempRoot {
        /// 只清理本次测试创建的临时目录。
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    /// 测试夹具用模板变更闭包类型，避免长泛型重复。
    type TemplateMutation = (&'static str, Box<dyn Fn(&mut serde_json::Value)>);

    /// 写 ELF 程序头。
    #[allow(clippy::too_many_arguments)]
    fn write_phdr(
        bytes: &mut [u8],
        offset: usize,
        p_type: u32,
        p_flags: u32,
        p_offset: u64,
        p_vaddr: u64,
        p_filesz: u64,
        p_memsz: u64,
        p_align: u64,
    ) {
        bytes[offset..offset + 4].copy_from_slice(&p_type.to_le_bytes());
        bytes[offset + 4..offset + 8].copy_from_slice(&p_flags.to_le_bytes());
        bytes[offset + 8..offset + 16].copy_from_slice(&p_offset.to_le_bytes());
        bytes[offset + 16..offset + 24].copy_from_slice(&p_vaddr.to_le_bytes());
        bytes[offset + 24..offset + 32].copy_from_slice(&0u64.to_le_bytes());
        bytes[offset + 32..offset + 40].copy_from_slice(&p_filesz.to_le_bytes());
        bytes[offset + 40..offset + 48].copy_from_slice(&p_memsz.to_le_bytes());
        bytes[offset + 48..offset + 56].copy_from_slice(&p_align.to_le_bytes());
    }

    /// 写 ELF64 节头；只填验证器读取的字段。
    fn write_shdr(
        bytes: &mut [u8],
        offset: usize,
        sh_type: u32,
        sh_addr: u64,
        sh_offset: u64,
        sh_size: u64,
        sh_link: u32,
    ) {
        bytes[offset + 4..offset + 8].copy_from_slice(&sh_type.to_le_bytes());
        bytes[offset + 16..offset + 24].copy_from_slice(&sh_addr.to_le_bytes());
        bytes[offset + 24..offset + 32].copy_from_slice(&sh_offset.to_le_bytes());
        bytes[offset + 32..offset + 40].copy_from_slice(&sh_size.to_le_bytes());
        bytes[offset + 40..offset + 44].copy_from_slice(&sh_link.to_le_bytes());
    }

    /// 构造带 PT_INTERP/PT_DYNAMIC/DT_NEEDED/.gnu.version_r 的最小 ELF64 x86_64
    /// 夹具（不执行、不联网），内容含唯一标记便于篡改测试。
    fn fixture_elf(marker: &[u8]) -> Vec<u8> {
        const INTERP_OFFSET: usize = 232;
        const DYNSTR_OFFSET: usize = 285;
        const DYNAMIC_OFFSET: usize = 320;
        const VERNEED_OFFSET: usize = 432;
        const SHOFF_OFFSET: usize = 480;
        const MARKER_OFFSET: usize = 704;
        const TOTAL_SIZE: usize = 1024;
        let interp = b"/lib64/ld-linux-x86-64.so.2\0";
        assert_eq!(interp.len(), 28);
        let mut dynstr = Vec::new();
        dynstr.extend_from_slice(b"libc.so.6\0");
        let libgcc_offset = dynstr.len() as u64;
        dynstr.extend_from_slice(b"libgcc_s.so.1\0");
        let glibc_name_offset = dynstr.len() as u32;
        dynstr.extend_from_slice(b"GLIBC_2.30\0");
        assert_eq!(DYNSTR_OFFSET + dynstr.len(), DYNAMIC_OFFSET);

        let mut bytes = vec![0u8; TOTAL_SIZE];
        bytes[0..4].copy_from_slice(b"\x7fELF");
        bytes[4] = 2; // ELFCLASS64
        bytes[5] = 1; // ELFDATA2LSB
        bytes[6] = 1; // EV_CURRENT
        bytes[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
        bytes[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
        bytes[20..24].copy_from_slice(&1u32.to_le_bytes());
        bytes[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
        bytes[40..48].copy_from_slice(&(SHOFF_OFFSET as u64).to_le_bytes());
        bytes[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
        bytes[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
        bytes[56..58].copy_from_slice(&3u16.to_le_bytes()); // e_phnum
        bytes[58..60].copy_from_slice(&64u16.to_le_bytes()); // e_shentsize
        bytes[60..62].copy_from_slice(&3u16.to_le_bytes()); // e_shnum
        write_phdr(
            &mut bytes,
            64,
            1,
            5,
            0,
            0,
            TOTAL_SIZE as u64,
            TOTAL_SIZE as u64,
            0x1000,
        );
        write_phdr(
            &mut bytes,
            120,
            3,
            4,
            INTERP_OFFSET as u64,
            0,
            interp.len() as u64,
            interp.len() as u64,
            1,
        );
        write_phdr(&mut bytes, 176, 2, 6, DYNAMIC_OFFSET as u64, 0, 112, 112, 8);
        bytes[INTERP_OFFSET..INTERP_OFFSET + interp.len()].copy_from_slice(interp);
        bytes[DYNSTR_OFFSET..DYNSTR_OFFSET + dynstr.len()].copy_from_slice(&dynstr);
        let dynamic_entries = [
            (1i64, 0u64),
            (1i64, libgcc_offset),
            (5i64, DYNSTR_OFFSET as u64),
            (10i64, dynstr.len() as u64),
            (0x6fff_fffei64, VERNEED_OFFSET as u64),
            (0x6fff_ffffi64, 1u64),
            (0i64, 0u64),
        ];
        for (index, (tag, value)) in dynamic_entries.iter().enumerate() {
            let offset = DYNAMIC_OFFSET + index * 16;
            bytes[offset..offset + 8].copy_from_slice(&tag.to_le_bytes());
            bytes[offset + 8..offset + 16].copy_from_slice(&value.to_le_bytes());
        }
        // Elf64_Verneed + 1 个 Elf64_Vernaux，指向 dynstr 中的 GLIBC_2.30。
        bytes[VERNEED_OFFSET..VERNEED_OFFSET + 2].copy_from_slice(&1u16.to_le_bytes());
        bytes[VERNEED_OFFSET + 2..VERNEED_OFFSET + 4].copy_from_slice(&1u16.to_le_bytes());
        bytes[VERNEED_OFFSET + 8..VERNEED_OFFSET + 12].copy_from_slice(&16u32.to_le_bytes());
        bytes[VERNEED_OFFSET + 12..VERNEED_OFFSET + 16].copy_from_slice(&0u32.to_le_bytes());
        bytes[VERNEED_OFFSET + 16 + 8..VERNEED_OFFSET + 16 + 12]
            .copy_from_slice(&glibc_name_offset.to_le_bytes());
        bytes[VERNEED_OFFSET + 16 + 12..VERNEED_OFFSET + 16 + 16]
            .copy_from_slice(&0u32.to_le_bytes());
        // 节头：0 null，1 dynstr(SHT_STRTAB)，2 verneed(SHT_GNU_verneed -> 1)。
        write_shdr(
            &mut bytes,
            SHOFF_OFFSET + 64,
            3,
            DYNSTR_OFFSET as u64,
            DYNSTR_OFFSET as u64,
            dynstr.len() as u64,
            0,
        );
        write_shdr(
            &mut bytes,
            SHOFF_OFFSET + 128,
            0x6fff_fffe,
            VERNEED_OFFSET as u64,
            VERNEED_OFFSET as u64,
            32,
            1,
        );
        bytes[MARKER_OFFSET..MARKER_OFFSET + marker.len()].copy_from_slice(marker);
        bytes
    }

    /// 写出合成 ELF 夹具，返回路径与真实仓库根。
    fn fixture_binary(temp: &TempRoot, marker: &[u8]) -> PathBuf {
        let path = temp.path.join("taovm-tools");
        fs::write(&path, fixture_elf(marker)).unwrap();
        path
    }

    /// 真实仓库根只用于读取 packaging/linux 模板；测试不写仓库源码。
    fn repository_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .expect("workspace root")
            .to_path_buf()
    }

    /// 生成一次介质并返回源码目录、输出目录与产物路径。
    fn pack_fixture(temp: &TempRoot, marker: &[u8]) -> (Artifacts, PathBuf) {
        let root = repository_root();
        let binary = fixture_binary(temp, marker);
        let out = temp.path.join("out");
        let artifacts = pack_artifacts(&root, &binary, &out, "0.1.0", false).unwrap();
        (artifacts, binary)
    }

    /// 递归复制目录内普通文件（测试篡改场景用）。
    fn copy_directory(source: &Path, destination: &Path) {
        fs::create_dir_all(destination).unwrap();
        for entry in fs::read_dir(source).unwrap() {
            let entry = entry.unwrap();
            fs::copy(entry.path(), destination.join(entry.file_name())).unwrap();
        }
    }

    /// 相同输入必须得到逐字节相同的 ISO、规范清单与旁挂摘要。
    #[test]
    fn packed_media_is_deterministic_and_verifies() {
        let temp = TempRoot::new("deterministic");
        let (first, _) = pack_fixture(&temp, b"fixture-one");
        let second_out = temp.path.join("out2");
        let binary = temp.path.join("taovm-tools");
        let second =
            pack_artifacts(&repository_root(), &binary, &second_out, "0.1.0", false).unwrap();
        assert_eq!(first.iso_sha256, second.iso_sha256);
        assert_eq!(
            first.verification.manifest_sha256,
            second.verification.manifest_sha256
        );
        assert_eq!(
            fs::read(&first.iso).unwrap(),
            fs::read(&second.iso).unwrap()
        );
        verify_directory(&first.directory).unwrap();
        verify_iso(&first.iso).unwrap();
        assert!(first.iso.extension().is_some_and(|ext| ext == "iso"));
        assert!(sidecar_path(&first.iso).is_file());
        // 规范目录只含固定集合（六个文件）。
        assert_eq!(fs::read_dir(&first.directory).unwrap().count(), 6);
    }

    /// 载荷、清单、额外文件与旁挂摘要任一被改都必须拒绝。
    #[test]
    fn tampered_media_is_rejected() {
        let temp = TempRoot::new("tamper");
        let (artifacts, _) = pack_fixture(&temp, b"fixture-tamper");

        let copy = temp.path.join("copy");
        copy_directory(&artifacts.directory, &copy);
        let binary = copy.join(TOOL_NAME);
        let mut bytes = fs::read(&binary).unwrap();
        bytes[100] ^= 0xff;
        fs::write(&binary, bytes).unwrap();
        assert!(verify_directory(&copy).is_err(), "篡改载荷必须被拒绝");

        let copy = temp.path.join("copy-manifest");
        copy_directory(&artifacts.directory, &copy);
        let manifest_path = copy.join(MANIFEST_NAME);
        let mut manifest = fs::read_to_string(&manifest_path).unwrap();
        manifest = manifest.replace("0.1.0", "9.9.9");
        fs::write(&manifest_path, manifest).unwrap();
        assert!(verify_directory(&copy).is_err(), "篡改清单必须被拒绝");

        let copy = temp.path.join("copy-extra");
        copy_directory(&artifacts.directory, &copy);
        fs::write(copy.join("extra.txt"), b"extra").unwrap();
        assert!(verify_directory(&copy).is_err(), "注入文件必须被拒绝");

        // 篡改 ISO 内载荷并同时伪造旁挂摘要：内部 SHA256SUMS/清单仍必须拒绝。
        let iso_bytes = fs::read(&artifacts.iso).unwrap();
        let marker = b"fixture-tamper";
        let position = iso_bytes
            .windows(marker.len())
            .position(|window| window == marker)
            .expect("fixture marker in ISO");
        let mut tampered = iso_bytes.clone();
        tampered[position] ^= 0xff;
        let tampered_iso = temp.path.join("TaoVM-Tools-0.1.0-linux-x64.iso");
        fs::write(&tampered_iso, &tampered).unwrap();
        fs::write(
            sidecar_path(&tampered_iso),
            format!(
                "{}  TaoVM-Tools-0.1.0-linux-x64.iso\n",
                hash_bytes(&tampered)
            ),
        )
        .unwrap();
        assert!(
            verify_iso(&tampered_iso).is_err(),
            "伪造旁挂摘要也必须被拒绝"
        );
    }

    /// 替换夹具中的等长字节片段，用于模拟解释器/依赖/glibc 版本被改动。
    fn replace_bytes(bytes: &mut [u8], from: &[u8], to: &[u8]) {
        assert_eq!(from.len(), to.len());
        let position = bytes
            .windows(from.len())
            .position(|window| window == from)
            .expect("fixture fragment");
        bytes[position..position + to.len()].copy_from_slice(to);
    }

    /// ELF 运行时元数据必须被解析，并拒绝错解释器/未知依赖；glibc 版本变化可被识别。
    #[test]
    fn elf_runtime_metadata_is_extracted_and_checked() {
        let valid = fixture_elf(b"fixture-elf");
        let runtime = validate_elf_bytes(&valid).unwrap();
        assert_eq!(runtime.interpreter, LINUX_INTERPRETER);
        assert_eq!(runtime.needed, vec!["libc.so.6", "libgcc_s.so.1"]);
        assert_eq!(runtime.glibc_max, "2.30");

        let mut bad_interpreter = valid.clone();
        replace_bytes(&mut bad_interpreter, b"/lib64/", b"/tmp64/");
        assert!(validate_elf_bytes(&bad_interpreter).is_err());

        let mut bad_library = valid.clone();
        replace_bytes(&mut bad_library, b"libc.so.6", b"libx.so.6");
        assert!(validate_elf_bytes(&bad_library).is_err());

        let mut newer_glibc = valid.clone();
        replace_bytes(&mut newer_glibc, b"GLIBC_2.30", b"GLIBC_9.99");
        assert_eq!(validate_elf_bytes(&newer_glibc).unwrap().glibc_max, "9.99");

        // 动态段被塞入 DT_RUNPATH(29) 必须拒绝（替换 DT_NULL 项）。
        let mut with_runpath = valid.clone();
        with_runpath[416..424].copy_from_slice(&29i64.to_le_bytes());
        assert!(validate_elf_bytes(&with_runpath).is_err());

        // DT_VERNEED 地址与节头不一致（动态段 value 改 0）必须拒绝。
        let mut bad_verneed_addr = valid.clone();
        bad_verneed_addr[384 + 8..384 + 16].copy_from_slice(&0u64.to_le_bytes());
        assert!(validate_elf_bytes(&bad_verneed_addr).is_err());

        // DT_VERNEEDNUM 条目数与节内实际条目不一致必须拒绝。
        let mut bad_verneed_num = valid.clone();
        bad_verneed_num[400 + 8..400 + 16].copy_from_slice(&2u64.to_le_bytes());
        assert!(validate_elf_bytes(&bad_verneed_num).is_err());

        // 节表 sh_addr 与 DT_VERNEED 不一致必须拒绝。
        let mut bad_section_addr = valid;
        bad_section_addr[480 + 128 + 16..480 + 128 + 24].copy_from_slice(&0u64.to_le_bytes());
        assert!(validate_elf_bytes(&bad_section_addr).is_err());
    }

    /// ISO 主卷描述符字段必须落在 ISO 9660 标准偏移（日期 813..881、版本 881），
    /// 并验证校验器会拒绝版本或日期被改动的镜像。
    #[test]
    fn iso_pvd_uses_standard_offsets_and_verifier_checks_them() {
        let temp = TempRoot::new("pvd-layout");
        let (artifacts, _) = pack_fixture(&temp, b"fixture-pvd");
        let iso = fs::read(&artifacts.iso).unwrap();
        let pvd = &iso[16 * SECTOR_SIZE..17 * SECTOR_SIZE];
        assert_eq!(pvd[881], 1);
        assert_eq!(pvd[882], 0);
        assert_eq!(&pvd[813..830], PVD_DATE.as_slice());
        assert_eq!(&pvd[830..847], PVD_DATE.as_slice());
        assert_eq!(&pvd[847..864], PVD_DATE.as_slice());
        assert_eq!(&pvd[864..881], PVD_DATE.as_slice());
        assert_ne!(&pvd[1482..1499], PVD_DATE.as_slice());

        let mut bad_version = iso.clone();
        bad_version[16 * SECTOR_SIZE + 881] = 2;
        assert!(extract_iso_files(&bad_version).is_err());
        let mut bad_date = iso;
        bad_date[16 * SECTOR_SIZE + 813] = b'9';
        assert!(extract_iso_files(&bad_date).is_err());
    }

    /// 伪造模板中的坏端点、旧传输名、秘密键值、非法 plan 字段/路径和越界路径
    /// 都必须被严格模板契约拒绝（防止自洽摘要为坏模板背书）。
    #[test]
    fn forged_templates_are_rejected_by_strict_contract() {
        let temp = TempRoot::new("forged-template");
        let repo_packaging = repository_root().join("packaging").join("linux");
        let elf = fixture_binary(&temp, b"fixture-template");
        let mutations: Vec<TemplateMutation> = vec![
            (
                TOOLS_TEMPLATE,
                Box::new(|value| value["peer"] = serde_json::json!("10.0.2.100:x:47823")),
            ),
            (
                TOOLS_TEMPLATE,
                Box::new(|value| value["peer"] = serde_json::json!("10.0.2.100:54321")),
            ),
            (
                TOOLS_TEMPLATE,
                Box::new(|value| value["peer_transport"] = serde_json::json!("guestfwd")),
            ),
            (
                TOOLS_TEMPLATE,
                Box::new(|value| value["api_key"] = serde_json::json!("not-allowed")),
            ),
            (
                TOOLS_TEMPLATE,
                Box::new(|value| {
                    value["exec"]["allowed_programs"][0] = serde_json::json!("/usr/bin/uname")
                }),
            ),
            (
                TRANSFER_TEMPLATE,
                Box::new(|value| value["transfer"]["plan"][1]["extra"] = serde_json::json!("x")),
            ),
            (
                TRANSFER_TEMPLATE,
                Box::new(|value| {
                    value["transfer"]["plan"][1]["path"] = serde_json::json!("../escape")
                }),
            ),
            (
                TRANSFER_TEMPLATE,
                Box::new(|value| {
                    value["transfer"]["plan"] = serde_json::json!([
                        {"op": "send_text", "text": "password=hunter2"}
                    ])
                }),
            ),
            (
                TRANSFER_TEMPLATE,
                Box::new(|value| {
                    value["transfer"]["staging_root"] =
                        serde_json::json!("/var/tmp/taovm-tools/../../etc")
                }),
            ),
        ];
        for (index, (template_name, mutate)) in mutations.iter().enumerate() {
            let fake_root = temp.path.join(format!("root-{index}"));
            let packaging = fake_root.join("packaging").join("linux");
            fs::create_dir_all(&packaging).unwrap();
            for name in [README_NAME, TOOLS_TEMPLATE, TRANSFER_TEMPLATE] {
                fs::copy(repo_packaging.join(name), packaging.join(name)).unwrap();
            }
            let target = packaging.join(template_name);
            let mut value: serde_json::Value =
                serde_json::from_slice(&fs::read(&target).unwrap()).unwrap();
            mutate(&mut value);
            fs::write(&target, serde_json::to_vec_pretty(&value).unwrap()).unwrap();
            let out = temp.path.join(format!("out-{index}"));
            assert!(
                pack_artifacts(&fake_root, &elf, &out, "0.1.0", false).is_err(),
                "mutation {index} on {template_name} must be rejected"
            );
        }
    }

    /// 清单 runtime 字段与 ELF 实际动态依赖不一致时必须拒绝（即使摘要自洽）。
    #[test]
    fn manifest_runtime_mismatch_is_rejected() {
        let temp = TempRoot::new("runtime-mismatch");
        let (artifacts, _) = pack_fixture(&temp, b"fixture-runtime");
        let copy = temp.path.join("copy-runtime");
        copy_directory(&artifacts.directory, &copy);
        let manifest_path = copy.join(MANIFEST_NAME);
        let mut value: serde_json::Value =
            serde_json::from_slice(&fs::read(&manifest_path).unwrap()).unwrap();
        value["runtime"]["glibc_max"] = serde_json::json!("2.31");
        let mut manifest_text = serde_json::to_string_pretty(&value).unwrap();
        manifest_text.push('\n');
        fs::write(&manifest_path, manifest_text.as_bytes()).unwrap();
        let sums_path = copy.join(SUMS_NAME);
        let mut sums = parse_sums(&fs::read_to_string(&sums_path).unwrap()).unwrap();
        sums.insert(
            MANIFEST_NAME.to_owned(),
            hash_bytes(manifest_text.as_bytes()),
        );
        let mut sums_text = String::new();
        for (path, digest) in sums {
            sums_text.push_str(&format!("{digest}  {path}\n"));
        }
        fs::write(&sums_path, sums_text).unwrap();
        let error = verify_directory(&copy).unwrap_err();
        assert!(error.contains("运行时要求"), "{error}");
    }

    /// 非 Linux ELF 与含秘密字段的模板必须在生成前被拒绝。
    #[test]
    fn invalid_elf_and_secret_template_are_rejected() {
        let temp = TempRoot::new("invalid-inputs");
        let fake_root = temp.path.join("root");
        let packaging = fake_root.join("packaging").join("linux");
        fs::create_dir_all(&packaging).unwrap();
        let repo_packaging = repository_root().join("packaging").join("linux");
        for name in [README_NAME, TOOLS_TEMPLATE, TRANSFER_TEMPLATE] {
            fs::copy(repo_packaging.join(name), packaging.join(name)).unwrap();
        }

        let pe = temp.path.join("not-elf");
        fs::write(&pe, b"MZ\x90\x00not an ELF").unwrap();
        let out = temp.path.join("out");
        let error = pack_artifacts(&fake_root, &pe, &out, "0.1.0", false)
            .expect_err("PE 伪装的工具不能打包");
        assert!(error.contains("ELF"), "{error}");

        let secret_template = packaging.join(TOOLS_TEMPLATE);
        let mut template: serde_json::Value =
            serde_json::from_slice(&fs::read(&secret_template).unwrap()).unwrap();
        template["token"] = serde_json::Value::String("should-not-be-packaged".to_owned());
        fs::write(
            &secret_template,
            serde_json::to_vec_pretty(&template).unwrap(),
        )
        .unwrap();
        let elf = fixture_binary(&temp, b"fixture-secret");
        let error = pack_artifacts(&fake_root, &elf, &out, "0.1.0", false)
            .expect_err("含秘密字段的模板必须被拒绝");
        assert!(error.contains("秘密字段"), "{error}");
        assert!(!out.join("TaoVM-Tools-0.1.0-linux-x64.iso").exists());
    }

    /// `--force` 对任何非本工具完整产物的同名目录/ISO/旁挂摘要都必须拒绝，
    /// 且不能删除或改写这些外来对象；备份循环中断时旧三件套必须恢复。
    #[test]
    fn force_rejects_foreign_objects_and_restores_on_backup_interruption() {
        let temp = TempRoot::new("force-safety");
        let root = repository_root();
        let binary = fixture_binary(&temp, b"fixture-force-safety");
        let name = "TaoVM-Tools-0.1.0-linux-x64";

        let iso_only = temp.path.join("out-iso");
        fs::create_dir_all(&iso_only).unwrap();
        let foreign_iso = iso_only.join(format!("{name}.iso"));
        fs::write(&foreign_iso, b"user-iso-content").unwrap();
        let foreign_sidecar = sidecar_path(&foreign_iso);
        fs::write(
            &foreign_sidecar,
            format!("{}  {name}.iso\n", hash_bytes(b"user-iso-content")),
        )
        .unwrap();
        assert!(pack_artifacts(&root, &binary, &iso_only, "0.1.0", true).is_err());
        assert_eq!(fs::read(&foreign_iso).unwrap(), b"user-iso-content");
        assert!(!iso_only.join(name).exists());

        let sidecar_only = temp.path.join("out-sidecar");
        fs::create_dir_all(&sidecar_only).unwrap();
        let orphan_sidecar = sidecar_only.join(format!("{name}.iso.sha256"));
        fs::write(
            &orphan_sidecar,
            format!("{}  {name}.iso\n", "00".repeat(32)),
        )
        .unwrap();
        assert!(pack_artifacts(&root, &binary, &sidecar_only, "0.1.0", true).is_err());
        assert!(orphan_sidecar.is_file());
        assert!(!sidecar_only.join(format!("{name}.iso")).exists());

        let wrong_type = temp.path.join("out-type");
        fs::create_dir_all(&wrong_type).unwrap();
        let file_instead_of_dir = wrong_type.join(name);
        fs::write(&file_instead_of_dir, b"keep-me").unwrap();
        assert!(pack_artifacts(&root, &binary, &wrong_type, "0.1.0", true).is_err());
        assert_eq!(fs::read(&file_instead_of_dir).unwrap(), b"keep-me");

        let (first, _) = pack_fixture(&temp, b"fixture-force-rollback");
        let out = temp.path.join("out");
        let staging = temp.path.join("stage");
        fs::create_dir_all(&staging).unwrap();
        copy_directory(&first.directory, &staging.join(name));
        let staged_iso = staging.join(format!("{name}.iso"));
        fs::copy(&first.iso, &staged_iso).unwrap();
        fs::copy(sidecar_path(&first.iso), sidecar_path(&staged_iso)).unwrap();
        let before_iso = fs::read(&first.iso).unwrap();
        let sidecar = sidecar_path(&first.iso);
        let layout = PublishLayout {
            name,
            staging_root: &staging,
            directory: &first.directory,
            iso: &first.iso,
            sidecar: &sidecar,
        };
        let error = publish_artifacts_inner(&out, &layout, true, Some(2)).unwrap_err();
        assert!(error.contains("模拟备份中断"), "{error}");
        verify_directory(&first.directory).unwrap();
        assert_eq!(fs::read(&first.iso).unwrap(), before_iso);
        assert!(sidecar_path(&first.iso).is_file());
        for entry in fs::read_dir(&out).unwrap() {
            let name = entry.unwrap().file_name().to_string_lossy().to_string();
            assert!(!name.starts_with(".linux-media-old-"), "leftover {name}");
        }
    }

    /// `--force` 只能替换本工具生成的目录；版本/路径非法必须拒绝。
    #[test]
    fn force_never_overwrites_foreign_directory_and_versions_are_validated() {
        let temp = TempRoot::new("force");
        let (first, _) = pack_fixture(&temp, b"fixture-force");
        let binary = temp.path.join("taovm-tools");
        let out = temp.path.join("out");
        let second = pack_artifacts(&repository_root(), &binary, &out, "0.1.0", true).unwrap();
        assert_eq!(first.iso_sha256, second.iso_sha256);

        let foreign = out.join("TaoVM-Tools-9.9.9-linux-x64");
        fs::create_dir_all(&foreign).unwrap();
        fs::write(foreign.join("keep.txt"), b"keep").unwrap();
        let error = pack_artifacts(&repository_root(), &binary, &out, "9.9.9", true)
            .expect_err("非本工具目录不能覆盖");
        assert!(error.contains("拒绝覆盖"), "{error}");
        assert!(foreign.join("keep.txt").exists());

        for invalid in ["", "-1", "1/2", "a b"] {
            assert!(validate_version(invalid).is_err(), "{invalid}");
        }
        assert!(validate_version("0.1.0-rc.1").is_ok());
    }

    /// 产品公共入口只接受 .iso，返回实际计算的摘要/大小与固定 unsigned 状态；
    /// 取消独立返回 Cancelled，不能误报成介质损坏。
    #[test]
    fn public_iso_verifier_reports_integrity_unsigned_state_and_cancel() {
        let temp = TempRoot::new("public-verify");
        let (artifacts, _) = pack_fixture(&temp, b"public-verify");
        let verified = verify_iso_file_cancellable(&artifacts.iso, || false).unwrap();
        assert_eq!(verified.schema, CURRENT_MANIFEST_SCHEMA);
        assert_eq!(
            verified.iso_sha256.as_deref(),
            Some(artifacts.iso_sha256.as_str())
        );
        assert_eq!(
            verified.iso_size_bytes,
            Some(fs::metadata(&artifacts.iso).unwrap().len())
        );
        assert_eq!(verified.signature_status, "unsigned");
        assert_eq!(verified.signature_reason, "no-signing-certificate");
        assert!(
            UNSIGNED_SIGNATURE_NOTE.contains("未签名")
                && UNSIGNED_SIGNATURE_NOTE.contains("不证明发布者身份")
        );
        assert_eq!(
            verify_iso_file_cancellable(&artifacts.iso, || true),
            Err(VerifyIsoError::Cancelled)
        );
        let wrong_extension = temp.path.join("copy.bin");
        fs::copy(&artifacts.iso, &wrong_extension).unwrap();
        assert!(matches!(
            verify_iso_file_cancellable(&wrong_extension, || false),
            Err(VerifyIsoError::Rejected(_))
        ));
        let mut tampered = fs::read(&artifacts.iso).unwrap();
        let marker = b"public-verify";
        let position = tampered
            .windows(marker.len())
            .position(|window| window == marker)
            .expect("fixture marker");
        tampered[position] ^= 0xff;
        fs::write(&artifacts.iso, tampered).unwrap();
        assert!(matches!(
            verify_iso_file_cancellable(&artifacts.iso, || false),
            Err(VerifyIsoError::Rejected(_))
        ));
    }
}
