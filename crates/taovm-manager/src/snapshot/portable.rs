// @author kongweiguang

//! P21 便携导出/导入：把已核验停机快照打成单文件可移植包，并在新 UUID 下重建机器。
//!
//! 设计约束：
//! - 导出只读已通过显式校验的 v2 快照；包内不写源机器/快照 UUID、绝对路径、
//!   共享目录、端口转发、镜像绑定、授权或凭据。系统盘、引导卷、固件变量模板与
//!   真实 NVRAM 逐块流式写入同一个 `create_new` 暂存包，完成后用不覆盖的硬链接发布。
//! - 导入前先做只读预检：包格式/头摘要/内部相对路径/摘要形态、本机同身份已验证
//!   运行时、目标卷空间。任何一项无法证明都在创建目标机器前阻断。
//! - 导入只创建**新 UUID** 机器；运行时必须在当前数据根重新核对，镜像文件不随包
//!   携带、镜像绑定清空并提示在本机镜像库重新选择与校验。旧来宾身份/授权不继承。
//! - 目标机器建立后写 `portable/import.json`；失败/取消/崩溃只保留现场并收敛为
//!   failed/cancelled，不删除、不覆盖；启动门禁只接受 complete。
//! - 便携包是单文件顺序容器：固定头 + 清单 + 顺序内容块（系统盘 → 引导卷文件
//!   → 固件变量模板 → NVRAM）。解析前校验头摘要与文件总长度；不支持压缩/外部解压，
//!   因此不存在归档解压路径穿越面，但清单里的磁盘名与引导卷相对路径仍按最严格
//!   规则重新校验。

use super::clone::{
    build_receipt, ensure_real_dir, ensure_recovery_layout, ensure_regular_file, image_identity_for,
};
use super::copy::{self, CopyLimits, CopyPlan};
use super::manifest::{
    DirectoryCopy, FileCopy, ImageFacts, MAX_BOOT_BYTES, MAX_BOOT_FILES, MAX_DOCUMENT_BYTES,
    new_token, safe_disk_name, safe_relative_name,
};
use super::{SnapshotStore, bounded_label, read_manifest};
use crate::{ServiceError, ServiceErrorCode};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use taovm_application::{
    BindRuntimeRequest, CancelToken, CreateMachineRequest, MachineOperationLock,
    SNAPSHOT_LABEL_MAX_CHARS, SNAPSHOT_SCHEMA_VERSION, SnapshotBlocker, SnapshotBlockerCode,
    SnapshotObserver, SnapshotPhase, SnapshotPortableExportReadiness, SnapshotPortableExportReport,
    SnapshotPortableExportRequest, SnapshotPortableImportReadiness, SnapshotPortableImportReport,
    SnapshotPortableImportRequest, SnapshotPortableImportStatus, SnapshotPortableState,
    SnapshotProgress, default_import_name,
};
use taovm_domain::{
    FirmwareSelection, GuestFamily, HostPlatform, Machine, MachineId, MachineSpec, NetworkMode,
    RuntimeDescriptor, RuntimeKind, RuntimeLock, SnapshotId, Timestamp,
};
use taovm_restore::layout::RecoveryLayout;
use taovm_restore::runtime::{
    FIRMWARE_CODE, FIRMWARE_VARS, RuntimeIdentity, RuntimePolicy, STAMBHA_KIND, load_and_verify,
};
use taovm_restore::state::ResourcePlan;

/// 便携包固定头魔数。
const PORTABLE_MAGIC: &[u8; 8] = b"TAOVMPKG";
/// 当前便携包格式版本。
const PORTABLE_FORMAT_VERSION: u32 = 1;
/// 清单 kind；错误类型或其它 JSON 不能冒充机器便携包。
const PORTABLE_KIND: &str = "taovm.portable-machine";
/// 固定头长度：8 字节魔数 + 4 字节版本 + 8 字节清单长度 + 32 字节清单摘要。
const PORTABLE_HEADER_BYTES: usize = 52;
/// 便携包清单大小与引导卷清单共用同一上限（8 MiB）。
const PORTABLE_MANIFEST_MAX_BYTES: u64 = MAX_DOCUMENT_BYTES;
/// 目标机器上的便携导入现场目录与文件名。
const PORTABLE_DIR: &str = "portable";
const IMPORT_JOURNAL_FILE: &str = "import.json";
const IMPORT_JOURNAL_SCHEMA: u32 = 1;

// 测试专用：把取消注入只读预检的两个确定位置，分别覆盖“运行时核验返回取消”
// 与“运行时核验完成后取消”两条竞态；生产构建不包含这些钩子。
#[cfg(test)]
std::thread_local! {
    static READINESS_BEFORE_RUNTIME_HOOK: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        std::cell::RefCell::new(None);
    static READINESS_AFTER_RUNTIME_HOOK: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        std::cell::RefCell::new(None);
}

/// 测试专用：安装预检运行时前后的一次性回调；先清空旧槽，避免测试互相影响。
#[cfg(test)]
pub(super) fn set_readiness_test_hooks(
    before: Option<Box<dyn FnOnce()>>,
    after: Option<Box<dyn FnOnce()>>,
) {
    READINESS_BEFORE_RUNTIME_HOOK.with(|slot| *slot.borrow_mut() = before);
    READINESS_AFTER_RUNTIME_HOOK.with(|slot| *slot.borrow_mut() = after);
}

/// 测试专用：消费并执行运行时核验前的回调。
#[cfg(test)]
fn run_readiness_before_runtime_hook() {
    let hook = READINESS_BEFORE_RUNTIME_HOOK.with(|slot| slot.borrow_mut().take());
    if let Some(hook) = hook {
        hook();
    }
}

/// 测试专用：消费并执行运行时核验后的回调。
#[cfg(test)]
fn run_readiness_after_runtime_hook() {
    let hook = READINESS_AFTER_RUNTIME_HOOK.with(|slot| slot.borrow_mut().take());
    if let Some(hook) = hook {
        hook();
    }
}

/// 便携包内部问题分类；预检阶段映射为稳定阻断码，导入阶段映射为结构化错误。
#[derive(Debug, Clone, PartialEq, Eq)]
enum PortableFailure {
    Invalid(String),
    UnsafePath(String),
    IdentityMismatch(String),
}

impl PortableFailure {
    /// 预检阻断码：损坏、路径与身份分开，界面/控制端可据此分支。
    fn blocker_code(&self) -> SnapshotBlockerCode {
        match self {
            Self::Invalid(_) => SnapshotBlockerCode::PortableInvalid,
            Self::UnsafePath(_) => SnapshotBlockerCode::PortablePathUnsafe,
            Self::IdentityMismatch(_) => SnapshotBlockerCode::PortableIdentityMismatch,
        }
    }

    /// 可执行的下一步；不包含宿主绝对路径。
    fn hint(&self) -> &'static str {
        match self {
            Self::Invalid(_) => {
                "重新导出完整的便携包，确认传输过程没有截断或改写；TaoVM 不会从损坏包导入"
            }
            Self::UnsafePath(_) => "保留现场并重新导出；不要手工编辑清单或把链接/目录放进包内路径",
            Self::IdentityMismatch(_) => {
                "确认选择的是 TaoVM 便携包且版本兼容；不要手工拼接不同机器的清单"
            }
        }
    }

    /// 转成应用错误；导入/预检拒绝时都不写任何目标文件。
    fn into_error(self) -> ServiceError {
        ServiceError::new(ServiceErrorCode::SnapshotBlocked, self.message().to_owned())
            .with_hint(self.hint())
    }

    /// 展示文本。
    fn message(&self) -> &str {
        match self {
            Self::Invalid(message)
            | Self::UnsafePath(message)
            | Self::IdentityMismatch(message) => message,
        }
    }
}

/// 单文件便携包的持久化清单。
///
/// 刻意不包含 `MachineId`/`SnapshotId`/宿主路径/共享目录/端口/镜像路径；这些都在
/// 导出时清洗或在导入时要求本机重新验证。`spec` 必须是领域层的可移植投影，原样
/// 保留 CPU/内存/磁盘/显示/剪贴板与系统家族，其余宿主相关字段禁止出现。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PortableManifest {
    schema: u32,
    kind: String,
    exported_at: Timestamp,
    source_label: String,
    spec: MachineSpec,
    disk: FileCopy,
    firmware_vars: FileCopy,
    nvram: FileCopy,
    boot_volume: DirectoryCopy,
    runtime_lock: RuntimeLock,
    runtime: RuntimeIdentity,
    resources: Option<ResourcePlan>,
    image: Option<ImageFacts>,
    excluded: Vec<String>,
    product_version: String,
}

impl PortableManifest {
    /// 严格校验清单结构与可移植性；任何宿主专属状态或路径逃逸都拒绝。
    fn validate(&self, host: HostPlatform) -> Result<(), PortableFailure> {
        if self.kind != PORTABLE_KIND {
            return Err(PortableFailure::IdentityMismatch(format!(
                "便携包类型 `{}` 不是机器便携包",
                self.kind
            )));
        }
        if self.schema != PORTABLE_FORMAT_VERSION {
            return Err(PortableFailure::Invalid(format!(
                "便携包清单版本为 {}，当前只支持 {PORTABLE_FORMAT_VERSION}",
                self.schema
            )));
        }
        if self.source_label.is_empty()
            || self.source_label.chars().count() > SNAPSHOT_LABEL_MAX_CHARS
            || self.source_label.chars().any(char::is_control)
        {
            return Err(PortableFailure::Invalid(
                "便携包来源标签为空、含控制字符或超过长度上限".to_owned(),
            ));
        }
        if self.spec != self.spec.portable_copy_spec() {
            return Err(PortableFailure::Invalid(
                "便携包包含不可移植的宿主配置（共享目录、端口、镜像路径、桥接或授权）".to_owned(),
            ));
        }
        if self.spec.guest.family != GuestFamily::Macos {
            // 当前 P09 安装记录与快照只覆盖 macOS 停机系统盘；不能把其它家族
            // 包装成可启动的 macOS 恢复记录。未来接入时再按真实后端扩展。
            return Err(PortableFailure::Invalid(
                "便携导入目前只支持 macOS 停机机器".to_owned(),
            ));
        }
        self.spec.validate(host).map_err(|error| {
            PortableFailure::Invalid(format!("便携包配置无效：{}", error.message()))
        })?;
        validate_portable_file(&self.disk, "系统盘")?;
        validate_portable_file(&self.firmware_vars, "固件变量模板")?;
        validate_portable_file(&self.nvram, "NVRAM")?;
        validate_boot_volume(&self.boot_volume)?;
        self.runtime_lock
            .validate()
            .map_err(|error| PortableFailure::Invalid(format!("便携包运行时锁无效：{error}")))?;
        if self.spec.firmware != self.runtime_lock.firmware {
            return Err(PortableFailure::Invalid(
                "便携包机器配置中的固件选择与运行时锁不一致".to_owned(),
            ));
        }
        match &self.runtime_lock.firmware {
            FirmwareSelection::RuntimeDefault => {
                if self.runtime_lock.firmware_digests.boot_efi.is_some() {
                    return Err(PortableFailure::Invalid(
                        "便携包默认固件模式下运行时锁不得携带用户 EFI 摘要".to_owned(),
                    ));
                }
            }
            FirmwareSelection::UserOverride { .. } => {
                // 当前运行引擎只接受运行时自带的默认固件链；用户覆盖固件尚未
                // 接入可启动产品能力。允许导入只会写出一个永远无法启动的目标。
                return Err(PortableFailure::Invalid(
                    "便携包运行时锁使用了当前引擎不可启动的用户覆盖固件".to_owned(),
                ));
            }
        }
        if self.runtime.api != self.runtime_lock.api.as_str()
            || !self
                .runtime
                .manifest_sha256
                .eq_ignore_ascii_case(self.runtime_lock.manifest_sha256.as_str())
        {
            return Err(PortableFailure::IdentityMismatch(
                "便携包运行时锁与运行时文件身份不一致".to_owned(),
            ));
        }
        let expected_firmware = self
            .runtime
            .file(taovm_restore::runtime::FIRMWARE_VARS)
            .map(|file| file.sha256.as_str())
            .ok_or_else(|| {
                PortableFailure::Invalid("便携包运行时身份缺少批准的固件变量副本".to_owned())
            })?;
        if !taovm_restore::fsx::sha256_eq(&self.firmware_vars.sha256, expected_firmware) {
            return Err(PortableFailure::Invalid(
                "便携包固件变量模板与运行时批准副本不一致".to_owned(),
            ));
        }
        if let Some(resources) = self.resources.as_ref()
            && (resources.cpus == 0 || resources.memory_mib == 0 || resources.disk_gib == 0)
        {
            return Err(PortableFailure::Invalid(
                "便携包资源计划包含零值".to_owned(),
            ));
        }
        if let Some(image) = self.image.as_ref() {
            validate_image_facts(image, self.spec.guest.family, self.spec.guest.arch)?;
        }
        if self.excluded.is_empty() {
            return Err(PortableFailure::Invalid(
                "便携包没有声明排除项清单".to_owned(),
            ));
        }
        Ok(())
    }

    /// 清单规范 JSON 摘要；固定头用它与清单字节绑定，随机损坏会在解析前被发现。
    fn digest_bytes(bytes: &[u8]) -> [u8; 32] {
        Sha256::digest(bytes).into()
    }

    /// 顺序内容块总字节数；超出 u64 或清单结构损坏时拒绝。
    fn payload_bytes(&self) -> Result<u64, PortableFailure> {
        let mut total = self.disk.bytes;
        for bytes in [
            self.firmware_vars.bytes,
            self.nvram.bytes,
            self.boot_volume.bytes,
        ] {
            total = total
                .checked_add(bytes)
                .ok_or_else(|| PortableFailure::Invalid("便携包内容总字节数溢出".to_owned()))?;
        }
        Ok(total)
    }
}

/// 校验便携包清单里的单文件事实：安全单段名、逻辑长度、写入量与 64 位摘要。
fn validate_portable_file(file: &FileCopy, label: &str) -> Result<(), PortableFailure> {
    safe_disk_name(Path::new(&file.name)).map_err(|reason| {
        PortableFailure::UnsafePath(format!("便携包{label}文件名不可用：{reason}"))
    })?;
    if file.bytes == 0 {
        return Err(PortableFailure::Invalid(format!("便携包{label}长度为 0")));
    }
    if file.stored_bytes > file.bytes {
        return Err(PortableFailure::Invalid(format!(
            "便携包{label}实际写入量大于逻辑长度"
        )));
    }
    validate_sha256(&file.sha256, label)?;
    Ok(())
}

/// 校验摘要形态；只接受 64 位十六进制，不接受前缀或宽松文本。
fn validate_sha256(value: &str, label: &str) -> Result<(), PortableFailure> {
    if value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        Ok(())
    } else {
        Err(PortableFailure::Invalid(format!(
            "便携包{label}摘要不是 64 位十六进制"
        )))
    }
}

/// 校验引导卷目录清单：路径不越界、无重复、总长一致、目录摘要可复算且含启动必需文件。
/// 记录引导卷路径中的每个组件，并拒绝同一路径层级的大小写变体混用。
///
/// Windows 对路径大小写不敏感；`EFI/a` 与 `efi/b` 会在同一父目录落盘，
/// 但 Unix 会生成两个不同目录，导致清单目录摘要与目标实际树分歧。这里用
/// “小写组件 → 首次出现原样组件”的映射保证所有层级只有一种大小写拼写。
fn register_boot_components(
    path: &str,
    canonical: &mut BTreeMap<String, String>,
) -> Result<(), PortableFailure> {
    for component in path.split('/') {
        let lower = component.to_lowercase();
        match canonical.get(&lower) {
            Some(existing) if existing != component => {
                return Err(PortableFailure::UnsafePath(
                    "便携包引导卷路径包含大小写混用的父目录或组件".to_owned(),
                ));
            }
            Some(_) => {}
            None => {
                canonical.insert(lower, component.to_owned());
            }
        }
    }
    Ok(())
}

fn validate_boot_volume(boot: &DirectoryCopy) -> Result<(), PortableFailure> {
    if boot.name != "installed-boot" || safe_relative_name(Path::new(&boot.name)).is_err() {
        return Err(PortableFailure::UnsafePath(
            "便携包引导卷目录名不可用".to_owned(),
        ));
    }
    if boot.files.len() > MAX_BOOT_FILES
        || boot.directories.len() > MAX_BOOT_FILES
        || boot.bytes > MAX_BOOT_BYTES
    {
        return Err(PortableFailure::Invalid(
            "便携包引导卷超出文件数或字节上限".to_owned(),
        ));
    }
    let mut last: Option<String> = None;
    let mut seen_files_ci: BTreeSet<String> = BTreeSet::new();
    let mut canonical_components: BTreeMap<String, String> = BTreeMap::new();
    let mut total = 0_u64;
    let mut has_stela = false;
    let mut hasher = Sha256::new();
    for file in &boot.files {
        let name = safe_relative_name(Path::new(&file.name)).map_err(|reason| {
            PortableFailure::UnsafePath(format!("便携包引导卷文件路径不可用：{reason}"))
        })?;
        if last
            .as_deref()
            .is_some_and(|previous| previous >= name.as_str())
        {
            return Err(PortableFailure::Invalid(
                "便携包引导卷文件清单未按唯一路径排序".to_owned(),
            ));
        }
        register_boot_components(&name, &mut canonical_components)?;
        let lower = name.to_lowercase();
        if !seen_files_ci.insert(lower.clone())
            || seen_files_ci.iter().any(|other| {
                other != &lower
                    && (lower.starts_with(&format!("{other}/"))
                        || other.starts_with(&format!("{lower}/")))
            })
        {
            return Err(PortableFailure::UnsafePath(
                "便携包引导卷包含大小写不敏感的别名冲突文件路径".to_owned(),
            ));
        }
        last = Some(name.clone());
        if file.bytes == 0 || file.stored_bytes > file.bytes {
            return Err(PortableFailure::Invalid(format!(
                "便携包引导卷文件 `{name}` 长度事实无效"
            )));
        }
        validate_sha256(&file.sha256, "引导卷文件")?;
        total = total
            .checked_add(file.bytes)
            .ok_or_else(|| PortableFailure::Invalid("便携包引导卷总字节溢出".to_owned()))?;
        if name == "EFI/stela/stela.cfg" {
            has_stela = true;
        }
        hasher.update(name.as_bytes());
        hasher.update([0]);
        hasher.update(file.bytes.to_le_bytes());
        hasher.update(file.sha256.as_bytes());
        hasher.update([0]);
    }
    if !has_stela {
        return Err(PortableFailure::Invalid(
            "便携包引导卷缺少 EFI/stela/stela.cfg".to_owned(),
        ));
    }
    if total != boot.bytes {
        return Err(PortableFailure::Invalid(
            "便携包引导卷字节总数与逐文件之和不一致".to_owned(),
        ));
    }
    let digest = hasher.finalize();
    let recomputed: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
    if !taovm_restore::fsx::sha256_eq(&recomputed, &boot.sha256) {
        return Err(PortableFailure::Invalid(
            "便携包引导卷目录摘要与文件清单不一致".to_owned(),
        ));
    }
    let mut last_dir: Option<String> = None;
    let mut seen_dirs_ci: BTreeSet<String> = BTreeSet::new();
    for directory in &boot.directories {
        let name = safe_relative_name(Path::new(directory)).map_err(|reason| {
            PortableFailure::UnsafePath(format!("便携包引导卷目录路径不可用：{reason}"))
        })?;
        if last_dir
            .as_deref()
            .is_some_and(|previous| previous >= name.as_str())
        {
            return Err(PortableFailure::Invalid(
                "便携包引导卷目录清单未按唯一路径排序".to_owned(),
            ));
        }
        register_boot_components(&name, &mut canonical_components)?;
        let lower_dir = name.to_lowercase();
        if !seen_dirs_ci.insert(lower_dir.clone()) {
            return Err(PortableFailure::UnsafePath(
                "便携包引导卷包含大小写不敏感的别名冲突目录路径".to_owned(),
            ));
        }
        for lower_file in &seen_files_ci {
            if lower_file == &lower_dir || lower_dir.starts_with(&format!("{lower_file}/")) {
                return Err(PortableFailure::UnsafePath(
                    "便携包引导卷文件与目录路径自相冲突".to_owned(),
                ));
            }
        }
        last_dir = Some(name);
    }
    Ok(())
}

/// 校验包内镜像事实的自洽性；镜像文件与路径不进包，导入时绑定仍需本机重新验证。
fn validate_image_facts(
    image: &ImageFacts,
    family: GuestFamily,
    arch: taovm_domain::GuestArch,
) -> Result<(), PortableFailure> {
    if image.manifest_sha256.len() != 64
        || !image
            .manifest_sha256
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit())
    {
        return Err(PortableFailure::Invalid(
            "便携包镜像清单摘要不是 64 位十六进制".to_owned(),
        ));
    }
    if let Some(sha256) = image.verified_content_sha256.as_ref() {
        validate_sha256(sha256, "镜像内容")?;
    }
    if image.architectures.is_empty() {
        return Err(PortableFailure::Invalid(
            "便携包镜像没有架构信息".to_owned(),
        ));
    }
    let expected_arch = match (family, arch) {
        (GuestFamily::Macos, taovm_domain::GuestArch::Aarch64) => "arm64",
        (_, taovm_domain::GuestArch::X86_64) => "x86_64",
        (_, taovm_domain::GuestArch::Aarch64) => "arm64",
    };
    if !image
        .architectures
        .iter()
        .any(|value| value.eq_ignore_ascii_case(expected_arch))
    {
        return Err(PortableFailure::Invalid(
            "便携包镜像架构与机器配置不一致".to_owned(),
        ));
    }
    Ok(())
}

/// 解析固定头并校验清单摘要；只返回头内声明的长度，不做任何分配猜测。
fn encode_portable_header(manifest_bytes: &[u8]) -> [u8; PORTABLE_HEADER_BYTES] {
    let mut header = [0_u8; PORTABLE_HEADER_BYTES];
    header[..8].copy_from_slice(PORTABLE_MAGIC);
    header[8..12].copy_from_slice(&PORTABLE_FORMAT_VERSION.to_le_bytes());
    header[12..20].copy_from_slice(&(manifest_bytes.len() as u64).to_le_bytes());
    header[20..52].copy_from_slice(&PortableManifest::digest_bytes(manifest_bytes));
    header
}

/// 打开一个包并读取/校验头与清单，返回的 `File` 正好位于第一块内容起点。
fn parse_portable_package(
    file: &mut File,
    host: HostPlatform,
) -> Result<(PortableManifest, u64, u64), PortableFailure> {
    let metadata = file
        .metadata()
        .map_err(|_| PortableFailure::Invalid("无法读取便携包文件信息".to_owned()))?;
    if !metadata.is_file() {
        return Err(PortableFailure::UnsafePath("便携包不是普通文件".to_owned()));
    }
    let file_len = metadata.len();
    let mut header = [0_u8; PORTABLE_HEADER_BYTES];
    file.read_exact(&mut header)
        .map_err(|_| PortableFailure::Invalid("便携包头部不完整".to_owned()))?;
    if &header[..8] != PORTABLE_MAGIC {
        return Err(PortableFailure::IdentityMismatch(
            "文件不是 TaoVM 便携包".to_owned(),
        ));
    }
    let version = u32::from_le_bytes([header[8], header[9], header[10], header[11]]);
    if version != PORTABLE_FORMAT_VERSION {
        return Err(PortableFailure::Invalid(format!(
            "便携包格式版本为 {version}，当前只支持 {PORTABLE_FORMAT_VERSION}"
        )));
    }
    let manifest_len = u64::from_le_bytes([
        header[12], header[13], header[14], header[15], header[16], header[17], header[18],
        header[19],
    ]);
    if manifest_len == 0 || manifest_len > PORTABLE_MANIFEST_MAX_BYTES {
        return Err(PortableFailure::Invalid(
            "便携包清单长度超出上限或为空".to_owned(),
        ));
    }
    let payload_start = (PORTABLE_HEADER_BYTES as u64)
        .checked_add(manifest_len)
        .ok_or_else(|| PortableFailure::Invalid("便携包清单偏移溢出".to_owned()))?;
    if file_len < payload_start {
        return Err(PortableFailure::Invalid(
            "便携包在清单结束前被截断".to_owned(),
        ));
    }
    let mut manifest_bytes = vec![0_u8; manifest_len as usize];
    file.read_exact(&mut manifest_bytes)
        .map_err(|_| PortableFailure::Invalid("便携包清单不完整".to_owned()))?;
    let expected_digest = PortableManifest::digest_bytes(&manifest_bytes);
    if header[20..52] != expected_digest {
        return Err(PortableFailure::Invalid(
            "便携包清单摘要与固定头不一致".to_owned(),
        ));
    }
    let manifest: PortableManifest = serde_json::from_slice(&manifest_bytes)
        .map_err(|_| PortableFailure::Invalid("便携包清单无法解析或含有未知字段".to_owned()))?;
    manifest.validate(host)?;
    let payload = manifest.payload_bytes()?;
    let expected_total = payload_start
        .checked_add(payload)
        .ok_or_else(|| PortableFailure::Invalid("便携包总长度溢出".to_owned()))?;
    if file_len < expected_total {
        return Err(PortableFailure::Invalid(
            "便携包内容被截断（长度小于清单声明）".to_owned(),
        ));
    }
    if file_len > expected_total {
        return Err(PortableFailure::Invalid(
            "便携包末尾包含清单之外的多余内容".to_owned(),
        ));
    }
    Ok((manifest, payload_start, expected_total))
}

/// 校验用户选择的便携包路径并只读打开。
///
/// 不跟随链接/重解析点，不接受相对路径；错误消息不拼入路径。
fn open_portable_package(
    package_path: &str,
    host: HostPlatform,
) -> Result<(File, PortableManifest, u64), PortableFailure> {
    if package_path.is_empty() || package_path.chars().any(char::is_control) {
        return Err(PortableFailure::UnsafePath(
            "便携包路径为空或含控制字符".to_owned(),
        ));
    }
    let path = Path::new(package_path);
    if !path.is_absolute() {
        return Err(PortableFailure::UnsafePath(
            "便携包路径必须是绝对路径".to_owned(),
        ));
    }
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(PortableFailure::Invalid("便携包不存在".to_owned()));
        }
        Err(_) => {
            return Err(PortableFailure::Invalid(
                "便携包无法读取或没有权限".to_owned(),
            ));
        }
    };
    if taovm_restore::fsx::is_link_like(&metadata) || !metadata.is_file() {
        return Err(PortableFailure::UnsafePath(
            "便携包是链接/重解析点或不是普通文件".to_owned(),
        ));
    }
    let mut file =
        File::open(path).map_err(|_| PortableFailure::Invalid("便携包无法打开".to_owned()))?;
    let (manifest, _payload_start, expected_total) = parse_portable_package(&mut file, host)?;
    Ok((file, manifest, expected_total))
}

/// 当前宿主平台；与工作台入口使用同一份已审核平台矩阵，不支持时不猜测。
fn portable_host() -> Result<HostPlatform, ServiceError> {
    crate::current_host_platform().map_err(|_| {
        ServiceError::new(
            ServiceErrorCode::SnapshotBlocked,
            "当前宿主尚未纳入便携包操作范围",
        )
    })
}

/// 已解析的便携包读取器：顺序消费清单声明的各内容块并保持边界。
struct PortablePackageReader {
    file: File,
    manifest: PortableManifest,
    expected_total: u64,
}

impl PortablePackageReader {
    /// 打开并定位到第一块内容；调用方已通过路径/清单预检。
    fn open(package_path: &str, host: HostPlatform) -> Result<Self, ServiceError> {
        let (file, manifest, expected_total) =
            open_portable_package(package_path, host).map_err(PortableFailure::into_error)?;
        Ok(Self {
            file,
            manifest,
            expected_total,
        })
    }

    /// 顺序读取一块并写成独立暂存文件；每个块长度严格由清单限定。
    fn copy_next_blob(
        &mut self,
        expected: &FileCopy,
        destination: &Path,
        cancel: &CancelToken,
        limits: CopyLimits,
        progress: &mut dyn FnMut(u64, u64, u64),
    ) -> Result<super::copy::StagedFile, ServiceError> {
        let plan = CopyPlan {
            logical_bytes: expected.bytes,
            payload_bytes: expected.stored_bytes,
            sha256: expected.sha256.clone(),
        };
        let mut section = (&mut self.file).take(expected.bytes);
        let staged =
            copy::copy_reader_planned(&mut section, destination, &plan, cancel, limits, progress)?;
        if section.limit() != 0 {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotFailed,
                "便携包内容块长度与清单不一致",
            )
            .with_hint("保留现场并重新导出便携包；不要手工编辑清单"));
        }
        Ok(staged)
    }
}

impl SnapshotStore {
    /// 便携导出的只读预检：复用克隆来源检查，额外不需要本地目标空间。
    pub(super) fn portable_export_readiness_inner(
        &self,
        source_machine_id: MachineId,
        snapshot_id: SnapshotId,
    ) -> Result<SnapshotPortableExportReadiness, ServiceError> {
        let source = self.service.get_machine(source_machine_id)?;
        let clone = self.clone_readiness_inner(source_machine_id, snapshot_id)?;
        Ok(SnapshotPortableExportReadiness {
            ready: clone.ready,
            source_name: source.name().as_str().to_owned(),
            snapshot_label: clone.snapshot_label,
            disk_bytes: clone.disk_bytes,
            boot_volume_bytes: clone.boot_volume_bytes,
            blockers: clone.blockers,
            evidence: clone.evidence,
        })
    }

    /// 导出已核验停机快照为单文件便携包。
    ///
    /// 写入前重新绑定校验记录与清单摘要，复制过程中逐块核对源文件长度/摘要与
    /// 修改时间；目标暂存名不可预测，发布用不覆盖的硬链接。取消/失败保留
    /// `.taovm-export-*.part` 现场但不发布目标包，源机与快照只读。
    pub(super) fn portable_export_inner(
        &self,
        request: &SnapshotPortableExportRequest,
        cancel: &CancelToken,
        observer: &dyn SnapshotObserver,
    ) -> Result<SnapshotPortableExportReport, ServiceError> {
        if !request.confirmed {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                "便携导出需要用户确认目标与包含范围",
            )
            .with_hint("在工作台确认对话框中确认；原机与原快照不会被修改"));
        }
        cancel.check()?;
        observer.observe(SnapshotProgress::starting(SnapshotPhase::Preparing));
        let host = portable_host()?;
        // 导出读取的快照目录会被本机就地恢复/删除/快照删除事务改名或回收；与这些写盘
        // 操作共用每机 OS 锁，避免候选基线新增的恢复/删除并发把只读导出中的目录移走。
        let _machine_lock = match self.lock.try_acquire(request.source_machine_id) {
            Ok(Some(lock)) => lock,
            Ok(None) => {
                return Err(ServiceError::new(
                    ServiceErrorCode::SnapshotBlocked,
                    "这台机器正被另一个操作占用，无法导出便携包",
                )
                .retryable(true)
                .with_hint("等启动/停止/安装/快照恢复或删除等操作结束后再导出"));
            }
            Err(_) => {
                return Err(ServiceError::new(
                    ServiceErrorCode::SnapshotBlocked,
                    "无法取得这台机器的操作锁，无法证明快照当前可读",
                )
                .retryable(true)
                .with_hint("检查数据目录权限；若另一个 TaoVM 正在操作这台机器，等它结束后重试"));
            }
        };
        let readiness =
            self.portable_export_readiness_inner(request.source_machine_id, request.snapshot_id)?;
        if !readiness.ready {
            return Err(portable_blocked_error(
                readiness.blockers.first(),
                "导出前检查未通过",
            ));
        }
        let layout = self.layout(request.source_machine_id)?;
        let manifest =
            read_manifest(&layout.manifest_path(request.snapshot_id)).map_err(|error| {
                ServiceError::new(
                    ServiceErrorCode::SnapshotBlocked,
                    format!("快照清单不可读：{}", error.as_str()),
                )
                .with_hint("保留快照目录并创建一个新快照")
            })?;
        manifest
            .validate(request.snapshot_id, request.source_machine_id)
            .map_err(|reason| {
                ServiceError::new(
                    ServiceErrorCode::SnapshotBlocked,
                    format!("快照清单不可信：{reason}"),
                )
                .with_hint("保留快照目录并创建一个新快照；不要手工编辑或删除清单")
            })?;
        let manifest_digest = manifest.digest().map_err(|reason| {
            ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                format!("无法计算快照清单摘要：{reason}"),
            )
            .with_hint("保留快照目录并创建一个新快照；不要手工编辑或删除清单")
        })?;
        let verified =
            super::latest_verification(&layout, request.snapshot_id).is_some_and(|record| {
                record.ok
                    && record.schema == SNAPSHOT_SCHEMA_VERSION
                    && record.checksum_sha256.as_deref() == Some(manifest.disk.sha256.as_str())
                    && record.checked_bytes == manifest.disk.bytes
                    && record.manifest_sha256.as_deref() == Some(manifest_digest.as_str())
            });
        if !verified {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                "快照尚未通过显式校验或在校验后发生变化",
            )
            .with_hint("在快照列表中重新执行“校验”；通过后才能导出"));
        }
        let runtime_lock = manifest.runtime_lock.clone().ok_or_else(|| {
            ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                "快照没有运行时绑定，无法导出可验证的机器包",
            )
            .with_hint("先绑定运行时并重新创建快照")
        })?;
        let runtime = manifest.runtime.clone().ok_or_else(|| {
            ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                "快照没有完整运行时身份，无法导出机器包",
            )
            .with_hint("先绑定运行时并重新创建快照")
        })?;
        let boot_volume = manifest.boot_volume.clone().ok_or_else(|| {
            ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                "快照没有引导卷副本，无法导出完整机器",
            )
            .with_hint("回到安装页确认引导卷后重新创建快照")
        })?;
        let firmware_vars = manifest.firmware_vars.clone().ok_or_else(|| {
            ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                "快照没有固件变量副本，无法导出完整机器",
            )
            .with_hint("回到安装页确认固件变量后重新创建快照")
        })?;
        let nvram = manifest.nvram.clone().ok_or_else(|| {
            ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                "快照没有真实 NVRAM，无法导出完整机器",
            )
            .with_hint("在机器完成首次启动后再创建快照")
        })?;
        let spec = manifest.spec.clone().ok_or_else(|| {
            ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                "快照没有机器配置，无法导出完整机器",
            )
            .with_hint("重新创建一个快照")
        })?;
        let mut excluded = manifest.excluded.clone();
        for item in [
            "machine_uuid_and_snapshot_identity",
            "image_and_runtime_payloads",
            "firmware_identity_links",
        ] {
            if !excluded.iter().any(|existing| existing == item) {
                excluded.push(item.to_owned());
            }
        }
        let portable = PortableManifest {
            schema: PORTABLE_FORMAT_VERSION,
            kind: PORTABLE_KIND.to_owned(),
            exported_at: self.clock.now(),
            source_label: bounded_label(&manifest.label, "未命名快照"),
            spec: spec.portable_copy_spec(),
            disk: manifest.disk.clone(),
            firmware_vars: firmware_vars.clone(),
            nvram: nvram.clone(),
            boot_volume: boot_volume.clone(),
            runtime_lock,
            runtime,
            resources: manifest.resources.clone(),
            image: manifest.image.clone(),
            excluded,
            product_version: env!("CARGO_PKG_VERSION").to_owned(),
        };
        portable
            .validate(host)
            .map_err(PortableFailure::into_error)?;
        let payload_total = portable
            .payload_bytes()
            .map_err(PortableFailure::into_error)?;
        let manifest_bytes = serde_json::to_vec_pretty(&portable).map_err(|error| {
            ServiceError::new(
                ServiceErrorCode::SnapshotFailed,
                format!("无法序列化便携包清单：{error}"),
            )
        })?;
        let package_bytes = (PORTABLE_HEADER_BYTES as u64)
            .checked_add(manifest_bytes.len() as u64)
            .and_then(|value| value.checked_add(payload_total))
            .ok_or_else(|| {
                ServiceError::new(ServiceErrorCode::SnapshotBlocked, "便携包总长度溢出")
            })?;
        let (destination, parent) = validate_export_destination(&request.destination_path)?;
        copy::ensure_space_for(&parent, package_bytes, self.limits).map_err(|error| {
            ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                error
                    .message()
                    .replacen("快照目录可用空间不足", "导出目标卷可用空间不足", 1),
            )
            .with_hint("换一个有足够空间的导出目录后重试；TaoVM 不会覆盖或删除已有文件")
        })?;
        observer.observe(SnapshotProgress::starting(SnapshotPhase::Planning));
        cancel.check()?;

        let staging = parent.join(format!(".taovm-export-{}.part", new_token()));
        let mut output = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&staging)
            .map_err(|error| {
                ServiceError::new(
                    ServiceErrorCode::SnapshotFailed,
                    if error.kind() == std::io::ErrorKind::AlreadyExists {
                        "导出暂存文件名已被占用，拒绝覆盖".to_owned()
                    } else {
                        format!("无法创建导出暂存文件：{error}")
                    },
                )
                .retryable(true)
                .with_hint("换一个导出目录或重试；已有文件不会被改写")
            })?;
        let header = encode_portable_header(&manifest_bytes);
        output
            .write_all(&header)
            .and_then(|()| output.write_all(&manifest_bytes))
            .map_err(|error| io_portable_failure("写入便携包头/清单", &error))?;

        let mut done_base = 0_u64;
        let mut written_base = 0_u64;
        let disk_source = layout.disk_path(request.snapshot_id, &manifest.disk.name);
        ensure_regular_file(&disk_source, "快照系统盘副本")?;
        written_base = written_base.saturating_add(export_blob_to_package(
            &mut output,
            &disk_source,
            portable.disk.bytes,
            &portable.disk.sha256,
            "系统盘",
            cancel,
            self.limits,
            observer,
            done_base,
            written_base,
            payload_total,
        )?);
        done_base = done_base.saturating_add(portable.disk.bytes);

        let boot_root = layout.boot_root(request.snapshot_id);
        let boot_meta = std::fs::symlink_metadata(&boot_root)
            .map_err(|error| io_portable_failure("读取快照引导卷目录", &error))?;
        if taovm_restore::fsx::is_link_like(&boot_meta) || !boot_meta.is_dir() {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                "快照引导卷副本不是真实目录",
            )
            .with_hint("保留现场并重新创建快照；TaoVM 不会从链接目录导出"));
        }
        for file in &portable.boot_volume.files {
            cancel.check()?;
            let relative = safe_relative_name(Path::new(&file.name)).map_err(|reason| {
                ServiceError::new(
                    ServiceErrorCode::SnapshotBlocked,
                    format!("引导卷相对路径不可用：{reason}"),
                )
                .with_hint("保留快照并重新创建；不要手工编辑清单")
            })?;
            let source = boot_root.join(Path::new(&relative));
            ensure_regular_file(&source, "快照引导卷文件")?;
            written_base = written_base.saturating_add(export_blob_to_package(
                &mut output,
                &source,
                file.bytes,
                &file.sha256,
                "引导卷文件",
                cancel,
                self.limits,
                observer,
                done_base,
                written_base,
                payload_total,
            )?);
            done_base = done_base.saturating_add(file.bytes);
        }
        let firmware_source =
            layout.firmware_path(request.snapshot_id, &portable.firmware_vars.name);
        ensure_regular_file(&firmware_source, "快照固件变量副本")?;
        written_base = written_base.saturating_add(export_blob_to_package(
            &mut output,
            &firmware_source,
            portable.firmware_vars.bytes,
            &portable.firmware_vars.sha256,
            "固件变量模板",
            cancel,
            self.limits,
            observer,
            done_base,
            written_base,
            payload_total,
        )?);
        done_base = done_base.saturating_add(portable.firmware_vars.bytes);
        let nvram_source = layout.nvram_path(request.snapshot_id);
        ensure_regular_file(&nvram_source, "快照 NVRAM 副本")?;
        written_base = written_base.saturating_add(export_blob_to_package(
            &mut output,
            &nvram_source,
            portable.nvram.bytes,
            &portable.nvram.sha256,
            "NVRAM",
            cancel,
            self.limits,
            observer,
            done_base,
            written_base,
            payload_total,
        )?);
        done_base = done_base.saturating_add(portable.nvram.bytes);
        if done_base != payload_total {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotFailed,
                "导出内容总字节与便携包清单不一致",
            )
            .with_hint("保留现场并重新导出；不要手工编辑快照清单"));
        }
        observer.observe(SnapshotProgress {
            phase: SnapshotPhase::Verifying,
            bytes_done: payload_total,
            bytes_total: payload_total,
            written_bytes: written_base,
        });
        cancel.check()?;
        output
            .set_len(package_bytes)
            .and_then(|()| output.sync_all())
            .map_err(|error| io_portable_failure("落盘便携包", &error))?;
        let actual_len = output
            .metadata()
            .map_err(|error| io_portable_failure("核对便携包长度", &error))?
            .len();
        if actual_len != package_bytes {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotFailed,
                "便携包写入后的长度与声明不一致",
            )
            .with_hint("保留现场并重新导出；不要手工截断包文件"));
        }
        drop(output);
        observer.observe(SnapshotProgress {
            phase: SnapshotPhase::Publishing,
            bytes_done: payload_total,
            bytes_total: payload_total,
            written_bytes: written_base,
        });
        cancel.check()?;
        publish_export_package(&staging, &destination)?;
        let completed_at = self.clock.now();
        Ok(SnapshotPortableExportReport {
            source_machine_id: request.source_machine_id,
            snapshot_id: request.snapshot_id,
            snapshot_label: portable.source_label,
            package_bytes,
            disk_bytes: portable.disk.bytes,
            copied_bytes: payload_total,
            disk_sha256: portable.disk.sha256,
            boot_volume_bytes: portable.boot_volume.bytes,
            completed_at,
            warnings: vec![
                "已导出单文件便携包（SHA-256 摘要封存）；原机与原快照未修改".to_owned(),
                "包内已清除机器标识、授权、凭据、密钥、端口、共享目录与宿主路径".to_owned(),
                "导入时需要本机同身份已验证运行时；镜像文件不随包携带，需在镜像库重新选择与校验"
                    .to_owned(),
            ],
        })
    }

    /// 便携导入的只读预检：解析/校验包、重新核对本机运行时与目标卷空间。
    pub(super) fn portable_import_readiness_inner(
        &self,
        package_path: &str,
        cancel: Option<&CancelToken>,
    ) -> Result<SnapshotPortableImportReadiness, ServiceError> {
        if let Some(cancel) = cancel {
            cancel.check()?;
        }
        let host = portable_host()?;
        let parsed = open_portable_package(package_path, host);
        if let Some(cancel) = cancel {
            cancel.check()?;
        }
        let (_, manifest, _) = match parsed {
            Ok(value) => value,
            Err(failure) => {
                return Ok(SnapshotPortableImportReadiness {
                    ready: false,
                    blockers: vec![SnapshotBlocker::new(
                        failure.blocker_code(),
                        failure.message().to_owned(),
                        failure.hint(),
                    )],
                    ..SnapshotPortableImportReadiness::default()
                });
            }
        };
        let mut readiness = SnapshotPortableImportReadiness {
            ready: false,
            package_label: bounded_label(&manifest.source_label, "未命名便携包"),
            disk_bytes: manifest.disk.bytes,
            boot_volume_bytes: manifest.boot_volume.bytes,
            firmware_bytes: manifest.firmware_vars.bytes,
            nvram_bytes: manifest.nvram.bytes,
            image_reverified: false,
            warnings: Vec::new(),
            blockers: Vec::new(),
            evidence: vec!["便携包固定头、清单摘要、内部路径与总长度校验通过".to_owned()],
        };
        if manifest.image.is_some() {
            readiness.warnings.push(
                "便携包不携带镜像文件；镜像绑定不会导入，请在本机镜像库重新选择并校验".to_owned(),
            );
        }
        // 数据根与 `machines/` 可能启动后被替换成 junction/符号链接；导入只允许
        // 写当前数据根内的真实目录，否则拒绝并保留现场，不能把外部根当作目标。
        if let Err(error) = super::ensure_path_chain_no_links(
            self.data_root.root(),
            self.data_root.machines_dir(),
            "目标机器根目录",
        ) {
            readiness.blockers.push(SnapshotBlocker::new(
                SnapshotBlockerCode::PortablePathUnsafe,
                error.message().to_owned(),
                "保留现场并检查数据根与 machines 目录；TaoVM 不会穿过链接或外部根写入",
            ));
        }
        #[cfg(test)]
        run_readiness_before_runtime_hook();
        match self.resolve_import_runtime(&manifest, cancel) {
            Ok((_lock, _runtime, descriptor)) => readiness.evidence.push(format!(
                "本机已验证运行时身份与锁匹配：{}",
                descriptor.display_identity()
            )),
            // 取消是用户决定，不是“运行时不可用”阻断；必须原样返回 Cancelled，
            // 否则界面会把已取消预检显示成失败阻断。
            Err(error) if error.code() == ServiceErrorCode::Cancelled => return Err(error),
            Err(error) => readiness.blockers.push(SnapshotBlocker::new(
                SnapshotBlockerCode::RuntimeUnavailable,
                error.message().to_owned(),
                error
                    .hint()
                    .unwrap_or("先在运行环境设置中安装并校验同一版本运行时"),
            )),
        }
        #[cfg(test)]
        run_readiness_after_runtime_hook();
        match import_space_required(&manifest) {
            Ok(required) => {
                let free = copy::available_space(self.data_root.root(), self.limits)?;
                let needed = required.saturating_add(self.limits.reserve_bytes);
                if free < needed {
                    readiness.blockers.push(SnapshotBlocker::new(
                        SnapshotBlockerCode::PortableSpaceInsufficient,
                        format!(
                            "目标卷空间不足：导入需要约 {:.1} GiB（含安全余量），当前可用 {:.1} GiB",
                            needed as f64 / (1024.0 * 1024.0 * 1024.0),
                            free as f64 / (1024.0 * 1024.0 * 1024.0)
                        ),
                        "腾出目标数据根所在卷空间后重试；TaoVM 不会自动删除旧机器或旧文件",
                    ));
                } else {
                    readiness.evidence.push(format!(
                        "目标卷可用空间满足导入最坏需求（{:.1} GiB）",
                        needed as f64 / (1024.0 * 1024.0 * 1024.0)
                    ));
                }
            }
            Err(error) => readiness.blockers.push(SnapshotBlocker::new(
                SnapshotBlockerCode::PortableInvalid,
                error.message().to_owned(),
                error.hint().unwrap_or("保留现场并重新导出便携包"),
            )),
        }
        // 长运行时摘要之后可能正好收到取消；返回 ready 前必须再查一次，
        // 否则界面会在用户已取消时仍弹出确认框。
        if let Some(cancel) = cancel {
            cancel.check()?;
        }
        readiness.ready = readiness.blockers.is_empty();
        Ok(readiness)
    }

    /// 从便携包导入一台新 UUID 机器；失败/取消保留目标机器与持久现场。
    pub(super) fn portable_import_inner(
        &self,
        request: &SnapshotPortableImportRequest,
        cancel: &CancelToken,
        observer: &dyn SnapshotObserver,
    ) -> Result<SnapshotPortableImportReport, ServiceError> {
        if !request.confirmed {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                "便携导入需要用户确认目标与磁盘影响",
            )
            .with_hint("在工作台确认对话框中确认；不会覆盖任何已有机器或文件"));
        }
        cancel.check()?;
        observer.observe(SnapshotProgress::starting(SnapshotPhase::Preparing));
        let host = portable_host()?;
        let started_at = self.clock.now();
        let mut reader = PortablePackageReader::open(&request.package_path, host)?;
        let manifest = reader.manifest.clone();
        let package_label = bounded_label(&manifest.source_label, "未命名便携包");
        let (lock, runtime, descriptor) = self.resolve_import_runtime(&manifest, Some(cancel))?;
        let required = import_space_required(&manifest)?;
        let free = copy::available_space(self.data_root.root(), self.limits)?;
        if free < required.saturating_add(self.limits.reserve_bytes) {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                format!(
                    "目标卷空间不足：导入需要约 {:.1} GiB（含安全余量），当前可用 {:.1} GiB",
                    required.saturating_add(self.limits.reserve_bytes) as f64
                        / (1024.0 * 1024.0 * 1024.0),
                    free as f64 / (1024.0 * 1024.0 * 1024.0)
                ),
            )
            .retryable(true)
            .with_hint("腾出空间后重试；TaoVM 不会自动删除旧机器或旧文件"));
        }
        // 建机前先校验数据根/machines 链，避免 create_machine 在链接指向的外部
        // 根目录里创建目标目录后才由发布阶段发现。
        super::ensure_path_chain_no_links(
            self.data_root.root(),
            self.data_root.machines_dir(),
            "目标机器根目录",
        )
        .map_err(|error| {
            error.with_hint("保留现场并检查数据根与 machines 目录；TaoVM 不会穿过链接或外部根写入")
        })?;
        // 运行时全量核验可能耗时；核验完成后若已取消，必须在创建目标机器前停下。
        cancel.check()?;
        let source_name = manifest.spec.name.as_str();
        let name = self
            .unique_machine_name_for(&default_import_name(source_name), request.name.as_deref())?;
        let mut imported_spec = manifest.spec.clone();
        imported_spec.name = name.clone();
        imported_spec.description = format!(
            "由便携包「{}」导入；不继承宿主授权、凭据、端口与共享目录",
            package_label
        );
        imported_spec.network = NetworkMode::Nat;
        imported_spec.port_forwards.clear();
        imported_spec.shares.clear();
        imported_spec.image = None;
        imported_spec.guest_tools = false;
        imported_spec.clipboard_images = false;
        imported_spec.ubuntu_tools_network = false;
        imported_spec.firmware = lock.firmware.clone();
        let resources = manifest.resources.clone().unwrap_or_else(|| ResourcePlan {
            cpus: u32::from(imported_spec.cpu_count),
            memory_mib: imported_spec.memory_mib,
            disk_gib: imported_spec.disk_gib,
            expected_build: manifest
                .image
                .as_ref()
                .map_or_else(String::new, |image| image.product_build.clone()),
            development_restore: false,
        });
        let warnings = import_warnings(&manifest);
        let target = self
            .service
            .create_machine(CreateMachineRequest::new(imported_spec), cancel)?;
        let target_id = target.id();
        let mut status = SnapshotPortableImportStatus {
            package_label: package_label.clone(),
            target_machine_id: target_id,
            target_name: target.name().as_str().to_owned(),
            state: SnapshotPortableState::Running,
            phase: SnapshotPhase::Preparing,
            disk_bytes: manifest.disk.bytes,
            copied_bytes: 0,
            disk_sha256: None,
            boot_volume_bytes: manifest.boot_volume.bytes,
            started_at,
            updated_at: self.clock.now(),
            code: None,
            message: None,
            hint: None,
            warnings: Vec::new(),
        };
        self.write_import_journal(target_id, &status)
            .map_err(|error| error.with_target_machine(target_id))?;
        let target = match self.service.bind_runtime(
            target_id,
            target.revision(),
            BindRuntimeRequest {
                runtime_id: lock.runtime,
                firmware: lock.firmware.clone(),
                digests: lock.firmware_digests.clone(),
                allow_rebind: false,
            },
            cancel,
        ) {
            Ok(bound)
                if bound
                    .runtime()
                    .is_some_and(|bound_lock| bound_lock.same_boot_chain(&lock)) =>
            {
                bound
            }
            Ok(_) => {
                let error = ServiceError::new(
                    ServiceErrorCode::SnapshotBlocked,
                    "运行时绑定与便携包记录不一致，拒绝继续导入",
                )
                .with_hint("安装并校验同一版本运行时后重试；不会把新机器绑到另一个版本")
                .with_target_machine(target_id);
                mark_import_error(&mut status, &error, self.clock.now());
                let _ = self.write_import_journal(target_id, &status);
                return Err(error);
            }
            Err(error) => {
                let error = error.with_target_machine(target_id);
                mark_import_error(&mut status, &error, self.clock.now());
                let _ = self.write_import_journal(target_id, &status);
                return Err(error);
            }
        };
        let outcome = self.import_into_target(
            &target,
            &target_id,
            &package_label,
            &manifest,
            &runtime,
            &resources,
            &descriptor,
            &warnings,
            &mut reader,
            &mut status,
            cancel,
            observer,
        );
        match outcome {
            Ok(report) => {
                status.state = SnapshotPortableState::Complete;
                status.phase = SnapshotPhase::Publishing;
                status.copied_bytes = report.copied_bytes;
                status.disk_sha256 = Some(report.disk_sha256.clone());
                status.updated_at = report.completed_at;
                status.warnings = report.warnings.clone();
                if let Err(journal_error) = self.write_import_journal(target_id, &status) {
                    let failure = ServiceError::new(
                        ServiceErrorCode::SnapshotFailed,
                        "导入内容已复制并发布，但完成标记未写回；目标机器不会被视为可启动",
                    )
                    .with_hint(format!(
                        "保留目标机器现场并重新导入；完成标记写入失败：{}",
                        journal_error.message()
                    ))
                    .with_target_machine(target_id);
                    let mut failed_status = status.clone();
                    mark_import_error(&mut failed_status, &failure, self.clock.now());
                    let _ = self.write_import_journal(target_id, &failed_status);
                    return Err(failure);
                }
                Ok(report)
            }
            Err(error) => {
                let error = error.with_target_machine(target_id);
                status.state = if error.code() == ServiceErrorCode::Cancelled {
                    SnapshotPortableState::Cancelled
                } else {
                    SnapshotPortableState::Failed
                };
                status.updated_at = self.clock.now();
                status.code = Some(error.code().as_str().to_owned());
                status.message = Some(super::truncate_issue_text(error.message()));
                status.hint = error.hint().map(super::truncate_issue_text);
                let _ = self.write_import_journal(target_id, &status);
                Err(error)
            }
        }
    }

    /// 解析包内运行时绑定并在**本机**运行时目录全面核验身份与锁。
    ///
    /// 关键约束：
    /// - 运行时 UUID 是每个数据根导入/登记时生成的本地标识，不是可移植身份；
    ///   按 `kind/version/build/API/manifest` 身份查找本机已验证副本，再用本地 ID
    ///   重新构造锁。
    /// - 包内 `RuntimeIdentity` 只是声明，不能原样写入目标安装记录。这里用
    ///   `load_and_verify` 对本机 `runtimes/<install_rel>` 做全量清单/关键文件
    ///   重算，核对登记行与本地清单/实际文件一致，再要求包内 kind/commit/API/
    ///   能力/关键文件哈希逐项等于本机实际身份；任何篡改或缺失都在建机前阻断。
    /// - 机器锁的 `firmware_digests` 必须对应本机实际 EDK2 code/vars，且默认/
    ///   用户覆盖固件选择必须与锁的 boot EFI 摘要自洽；否则导入即使复制成功，
    ///   目标机也会在启动复核时被拒。
    fn resolve_import_runtime(
        &self,
        manifest: &PortableManifest,
        cancel: Option<&CancelToken>,
    ) -> Result<(RuntimeLock, RuntimeIdentity, RuntimeDescriptor), ServiceError> {
        let source_lock = manifest.runtime_lock.clone();
        let package_runtime = manifest.runtime.clone();
        if package_runtime.api != source_lock.api.as_str()
            || !package_runtime
                .manifest_sha256
                .eq_ignore_ascii_case(source_lock.manifest_sha256.as_str())
        {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                "便携包里的运行时锁与运行时文件身份不一致",
            )
            .with_hint("保留便携包并重新导出；不要手工编辑清单"));
        }
        let catalog = self
            .service
            .runtimes()
            .catalog()
            .map_err(ServiceError::from)?;
        let descriptor = catalog
            .runtimes()
            .iter()
            .find(|descriptor| {
                descriptor.verified
                    && descriptor.kind == source_lock.kind
                    && descriptor.version == source_lock.version
                    && descriptor.build == source_lock.build
                    && descriptor.api == source_lock.api
                    && descriptor.manifest_sha256 == source_lock.manifest_sha256
            })
            .cloned()
            .ok_or_else(|| {
                ServiceError::new(
                    ServiceErrorCode::SnapshotBlocked,
                    "当前数据根中没有同一版本且已验证的运行时",
                )
                .with_hint(
                    "先在运行环境设置中导入并校验同一版本运行时，再导入便携包；\
                     不会自动换绑新版本，也不采用包内自报的已验证状态",
                )
            })?;
        let runtime_rel =
            taovm_restore::fsx::safe_relative_path(&descriptor.install_rel, "runtime install path")
                .map_err(|_| {
                    ServiceError::new(
                        ServiceErrorCode::SnapshotBlocked,
                        "本机运行时安装路径不是安全的相对路径",
                    )
                    .with_hint("重新导入并校验运行时；不要手工编辑运行时记录")
                })?;
        let runtimes_dir = self.data_root.runtimes_dir();
        let runtime_dir = runtimes_dir.join(runtime_rel);
        if !taovm_restore::fsx::is_within(runtimes_dir, &runtime_dir) {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                "本机运行时安装路径越过 runtimes 目录",
            )
            .with_hint("重新导入并校验运行时；不要手工编辑运行时记录"));
        }
        // 运行时目录可以不存在（随后会报告缺副本），但已存在的祖先不能是
        // 链接/重解析点，否则会把外部根目录当成本机已验证副本读取。
        super::ensure_path_chain_no_links(self.data_root.root(), &runtime_dir, "本机运行时目录")?;
        let mut policy = RuntimePolicy {
            verify_all_files: true,
            ..RuntimePolicy::default()
        };
        if let Some(cancel) = cancel {
            // 让大运行时全量核验也能在用户取消时于文件边界停下，而不是等全部读完。
            policy = policy.with_cancel(cancel.shared_flag());
            cancel.check()?;
        }
        let probe = load_and_verify(&runtime_dir, &policy).map_err(map_local_runtime_error)?;
        if let Some(cancel) = cancel {
            cancel.check()?;
        }
        let local_runtime = probe.identity;
        if !probe
            .manifest_sha256
            .eq_ignore_ascii_case(descriptor.manifest_sha256.as_str())
            || !probe
                .manifest_sha256
                .eq_ignore_ascii_case(source_lock.manifest_sha256.as_str())
            || !probe
                .manifest_sha256
                .eq_ignore_ascii_case(package_runtime.manifest_sha256.as_str())
            || !runtime_kind_matches(descriptor.kind, &local_runtime.kind)
            || descriptor.version.as_str() != local_runtime.commit
            || local_runtime
                .full_commit
                .as_deref()
                .and_then(|full| full.get(..12))
                .is_none_or(|prefix| !prefix.eq_ignore_ascii_case(&descriptor.build))
            || descriptor.api.as_str() != local_runtime.api
        {
            return Err(runtime_unavailable(
                "本机运行时目录与登记记录不一致，拒绝使用未核验副本",
                "在运行环境设置中重新导入并校验同一版本运行时；不要修改运行时目录或登记记录",
            ));
        }
        if !runtime_identity_matches(&package_runtime, &local_runtime) {
            return Err(runtime_unavailable(
                "便携包记录的运行时身份与本机已验证副本不一致",
                "保留便携包并重新导出；不要手工修改运行时类型、提交、能力或关键文件哈希",
            ));
        }
        let local_firmware_code = local_runtime.file(FIRMWARE_CODE).ok_or_else(|| {
            runtime_unavailable(
                "本机运行时核验结果缺少 EDK2 code 身份",
                "重新导入并校验同一版本运行时后再导入便携包",
            )
        })?;
        let local_firmware_vars = local_runtime.file(FIRMWARE_VARS).ok_or_else(|| {
            runtime_unavailable(
                "本机运行时核验结果缺少 EDK2 vars 身份",
                "重新导入并校验同一版本运行时后再导入便携包",
            )
        })?;
        if !source_lock
            .firmware_digests
            .edk2_code
            .as_str()
            .eq_ignore_ascii_case(&local_firmware_code.sha256)
        {
            return Err(runtime_unavailable(
                "便携包运行时锁的 EDK2 code 摘要与本机运行时不一致",
                "保留便携包并重新导出；或重新导入并校验同一版本运行时",
            ));
        }
        let Some(lock_vars) = source_lock.firmware_digests.edk2_vars.as_ref() else {
            return Err(runtime_unavailable(
                "便携包运行时锁缺少 EDK2 vars 摘要，目标机无法通过启动复核",
                "在绑定同一版本运行时后重新拍摄来源快照并重新导出",
            ));
        };
        if !lock_vars
            .as_str()
            .eq_ignore_ascii_case(&local_firmware_vars.sha256)
        {
            return Err(runtime_unavailable(
                "便携包运行时锁的 EDK2 vars 摘要与本机运行时不一致",
                "保留便携包并重新导出；或重新导入并校验同一版本运行时",
            ));
        }
        match &source_lock.firmware {
            FirmwareSelection::RuntimeDefault => {
                if source_lock.firmware_digests.boot_efi.is_some() {
                    return Err(runtime_unavailable(
                        "便携包运行时锁在默认固件模式下携带了用户 EFI 摘要",
                        "保留便携包并重新导出；不要手工修改固件摘要",
                    ));
                }
            }
            FirmwareSelection::UserOverride { .. } => {
                return Err(runtime_unavailable(
                    "当前运行引擎不支持用户覆盖固件，不能导入为可启动目标",
                    "保留便携包并重新导出；导入只接受运行时自带默认固件链",
                ));
            }
        }
        if !manifest
            .firmware_vars
            .sha256
            .eq_ignore_ascii_case(&local_firmware_vars.sha256)
        {
            return Err(runtime_unavailable(
                "便携包固件变量模板与运行时批准副本不一致",
                "恢复受信运行时并重新导出；不要用被替换的固件模板导入",
            ));
        }
        let local_lock = RuntimeLock::pin(
            &descriptor,
            source_lock.firmware,
            source_lock.firmware_digests,
            self.clock.now(),
        )
        .map_err(|error| {
            ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                format!("无法在目标数据根重新绑定已验证运行时：{error}"),
            )
            .with_hint("检查目标数据根运行时记录后重试；不会使用包内运行时 ID")
        })?;
        Ok((local_lock, local_runtime, descriptor))
    }

    /// 读取目标机器上的便携导入现场；缺失返回 `None`。
    pub(super) fn read_import_journal(
        &self,
        target: MachineId,
    ) -> Result<Option<SnapshotPortableImportStatus>, ServiceError> {
        let machine = self
            .data_root
            .machine_dir(target)
            .map_err(ServiceError::from)?;
        read_import_journal_in(&machine, target)
    }

    /// 原子写回目标机器自己的导入现场；不触碰其它文件。
    fn write_import_journal(
        &self,
        target: MachineId,
        status: &SnapshotPortableImportStatus,
    ) -> Result<(), ServiceError> {
        let machine = self
            .data_root
            .machine_dir(target)
            .map_err(ServiceError::from)?;
        write_import_journal_in(&machine, target, status)
    }

    /// 在已创建的目标机器目录里流式读取便携包并发布 Ready 安装记录。
    #[allow(clippy::too_many_arguments)]
    fn import_into_target(
        &self,
        target: &Machine,
        target_id: &MachineId,
        package_label: &str,
        manifest: &PortableManifest,
        runtime: &RuntimeIdentity,
        resources: &ResourcePlan,
        descriptor: &RuntimeDescriptor,
        warnings: &[String],
        reader: &mut PortablePackageReader,
        status: &mut SnapshotPortableImportStatus,
        cancel: &CancelToken,
        observer: &dyn SnapshotObserver,
    ) -> Result<SnapshotPortableImportReport, ServiceError> {
        let target_layout = RecoveryLayout::open(
            &self
                .data_root
                .machine_dir(*target_id)
                .map_err(ServiceError::from)?,
        )
        .map_err(|error| {
            ServiceError::new(
                ServiceErrorCode::SnapshotFailed,
                format!("无法读取目标恢复目录绑定（{:?}）", error.code()),
            )
            .with_hint("保留现场并检查目标机器目录")
        })?;
        let target_dir = target_layout.machine_dir().to_path_buf();
        super::ensure_path_chain_no_links(self.data_root.root(), &target_dir, "目标机器目录")?;
        let _machine_lock = self.lock.try_acquire(*target_id).map_err(|_| {
            ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                "无法取得目标机器的操作锁",
            )
            .retryable(true)
            .with_hint("等目标机器上的操作结束后重试；目标机器记录与现场会保留")
        })?;
        if _machine_lock.is_none() {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                "目标机器正被另一个操作占用",
            )
            .retryable(true)
            .with_hint("等目标机器上的操作结束后重试；目标机器记录与现场会保留"));
        }
        let install = target_layout.install_dir();
        ensure_recovery_layout(&target_layout)?;
        observer.observe(SnapshotProgress::starting(SnapshotPhase::Planning));
        status.phase = SnapshotPhase::Planning;
        status.updated_at = self.clock.now();
        self.write_import_journal(*target_id, status)?;
        let total_bytes = manifest
            .disk
            .bytes
            .saturating_add(manifest.boot_volume.bytes)
            .saturating_add(manifest.firmware_vars.bytes)
            .saturating_add(manifest.nvram.bytes);
        let mut done_base = 0_u64;
        let mut written_base = 0_u64;

        status.phase = SnapshotPhase::Copying;
        status.updated_at = self.clock.now();
        self.write_import_journal(*target_id, status)?;
        observer.observe(SnapshotProgress::starting(SnapshotPhase::Copying));
        let disk_staging = install.join(format!(
            "{}{}.part",
            super::manifest::STAGING_PREFIX,
            new_token()
        ));
        let disk_staged = reader.copy_next_blob(
            &manifest.disk,
            &disk_staging,
            cancel,
            self.limits,
            &mut |done, _, written| {
                observer.observe(SnapshotProgress {
                    phase: SnapshotPhase::Copying,
                    bytes_done: done_base.saturating_add(done),
                    bytes_total: total_bytes,
                    written_bytes: written_base.saturating_add(written),
                });
            },
        )?;
        let disk_report = disk_staged.report().clone();
        let target_disk = install.join("system.raw");
        copy::publish_writable(disk_staged, &target_disk)?;
        let disk_link = install.join("system.raw.taovm-id");
        ensure_absent(&disk_link, "目标系统盘身份链接")?;
        std::fs::hard_link(&target_disk, &disk_link).map_err(|error| {
            ServiceError::new(
                ServiceErrorCode::SnapshotFailed,
                format!("无法建立目标系统盘身份链接：{error}"),
            )
            .with_hint("确认文件系统支持硬链接；不要用复制或时间戳代替磁盘身份")
        })?;
        done_base = done_base.saturating_add(manifest.disk.bytes);
        written_base = written_base.saturating_add(disk_report.stored_bytes);

        // 引导卷：逐文件顺序读出包内块并发布为真实目录中的独立只读文件。
        let boot_target = install.join("installed-boot");
        super::boot::ensure_directory(&boot_target)?;
        for directory in &manifest.boot_volume.directories {
            let relative = safe_relative_name(Path::new(directory)).map_err(|reason| {
                ServiceError::new(
                    ServiceErrorCode::SnapshotBlocked,
                    format!("便携包引导卷目录路径不可用：{reason}"),
                )
                .with_hint("保留现场并重新导出便携包；不要手工编辑清单")
            })?;
            super::boot::ensure_directory(&boot_target.join(relative))?;
        }
        for file in &manifest.boot_volume.files {
            cancel.check()?;
            let relative = safe_relative_name(Path::new(&file.name)).map_err(|reason| {
                ServiceError::new(
                    ServiceErrorCode::SnapshotBlocked,
                    format!("便携包引导卷文件路径不可用：{reason}"),
                )
                .with_hint("保留现场并重新导出便携包；不要手工编辑清单")
            })?;
            let destination = boot_target.join(Path::new(&relative));
            let parent = destination.parent().ok_or_else(|| {
                ServiceError::new(
                    ServiceErrorCode::SnapshotBlocked,
                    "引导卷目标文件没有父目录",
                )
                .with_hint("保留现场并重新导出便携包")
            })?;
            super::boot::ensure_directory(parent)?;
            ensure_absent(&destination, "目标引导卷文件")?;
            let staging = parent.join(format!(
                "{}{}.part",
                super::manifest::STAGING_PREFIX,
                new_token()
            ));
            let staged = reader.copy_next_blob(
                file,
                &staging,
                cancel,
                self.limits,
                &mut |done, _, written| {
                    observer.observe(SnapshotProgress {
                        phase: SnapshotPhase::Copying,
                        bytes_done: done_base.saturating_add(done),
                        bytes_total: total_bytes,
                        written_bytes: written_base.saturating_add(written),
                    });
                },
            )?;
            let file_report = staged.report().clone();
            staged.publish(&destination)?;
            done_base = done_base.saturating_add(file.bytes);
            written_base = written_base.saturating_add(file_report.stored_bytes);
        }

        // 固件变量模板与真实 NVRAM：都发布为目标机器自己的可写新文件，并建立
        // 目标 UUID 下的 NVRAM 身份硬链接（不复制源机身份链接）。
        let firmware_staging = target_layout.firmware_dir().join(format!(
            "{}{}.part",
            super::manifest::STAGING_PREFIX,
            new_token()
        ));
        let firmware_staged = reader.copy_next_blob(
            &manifest.firmware_vars,
            &firmware_staging,
            cancel,
            self.limits,
            &mut |done, _, written| {
                observer.observe(SnapshotProgress {
                    phase: SnapshotPhase::Copying,
                    bytes_done: done_base.saturating_add(done),
                    bytes_total: total_bytes,
                    written_bytes: written_base.saturating_add(written),
                });
            },
        )?;
        let firmware_report = firmware_staged.report().clone();
        let firmware_target = target_layout.firmware_dir().join("edk2-vars.fd");
        ensure_absent(&firmware_target, "目标固件变量文件")?;
        copy::publish_writable(firmware_staged, &firmware_target)?;
        done_base = done_base.saturating_add(manifest.firmware_vars.bytes);
        written_base = written_base.saturating_add(firmware_report.stored_bytes);

        let nvram_staging = target_layout.recovery_dir().join(format!(
            "{}{}.part",
            super::manifest::STAGING_PREFIX,
            new_token()
        ));
        let nvram_staged = reader.copy_next_blob(
            &manifest.nvram,
            &nvram_staging,
            cancel,
            self.limits,
            &mut |done, _, written| {
                observer.observe(SnapshotProgress {
                    phase: SnapshotPhase::Copying,
                    bytes_done: done_base.saturating_add(done),
                    bytes_total: total_bytes,
                    written_bytes: written_base.saturating_add(written),
                });
            },
        )?;
        let nvram_report = nvram_staged.report().clone();
        let nvram_target = target_layout.recovery_dir().join("uefi-vars.fd");
        ensure_absent(&nvram_target, "目标 NVRAM 文件")?;
        copy::publish_writable(nvram_staged, &nvram_target)?;
        let nvram_identity = nvram_target.with_file_name("uefi-vars.fd.taovm-id");
        ensure_absent(&nvram_identity, "目标 NVRAM 身份链接")?;
        std::fs::hard_link(&nvram_target, &nvram_identity).map_err(|error| {
            ServiceError::new(
                ServiceErrorCode::SnapshotFailed,
                format!("无法建立目标 NVRAM 身份链接：{error}"),
            )
            .with_hint("确认文件系统支持硬链接；不要用复制或时间戳代替 NVRAM 身份")
        })?;
        done_base = done_base.saturating_add(manifest.nvram.bytes);
        written_base = written_base.saturating_add(nvram_report.stored_bytes);
        if done_base != total_bytes {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotFailed,
                "导入内容总字节与便携包清单不一致",
            )
            .with_hint("保留现场并重新导出便携包；损坏的包不会被当作成功导入"));
        }

        status.phase = SnapshotPhase::Verifying;
        status.updated_at = self.clock.now();
        self.write_import_journal(*target_id, status)?;
        observer.observe(SnapshotProgress {
            phase: SnapshotPhase::Verifying,
            bytes_done: total_bytes,
            bytes_total: total_bytes,
            written_bytes: written_base,
        });
        let (disk_ok, disk_checked, disk_issues) = copy::verify_existing(
            &target_disk,
            manifest.disk.bytes,
            &manifest.disk.sha256,
            None,
            cancel,
            |_, _| {},
        )?;
        if !disk_ok || !disk_issues.is_empty() {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotVerifyFailed,
                format!("目标系统盘自检未通过：{}", disk_issues.join("；")),
            )
            .with_hint("保留目标机器与现场；TaoVM 不会删除或覆盖已写出的磁盘"));
        }
        let (boot_ok, boot_checked, boot_issues) =
            super::boot::verify_directory(&boot_target, &manifest.boot_volume, cancel)?;
        if !boot_ok {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotVerifyFailed,
                format!("目标引导卷自检未通过：{}", boot_issues.join("；")),
            )
            .with_hint("保留目标机器与现场；TaoVM 不会删除或覆盖已写出的引导卷"));
        }
        let target_boot_plan = super::boot::plan_directory(
            &boot_target,
            cancel,
            CopyLimits {
                reserve_bytes: 0,
                ..self.limits
            },
            |_, _| {},
        )?;
        if target_boot_plan.sha256 != manifest.boot_volume.sha256
            || target_boot_plan.total_bytes != manifest.boot_volume.bytes
        {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotVerifyFailed,
                "目标引导卷目录摘要与便携包清单不一致",
            )
            .with_hint("保留目标机器与现场；TaoVM 不会删除或覆盖已写出的引导卷"));
        }
        let (firmware_ok, firmware_checked, firmware_issues) = copy::verify_existing(
            &firmware_target,
            manifest.firmware_vars.bytes,
            &manifest.firmware_vars.sha256,
            None,
            cancel,
            |_, _| {},
        )?;
        if !firmware_ok || !firmware_issues.is_empty() {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotVerifyFailed,
                format!("目标固件变量自检未通过：{}", firmware_issues.join("；")),
            )
            .with_hint("保留目标机器与现场；TaoVM 不会删除或覆盖已写出的固件变量"));
        }
        let (nvram_ok, nvram_checked, nvram_issues) = copy::verify_existing(
            &nvram_target,
            manifest.nvram.bytes,
            &manifest.nvram.sha256,
            None,
            cancel,
            |_, _| {},
        )?;
        if !nvram_ok || !nvram_issues.is_empty() {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotVerifyFailed,
                format!("目标 NVRAM 自检未通过：{}", nvram_issues.join("；")),
            )
            .with_hint("保留目标机器与现场；TaoVM 不会删除或覆盖已写出的 NVRAM"));
        }
        // 全部内容块必须正好消费完；多一个字节/少一个字节都说明包与清单不一致。
        // 用空借用检查，真实读取器已按块严格限制，剩余文件位置由 reader.finish 核对。
        let finish_check = reader.file.stream_position().map_err(|_| {
            ServiceError::new(ServiceErrorCode::SnapshotFailed, "无法核对便携包结束位置")
        })?;
        if finish_check != reader.expected_total {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotFailed,
                "便携包内容长度与声明不一致",
            )
            .with_hint("保留目标机器现场并重新导出便携包"));
        }
        let copied_bytes = disk_checked
            .saturating_add(boot_checked)
            .saturating_add(firmware_checked)
            .saturating_add(nvram_checked);

        status.phase = SnapshotPhase::Publishing;
        status.copied_bytes = copied_bytes;
        status.disk_sha256 = Some(disk_report.sha256.clone());
        status.updated_at = self.clock.now();
        self.write_import_journal(*target_id, status)?;
        cancel.check()?;

        let receipt = build_receipt(
            &install,
            manifest.disk.bytes,
            &manifest.disk.sha256,
            manifest
                .image
                .as_ref()
                .map_or("unknown", |image| image.product_build.as_str()),
            &manifest.boot_volume,
        )?;
        let mut notices = vec![
            format!("由便携包「{package_label}」导入；未复制宿主控制授权、授权凭据、端口转发与共享目录"),
            "旧来宾证书/密钥绑定原机器 UUID；来宾工具会要求 guest_identity_reset_required，不能复用旧授权".to_owned(),
            "磁盘内的来宾账户、密钥与应用数据随磁盘复制；请在新来宾中重设敏感身份".to_owned(),
            "原便携包与原机器均未修改；镜像绑定未从包继承，需要在本机镜像库重新验证后重新绑定".to_owned(),
        ];
        notices.extend(warnings.iter().cloned());
        self.write_prepared_install(
            target,
            &target_layout,
            &descriptor.install_rel,
            runtime,
            image_identity_for(manifest.image.as_ref(), &target_dir, "from-portable.ipsw"),
            resources,
            receipt,
            notices,
            "导入",
            "from-portable.ipsw",
        )?;
        let completed_at = self.clock.now();
        Ok(SnapshotPortableImportReport {
            package_label: package_label.to_owned(),
            target_machine_id: *target_id,
            target_name: target.name().as_str().to_owned(),
            target_revision: target.revision(),
            disk_bytes: manifest.disk.bytes,
            copied_bytes,
            disk_sha256: disk_report.sha256,
            boot_volume_bytes: manifest.boot_volume.bytes,
            runtime_identity: descriptor.display_identity(),
            image_reverified: false,
            completed_at,
            warnings: warnings.to_vec(),
        })
    }

    /// 目标机器上的便携导入现场；没有导入记录时返回 `None`。
    pub(super) fn portable_import_status_inner(
        &self,
        target_machine_id: MachineId,
    ) -> Result<Option<SnapshotPortableImportStatus>, ServiceError> {
        self.service.get_machine(target_machine_id)?;
        self.read_import_journal(target_machine_id)
    }
}

/// 把无法满足的导出预检阻断转成带稳定码说明的错误。
fn portable_blocked_error(blocker: Option<&SnapshotBlocker>, fallback: &str) -> ServiceError {
    let message = blocker
        .map(|blocker| blocker.message.clone())
        .unwrap_or_else(|| fallback.to_owned());
    let code = blocker.map(|blocker| blocker.code.as_str()).unwrap_or("");
    let hint = blocker
        .map(|blocker| blocker.hint.clone())
        .unwrap_or_else(|| "先处理页面列出的阻断项后再试".to_owned());
    ServiceError::new(
        ServiceErrorCode::SnapshotBlocked,
        if code.is_empty() {
            message
        } else {
            format!("{message}（{code}）")
        },
    )
    .with_hint(hint)
}

/// 目标卷导入所需的最坏字节数（系统盘 + 引导卷 + 固件变量 + NVRAM），空间门禁再加余量。
fn import_space_required(manifest: &PortableManifest) -> Result<u64, ServiceError> {
    let mut required = manifest.disk.bytes;
    for bytes in [
        manifest.boot_volume.bytes,
        manifest.firmware_vars.bytes,
        manifest.nvram.bytes,
    ] {
        required = required.checked_add(bytes).ok_or_else(|| {
            ServiceError::new(ServiceErrorCode::SnapshotBlocked, "导入所需空间字节数溢出")
        })?;
    }
    Ok(required)
}

/// 将本地运行时目录与登记描述的类型对应起来；当前仅支持已核对的 Stambha 路径。
fn runtime_kind_matches(kind: RuntimeKind, identity_kind: &str) -> bool {
    match kind {
        RuntimeKind::Stambha => identity_kind == STAMBHA_KIND,
        RuntimeKind::Qemu => identity_kind.eq_ignore_ascii_case("qemu"),
        RuntimeKind::AppleVirtualization => {
            identity_kind.eq_ignore_ascii_case("apple-virtualization")
        }
    }
}

/// 逐项比较包内与本机重新核验出的运行时身份。
///
/// 任何可影响启动复核的字段（类型/提交/API/清单摘要/能力/关键文件哈希）都必须
/// 完全一致；只比 manifest 摘要或 ID 会让篡改后的包通过预检却在启动时失败。
fn runtime_identity_matches(package: &RuntimeIdentity, local: &RuntimeIdentity) -> bool {
    if package.kind != local.kind
        || package.commit != local.commit
        || package.full_commit != local.full_commit
        || package.api != local.api
        || !package
            .manifest_sha256
            .eq_ignore_ascii_case(&local.manifest_sha256)
        || package.qemu_version != local.qemu_version
        || package.channel != local.channel
        || package.origin != local.origin
        || package.publisher != local.publisher
        || package.capabilities != local.capabilities
        || package.full_manifest_verified != local.full_manifest_verified
        || package.manifest_file_count != local.manifest_file_count
        || package.manifest_hash_count != local.manifest_hash_count
        || package.files.len() != local.files.len()
    {
        return false;
    }
    package.files.iter().all(|(relative, expected)| {
        local.files.get(relative).is_some_and(|actual| {
            actual.relative == expected.relative
                && actual.bytes == expected.bytes
                && actual.sha256.eq_ignore_ascii_case(&expected.sha256)
        })
    })
}

/// 构造稳定的运行时不可用错误；不携带宿主绝对路径或底层 IO 文本。
fn runtime_unavailable(message: &str, hint: &str) -> ServiceError {
    ServiceError::new(ServiceErrorCode::SnapshotBlocked, message).with_hint(hint)
}

/// 将本地运行时加载/校验错误映射成可分支的阻断错误，抹去底层路径。
fn map_local_runtime_error(error: taovm_restore::Error) -> ServiceError {
    if error.code() == taovm_restore::ErrorCode::Cancelled {
        return ServiceError::cancelled();
    }
    let (message, hint) = match error.code() {
        taovm_restore::ErrorCode::RuntimeManifestMissing
        | taovm_restore::ErrorCode::RuntimeFileMissing => (
            "当前数据根缺少同版本运行时的已验证副本目录或关键文件",
            "先在运行环境设置中导入并校验同一版本运行时，再导入便携包",
        ),
        taovm_restore::ErrorCode::RuntimeHashMismatch
        | taovm_restore::ErrorCode::RuntimeManifestMismatch
        | taovm_restore::ErrorCode::RuntimeManifestInvalid => (
            "本机运行时副本与清单不一致或已损坏，拒绝使用未核验副本",
            "在运行环境设置中重新导入并校验同一版本运行时；不要继续使用被替换的文件",
        ),
        taovm_restore::ErrorCode::RuntimeKindMismatch
        | taovm_restore::ErrorCode::RuntimeApiMismatch
        | taovm_restore::ErrorCode::RuntimeCapabilityMissing => (
            "本机运行时副本的能力或版本不符合导入要求",
            "重新导入受支持的同一版本运行时并完成校验",
        ),
        _ => (
            "无法核验当前数据根内的运行时副本",
            "检查运行环境设置中的运行时目录、权限与校验状态后重试",
        ),
    };
    runtime_unavailable(message, hint)
}

/// 导入时给用户的边界提示；镜像不随包携带，运行时已在本机核对。
fn import_warnings(manifest: &PortableManifest) -> Vec<String> {
    let mut warnings = vec![
        "新机器未继承宿主控制授权、授权凭据、端口转发与共享目录".to_owned(),
        "旧来宾证书/密钥绑定原机器 UUID；来宾工具会要求 guest_identity_reset_required，不能复用旧授权".to_owned(),
        "磁盘内的来宾账户、密钥与应用数据随磁盘复制；请在新来宾中重设敏感身份".to_owned(),
    ];
    if manifest.image.is_some() {
        warnings.push(
            "便携包不携带镜像文件；镜像绑定未导入，需要时请在本机镜像库重新选择并校验".to_owned(),
        );
    }
    warnings
}

/// 校验导出目标路径：绝对路径、父目录真实存在且非链接、目标文件尚不存在。
///
/// 返回 `(目标路径, 父目录)`；不创建任何东西。
fn validate_export_destination(destination_path: &str) -> Result<(PathBuf, PathBuf), ServiceError> {
    if destination_path.is_empty() || destination_path.chars().any(char::is_control) {
        return Err(ServiceError::new(
            ServiceErrorCode::SnapshotBlocked,
            "导出路径为空或含控制字符",
        )
        .with_hint("选择导出目录并填写文件名后重试"));
    }
    let path = Path::new(destination_path);
    if !path.is_absolute() {
        return Err(
            ServiceError::new(ServiceErrorCode::SnapshotBlocked, "导出路径必须是绝对路径")
                .with_hint("选择本机目录作为导出位置；TaoVM 不按当前目录猜测"),
        );
    }
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| {
            ServiceError::new(ServiceErrorCode::SnapshotBlocked, "导出路径缺少文件名")
                .with_hint("指定一个尚不存在的便携包文件名")
        })?;
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.trim() != name
        || name.chars().any(char::is_control)
    {
        return Err(
            ServiceError::new(ServiceErrorCode::SnapshotBlocked, "导出文件名不可用")
                .with_hint("使用不含控制字符、非空且尚不存在的文件名"),
        );
    }
    let parent = path.parent().ok_or_else(|| {
        ServiceError::new(ServiceErrorCode::SnapshotBlocked, "导出路径没有父目录")
    })?;
    let parent_meta = std::fs::symlink_metadata(parent).map_err(|error| {
        ServiceError::new(
            ServiceErrorCode::SnapshotBlocked,
            if error.kind() == std::io::ErrorKind::NotFound {
                "导出目录不存在".to_owned()
            } else {
                "无法读取导出目录信息".to_owned()
            },
        )
        .with_hint("先创建/选择已存在的真实目录；TaoVM 不会递归创建或穿过链接写入")
    })?;
    if taovm_restore::fsx::is_link_like(&parent_meta) || !parent_meta.is_dir() {
        return Err(ServiceError::new(
            ServiceErrorCode::SnapshotBlocked,
            "导出目录是链接/重解析点或不是目录",
        )
        .with_hint("选择真实的本地目录；TaoVM 不会穿过链接写文件"));
    }
    match std::fs::symlink_metadata(path) {
        Ok(_) => {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                "导出目标已存在，拒绝覆盖",
            )
            .with_hint("换一个尚不存在的文件名，或先把已有文件移到别处"));
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                "无法核对导出目标路径",
            )
            .with_hint("检查导出目录权限后重试"));
        }
    }
    Ok((path.to_path_buf(), parent.to_path_buf()))
}

/// 把一个快照文件写入包，并把文件内进度换算成整个包的真实进度。
#[allow(clippy::too_many_arguments)]
fn export_blob_to_package(
    output: &mut File,
    source: &Path,
    expected_bytes: u64,
    expected_sha256: &str,
    label: &str,
    cancel: &CancelToken,
    limits: CopyLimits,
    observer: &dyn SnapshotObserver,
    done_base: u64,
    written_base: u64,
    payload_total: u64,
) -> Result<u64, ServiceError> {
    copy_snapshot_file_into_package(
        output,
        source,
        expected_bytes,
        expected_sha256,
        label,
        cancel,
        limits,
        &mut |done, written| {
            observer.observe(SnapshotProgress {
                phase: SnapshotPhase::Copying,
                bytes_done: done_base.saturating_add(done),
                bytes_total: payload_total,
                written_bytes: written_base.saturating_add(written),
            });
        },
    )
}

/// 把顺序内容块从只读快照文件写入包；跳过全零块但摘要覆盖整份逻辑内容。
#[allow(clippy::too_many_arguments)]
fn copy_snapshot_file_into_package(
    output: &mut File,
    source: &Path,
    expected_bytes: u64,
    expected_sha256: &str,
    label: &str,
    cancel: &CancelToken,
    limits: CopyLimits,
    progress: &mut dyn FnMut(u64, u64),
) -> Result<u64, ServiceError> {
    let mut input = File::open(source).map_err(|error| {
        ServiceError::new(
            ServiceErrorCode::SnapshotFailed,
            format!("无法只读打开快照{label}：{error}"),
        )
        .with_hint("保留快照并重新创建；TaoVM 不会从不可读文件导出")
    })?;
    let metadata = input.metadata().map_err(|error| {
        ServiceError::new(
            ServiceErrorCode::SnapshotFailed,
            format!("无法读取快照{label}信息：{error}"),
        )
    })?;
    if metadata.len() != expected_bytes {
        return Err(ServiceError::new(
            ServiceErrorCode::SnapshotVerifyFailed,
            format!("快照{label}长度与清单不一致"),
        )
        .with_hint("保留快照并重新校验/创建；内容已变化时不会导出"));
    }
    let modified_before = metadata.modified().ok();
    let chunk = limits.chunk_bytes.max(4096);
    let mut buffer = vec![0_u8; chunk];
    let mut hasher = Sha256::new();
    let mut done = 0_u64;
    let mut written = 0_u64;
    while done < expected_bytes {
        cancel.check()?;
        let want = usize::try_from((expected_bytes - done).min(chunk as u64)).unwrap_or(chunk);
        let mut filled = 0usize;
        while filled < want {
            let read = input
                .read(&mut buffer[filled..want])
                .map_err(|error| io_portable_failure("读取快照内容", &error))?;
            if read == 0 {
                break;
            }
            filled += read;
        }
        if filled == 0 {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotVerifyFailed,
                format!("快照{label}在导出时提前结束"),
            )
            .with_hint("保留快照并重新校验/创建；来源在导出期间发生变化"));
        }
        let block = &buffer[..filled];
        hasher.update(block);
        if block.iter().all(|byte| *byte == 0) {
            output
                .seek(SeekFrom::Current(filled as i64))
                .map_err(|error| io_portable_failure("跳过导出内容中的零块", &error))?;
        } else {
            output
                .write_all(block)
                .map_err(|error| io_portable_failure("写入便携包内容", &error))?;
            written += filled as u64;
        }
        done += filled as u64;
        progress(done, written);
    }
    let after =
        std::fs::metadata(source).map_err(|error| io_portable_failure("复核快照来源", &error))?;
    if after.len() != expected_bytes
        || after
            .modified()
            .ok()
            .zip(modified_before)
            .is_some_and(|(after, before)| after != before)
    {
        return Err(ServiceError::new(
            ServiceErrorCode::SnapshotVerifyFailed,
            format!("快照{label}在导出期间发生变化"),
        )
        .with_hint("关闭可能写入该快照的程序，重新校验后导出"));
    }
    let digest = hasher.finalize();
    let hex: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
    if !taovm_restore::fsx::sha256_eq(&hex, expected_sha256) {
        return Err(ServiceError::new(
            ServiceErrorCode::SnapshotVerifyFailed,
            format!("快照{label}内容摘要与清单不一致"),
        )
        .with_hint("保留快照并重新校验/创建；损坏内容不会被导出"));
    }
    Ok(written)
}

/// 用不覆盖的硬链接发布已写完的便携包；目标已存在时保留原文件。
fn publish_export_package(staging: &Path, destination: &Path) -> Result<(), ServiceError> {
    match std::fs::hard_link(staging, destination) {
        Ok(()) => {
            // 发布成功后暂存名只是同一文件对象的第二个名字；失败不影响已发布包。
            let _ = std::fs::remove_file(staging);
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => Err(ServiceError::new(
            ServiceErrorCode::SnapshotBlocked,
            "导出目标已存在，拒绝覆盖",
        )
        .with_hint("换一个尚不存在的文件名，或先把已有文件移到别处")),
        Err(error) => Err(ServiceError::new(
            ServiceErrorCode::SnapshotFailed,
            format!("无法发布便携包：{error}"),
        )
        .with_hint("确认导出目录可写且文件系统支持同目录发布；未覆盖任何已有文件")),
    }
}

/// 确认目标子路径尚不存在（发现任何条目包括悬空链接都拒绝）。
fn ensure_absent(path: &Path, label: &str) -> Result<(), ServiceError> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Err(ServiceError::new(
            ServiceErrorCode::SnapshotBlocked,
            format!("{label}已存在，拒绝覆盖"),
        )
        .with_hint("保留目标机器现场并重新导入；TaoVM 不会替换已有文件")),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err(ServiceError::new(
            ServiceErrorCode::SnapshotFailed,
            format!("无法读取{label}路径信息"),
        )
        .with_hint("保留现场并检查目标机器目录")),
    }
}

/// I/O 错误统一映射，不带绝对路径；保留可重试分类。
fn io_portable_failure(action: &str, error: &std::io::Error) -> ServiceError {
    ServiceError::new(
        ServiceErrorCode::SnapshotFailed,
        format!("{action}失败：{error}"),
    )
    .retryable(true)
    .with_hint("确认磁盘仍可用且目标目录可写；保留现场并重新发起操作")
}

/// 导入失败/取消写回持久状态，不删除目标或已写出的内容。
fn mark_import_error(
    status: &mut SnapshotPortableImportStatus,
    error: &ServiceError,
    now: Timestamp,
) {
    status.state = if error.code() == ServiceErrorCode::Cancelled {
        SnapshotPortableState::Cancelled
    } else {
        SnapshotPortableState::Failed
    };
    status.updated_at = now;
    status.code = Some(error.code().as_str().to_owned());
    status.message = Some(super::truncate_issue_text(error.message()));
    status.hint = error.hint().map(super::truncate_issue_text);
}

/// 持久导入现场文件的包装；schema 与目标身份共同防止误读另一台机器的记录。
#[derive(Debug, Clone, Serialize, Deserialize)]
struct ImportJournal {
    schema: u32,
    status: SnapshotPortableImportStatus,
}

impl ImportJournal {
    /// 从应用层状态构造。
    fn new(status: SnapshotPortableImportStatus) -> Self {
        Self {
            schema: IMPORT_JOURNAL_SCHEMA,
            status,
        }
    }

    /// 校验版本与目标身份。
    fn validate(&self, target: MachineId) -> Result<(), String> {
        if self.schema != IMPORT_JOURNAL_SCHEMA {
            return Err(format!(
                "导入现场 schema 为 {}，当前只支持 {IMPORT_JOURNAL_SCHEMA}",
                self.schema
            ));
        }
        if self.status.target_machine_id != target {
            return Err("导入现场属于另一台虚拟机".to_owned());
        }
        Ok(())
    }
}

/// 读取目标机目录内的导入现场；文件不存在返回 `None`。
fn read_import_journal_in(
    machine_dir: &Path,
    target: MachineId,
) -> Result<Option<SnapshotPortableImportStatus>, ServiceError> {
    let dir = machine_dir.join(PORTABLE_DIR);
    super::ensure_path_chain_no_links(machine_dir, &dir, "便携导入现场目录")?;
    let path = dir.join(IMPORT_JOURNAL_FILE);
    match std::fs::symlink_metadata(&path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                "无法读取便携导入现场",
            )
            .with_hint("保留现场并检查目标机器目录；TaoVM 不会重建或删除导入记录"));
        }
        Ok(metadata) if taovm_restore::fsx::is_link_like(&metadata) || !metadata.is_file() => {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                "便携导入现场不是普通文件；拒绝读取",
            )
            .with_hint("保留现场并检查目标机器目录；TaoVM 不会穿过链接读取"));
        }
        Ok(_) => {}
    }
    let journal: ImportJournal =
        taovm_restore::fsx::read_json(&path, 512 * 1024).map_err(|error| {
            ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                format!("便携导入现场无法解析（{:?}）", error.code()),
            )
            .with_hint("保留现场；不要手工编辑 portable/import.json")
        })?;
    journal.validate(target).map_err(|reason| {
        ServiceError::new(
            ServiceErrorCode::SnapshotBlocked,
            format!("便携导入现场不可信：{reason}"),
        )
        .with_hint("保留现场；不要手工编辑 portable/import.json")
    })?;
    Ok(Some(journal.status))
}

/// 原子写回导入现场；只覆盖目标机器自己的 `portable/import.json`。
fn write_import_journal_in(
    machine_dir: &Path,
    target: MachineId,
    status: &SnapshotPortableImportStatus,
) -> Result<(), ServiceError> {
    let dir = machine_dir.join(PORTABLE_DIR);
    super::ensure_path_chain_no_links(machine_dir, &dir, "便携导入现场目录")?;
    ensure_real_dir(&dir)?;
    let path = dir.join(IMPORT_JOURNAL_FILE);
    if let Ok(metadata) = std::fs::symlink_metadata(&path)
        && (taovm_restore::fsx::is_link_like(&metadata) || !metadata.is_file())
    {
        return Err(ServiceError::new(
            ServiceErrorCode::SnapshotBlocked,
            "便携导入现场不是普通文件；拒绝覆盖",
        )
        .with_hint("保留现场并检查目标机器目录；TaoVM 不会穿过链接写入"));
    }
    let journal = ImportJournal::new(status.clone());
    if journal.validate(target).is_err() {
        return Err(ServiceError::new(
            ServiceErrorCode::SnapshotFailed,
            "便携导入现场身份不一致",
        ));
    }
    taovm_restore::fsx::write_json_atomic(&path, &journal).map_err(|error| {
        ServiceError::new(
            ServiceErrorCode::SnapshotFailed,
            format!("无法写回便携导入现场（{:?}）", error.code()),
        )
        .retryable(true)
        .with_hint("检查目标机器目录权限；导入现场是重开后读取状态的唯一依据")
    })
}

/// 管理器启动时收敛“客户端在导入中退出”的现场：只把 running 改成 failed。
pub(crate) fn reconcile_import_interrupted(
    data_root: &taovm_infrastructure::DataRoot,
    target: MachineId,
    now: Timestamp,
) -> Result<bool, ServiceError> {
    let machine = data_root.machine_dir(target).map_err(ServiceError::from)?;
    super::ensure_path_chain_no_links(
        data_root.root(),
        &machine.join(PORTABLE_DIR),
        "便携导入现场目录",
    )?;
    let path = machine.join(PORTABLE_DIR).join(IMPORT_JOURNAL_FILE);
    match std::fs::symlink_metadata(&path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(_) => return Ok(false),
        Ok(metadata) if taovm_restore::fsx::is_link_like(&metadata) || !metadata.is_file() => {
            return Ok(false);
        }
        Ok(_) => {}
    }
    let Ok(journal) = taovm_restore::fsx::read_json::<ImportJournal>(&path, 512 * 1024) else {
        return Ok(false);
    };
    if journal.validate(target).is_err() || journal.status.state != SnapshotPortableState::Running {
        return Ok(false);
    }
    let mut status = journal.status;
    status.state = SnapshotPortableState::Failed;
    status.updated_at = now;
    status.code = Some("TAOVM_SNAPSHOT_IMPORT_INTERRUPTED".to_owned());
    status.message = Some("上次便携导入在完成前退出；目标机器与已写出的内容保留".to_owned());
    status.hint =
        Some("检查目标机器现场后重新导入；新导入使用新的 UUID，不会覆盖这次现场".to_owned());
    taovm_restore::fsx::write_json_atomic(&path, &ImportJournal::new(status)).map_err(|error| {
        ServiceError::new(
            ServiceErrorCode::SnapshotFailed,
            format!("无法写回中断的导入现场（{:?}）", error.code()),
        )
        .with_hint("保留现场；不要手工编辑 portable/import.json")
    })?;
    Ok(true)
}

/// 启动门禁：只有无导入现场或现场 complete 才允许启动。
pub(crate) fn import_start_blocker(
    data_root: &taovm_infrastructure::DataRoot,
    target: MachineId,
) -> Result<Option<String>, ServiceError> {
    let machine = data_root.machine_dir(target).map_err(ServiceError::from)?;
    super::ensure_path_chain_no_links(
        data_root.root(),
        &machine.join(PORTABLE_DIR),
        "便携导入现场目录",
    )?;
    let path = machine.join(PORTABLE_DIR).join(IMPORT_JOURNAL_FILE);
    match std::fs::symlink_metadata(&path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => {
            return Ok(Some(
                "便携导入现场无法读取；保留现场并重新导入，TaoVM 不会盲目启动".to_owned(),
            ));
        }
        Ok(metadata) if taovm_restore::fsx::is_link_like(&metadata) || !metadata.is_file() => {
            return Ok(Some(
                "便携导入现场不是普通文件；保留现场并重新导入".to_owned(),
            ));
        }
        Ok(_) => {}
    }
    let Ok(journal) = taovm_restore::fsx::read_json::<ImportJournal>(&path, 512 * 1024) else {
        return Ok(Some("便携导入现场无法解析；保留现场并重新导入".to_owned()));
    };
    if journal.validate(target).is_err() {
        return Ok(Some(
            "便携导入现场属于另一台机器或版本不兼容；保留现场并重新导入".to_owned(),
        ));
    }
    match journal.status.state {
        SnapshotPortableState::Complete => Ok(None),
        state => Ok(Some(format!(
            "这台机器的便携导入尚未完成（{}）；保留现场并重新导入，TaoVM 不会启动半成品",
            state.label()
        ))),
    }
}
