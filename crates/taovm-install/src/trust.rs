// @author kongweiguang
//!
//! 受信运行时副本的现场复核。
//!
//! 这里复用了 P08 的三层事实，而不是相信 Manager 传来的版本字符串：
//! 1. `taovm-verified-copy.json` 证明目录是 `stage` 复制并复核过的副本；
//! 2. 清单哈希 + 三份固件 + QEMU 引擎哈希与批准条目逐项匹配；
//! 3. 全量哈希、无清单外文件、无重解析点的执行前闸门。
//!
//! 额外约束：运行时目录必须位于本机数据根的 `runtimes/` 下。这样即使调用方
//! 传入一个带标记的任意目录，也不会把用户桌面/旧环境中的程序当作副本执行。
//! 本模块只读，不导入、不复制、不修改运行时。

use crate::error::{Result, blocked, map_stambha};
use std::path::{Path, PathBuf};
use taovm_restore::fsx::{canonicalize_existing, is_link_like, is_within};
use taovm_restore::layout::RecoveryLayout;
use taovm_restore::runtime::{
    FIRMWARE_CODE, FIRMWARE_EFI, FIRMWARE_VARS, QEMU_SYSTEM, STAMBHA_API, STAMBHA_KIND,
};
use taovm_restore::state::InstallRecord;
use taovm_restore::{ErrorCode, store};
use taovm_stambha::integrity::{self, CopyMarker};
use taovm_stambha::lock::observe_firmware;
use taovm_stambha::manifest::{
    FirmwareHashes, Manifest, REL_QEMU, RuntimeRequirement, check_compatibility, resolve_within,
};
use taovm_stambha::policy::{ApprovalPolicy, ApprovedRuntime};
use taovm_stambha::preview3;
use taovm_stambha::sha256;

/// 运行时批准来源。生产入口固定使用 [`Self::preview3`]；`with_policy` 只在
/// `cfg(test)` 下供隔离单元测试使用，生产调用方不能注入任意 approval。
#[derive(Debug, Clone)]
pub struct RuntimeTrust {
    policy: ApprovalPolicy,
}

impl RuntimeTrust {
    /// 产品内置的 preview.3 批准条目。
    pub fn preview3() -> Self {
        Self {
            policy: preview3::approval_policy(),
        }
    }

    /// 显式替换批准条目。仅用于隔离单元测试/未来已审核版本的 crate 内构造；
    /// 生产调用方不能注入任意 approval（cfg(test) 之外不存在该入口）。
    #[cfg(test)]
    pub(crate) fn with_policy(policy: ApprovalPolicy) -> Self {
        Self { policy }
    }

    /// 批准条目的只读视图，供报告与测试断言使用。
    pub fn policy(&self) -> &ApprovalPolicy {
        &self.policy
    }
}

/// 一次执行前复核得到的证据。字段全部来自现场读取，不含调用方自报值。
#[derive(Debug, Clone)]
pub struct TrustedRuntime {
    pub root: PathBuf,
    pub manifest_sha256: String,
    /// 最初信任的 manifest 快照；driver 在 spawn 前用它复核，禁止重新采信现场清单。
    pub manifest: Manifest,
    pub kind: String,
    pub commit: String,
    pub api: String,
    pub engine_sha256: String,
    pub firmware: FirmwareHashes,
    pub approved_commit: String,
    pub verified_files: usize,
    pub verified_bytes: u64,
}

impl TrustedRuntime {
    /// 把证据写成稳定 JSON，供 Manager 记录到任务结果。路径与哈希都是可复核事实。
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "root": self.root.display().to_string(),
            "manifest_sha256": self.manifest_sha256,
            "kind": self.kind,
            "commit": self.commit,
            "api": self.api,
            "engine_sha256": self.engine_sha256,
            "firmware": {
                "edk2_code": self.firmware.edk2_code,
                "edk2_vars": self.firmware.edk2_vars,
                "stambha_efi": self.firmware.stambha_efi,
            },
            "approved_commit": self.approved_commit,
            "verified_files": self.verified_files,
            "verified_bytes": self.verified_bytes,
        })
    }
}

/// 复核受信副本并返回现场证据。任何一步失败都拒绝执行，不会“回退到原包”或
/// 跳过完整性检查。
pub fn verify_trusted_runtime(
    runtime_root: &Path,
    trust: &RuntimeTrust,
    data_root: &Path,
) -> Result<TrustedRuntime> {
    let data_root = canonicalize_existing(data_root, "TaoVM data root")?;
    let runtimes_root = data_root.join("runtimes");
    let runtimes_meta = std::fs::symlink_metadata(&runtimes_root).map_err(|_| {
        blocked(
            ErrorCode::RuntimeManifestMissing,
            format!(
                "runtime root is missing under the data root: {}",
                runtimes_root.display()
            ),
            "import the runtime into <data-root>/runtimes before installing",
        )
    })?;
    if is_link_like(&runtimes_meta) || !runtimes_meta.is_dir() {
        return Err(blocked(
            ErrorCode::PathConflict,
            format!(
                "runtime root is a link or non-directory: {}",
                runtimes_root.display()
            ),
            "use a real runtimes directory under the data root",
        ));
    }
    let raw_meta = std::fs::symlink_metadata(runtime_root).map_err(|error| {
        blocked(
            ErrorCode::RuntimeManifestMissing,
            format!(
                "runtime directory is missing: {} ({error})",
                runtime_root.display()
            ),
            "import the approved runtime copy from the runtime settings page first",
        )
    })?;
    if is_link_like(&raw_meta) || !raw_meta.is_dir() {
        return Err(blocked(
            ErrorCode::PathConflict,
            format!(
                "runtime directory is a link or non-directory: {}",
                runtime_root.display()
            ),
            "use a real verified copy under the data root; do not substitute a junction",
        ));
    }
    let root = canonicalize_existing(runtime_root, "runtime directory")?;
    let runtimes_root = canonicalize_existing(&runtimes_root, "runtime root").map_err(|_| {
        blocked(
            ErrorCode::RuntimeManifestMissing,
            format!(
                "runtime root is missing under the data root: {}",
                runtimes_root.display()
            ),
            "import the runtime into <data-root>/runtimes before installing",
        )
    })?;
    if !is_within(&runtimes_root, &root) {
        return Err(blocked(
            ErrorCode::PathEscape,
            format!(
                "runtime {} is outside the verified runtime root {}",
                root.display(),
                runtimes_root.display()
            ),
            "use the copy imported under <data-root>/runtimes; do not execute a package in place",
        ));
    }

    let marker =
        CopyMarker::read(&root).map_err(|error| map_stambha("read runtime copy marker", error))?;
    let manifest = Manifest::load(&root.join("manifest.json"))
        .map_err(|error| map_stambha("read runtime manifest", error))?;
    if !marker
        .manifest_sha256
        .eq_ignore_ascii_case(&manifest.manifest_sha256)
    {
        return Err(blocked(
            ErrorCode::RuntimeManifestMismatch,
            "copy marker manifest_sha256 does not match the runtime manifest",
            "re-import the runtime; do not edit manifest.json or the marker to match",
        ));
    }
    check_compatibility(&RuntimeRequirement::stambha_hosted(), &manifest)
        .map_err(|error| map_stambha("runtime compatibility", error))?;

    let engine = resolve_within(&root, REL_QEMU)
        .map_err(|error| map_stambha("resolve QEMU engine", error))?;
    let (engine_sha256, _) = sha256::hash_file(&engine, sha256::MAX_HASH_FILE_BYTES)
        .map_err(|error| map_stambha("hash QEMU engine", error))?;
    let observed_firmware =
        observe_firmware(&root).map_err(|error| map_stambha("hash runtime firmware", error))?;
    let approved: &ApprovedRuntime = trust
        .policy
        .approve(&manifest, &engine_sha256, &observed_firmware)
        .map_err(map_stamba_policy)?;

    let verified = integrity::verify_for_execution(&root, &manifest)
        .map_err(|error| map_stambha("runtime execution gate", error))?;
    verified.execution_gate().map_err(|reason| {
        blocked(
            ErrorCode::RuntimeHashMismatch,
            reason,
            "re-import the runtime copy and retry; do not execute an unverified package",
        )
    })?;

    // 这些常量在 restore 与 stambha 两边各自定义；此处显式比对，防止一边升级
    // 固定路径后另一边仍从旧位置执行。
    if REL_QEMU != QEMU_SYSTEM
        || manifest.kind() != STAMBHA_KIND
        || manifest.runtime_api() != STAMBHA_API
    {
        return Err(blocked(
            ErrorCode::RuntimeKindMismatch,
            "runtime constants disagree between the restore and stambha adapters",
            "fix the workspace constants; do not patch around a mismatched runtime identity",
        ));
    }

    Ok(TrustedRuntime {
        root,
        manifest_sha256: manifest.manifest_sha256.clone(),
        manifest: manifest.clone(),
        kind: manifest.kind().to_owned(),
        commit: manifest.commit.clone(),
        api: manifest.runtime_api().to_owned(),
        engine_sha256,
        firmware: observed_firmware,
        approved_commit: approved.commit.clone(),
        verified_files: verified.checked_files,
        verified_bytes: verified.checked_bytes,
    })
}

/// 把批准失败单独转成运行时策略错误，保留“哪一项没通过批准”的原始文本。
fn map_stamba_policy(error: taovm_stambha::Error) -> taovm_restore::Error {
    taovm_restore::Error::new(
        ErrorCode::RuntimeHashMismatch,
        format!("runtime is not approved: {error}"),
    )
    .with_remediation("use the approved preview.3 copy; do not rewrite the manifest or firmware")
}

/// 复核已持久化的机器身份、运行时锁与本次现场证据是否一致。
///
/// 这一步防止三种常见错配：换了一份运行时副本、机器锁被手工改写、状态里的
/// 固件哈希与现场文件不同。任何一项不一致都拒绝启动，不做“取其一”的妥协。
pub fn ensure_record_matches(
    machine_dir: &Path,
    record: &InstallRecord,
    trusted: &TrustedRuntime,
) -> Result<()> {
    let layout = RecoveryLayout::open(machine_dir)?;
    if layout.machine_id() != record.machine_id {
        return Err(blocked(
            ErrorCode::StateIdentityMismatch,
            "install record machine id does not match the P04 directory",
            "reopen the original machine directory; do not copy recovery files between machines",
        ));
    }
    let stored_runtime = canonicalize_existing(&record.source.runtime_dir, "stored runtime")
        .map_err(|error| {
            blocked(
                ErrorCode::RuntimeManifestMissing,
                format!(
                    "stored runtime directory is unavailable: {} ({error})",
                    record.source.runtime_dir.display()
                ),
                "re-import the runtime at the recorded location or create a new machine",
            )
        })?;
    if stored_runtime != trusted.root {
        return Err(blocked(
            ErrorCode::RuntimeManifestMismatch,
            format!(
                "runtime root changed: state records {}, current copy is {}",
                stored_runtime.display(),
                trusted.root.display()
            ),
            "use the runtime copy recorded by the machine; do not swap runtimes in place",
        ));
    }
    let same = record.runtime.kind == trusted.kind
        && record.runtime.api == trusted.api
        && record.runtime.commit == trusted.commit
        && record
            .runtime
            .manifest_sha256
            .eq_ignore_ascii_case(&trusted.manifest_sha256);
    if !same {
        return Err(blocked(
            ErrorCode::RuntimeManifestMismatch,
            "stored runtime identity does not match the verified copy",
            "re-open the original recovery; do not rebind a machine to another runtime",
        ));
    }
    for (relative, expected) in [
        (QEMU_SYSTEM, &trusted.engine_sha256),
        (FIRMWARE_EFI, &trusted.firmware.stambha_efi),
        (FIRMWARE_CODE, &trusted.firmware.edk2_code),
        (FIRMWARE_VARS, &trusted.firmware.edk2_vars),
    ] {
        let actual = record.runtime.file(relative).ok_or_else(|| {
            blocked(
                ErrorCode::RuntimeFileMissing,
                format!("stored runtime identity is missing {relative}"),
                "re-prepare the machine; do not edit restore-state.json",
            )
        })?;
        if !actual.sha256.eq_ignore_ascii_case(expected) {
            return Err(blocked(
                ErrorCode::RuntimeHashMismatch,
                format!("stored hash for {relative} does not match the verified copy"),
                "re-import the runtime and create a new recovery; do not patch hashes",
            ));
        }
    }

    // P09 的 restore-lock 是 P08 兼容锁；它必须与状态和现场副本同时一致。
    let lock = store::read_restore_lock(machine_dir)?;
    if !lock
        .runtime
        .manifest_sha256
        .eq_ignore_ascii_case(&trusted.manifest_sha256)
        || lock.runtime.kind != trusted.kind
        || lock.runtime.api != trusted.api
        || lock.runtime.commit != trusted.commit
        || !lock
            .firmware
            .stambha_efi
            .eq_ignore_ascii_case(&trusted.firmware.stambha_efi)
        || !lock
            .firmware
            .edk2_code
            .eq_ignore_ascii_case(&trusted.firmware.edk2_code)
        || !lock
            .firmware
            .edk2_vars
            .eq_ignore_ascii_case(&trusted.firmware.edk2_vars)
    {
        return Err(blocked(
            ErrorCode::RuntimeManifestMismatch,
            "restore-lock.json does not match the verified runtime copy",
            "inspect the recovery directory; do not hand-edit the lock or swap firmware",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 批准策略必须来自显式对象；空策略不能放行任何运行时。
    #[test]
    fn empty_policy_approves_nothing() {
        let trust = RuntimeTrust::with_policy(ApprovalPolicy::default());
        assert!(trust.policy().runtimes.is_empty());
    }

    /// 预览版批准条目仍然只包含 preview.3，并且引擎路径固定。
    #[test]
    fn preview3_policy_is_fixed() {
        let trust = RuntimeTrust::preview3();
        assert_eq!(trust.policy().runtimes.len(), 1);
        assert_eq!(trust.policy().runtimes[0].engine_rel_path, REL_QEMU);
        assert_eq!(
            trust.policy().runtimes[0].manifest_sha256,
            preview3::PREVIEW3_MANIFEST_SHA256
        );
    }
}
