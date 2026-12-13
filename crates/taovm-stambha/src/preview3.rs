// @author kongweiguang
//!
//! 已核对 `stambha-arm64-preview.3` 的批准条目。
//!
//! 这些常量是产品内的**外部批准**，不是从用户目录运行时自动生成的策略。无盘 QMP
//! 诊断只会执行同时命中以下全部字段的那一份副本：kind/API/commit、清单摘要、QEMU
//! 引擎哈希和三份固件哈希。任何一项不同都视为未批准，因此"换一个同名包"或
//! "连同 manifest 一起改写"都无法进入执行路径。
//!
//! 本模块不读取任何文件；检查逻辑在 `probe`/`policy` 中完成。

use crate::manifest::FirmwareHashes;
use crate::policy::{ApprovalPolicy, ApprovedRuntime, POLICY_SCHEMA};

/// preview.3 的清单自身 SHA-256（已由独立 PowerShell 交叉验证）。
pub const PREVIEW3_MANIFEST_SHA256: &str =
    "1025270049baef619357b1f284d3d0261f3421ee2f8625927d9f019b2370422a";
/// preview.3 的 commit。
pub const PREVIEW3_COMMIT: &str = "stambha-arm64-preview.3";
/// 运行时 API。
pub const PREVIEW3_RUNTIME_API: &str = "0.1.0";
/// 运行时 kind。
pub const PREVIEW3_KIND: &str = "stambha-hosted";
/// preview.3 内的 QEMU 引擎 SHA-256（本机实测交叉验证）。
pub const PREVIEW3_ENGINE_SHA256: &str =
    "318cfc466a2a3f9c92270b32baccc20ea0d06f2f48e187b136c0d3316b7d8c4b";
/// EDK2 code 固件哈希。
pub const PREVIEW3_EDK2_CODE_SHA256: &str =
    "3c50ff1f61152d1d859c091714b2eb491fcaba53aefdb6449714de12cc31dfae";
/// EDK2 vars 固件哈希。
pub const PREVIEW3_EDK2_VARS_SHA256: &str =
    "5d2ac383371b408398accee7ec27c8c09ea5b74a0de0ceea6513388b15be5d1e";
/// 官方 stambha.efi 哈希。
pub const PREVIEW3_STAMBHA_EFI_SHA256: &str =
    "1cc3a69a557b5e1d9d4386204e3e1ff5c809df59f8dcc29189a9b28c48547735";

/// preview.3 的固件期望哈希。
pub fn firmware_hashes() -> FirmwareHashes {
    FirmwareHashes {
        edk2_code: PREVIEW3_EDK2_CODE_SHA256.to_owned(),
        edk2_vars: PREVIEW3_EDK2_VARS_SHA256.to_owned(),
        stambha_efi: PREVIEW3_STAMBHA_EFI_SHA256.to_owned(),
    }
}

/// 产品内置的批准清单。它固定只包含 preview.3，不是"读取到什么都批准"。
pub fn approval_policy() -> ApprovalPolicy {
    ApprovalPolicy {
        schema: POLICY_SCHEMA,
        runtimes: vec![ApprovedRuntime::stambha(
            PREVIEW3_MANIFEST_SHA256,
            PREVIEW3_COMMIT,
            PREVIEW3_ENGINE_SHA256,
            firmware_hashes(),
        )],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 内置批准条目必须与清单/firmware/firmware 分类常量一致，避免两处漂移。
    #[test]
    fn approval_matches_reviewed_constants() {
        let policy = approval_policy();
        assert_eq!(policy.runtimes.len(), 1);
        let approved = &policy.runtimes[0];
        assert_eq!(approved.manifest_sha256, PREVIEW3_MANIFEST_SHA256);
        assert_eq!(approved.engine_sha256, PREVIEW3_ENGINE_SHA256);
        assert_eq!(approved.firmware.stambha_efi, PREVIEW3_STAMBHA_EFI_SHA256);
        assert_eq!(
            crate::firmware::OFFICIAL_STAMBHA_EFI_SHA256,
            PREVIEW3_STAMBHA_EFI_SHA256
        );
    }
}
