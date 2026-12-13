// @author kongweiguang
//! 真实 preview.3 引擎的无盘探测（默认忽略）。
//!
//! 运行方式（把路径换成你自己的运行时目录，**只读**）：
//! ```powershell
//! $env:TAOVM_STAMBHA_RUNTIME = "<...>\stambha-arm64-preview.3"
//! cargo test --offline --release --test real_probe -- --ignored --nocapture
//! ```
//!
//! 关键设计：批准清单的哈希**硬编码在本文件里**（来自 P02 技术验证清单与本组件实测），
//! 不是从运行时自动生成的。因此运行时只要变了任何一个字节，这条用例就会失败——
//! 这正是"生产 probe 必须校验已批准清单及引擎"的验证方式。
//!
//! 用例做四件事，全程不挂盘、不加载固件、不开网络：
//! 1. 全量复核原运行时（只读），并确认它等于硬编码的批准条目；
//! 2. 复制到全新目录并复核副本（不写原运行时）；
//! 3. 实测三个固件文件哈希并与批准条目比对；
//! 4. 启动无盘后端 → QMP 握手 → 3 次 query-status → quit → 退出，并复核副本未被改动。

mod support;

use std::path::PathBuf;
use taovm_stambha::CancelToken;
use taovm_stambha::integrity::{VerifyOptions, stage_verified_copy, verify_runtime};
use taovm_stambha::lock;
use taovm_stambha::manifest::{FirmwareHashes, Manifest, REL_QEMU};
use taovm_stambha::plan::{probe_plan, verify_probe_args};
use taovm_stambha::policy::{ApprovalPolicy, ApprovedRuntime, POLICY_SCHEMA};
use taovm_stambha::probe::{ProbeSettings, run_probe};

/// 被批准的 preview.3 运行时（数值来自只读核对：清单字段 + 现场 SHA-256）。
const APPROVED_COMMIT: &str = "stambha-arm64-preview.3";
const APPROVED_MANIFEST_SHA256: &str =
    "1025270049baef619357b1f284d3d0261f3421ee2f8625927d9f019b2370422a";
const APPROVED_ENGINE_SHA256: &str =
    "318cfc466a2a3f9c92270b32baccc20ea0d06f2f48e187b136c0d3316b7d8c4b";
const APPROVED_EDK2_CODE: &str = "3c50ff1f61152d1d859c091714b2eb491fcaba53aefdb6449714de12cc31dfae";
const APPROVED_EDK2_VARS: &str = "5d2ac383371b408398accee7ec27c8c09ea5b74a0de0ceea6513388b15be5d1e";
const APPROVED_STAMBHA_EFI: &str =
    "1cc3a69a557b5e1d9d4386204e3e1ff5c809df59f8dcc29189a9b28c48547735";

/// 构造被批准的运行时条目。引擎路径固定为 `qemu/bin/qemu-system-x86_64.exe`。
fn approved() -> ApprovedRuntime {
    ApprovedRuntime::stambha(
        APPROVED_MANIFEST_SHA256,
        APPROVED_COMMIT,
        APPROVED_ENGINE_SHA256,
        FirmwareHashes {
            edk2_code: APPROVED_EDK2_CODE.to_owned(),
            edk2_vars: APPROVED_EDK2_VARS.to_owned(),
            stambha_efi: APPROVED_STAMBHA_EFI.to_owned(),
        },
    )
}

#[test]
#[ignore = "requires the real preview.3 runtime; set TAOVM_STAMBHA_RUNTIME"]
fn real_preview3_headless_probe() {
    let source = PathBuf::from(
        std::env::var("TAOVM_STAMBHA_RUNTIME")
            .expect("set TAOVM_STAMBHA_RUNTIME to the extracted preview.3 directory"),
    );
    let manifest = Manifest::load(&source.join("manifest.json")).expect("manifest");
    // 硬编码批准值就是"预期值"：运行时不符立即失败，而不是被自动接受。
    assert_eq!(
        manifest.manifest_sha256, APPROVED_MANIFEST_SHA256,
        "runtime manifest digest differs from the approved value"
    );
    assert_eq!(manifest.commit, APPROVED_COMMIT);

    // 1) 原运行时全量校验（只读；不复制、不执行）。
    let verify = verify_runtime(&source, &manifest, &VerifyOptions::default()).expect("verify");
    assert!(
        verify.ok(),
        "source runtime is not intact: {:?}",
        verify.issues.first()
    );
    assert!(verify.checked_files > 900, "unexpected file count");

    // 2) 复制到全新目录并复核副本。
    let dest = support::unique_dir("real-copy");
    let stage =
        stage_verified_copy(&source, &dest, &manifest, &VerifyOptions::default()).expect("stage");
    assert!(stage.verified);
    assert_eq!(stage.copied_files, manifest.hashes.len());

    // 3) 固件现场哈希必须与批准条目一致（只哈希，不加载）。
    let observed = lock::observe_firmware(&dest).expect("observe firmware");
    assert_eq!(observed, approved().firmware);

    // 4) 计划必须是唯一允许的形态。
    let work = support::unique_dir("real-probe");
    let plan = probe_plan(&dest, &work).expect("probe plan");
    verify_probe_args(&plan.args).expect("probe args");
    assert_eq!(
        taovm_stambha::sha256::hash_file(
            &dest.join(REL_QEMU),
            taovm_stambha::sha256::MAX_HASH_FILE_BYTES
        )
        .expect("hash engine")
        .0,
        APPROVED_ENGINE_SHA256
    );

    let policy = ApprovalPolicy {
        schema: POLICY_SCHEMA,
        runtimes: vec![approved()],
    };
    let settings = ProbeSettings::new(dest.clone(), work).with_approval(policy);
    let report = run_probe(&settings, &CancelToken::new());
    println!("{}", taovm_stambha::probe::report_json_text(&report));
    assert_eq!(
        report.outcome, "completed",
        "probe failure: {:?}",
        report.failure
    );
    assert_eq!(report.statuses.len(), 3);
    assert!(report.cleaned_up);
    assert_eq!(report.exit.as_ref().and_then(|exit| exit.code), Some(0));
    assert_eq!(report.args.len(), 8);

    // 运行结束后副本仍与清单一致：证明探测没有写运行时目录。
    let reverify = verify_runtime(&dest, &manifest, &VerifyOptions::default()).expect("reverify");
    assert!(
        reverify.ok(),
        "runtime copy changed after the probe: {:?}",
        reverify.issues.first()
    );
}
