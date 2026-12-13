// @author kongweiguang
//!
//! 只读恢复预检示例。
//!
//! 用法（所有路径必须已存在；不会创建 recovery、不会启动虚拟机）：
//!
//! ```text
//! cargo run --example preflight -- <machine-dir> <runtime-dir> <ipsw-path> [development|standard]
//! ```
//!
//! 示例故意不提供 `--accept`、`--authorize-media` 或任何自动下载/制作介质开关：
//! 预检结果只说明"只读准备是否允许"，不代表用户接受 Apple/运行时条款，也不会
//! 触发实际介质制作。

use std::ffi::OsString;
use std::path::PathBuf;
use taovm_restore::preflight::{
    HostFacts, MediaAuthorization, PreflightPolicy, PreflightRequest, run_preflight,
};

/// 读取位置参数并执行一次只读预检。失败时把稳定错误码与诊断写到 stderr。
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    if args.len() < 3 || args.len() > 4 {
        return Err(
            "usage: preflight <machine-dir> <runtime-dir> <ipsw-path> [development|standard]"
                .into(),
        );
    }
    let mode = args
        .get(3)
        .and_then(|value| value.to_str())
        .unwrap_or("development");
    let development_restore = match mode {
        "development" => true,
        "standard" => false,
        other => {
            return Err(
                format!("unknown restore mode {other:?}; use development or standard").into(),
            );
        }
    };
    let request = PreflightRequest {
        machine_dir: PathBuf::from(&args[0]),
        runtime_dir: PathBuf::from(&args[1]),
        ipsw_path: PathBuf::from(&args[2]),
        // preview.3 的 macOS 27.2.1 IPSW 内部 Build 由 P07 读取后再比对；
        // 这里显式要求同一个 build，文件名不参与判断。
        expected_build: "26B131".to_owned(),
        development_restore,
        // 示例不重复全量哈希 25 GB 的 IPSW；主控或 P04 镜像库负责提供该摘要。
        verified_ipsw_sha256: None,
        media_authorization: MediaAuthorization::default(),
        host: HostFacts::default(),
        // The example reads no image catalog; trust therefore stays unverified
        // rather than being copied from the machine projection.
        catalog_trust: taovm_restore::preflight::CatalogTrustEvidence::default(),
        policy: PreflightPolicy::default(),
    };
    match run_preflight(&request, None) {
        Ok(report) => {
            println!("{}", serde_json::to_string_pretty(&report)?);
            Ok(())
        }
        Err(error) => {
            eprintln!("{}: {}", error.code().as_str(), error.diagnostic.message);
            Err(error.into())
        }
    }
}
