// @author kongweiguang

//! 运行时 + 固件的端到端行为测试。
//!
//! 用临时目录构造一个 schema 2 运行时（五个关键文件与真实 SHA-256），再把它
//! 包内的 stambha.efi 作为显式固件传入。断言报告能把运行时判为可用、把固件
//! 关联到 `stambha_efi` 角色，并生成对应建议；不接触真实运行时或用户数据。

mod support;

use serde_json::json;
use support::TempDir;
use taovm_host::{DiskSource, HostProbe, ProbeOptions, ProbeState};

/// 完整探测应把临时运行时与固件串起来，并保持 JSON 往返一致。
#[test]
#[cfg(windows)]
fn probes_runtime_and_firmware() {
    let dir = TempDir::new("assets");
    let runtime_dir = dir.path().join("runtime");
    std::fs::create_dir_all(&runtime_dir).expect("创建运行时目录");

    let pe = sample_pe();
    let files: &[(&str, &[u8])] = &[
        ("bin/stambha-engine.exe", b"engine"),
        ("qemu/bin/qemu-system-x86_64.exe", b"qemu"),
        ("firmware/stambha.efi", pe.as_slice()),
        ("firmware/edk2-code.fd", b"code"),
        ("firmware/edk2-vars.fd", b"vars"),
    ];
    let mut hashes = serde_json::Map::new();
    let mut raw_bytes = 0_u64;
    for (path, bytes) in files {
        let target = runtime_dir.join(path);
        std::fs::create_dir_all(target.parent().expect("父目录")).expect("创建子目录");
        std::fs::write(&target, bytes).expect("写运行时文件");
        raw_bytes = raw_bytes.saturating_add(bytes.len() as u64);
        hashes.insert((*path).to_owned(), sha256_hex(bytes).into());
    }
    let manifest = json!({
        "schema_version": 2,
        "name": "test-runtime",
        "platform": "windows-x86_64",
        "kind": "stambha-hosted",
        "runtime_api": "0.1.0",
        "commit": "test-preview",
        "file_count": files.len() + 1,
        "raw_bytes": raw_bytes,
        "capabilities": ["stambha.uefi"],
        "sha256": hashes
    });
    std::fs::write(
        runtime_dir.join("manifest.json"),
        serde_json::to_vec_pretty(&manifest).expect("清单序列化"),
    )
    .expect("写清单");

    let firmware_path = runtime_dir.join("firmware/stambha.efi");
    let options = ProbeOptions::new()
        .with_data_dir(dir.path())
        .with_runtime_dir(runtime_dir.clone())
        .with_firmware(firmware_path.clone());
    let report = HostProbe::new(options).probe().expect("端到端探测应成功");

    let runtime = report.runtime.as_ref().expect("应包含运行时报告");
    assert_eq!(runtime.state, ProbeState::Available, "{runtime:#?}");
    assert!(
        runtime
            .integrity
            .as_ref()
            .is_some_and(|integrity| integrity.complete && integrity.checked == 5)
    );
    assert!(!runtime.key_files.is_empty());

    assert_eq!(report.firmware.len(), 1);
    let firmware = &report.firmware[0];
    assert_eq!(firmware.state, ProbeState::Available);
    assert_eq!(
        firmware.matches_runtime_role.as_deref(),
        Some("stambha_efi")
    );
    assert!(firmware.sha256.is_some());
    assert_eq!(firmware.format.as_deref(), Some("PE32+"));

    assert!(
        report
            .advisories
            .iter()
            .any(|advisory| advisory.code == "runtime.verified")
    );
    assert!(
        report
            .advisories
            .iter()
            .any(|advisory| advisory.code == "firmware.matches_runtime")
    );

    let disk = report.data_disk.value().expect("数据盘事实");
    assert_eq!(disk.source, DiskSource::Explicit);

    let encoded = serde_json::to_string(&report).expect("报告序列化");
    let decoded: taovm_host::HostReport = serde_json::from_str(&encoded).expect("报告反序列化");
    assert_eq!(decoded, report);
}

/// 测试用 SHA-256，避免依赖内部实现；与库使用同一标准算法。
fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(bytes);
    let mut output = String::with_capacity(64);
    for byte in digest {
        output.push_str(&format!("{byte:02x}"));
    }
    output
}

/// 最小 PE32+ EFI 应用头，用于验证固件格式字段。
fn sample_pe() -> Vec<u8> {
    let mut bytes = vec![0_u8; 0x200];
    bytes[0..2].copy_from_slice(b"MZ");
    bytes[0x3c..0x40].copy_from_slice(&0x80_u32.to_le_bytes());
    bytes[0x80..0x84].copy_from_slice(b"PE\0\0");
    bytes[0x84..0x86].copy_from_slice(&0x8664_u16.to_le_bytes());
    bytes[0x80 + 20..0x80 + 22].copy_from_slice(&0xf0_u16.to_le_bytes());
    bytes[0x80 + 24..0x80 + 26].copy_from_slice(&0x20b_u16.to_le_bytes());
    bytes[0x80 + 92..0x80 + 94].copy_from_slice(&10_u16.to_le_bytes());
    bytes
}
