// @author kongweiguang

//! 本机全量探测的冒烟测试。
//!
//! 只断言“事实分区有值、未测分区有原因、报告可序列化”这些跨硬件稳定的契约；
//! 具体 CPU/GPU/网络数值由 probe 示例输出核对，避免把某台机器的硬件写进测试。

mod support;

use support::TempDir;
use taovm_host::{
    HostProbe, HostReport, Outcome, PowerShellHost, ProbeOptions, ProbeState, REPORT_SCHEMA,
};

/// 探测应完成，且报告在 JSON 往返后保持完全一致。
#[test]
#[cfg(windows)]
fn probes_host_and_round_trips_json() {
    let dir = TempDir::new("system");
    let options = ProbeOptions::new().with_data_dir(dir.path());
    let report = HostProbe::new(options).probe().expect("本机探测应成功");
    assert_eq!(report.schema, REPORT_SCHEMA);
    assert_eq!(report.host.state(), ProbeState::Available);
    assert_eq!(report.cpu.state(), ProbeState::Available);
    assert_eq!(report.memory.state(), ProbeState::Available);
    assert_eq!(report.data_disk.state(), ProbeState::Available);

    let cpu = report.cpu.value().expect("cpu");
    assert!(cpu.physical_cores > 0);
    assert!(cpu.logical_threads >= cpu.physical_cores);

    // The interpreter must be a trusted absolute host; the source is part of the
    // report so the settings page can label a 5.1 fallback explicitly.
    let host = report.host.value().expect("host");
    let source = host.powershell_source.expect("PowerShell 来源应已报告");
    let path = host
        .powershell_host
        .as_deref()
        .expect("PowerShell 路径应已报告");
    assert!(std::path::Path::new(path).is_absolute(), "{path}");
    match source {
        PowerShellHost::Pwsh7Msi | PowerShellHost::Pwsh7Store => {
            assert!(path.ends_with("pwsh.exe"), "{path}");
            assert!(!source.is_fallback());
        }
        PowerShellHost::WindowsPowerShell51 => {
            assert!(path.ends_with("powershell.exe"), "{path}");
            assert!(source.is_fallback());
        }
    }

    let memory = report.memory.value().expect("memory");
    assert!(memory.total_bytes > 0);
    assert!(memory.free_physical_bytes <= memory.total_bytes);
    let disk = report.data_disk.value().expect("disk");
    assert!(disk.total_bytes >= disk.free_bytes);
    assert!(!disk.root.is_empty());

    // 能力分区允许不可用/未知，但必须带可展示原因。
    assert_reason_when_not_available(&report.whpx, "whpx");
    assert_reason_when_not_available(&report.graphics.adapters, "gpu adapters");
    assert_reason_when_not_available(&report.graphics.vulkan_loader, "vulkan loader");
    assert_reason_when_not_available(&report.graphics.vulkan, "vulkan devices");
    assert_reason_when_not_available(&report.network.adapters, "network adapters");
    assert_reason_when_not_available(&report.network.npcap, "npcap");
    assert_reason_when_not_available(&report.network.bridge, "bridge");

    assert!(report.runtime.is_none());
    assert!(report.firmware.is_empty());
    assert!(report.notes.iter().any(|note| note.contains("只读探测")));

    let json = serde_json::to_string_pretty(&report).expect("报告序列化");
    let decoded: HostReport = serde_json::from_str(&json).expect("报告反序列化");
    assert_eq!(decoded, report);
}

/// 非可用状态必须给出非空原因；否则 UI 无法解释为什么不能选。
fn assert_reason_when_not_available<T: std::fmt::Debug>(outcome: &Outcome<T>, label: &str) {
    if outcome.state() != ProbeState::Available {
        assert!(
            outcome
                .reason()
                .is_some_and(|reason| !reason.trim().is_empty()),
            "{label} 非可用但没有原因: {outcome:?}"
        );
    }
}
