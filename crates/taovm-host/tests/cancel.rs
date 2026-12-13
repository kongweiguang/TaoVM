// @author kongweiguang

//! 取消与总超时的行为测试。两者都不应启动 PowerShell，因此必须快速返回。

use std::time::{Duration, Instant};
use taovm_host::{CancelToken, HostProbe, MAX_FIRMWARE_PATHS, ProbeError, ProbeOptions};

/// 预先取消的令牌必须在任何 I/O 之前终止探测，避免关闭 UI 后仍跑哈希。
#[test]
fn pre_cancelled_probe_returns_cancelled() {
    let token = CancelToken::new();
    token.cancel();
    let result = HostProbe::new(ProbeOptions::new()).probe_with_cancel(&token);
    assert!(matches!(result, Err(ProbeError::Cancelled)));
}

/// 零总超时必须立即返回致命超时，不能把整份报告伪装成“未知”。
#[test]
fn zero_overall_timeout_returns_timed_out() {
    let options = ProbeOptions::new().with_overall_timeout(Duration::ZERO);
    let result = HostProbe::new(options).probe();
    assert!(matches!(result, Err(ProbeError::TimedOut { .. })));
}

/// 空路径属于入口参数错误，应在启动子进程前拒绝。
#[test]
fn empty_data_dir_is_invalid() {
    let options = ProbeOptions::new().with_data_dir("");
    let result = HostProbe::new(options).probe();
    assert!(matches!(result, Err(ProbeError::InvalidOptions(_))));
}

/// 空固件路径同样必须在入口拒绝，而不是让 PowerShell 处理。
#[test]
fn empty_firmware_path_is_invalid() {
    let options = ProbeOptions::new().with_firmware("");
    let result = HostProbe::new(options).probe();
    assert!(matches!(result, Err(ProbeError::InvalidOptions(_))));
}

/// 盘符相对路径随当前目录变化，不能作为稳定输入。
#[test]
#[cfg(windows)]
fn drive_relative_data_dir_is_invalid() {
    let options = ProbeOptions::new().with_data_dir("C:foo");
    let result = HostProbe::new(options).probe();
    assert!(matches!(result, Err(ProbeError::InvalidOptions(_))));
}

/// 适配器本身（不经 manager）也必须拒绝相对数据目录，不能拼到 CWD。
#[test]
fn relative_data_dir_is_invalid() {
    let options = ProbeOptions::new().with_data_dir(".");
    let result = HostProbe::new(options).probe();
    assert!(matches!(result, Err(ProbeError::InvalidOptions(_))));
}

/// 相对运行时目录必须在启动任何 PowerShell 之前被拒绝；CLI/MCP 直连适配器
/// 也不能读到一个用户看不到的位置。
#[test]
fn relative_runtime_dir_is_invalid() {
    let started = Instant::now();
    let options = ProbeOptions::new().with_runtime_dir("runtimes\\stambha");
    let result = HostProbe::new(options).probe();
    assert!(matches!(result, Err(ProbeError::InvalidOptions(_))));
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "路径校验必须在启动子进程前完成"
    );
}

/// 相对固件路径同样在适配器层拒绝。
#[test]
fn relative_firmware_path_is_invalid() {
    let options = ProbeOptions::new().with_firmware("firmware\\stambha.efi");
    let result = HostProbe::new(options).probe();
    assert!(matches!(result, Err(ProbeError::InvalidOptions(_))));
}

/// 固件数量上限由适配器强制，不能只靠 UI/manager。
#[test]
fn too_many_firmware_paths_are_invalid() {
    let mut options = ProbeOptions::new();
    for index in 0..=MAX_FIRMWARE_PATHS {
        options = options.with_firmware(format!("D:\\firmware\\{index}.efi"));
    }
    let started = Instant::now();
    let result = HostProbe::new(options).probe();
    assert!(matches!(result, Err(ProbeError::InvalidOptions(_))));
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "数量校验必须在启动子进程前完成"
    );
}
