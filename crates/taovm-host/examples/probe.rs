// @author kongweiguang

//! 宿主探测命令示例：打印一份可复跑的 JSON 报告。
//!
//! 用法（在临时验证目录运行）：
//!
//! ```text
//! cargo run --example probe
//! cargo run --example probe -- --data-dir D:\TaoVM --runtime D:\TaoVM\runtimes\stambha-hosted\preview.3
//! cargo run --example probe -- --runtime <dir> --firmware <efi> --firmware <efi> --compact
//! ```
//!
//! 约束：stdout 只输出 JSON，进度/错误写 stderr；不会启动虚拟机或执行运行时二进制。

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;
use taovm_host::{HostProbe, ProbeOptions};

const USAGE: &str = "\
用法: probe [选项]

选项:
  --data-dir <路径>        统计该目录所在数据盘的剩余容量（默认当前工作目录；
                           显式路径必须是绝对路径）
  --runtime <路径>         只读核验显式运行时目录（必须是绝对路径；
                           manifest.json 与逐文件 SHA-256）
  --firmware <路径>        只读核验显式固件文件（必须是绝对路径）；可重复，最多 16 个
  --timeout-seconds <秒>   整个探测总超时，范围 1..=3600（默认 120）
  --compact                输出单行 JSON（默认缩进）
  -h, --help               显示本帮助

说明:
  探测只读、不请求管理员权限、不安装驱动、不启动虚拟机、不执行用户提供的二进制。
  未传入运行时/固件时，对应项不会出现在报告中或明确标注未请求。
  相对路径会被拒绝，不会按当前工作目录解析。";

/// 命令行入口：0 成功，2 参数错误，3 探测失败（超时/取消/入口 I/O）。
fn main() -> ExitCode {
    let parsed = match parse_args() {
        Ok(parsed) => parsed,
        Err(message) => {
            eprintln!("参数错误: {message}");
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    let Some((options, compact)) = parsed else {
        println!("{USAGE}");
        return ExitCode::SUCCESS;
    };

    match HostProbe::new(options).probe() {
        Ok(report) => {
            let encoded = if compact {
                serde_json::to_string(&report)
            } else {
                serde_json::to_string_pretty(&report)
            };
            match encoded {
                Ok(json) => {
                    println!("{json}");
                    ExitCode::SUCCESS
                }
                Err(error) => {
                    eprintln!("报告序列化失败: {error}");
                    ExitCode::from(3)
                }
            }
        }
        Err(error) => {
            eprintln!("探测失败: {error}");
            ExitCode::from(3)
        }
    }
}

/// 解析参数。返回 `Ok(None)` 表示已打印帮助，不执行探测。
fn parse_args() -> Result<Option<(ProbeOptions, bool)>, String> {
    let mut options = ProbeOptions::new();
    let mut compact = false;
    let mut args = std::env::args().skip(1).collect::<Vec<_>>().into_iter();

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--data-dir" => {
                options.data_dir = Some(next_path(&mut args, "--data-dir")?);
            }
            "--runtime" => {
                options.runtime_dir = Some(next_path(&mut args, "--runtime")?);
            }
            "--firmware" => {
                options
                    .firmware_paths
                    .push(next_path(&mut args, "--firmware")?);
            }
            "--timeout-seconds" => {
                let raw = next_value(&mut args, "--timeout-seconds")?;
                let seconds = raw
                    .parse::<u64>()
                    .map_err(|_| "--timeout-seconds 需要 1..=3600 的整数".to_owned())?;
                if seconds == 0 || seconds > 3600 {
                    return Err("--timeout-seconds 需要在 1..=3600 之间".to_owned());
                }
                let timeout = Duration::from_secs(seconds);
                options.overall_timeout = timeout;
                options.command_timeout = options.command_timeout.min(timeout);
            }
            "--compact" => compact = true,
            "-h" | "--help" => return Ok(None),
            other => return Err(format!("未知参数: {other}")),
        }
    }

    Ok(Some((options, compact)))
}

/// 读取并校验非空路径参数。
fn next_path(args: &mut impl Iterator<Item = String>, flag: &str) -> Result<PathBuf, String> {
    let value = next_value(args, flag)?;
    if value.trim().is_empty() {
        return Err(format!("{flag} 不能为空"));
    }
    Ok(PathBuf::from(value))
}

/// 读取参数值；缺失时给出对应开关名。
fn next_value(args: &mut impl Iterator<Item = String>, flag: &str) -> Result<String, String> {
    args.next().ok_or_else(|| format!("{flag} 缺少值"))
}
