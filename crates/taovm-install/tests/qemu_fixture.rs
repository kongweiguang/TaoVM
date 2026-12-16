// @author kongweiguang
//!
//! 独立 QMP child fixture（`harness = false`）。它不启动真实 QEMU，只按 QMP
//! 行协议回应 greeting / qmp_capabilities / query-status / stop / cont /
//! system_reset / system_powerdown / quit，供真实子进程/QMP 路径测试使用。
//!
//! 为什么默认是「运行中」：P10c 的生命周期测试需要暂停/继续/重启在同一会话内
//! 观察 running 变化。安装阶段的 QMP 证据测试并不依赖具体状态值，只依赖“引擎
//! 的回复被解析”。
//!
//! 剧本文件（可选）：工作目录下的 `fixture-script.json` 可以描述崩溃/自行退出，
//! 例如 `{"crash_after_ms": 300}` 或 `{"exit_after_ms": 200, "exit_code": 0}`。
//! `{"fatal_stderr":"...","fatal_exit_code":1}` 会在 QMP greeting 之前写一条
//! stderr 并退出，用于回归“设备创建失败时状态机仍可安全重试”的路径。
//! 工作目录由调用方指定（recovery 目录），夹具不会读取用户目录。无参数时立即
//! 退出，避免 `cargo test` 把它当成长期运行的测试。

use std::io::{BufRead, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

/// 模拟受控 QMP 消息。绝对指针取决于最终计划是否挂载了 virtio-tablet。
fn main() {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args.is_empty() {
        return;
    }
    let hosted = args
        .windows(2)
        .any(|pair| pair == ["-device", "reims-graphics-pci,id=gfx,x-hosted-arm64=on"]);
    let has_tablet = args
        .windows(2)
        .any(|pair| pair == ["-device", "virtio-tablet-pci"]);
    if hosted
        && (std::env::var("REIMS_VGPU_WINDOW").as_deref() != Ok("0")
            || !args.windows(2).any(|pair| pair == ["-display", "none"]))
    {
        eprintln!("fixture requires a headless hosted Reims launch");
        std::process::exit(1);
    }
    let script = read_script();
    if let Some(script) = &script
        && let Some(line) = &script.fatal_stderr
    {
        // 模拟 QEMU 在设备创建阶段失败：先留 stderr，再在 QMP greeting 前退出。
        eprintln!("{line}");
        std::process::exit(script.fatal_exit_code);
    }
    let reject_cont = script.as_ref().is_some_and(|script| script.reject_cont);
    let running = Arc::new(AtomicBool::new(true));
    spawn_script(script, running.clone());
    let mut guest_written = 0u64;

    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout();
    write_line(
        &mut stdout,
        r#"{"QMP":{"version":{"qemu":{"major":9,"minor":0,"micro":0},"package":"taovm-fixture"},"capabilities":[]}}"#,
    );
    for line in stdin.lock().lines() {
        let line = line.unwrap_or_default();
        let value: serde_json::Value = match serde_json::from_str(&line) {
            Ok(value) => value,
            Err(_) => continue,
        };
        let id = value.get("id").cloned().unwrap_or(serde_json::Value::Null);
        match value.get("execute").and_then(serde_json::Value::as_str) {
            Some("qmp_capabilities") => {
                let response = serde_json::json!({"return": {}, "id": id});
                write_line(&mut stdout, &response.to_string());
            }
            Some("query-mice") => {
                let response = serde_json::json!({
                    "return": [{
                        "name": if has_tablet { "QEMU Virtio Tablet" } else { "QEMU PS/2 Mouse" },
                        "index": 0,
                        "current": true,
                        "absolute": has_tablet
                    }],
                    "id": id
                });
                write_line(&mut stdout, &response.to_string());
            }
            Some("screendump") => {
                let arguments = &value["arguments"];
                let reims = arguments["device"] == "gfx";
                if reims && (!hosted || arguments["head"] != 0 || arguments["format"] != "ppm") {
                    let response = serde_json::json!({
                        "error": {"class": "GenericError", "desc": "fixture needs the Reims PPM head 0"},
                        "id": id
                    });
                    write_line(&mut stdout, &response.to_string());
                    continue;
                }
                let filename = arguments["filename"].as_str().unwrap_or_default();
                let (width, height, color) = if reims {
                    (1920, 1080, 0x5A)
                } else {
                    (64, 48, 0x2A)
                };
                let mut ppm = format!("P6\n{width} {height}\n255\n").into_bytes();
                ppm.extend(std::iter::repeat_n(color, width * height * 3));
                match std::fs::write(filename, ppm) {
                    Ok(()) => {
                        let response = serde_json::json!({"return": {}, "id": id});
                        write_line(&mut stdout, &response.to_string());
                    }
                    Err(error) => {
                        let response = serde_json::json!({
                            "error": {"class": "GenericError", "desc": format!("fixture screendump: {error}")},
                            "id": id
                        });
                        write_line(&mut stdout, &response.to_string());
                    }
                }
            }
            Some("input-send-event") => {
                // 协议形状由 taovm-console 单测覆盖；这里只接受合法请求。
                let valid = value
                    .get("arguments")
                    .and_then(|arguments| arguments.get("events"))
                    .and_then(serde_json::Value::as_array)
                    .is_some_and(|events| !events.is_empty());
                let response = if valid {
                    serde_json::json!({"return": {}, "id": id})
                } else {
                    serde_json::json!({
                        "error": {"class": "GenericError", "desc": "fixture input requires events"},
                        "id": id
                    })
                };
                write_line(&mut stdout, &response.to_string());
            }
            Some("stop") => {
                running.store(false, Ordering::SeqCst);
                let response = serde_json::json!({"return": {}, "id": id});
                write_line(&mut stdout, &response.to_string());
            }
            Some("cont") => {
                if reject_cont {
                    // 模拟 cont 未被 QMP 接受：驱动必须按“来宾可能已运行”保守处理。
                    let response = serde_json::json!({
                        "error": {"class": "GenericError", "desc": "fixture rejected cont"},
                        "id": id
                    });
                    write_line(&mut stdout, &response.to_string());
                    continue;
                }
                running.store(true, Ordering::SeqCst);
                let response = serde_json::json!({"return": {}, "id": id});
                write_line(&mut stdout, &response.to_string());
            }
            Some("system_reset") => {
                // 复位不需要换进程：keep running，与真实 QEMU 的 system_reset 语义一致。
                running.store(true, Ordering::SeqCst);
                let response = serde_json::json!({"return": {}, "id": id});
                write_line(&mut stdout, &response.to_string());
            }
            Some("system_powerdown") => {
                // 来宾接受关机请求后退出；先回包再退出，保证调用方拿到确认。
                let response = serde_json::json!({"return": {}, "id": id});
                write_line(&mut stdout, &response.to_string());
                std::process::exit(0);
            }
            Some("human-monitor-command") => {
                // P11c 夹具：只回应只读的 `info usernet`，内容取自工作目录下的
                // `fixture-usernet.txt`（缺失即空文本）。测试可以改这个文件来模拟
                // “QEMU 报告转发表变化”，不需要真实 QEMU 或真实端口。
                let command = value
                    .get("arguments")
                    .and_then(|arguments| arguments.get("command-line"))
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or_default();
                if command == "info usernet" {
                    let text = std::fs::read_to_string("fixture-usernet.txt").unwrap_or_default();
                    let response = serde_json::json!({"return": text, "id": id});
                    write_line(&mut stdout, &response.to_string());
                } else {
                    let response = serde_json::json!({
                        "error": {"class": "CommandNotFound", "desc": "fixture"},
                        "id": id
                    });
                    write_line(&mut stdout, &response.to_string());
                }
            }
            Some("query-blockstats") => {
                guest_written += 2 * 1024 * 1024;
                let response = serde_json::json!({
                    "return": [
                        {"device": "volume", "stats": {"wr_bytes": 900000000}},
                        {"device": "guest", "stats": {"wr_bytes": guest_written}}
                    ],
                    "id": id
                });
                write_line(&mut stdout, &response.to_string());
            }
            Some("query-status") => {
                let active = running.load(Ordering::SeqCst);
                let response = serde_json::json!({
                    "return": {
                        "status": if active { "running" } else { "paused" },
                        "running": active
                    },
                    "id": id
                });
                write_line(&mut stdout, &response.to_string());
            }
            Some("quit") => {
                write_line(
                    &mut stdout,
                    r#"{"event":"SHUTDOWN","data":{"reason":"host-qmp-quit"}}"#,
                );
                return;
            }
            _ => {
                let response = serde_json::json!({
                    "error": {"class": "CommandNotFound", "desc": "fixture"},
                    "id": id
                });
                write_line(&mut stdout, &response.to_string());
            }
        }
    }
}

/// 可选剧本：让测试能在不发送 QMP 命令的情况下模拟崩溃/来宾自行退出。
struct Script {
    delay_ms: Option<u64>,
    exit_code: i32,
    fatal_stderr: Option<String>,
    fatal_exit_code: i32,
    reject_cont: bool,
}

/// 读取工作目录下的剧本；缺失或损坏时按“没有剧本”处理（不读取其它路径）。
fn read_script() -> Option<Script> {
    let text = std::fs::read_to_string("fixture-script.json").ok()?;
    let value: serde_json::Value = serde_json::from_str(&text).ok()?;
    let fatal_stderr = value
        .get("fatal_stderr")
        .and_then(serde_json::Value::as_str)
        .filter(|line| !line.trim().is_empty())
        .map(str::to_owned);
    let reject_cont = value
        .get("reject_cont")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let delay_ms = value
        .get("crash_after_ms")
        .or_else(|| value.get("exit_after_ms"))
        .and_then(serde_json::Value::as_u64);
    if fatal_stderr.is_none() && !reject_cont && delay_ms.is_none() {
        return None;
    }
    let exit_code = value
        .get("exit_code")
        .and_then(serde_json::Value::as_i64)
        .map(|value| value as i32)
        .unwrap_or(3);
    let fatal_exit_code = value
        .get("fatal_exit_code")
        .and_then(serde_json::Value::as_i64)
        .map(|value| value as i32)
        .unwrap_or(1);
    Some(Script {
        delay_ms,
        exit_code,
        fatal_stderr,
        fatal_exit_code,
        reject_cont,
    })
}

/// 按剧本在后台退出；`running` 保留给主循环，剧本线程不共享协议状态。
fn spawn_script(script: Option<Script>, _running: Arc<AtomicBool>) {
    let Some(script) = script else {
        return;
    };
    let Some(delay_ms) = script.delay_ms else {
        return;
    };
    std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(delay_ms));
        std::process::exit(script.exit_code);
    });
}

/// 写一行并立即 flush；QMP 是行协议，缓冲会让握手挂起。
fn write_line(stdout: &mut std::io::Stdout, text: &str) {
    let _ = writeln!(stdout, "{text}");
    let _ = stdout.flush();
}
