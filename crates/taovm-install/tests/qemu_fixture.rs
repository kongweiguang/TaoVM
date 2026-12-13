// @author kongweiguang
//!
//! 独立 QMP child fixture（`harness = false`）。它不启动真实 QEMU，只按 QMP
//! 行协议回应 greeting / qmp_capabilities / query-status / quit，供
//! `RealMachineDriver` 的真实子进程/QMP 路径测试使用。无参数时立即退出，避免
//! `cargo test` 把它当成长期运行的测试。

use std::io::{BufRead, Write};

fn main() {
    if std::env::args().nth(1).is_none() {
        return;
    }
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
                    "return": {"mice": [{
                        "name": "taovm-fixture-tablet",
                        "index": 0,
                        "current": true,
                        "absolute": true
                    }]},
                    "id": id
                });
                write_line(&mut stdout, &response.to_string());
            }
            Some("screendump") => {
                // P10 夹具：只写调用方给出的 PPM 路径，不加载固件/磁盘、不建窗口。
                let filename = value
                    .get("arguments")
                    .and_then(|arguments| arguments.get("filename"))
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or_default();
                let mut ppm = b"P6\n64 48\n255\n".to_vec();
                ppm.extend(std::iter::repeat_n(0x2Au8, 64 * 48 * 3));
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
            Some("system_powerdown") | Some("system_reset") => {
                let response = serde_json::json!({"return": {}, "id": id});
                write_line(&mut stdout, &response.to_string());
            }
            Some("query-status") => {
                let response = serde_json::json!({
                    "return": {"status": "prelaunch", "running": false},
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

/// 写一行并立即 flush；QMP 是行协议，缓冲会让握手挂起。
fn write_line(stdout: &mut std::io::Stdout, text: &str) {
    let _ = writeln!(stdout, "{text}");
    let _ = stdout.flush();
}
