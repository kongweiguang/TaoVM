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
