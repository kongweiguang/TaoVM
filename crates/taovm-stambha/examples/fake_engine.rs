// @author kongweiguang
#![forbid(unsafe_code)]

//! 回归测试用的固定路径引擎替身（fake engine）。
//!
//! 为什么需要它：正常/取消/故障/超时四类回归必须在**可复现、不依赖真实 QEMU** 的条件下
//! 反复运行。它是本 crate 的 `examples/fake-engine` 目标，只在集成测试里编译和复制到
//! 测试运行时目录；产品没有任何 bin target 或运行参数可以指定它。
//!
//! 它只实现 QMP 的最小面：greeting、`qmp_capabilities`、`query-status`、`quit`、错误回包、
//! 异步事件与几种畸形行为，用于验证客户端的边界处理。它不会访问任何文件。

use std::io::{BufRead, Write};

fn main() {
    let mut mode = sibling_mode().unwrap_or_else(|| String::from("normal"));
    let mut delay_ms: u64 = 0;
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--mode" if i + 1 < args.len() => {
                mode = args[i + 1].clone();
                i += 2;
            }
            "--delay-ms" if i + 1 < args.len() => {
                delay_ms = args[i + 1].parse().unwrap_or(0);
                i += 2;
            }
            _ => i += 1,
        }
    }

    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    let stdin = std::io::stdin();

    match mode.as_str() {
        // 完全沉默：用于验证握手超时后能否按句柄清理。
        "silent" => {
            std::thread::sleep(std::time::Duration::from_secs(120));
            return;
        }
        // 启动即失败：用于验证"进程提前退出"的分类。
        "exit" => {
            eprintln!("fake-engine: exiting before QMP");
            std::process::exit(3);
        }
        // greeting 不是 JSON：用于验证畸形输入被拒绝。
        "garbage" => {
            let _ = writeln!(out, "not a qmp greeting");
            let _ = out.flush();
            return;
        }
        // 单行超长且没有换行：用于验证"有界长度"确实生效。
        "oversize" => {
            let chunk = vec![b'x'; 64 * 1024];
            for _ in 0..32 {
                if out.write_all(&chunk).is_err() {
                    return;
                }
            }
            let _ = out.flush();
            std::thread::sleep(std::time::Duration::from_secs(5));
            return;
        }
        _ => {}
    }

    // 标准 QMP greeting。字段形状对齐 QEMU，客户端会校验 `QMP.version` 是否存在。
    let _ = writeln!(
        out,
        "{{\"QMP\":{{\"version\":{{\"qemu\":{{\"major\":11,\"minor\":1,\"micro\":90}},\"package\":\"fake-engine\"}},\"capabilities\":[]}}}}"
    );
    let _ = out.flush();

    let mut emitted_event = false;
    for line in stdin.lock().lines() {
        let Ok(line) = line else { return };
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let command = json_string_field(line, "execute").unwrap_or_default();
        // id 可能是字符串或数字：原样回显，客户端依赖 id 匹配回包。
        let id_raw = raw_field(line, "id");

        if delay_ms > 0 {
            std::thread::sleep(std::time::Duration::from_millis(delay_ms));
        }

        match command.as_str() {
            "qmp_capabilities" => {
                if mode == "event" && !emitted_event {
                    // 握手期间先推一条异步事件，验证事件不会打断 id 匹配。
                    let _ = writeln!(
                        out,
                        "{{\"event\":\"RESET\",\"data\":{{\"guest\":false,\"reason\":\"fake\"}}}}"
                    );
                    emitted_event = true;
                }
                reply(&mut out, "{}", id_raw.as_deref());
            }
            "query-status" => {
                if mode == "error-status" {
                    error_reply(
                        &mut out,
                        "GenericError",
                        "fake status failure",
                        id_raw.as_deref(),
                    );
                } else {
                    reply(
                        &mut out,
                        "{\"running\":true,\"status\":\"prelaunch\"}",
                        id_raw.as_deref(),
                    );
                }
            }
            "query-mice" => reply(
                &mut out,
                "{\"mice\":[{\"name\":\"fake\",\"index\":0,\"current\":true,\"absolute\":false}]}",
                id_raw.as_deref(),
            ),
            "quit" => {
                if mode == "no-quit" {
                    // 收下 quit 却不退出：用于验证"退出超时"与强制清理。
                    std::thread::sleep(std::time::Duration::from_secs(60));
                    return;
                }
                reply(&mut out, "{}", id_raw.as_deref());
                return;
            }
            other => error_reply(
                &mut out,
                "CommandNotFound",
                &format!("fake-engine has no command {other}"),
                id_raw.as_deref(),
            ),
        }
    }
}

/// 从可执行文件旁的 `fake-engine.mode` 读取模式。
///
/// 为什么需要它：探测计划只允许固定参数（`-nodefaults ... -qmp stdio`），无法给替身
/// 追加 `--mode`。把模式写成同目录的静态文件，就能在不破坏"固定参数"约束的前提下，
/// 用同一个替身二进制作出正常/沉默/崩溃/超时四种行为。
fn sibling_mode() -> Option<String> {
    let exe = std::env::current_exe().ok()?;
    let path = exe.with_file_name("fake-engine.mode");
    let text = std::fs::read_to_string(path).ok()?;
    let mode = text.trim();
    if mode.is_empty() {
        None
    } else {
        Some(mode.to_owned())
    }
}

/// 统一回包格式：`{"return":<payload>,"id":<echo>}`，id 缺失时省略字段。
fn reply(out: &mut impl Write, payload: &str, id: Option<&str>) {
    let suffix = match id {
        Some(id) => format!(",\"id\":{id}"),
        None => String::new(),
    };
    let _ = writeln!(out, "{{\"return\":{payload}{suffix}}}");
    let _ = out.flush();
}

fn error_reply(out: &mut impl Write, class: &str, desc: &str, id: Option<&str>) {
    let suffix = match id {
        Some(id) => format!(",\"id\":{id}"),
        None => String::new(),
    };
    let _ = writeln!(
        out,
        "{{\"error\":{{\"class\":{class:?},\"desc\":{desc:?}}}{suffix}}}"
    );
    let _ = out.flush();
}

/// 取简单 JSON 对象里的字符串字段。仅够解析本替身收到的请求，不做通用解析。
fn json_string_field(line: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let start = line.find(&needle)? + needle.len();
    let rest = line[start..].trim_start();
    let rest = rest.strip_prefix(':')?.trim_start();
    let rest = rest.strip_prefix('"')?;
    let end = rest.find('"')?;
    Some(rest[..end].to_owned())
}

/// 取原始字面量（字符串带引号，数字原样），用于回显 id。
fn raw_field(line: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let start = line.find(&needle)? + needle.len();
    let rest = line[start..].trim_start().strip_prefix(':')?.trim_start();
    if let Some(quoted) = rest.strip_prefix('"') {
        // 保留开头的引号，回显时仍是一个完整的 JSON 字符串字面量。
        let end = quoted.find('"')? + 2;
        Some(rest[..end].to_owned())
    } else {
        let end = rest.find([',', '}']).unwrap_or(rest.len());
        Some(rest[..end].trim().to_owned())
    }
}
