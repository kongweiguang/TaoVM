// @author kongweiguang

//! Human and JSON rendering for CLI results.
//!
//! Human output answers "what happened, to which machine, what state is it in" and
//! never hides a reason: unavailable engine, pending changes and damaged records
//! are printed as facts. `--json` prints one envelope so a script can branch on
//! `ok`/`error.code` without parsing prose.
//!
//! This module is intentionally pure (`Value` → `String`), which keeps the entry
//! point testable without a manager and keeps formatting out of the control plane.

use serde_json::Value;
use taovm_control::{ControlError, ControlOp};

/// `{"ok":true,"data":…}` for `--json`.
pub fn json_success(data: &Value) -> String {
    serde_json::to_string(&serde_json::json!({"ok": true, "data": data}))
        .unwrap_or_else(|_| "{\"ok\":false}".to_owned())
}

/// `{"ok":false,"error":{…}}` for `--json`.
pub fn json_failure(error: &ControlError) -> String {
    serde_json::to_string(&serde_json::json!({"ok": false, "error": error}))
        .unwrap_or_else(|_| "{\"ok\":false}".to_owned())
}

/// Human error text for stderr: code, message and the next step.
pub fn human_error(error: &ControlError) -> String {
    match error.hint() {
        Some(hint) => format!(
            "失败（{}）：{}\n处理建议：{}",
            error.code(),
            error.message(),
            hint
        ),
        None => format!("失败（{}）：{}", error.code(), error.message()),
    }
}

/// Human summary for one operation.
pub fn summarize(op: ControlOp, data: &Value) -> String {
    match op {
        ControlOp::VmList => vm_list(data),
        ControlOp::VmGet => vm_detail(data),
        ControlOp::VmCreate => machine_change(data, "已创建虚拟机配置（未安装、未启动）"),
        ControlOp::VmUpdate => update_detail(data),
        ControlOp::VmStart => machine_change(data, "已请求启动"),
        ControlOp::VmStop => machine_change(data, "已请求关机"),
        ControlOp::VmRestart => machine_change(data, "已请求来宾内重启（同一进程与代次）"),
        ControlOp::VmPause => machine_change(data, "已请求暂停"),
        ControlOp::VmResume => machine_change(data, "已请求继续"),
        ControlOp::VmMetrics => vm_metrics(data),
        ControlOp::TaskList => task_list(data),
        ControlOp::TaskGet => task_detail(data),
        ControlOp::TaskCancel => task_cancel(data),
        ControlOp::HostInfo => host_info(data),
        ControlOp::HostCapabilities => capabilities(data),
        ControlOp::ControlStatus => control_status(data),
        ControlOp::ImageList => image_list(data),
        ControlOp::InstallStatus => install_status(data),
        ControlOp::RuntimeList => runtime_list(data),
        ControlOp::NetworkGet => network_get(data),
        ControlOp::ToolsStatus => tools_status(data),
        ControlOp::VmLogs => vm_logs(data),
        ControlOp::VmDiagnose => vm_diagnose(data),
        ControlOp::ScreenState => screen_state(data),
        ControlOp::ScreenCapture => screen_capture(data),
        ControlOp::ScreenRegion => screen_region(data),
        ControlOp::InputClaim => input_claim(data),
        ControlOp::InputRelease => input_release(data),
        ControlOp::MouseMove
        | ControlOp::MouseClick
        | ControlOp::MouseDrag
        | ControlOp::Scroll
        | ControlOp::KeyPress
        | ControlOp::Hotkey => input_receipt(op, data),
        ControlOp::SnapshotList => snapshot_list(data),
        ControlOp::SnapshotCreate => snapshot_create(data),
        ControlOp::SnapshotCancel => snapshot_cancel(data),
        ControlOp::VmClone => snapshot_clone(data),
        ControlOp::AppList => app_list(data),
        ControlOp::AppLaunch | ControlOp::AppAttach | ControlOp::WindowFocus => {
            app_action(op, data)
        }
        ControlOp::WindowList => window_list(data),
        ControlOp::GuestExec | ControlOp::TerminalCreate => exec_accepted(data),
        ControlOp::TerminalWrite | ControlOp::TerminalClose => exec_action(data),
        ControlOp::TerminalRead => terminal_read(data),
        ControlOp::FileList => file_list(data),
        ControlOp::FileRead | ControlOp::FileDownload => file_read_summary(data),
        ControlOp::FileWrite => file_write_summary(data),
        ControlOp::FileUpload => file_upload_summary(data),
        ControlOp::FileMove => file_move_summary(data),
        ControlOp::RemoteLoginStatus
        | ControlOp::RemoteLoginEnable
        | ControlOp::RemoteLoginVerify
        | ControlOp::RemoteLoginDisable => remote_login_summary(op, data),
    }
}

/// 远程登录结构化操作的人工摘要：必须同时呈现请求受理、服务运行与 SSH 连接
/// 三个独立事实，并在需要系统授权时把唯一最小步骤原样展示。
fn remote_login_summary(op: ControlOp, data: &Value) -> String {
    let action = match op {
        ControlOp::RemoteLoginStatus => "远程登录状态",
        ControlOp::RemoteLoginEnable => "开启远程登录",
        ControlOp::RemoteLoginVerify => "验证 SSH 连接",
        _ => "关闭远程登录",
    };
    let outcome = data["outcome"].as_str().unwrap_or("unknown");
    let service = match data["service_running"].as_bool() {
        Some(true) => "运行",
        Some(false) => "未运行",
        None => "未知",
    };
    let ssh = if data["ssh_connected"].as_bool().unwrap_or(false) {
        "已连接"
    } else if data["ssh_probe"]["ssh_answered"].as_bool().unwrap_or(false) {
        "服务已应答，尚未验证登录"
    } else {
        "未验证连接"
    };
    let changed = match data["changed"].as_bool() {
        Some(true) => "是",
        Some(false) => "否",
        None => "未知",
    };
    let mut text = format!(
        "{action}：{outcome}（受理={}，实际变更={}，服务={service}，SSH={ssh}）",
        data["accepted"].as_bool().unwrap_or(false),
        changed
    );
    if let Some(next) = data["next"].as_str() {
        text.push_str(&format!("\n下一步：{next}"));
    }
    if let Some(step) = data["guidance"].as_array().and_then(|steps| steps.first()) {
        if let Some(title) = step["title"].as_str() {
            text.push_str(&format!("\n需要你本人操作：{title}"));
        }
        if let Some(command) = step["command"].as_str() {
            text.push_str(&format!("\n  {command}"));
        }
    }
    text
}

/// 运行时列表摘要：只显示元数据，不打印任何宿主目录。
fn runtime_list(data: &Value) -> String {
    let runtimes = data
        .get("runtimes")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if runtimes.is_empty() {
        return "没有已登记的运行时；在管理器 → 设置 → 运行环境中导入".to_owned();
    }
    let mut text = format!("已登记运行时：{} 个", runtimes.len());
    for runtime in &runtimes {
        text.push_str(&format!(
            "\n  {}  {} {}  api={}  verified={}",
            runtime
                .get("runtime_id")
                .and_then(Value::as_str)
                .unwrap_or("?"),
            runtime.get("kind").and_then(Value::as_str).unwrap_or("?"),
            runtime
                .get("version")
                .and_then(Value::as_str)
                .unwrap_or("?"),
            runtime.get("api").and_then(Value::as_str).unwrap_or("?"),
            runtime
                .get("verified")
                .and_then(Value::as_bool)
                .unwrap_or(false),
        ));
    }
    text
}

/// 网络与转发事实摘要；配置与启动证据分开标明，不把配置当已监听。
fn network_get(data: &Value) -> String {
    let mode = data
        .get("network")
        .and_then(|network| network.get("mode"))
        .and_then(Value::as_str)
        .unwrap_or("?");
    let forwards = data
        .get("port_forwards")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let forwarding = data.get("forwarding").unwrap_or(&Value::Null);
    let mut text = format!(
        "虚拟机：{}（{}）\n网络模式：{mode}\n配置转发：{} 条",
        data.get("vm_name").and_then(Value::as_str).unwrap_or("?"),
        data.get("state").and_then(Value::as_str).unwrap_or("?"),
        forwards.len()
    );
    for forward in &forwards {
        text.push_str(&format!(
            "\n  {}:{} -> 来宾 {}",
            forward
                .get("host_address")
                .and_then(Value::as_str)
                .unwrap_or("127.0.0.1"),
            forward
                .get("host_port")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            forward
                .get("guest_port")
                .and_then(Value::as_u64)
                .unwrap_or(0),
        ));
    }
    text.push_str(&format!(
        "\n转发事实：{}（usable={}）",
        forwarding
            .get("state_label")
            .and_then(Value::as_str)
            .unwrap_or("未知"),
        forwarding
            .get("usable")
            .and_then(Value::as_bool)
            .unwrap_or(false),
    ));
    if let Some(detail) = forwarding.get("detail").and_then(Value::as_str)
        && !detail.is_empty()
    {
        text.push_str(&format!("\n  {detail}"));
    }
    text
}

/// 互通状态摘要：只显示连接、协商能力与阻断，不输出配对码或密钥。
fn tools_status(data: &Value) -> String {
    let channel = data.get("channel").unwrap_or(&Value::Null);
    let capabilities = channel
        .get("session")
        .and_then(|session| session.get("capabilities"))
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(", ")
        })
        .unwrap_or_default();
    let mut text = format!(
        "Tools：{}（connected={}，listening={}，配对窗口={}）\n已协商能力：{}",
        data.get("vm_name").and_then(Value::as_str).unwrap_or("?"),
        data.get("connected")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        channel
            .get("listening")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        channel
            .get("pairing_window_open")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        if capabilities.is_empty() {
            "未连接或未协商"
        } else {
            &capabilities
        }
    );
    for key in ["exec", "files"] {
        let plane = data.get(key).unwrap_or(&Value::Null);
        text.push_str(&format!(
            "\n{key} 面：enabled={} connected={}",
            plane
                .get("enabled")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            plane
                .get("connected")
                .and_then(Value::as_bool)
                .unwrap_or(false),
        ));
    }
    if let Some(blockers) = data.get("blockers").and_then(Value::as_array)
        && !blockers.is_empty()
    {
        text.push_str(&format!("\n阻断：{} 项", blockers.len()));
        for blocker in blockers {
            text.push_str(&format!(
                "\n  [{}] {}",
                blocker.get("code").and_then(Value::as_str).unwrap_or("?"),
                blocker
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("?"),
            ));
        }
    }
    text
}

/// 已脱敏活动记录摘要。
fn vm_logs(data: &Value) -> String {
    let entries = data
        .get("entries")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if entries.is_empty() {
        return format!(
            "虚拟机「{}」还没有活动记录",
            data.get("vm_name").and_then(Value::as_str).unwrap_or("?")
        );
    }
    let mut text = format!("活动记录：{} 条（仅稳定类型与结果码）", entries.len());
    for entry in &entries {
        text.push_str(&format!(
            "\n  #{} {}  {}（{}）{}",
            entry.get("id").and_then(Value::as_i64).unwrap_or(0),
            entry.get("kind").and_then(Value::as_str).unwrap_or("?"),
            entry
                .get("kind_label")
                .and_then(Value::as_str)
                .unwrap_or("?"),
            entry.get("severity").and_then(Value::as_str).unwrap_or("?"),
            entry
                .get("detail_code")
                .and_then(Value::as_str)
                .map(|code| format!(" [{code}]"))
                .unwrap_or_default(),
        ));
    }
    text
}

/// 聚合诊断摘要：输出已有只读事实，不输出任何宿主路径。
fn vm_diagnose(data: &Value) -> String {
    let engine = data.get("engine").unwrap_or(&Value::Null);
    let storage = data.get("storage").unwrap_or(&Value::Null);
    let runtime = data.get("runtime").unwrap_or(&Value::Null);
    let metrics = data.get("metrics").unwrap_or(&Value::Null);
    let tools = data.get("tools").unwrap_or(&Value::Null);
    let network = data.get("network").unwrap_or(&Value::Null);
    let logs = data.get("logs").unwrap_or(&Value::Null);
    format!(
        "诊断：{}（{}，{}）\n运行引擎：{}\n存储：schema {}，{}，quick_check {}\n运行时：ready={}，bound={}\n资源：available={}（{}）\nTools：connected={}，blockers={}\n网络：{}；转发 {}（usable={}）\n最近活动：{} 条\n说明：{} 只读聚合",
        data.get("vm_name").and_then(Value::as_str).unwrap_or("?"),
        data.get("state").and_then(Value::as_str).unwrap_or("?"),
        data.get("vm_id").and_then(Value::as_str).unwrap_or("?"),
        engine_line(engine),
        storage
            .get("schema_version")
            .and_then(Value::as_i64)
            .unwrap_or(0),
        storage
            .get("journal_mode")
            .and_then(Value::as_str)
            .unwrap_or("?"),
        storage
            .get("quick_check")
            .and_then(Value::as_str)
            .unwrap_or("?"),
        runtime
            .get("ready")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        runtime
            .get("bound")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        metrics
            .get("available")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        metrics
            .get("reason_code")
            .and_then(Value::as_str)
            .unwrap_or("-"),
        tools
            .get("connected")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        tools
            .get("blockers")
            .and_then(Value::as_array)
            .map(Vec::len)
            .unwrap_or(0),
        network
            .get("network")
            .and_then(|item| item.get("mode"))
            .and_then(Value::as_str)
            .unwrap_or("?"),
        network
            .get("forwarding")
            .and_then(|item| item.get("state_label"))
            .and_then(Value::as_str)
            .unwrap_or("?"),
        network
            .get("forwarding")
            .and_then(|item| item.get("usable"))
            .and_then(Value::as_bool)
            .unwrap_or(false),
        logs.get("count").and_then(Value::as_u64).unwrap_or(0),
        data.get("read_only")
            .and_then(Value::as_bool)
            .unwrap_or(false),
    )
}

/// 目录列举摘要：只打印根标识、相对路径与条目名称/类型/大小，不包含宿主路径。
fn file_list(data: &Value) -> String {
    let root = data["root"].as_str().unwrap_or("?");
    let path = data["path"].as_str().unwrap_or("");
    let entries = data["entries"].as_array().cloned().unwrap_or_default();
    let mut text = format!(
        "来宾根 {root}{}：{} 项（truncated={}，skipped={}）",
        if path.is_empty() {
            String::new()
        } else {
            format!("/{path}")
        },
        entries.len(),
        data["truncated"].as_bool().unwrap_or(false),
        data["skipped"].as_u64().unwrap_or(0)
    );
    for entry in &entries {
        text.push_str(&format!(
            "\n  {} {} {}",
            entry["kind"].as_str().unwrap_or("?"),
            entry["name"].as_str().unwrap_or("?"),
            entry["size"].as_u64().unwrap_or(0)
        ));
    }
    text
}

/// 读取/下载分块摘要：只展示游标、大小与摘要，不把内容再次写进日志。
fn file_read_summary(data: &Value) -> String {
    format!(
        "来宾文件 {}/{}：offset={}，next_offset={}，eof={}，size={}，chunk_sha256={}",
        data["root"].as_str().unwrap_or("?"),
        data["path"].as_str().unwrap_or("?"),
        data["offset"].as_u64().unwrap_or(0),
        data["next_offset"].as_u64().unwrap_or(0),
        data["eof"].as_bool().unwrap_or(false),
        data["size"].as_u64().unwrap_or(0),
        data["chunk_sha256"].as_str().unwrap_or("-")
    )
}

/// 原子写入回执摘要。
fn file_write_summary(data: &Value) -> String {
    format!(
        "已写来宾文件 {}/{}：{} 字节，overwritten={}，sha256={}",
        data["root"].as_str().unwrap_or("?"),
        data["path"].as_str().unwrap_or("?"),
        data["bytes"].as_u64().unwrap_or(0),
        data["overwritten"].as_bool().unwrap_or(false),
        data["sha256"].as_str().unwrap_or("-")
    )
}

/// 上传分块/提交回执摘要。
fn file_upload_summary(data: &Value) -> String {
    let committed = data["committed"].as_bool().unwrap_or(false);
    format!(
        "上传来宾文件 {}/{}：{}（已接收 {} 字节，next_offset={}，overwritten={}，sha256={}）",
        data["root"].as_str().unwrap_or("?"),
        data["path"].as_str().unwrap_or("?"),
        if committed {
            "已提交"
        } else {
            "已接收分块"
        },
        data["bytes"].as_u64().unwrap_or(0),
        data["next_offset"].as_u64().unwrap_or(0),
        data["overwritten"].as_bool().unwrap_or(false),
        data["sha256"].as_str().unwrap_or("-")
    )
}

/// 同根移动回执摘要。
fn file_move_summary(data: &Value) -> String {
    format!(
        "已移动来宾文件 {}/{} -> {}：overwritten={}",
        data["root"].as_str().unwrap_or("?"),
        data["from"].as_str().unwrap_or("?"),
        data["to"].as_str().unwrap_or("?"),
        data["overwritten"].as_bool().unwrap_or(false)
    )
}

/// 命令/终端创建摘要：把“已受理”“状态”与“执行结果”分三行说清楚。
///
/// 验收重点：`accepted` 不等于成功。没有 result 时直接写“尚未结束”；有 result
/// 时按 succeeded 写成功/未成功，并列出退出码、截断与输出。
fn exec_accepted(data: &Value) -> String {
    let operation = data["operation"].as_str().unwrap_or("guest_exec");
    let terminal = &data["terminal"];
    let id = terminal["terminal"].as_str().unwrap_or("(未知终端)");
    let state = terminal["state"].as_str().unwrap_or("unknown");
    let program = terminal["program"].as_str().unwrap_or("");
    let accepted = data["accepted"].as_bool().unwrap_or(false);
    let mut text = format!(
        "{}：{}（程序 {program}，终端 {id}，当前状态 {state}）",
        if accepted { "已受理" } else { "未受理" },
        operation
    );
    match data.get("result").filter(|value| !value.is_null()) {
        Some(result) => {
            let succeeded = result["succeeded"].as_bool().unwrap_or(false);
            let exit = result["exit_code"]
                .as_i64()
                .map(|code| code.to_string())
                .unwrap_or_else(|| "无".to_owned());
            let code = result["code"].as_str().unwrap_or("-");
            text.push_str(&format!(
                "\n执行结果：{}（状态 {}，exit={exit}，code={code}，截断={}）",
                if succeeded { "成功" } else { "未成功" },
                result["state"].as_str().unwrap_or("?"),
                result["truncated"].as_bool().unwrap_or(false)
            ));
        }
        None => text.push_str(
            "\n执行结果：尚无终局（已受理不等于执行成功）；用 terminal_read 继续读取状态与输出",
        ),
    }
    if let Some(output) = data.get("output").filter(|value| !value.is_null()) {
        text.push_str(&exec_output_text(output));
    }
    text
}

/// 写入/关闭摘要：只说动作已受理与当前状态，不声称命令已结束。
fn exec_action(data: &Value) -> String {
    let operation = data["operation"].as_str().unwrap_or("terminal");
    let terminal = &data["terminal"];
    let id = terminal["terminal"].as_str().unwrap_or("(未知终端)");
    let state = terminal["state"].as_str().unwrap_or("unknown");
    format!(
        "{} 已受理（终端 {id}，当前状态 {state}）；执行结果用 terminal_read 确认",
        if data["accepted"].as_bool().unwrap_or(false) {
            operation
        } else {
            "未受理"
        }
    )
}

/// 终端读取摘要：带 terminal 时给出状态与增量输出，否则列出终端与审计概要。
fn terminal_read(data: &Value) -> String {
    if let Some(terminal) = data.get("terminal") {
        let id = terminal["terminal"].as_str().unwrap_or("");
        let state = terminal["state"].as_str().unwrap_or("unknown");
        let succeeded = terminal["succeeded"].as_bool().unwrap_or(false);
        let mut text = format!(
            "终端 {id}：状态 {state}（finished={}，succeeded={succeeded}）",
            terminal["finished"].as_bool().unwrap_or(false)
        );
        if let Some(output) = data.get("output") {
            text.push_str(&exec_output_text(output));
        }
        return text;
    }
    let exec = &data["exec"];
    let mut text = format!(
        "来宾命令：{}（已连接={}，已接管={}，运行中 {}）",
        if exec["enabled"].as_bool().unwrap_or(false) {
            "已启用"
        } else {
            "未启用"
        },
        exec["connected"].as_bool().unwrap_or(false),
        exec["taken_over"].as_bool().unwrap_or(false),
        exec["live"].as_u64().unwrap_or(0)
    );
    let terminals = data["terminals"].as_array().cloned().unwrap_or_default();
    if terminals.is_empty() {
        text.push_str("\n终端：无");
    } else {
        for terminal in &terminals {
            text.push_str(&format!(
                "\n终端 {}：{}（{}，owner={}）",
                terminal["terminal"].as_str().unwrap_or(""),
                terminal["state"].as_str().unwrap_or("?"),
                terminal["program"].as_str().unwrap_or(""),
                terminal["owner"].as_str().unwrap_or("-")
            ));
        }
    }
    let audit = data["audit"].as_array().cloned().unwrap_or_default();
    if !audit.is_empty() {
        text.push_str(&format!("\n最近审计（{} 条，参数已脱敏）：", audit.len()));
        for entry in &audit {
            text.push_str(&format!(
                "\n  {} {}（{}，owner={}）",
                entry["program"].as_str().unwrap_or("?"),
                entry["args"]
                    .as_array()
                    .map(|args| args
                        .iter()
                        .filter_map(|arg| arg.as_str())
                        .collect::<Vec<_>>()
                        .join(" "))
                    .unwrap_or_default(),
                entry["state"].as_str().unwrap_or("?"),
                entry["owner"].as_str().unwrap_or("-")
            ));
        }
    }
    text
}

/// 输出分块与游标。
fn exec_output_text(output: &Value) -> String {
    let mut text = String::new();
    if let Some(chunks) = output["chunks"].as_array() {
        for chunk in chunks {
            let stream = chunk["stream"].as_str().unwrap_or("stdout");
            let data = chunk["data"].as_str().unwrap_or_default();
            text.push_str(&format!(
                "\n[{stream} #{seq}] {data}",
                seq = chunk["seq"].as_u64().unwrap_or(0)
            ));
        }
    }
    text.push_str(&format!(
        "\n(next_seq={}，finished={}，truncated={})",
        output["next_seq"].as_u64().unwrap_or(0),
        output["finished"].as_bool().unwrap_or(false),
        output["truncated"].as_bool().unwrap_or(false)
    ));
    text
}

/// 应用目录与两个启动分组的摘要。
///
/// 先写适配器与“是否实机验证”，再写目录：未接入时用户看到的必须是原因，而不是
/// 一个看起来为空但似乎可用的列表。不打印图标字节与宿主路径。
fn app_list(data: &Value) -> String {
    let running = data
        .get("running")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let mut text = format!(
        "虚拟机：{}（{}）\n目录来源：{}（{}）",
        data.get("vm_name").and_then(Value::as_str).unwrap_or("?"),
        if running { "运行中" } else { "未运行" },
        data.get("adapter_label")
            .and_then(Value::as_str)
            .unwrap_or("?"),
        if data
            .get("verified")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            "已实机验证"
        } else {
            "未实机验证"
        }
    );
    if let Some(detail) = data.get("adapter_detail").and_then(Value::as_str) {
        text.push_str(&format!("\n原因：{detail}"));
    }
    let groups = data
        .get("groups")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    for group in &groups {
        let label = group.get("label").and_then(Value::as_str).unwrap_or("?");
        let entries = group
            .get("entries")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        text.push_str(&format!("\n{label}（{}）：", entries.len()));
        if entries.is_empty() {
            text.push_str("未添加应用");
        }
        for entry in &entries {
            text.push_str(&format!(
                "\n  {} {}\n    {}",
                if entry
                    .get("running")
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
                {
                    "●"
                } else {
                    "○"
                },
                entry.get("name").and_then(Value::as_str).unwrap_or("?"),
                entry
                    .get("bundle_id")
                    .and_then(Value::as_str)
                    .unwrap_or("?")
            ));
            if !entry
                .get("present")
                .and_then(Value::as_bool)
                .unwrap_or(true)
            {
                text.push_str(" · 目录中未找到");
            }
        }
    }
    let entries = data
        .get("entries")
        .and_then(Value::as_array)
        .map(Vec::len)
        .unwrap_or(0);
    let windows = data
        .get("window_count")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    text.push_str(&format!(
        "\n可添加应用：{entries} 个 · 代理窗口：{windows} 个"
    ));
    text
}

/// 一次启动/附着/聚焦的摘要。
///
/// 这里必须把“窗口状态”与“来宾事实”分开写：`status=accepted` 不代表应用没启动，
/// 只是工作台还没确认窗口；`step`/`launched` 才是启动事实。
fn app_action(op: ControlOp, data: &Value) -> String {
    let action = match op {
        ControlOp::AppLaunch => "启动应用",
        ControlOp::AppAttach => "附着窗口",
        ControlOp::WindowFocus => "聚焦窗口",
        _ => "应用操作",
    };
    let mut text = format!(
        "{action}：{}",
        data.get("status_label")
            .and_then(Value::as_str)
            .unwrap_or("?")
    );
    text.push_str(&format!(
        "\n计划：{} · 启动：{} · 复用：{}",
        data.get("step").and_then(Value::as_str).unwrap_or("?"),
        if data
            .get("launched")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            "是（适配器报告已启动）"
        } else {
            "否"
        },
        if data.get("reused").and_then(Value::as_bool).unwrap_or(false) {
            "是"
        } else {
            "否"
        }
    ));
    if let Some(window) = data.get("window") {
        text.push_str(&format!(
            "\n窗口：{}（{}）键 {} · 阶段 {}",
            window.get("name").and_then(Value::as_str).unwrap_or("?"),
            window
                .get("bundle_id")
                .and_then(Value::as_str)
                .unwrap_or("?"),
            window.get("key").and_then(Value::as_u64).unwrap_or(0),
            window.get("phase").and_then(Value::as_str).unwrap_or("?")
        ));
    }
    if let Some(presentation) = data.get("presentation") {
        text.push_str(&format!(
            "\n展示请求 #{}：{} · {} · 请求者 {}",
            presentation
                .get("request_id")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            presentation
                .get("status")
                .and_then(Value::as_str)
                .unwrap_or("?"),
            presentation
                .get("kind")
                .and_then(Value::as_str)
                .unwrap_or("?"),
            presentation
                .get("requested_by")
                .and_then(Value::as_str)
                .unwrap_or("?")
        ));
        if let Some(detail) = presentation.get("detail").and_then(Value::as_str) {
            text.push_str(&format!("\n原因：{detail}"));
        }
    }
    if let Some(notice) = data.get("notice").and_then(Value::as_str) {
        text.push_str(&format!("\n{notice}"));
    }
    if data
        .get("pending")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        text.push_str("\n工作台尚未确认展示；打开 TaoVM 工作台后用 window list 复查");
    }
    text
}

/// 代理窗口列表。`presentation` 是工作台回报的展示状态，不打印像素或路径。
fn window_list(data: &Value) -> String {
    let windows = data
        .get("windows")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if windows.is_empty() {
        return format!(
            "没有代理窗口（目录来源：{}）\n先 app open --standalone 或 app attach 创建独立窗口",
            data.get("adapter_label")
                .and_then(Value::as_str)
                .unwrap_or("?")
        );
    }
    let mut text = format!(
        "代理窗口：{} 个（目录来源：{}）",
        windows.len(),
        data.get("adapter_label")
            .and_then(Value::as_str)
            .unwrap_or("?")
    );
    for window in &windows {
        let presentation = window
            .get("presentation")
            .and_then(|value| value.get("status"))
            .and_then(Value::as_str)
            .unwrap_or("未请求展示");
        text.push_str(&format!(
            "\n  键 {} · {}（{}）· {} · {}{}{}",
            window.get("key").and_then(Value::as_u64).unwrap_or(0),
            window.get("name").and_then(Value::as_str).unwrap_or("?"),
            window
                .get("bundle_id")
                .and_then(Value::as_str)
                .unwrap_or("?"),
            window.get("phase").and_then(Value::as_str).unwrap_or("?"),
            presentation,
            if window
                .get("focused")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                " · 已聚焦"
            } else {
                ""
            },
            if window
                .get("input_ready")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                " · 可输入"
            } else {
                ""
            }
        ));
        if let Some(failure) = window.get("failure").and_then(Value::as_str) {
            text.push_str(&format!(" · 采集失败 {failure}"));
        }
    }
    text
}

/// 控制台状态。分开写“能看”与“能写”，因为两者在接管/失焦时是真的分开的。
fn screen_state(data: &Value) -> String {
    let mut text = format!(
        "虚拟机：{}（{}）\n",
        data.get("vm_name").and_then(Value::as_str).unwrap_or("?"),
        data.get("state_label")
            .and_then(Value::as_str)
            .unwrap_or("?")
    );
    text.push_str(&format!(
        "控制台：{}（会话 {}，启动代次 {}）\n",
        if data
            .get("attached")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            "已连接唯一 QMP"
        } else {
            "未连接"
        },
        data.get("session").and_then(Value::as_u64).unwrap_or(0),
        data.get("generation").and_then(Value::as_u64).unwrap_or(0)
    ));
    text.push_str(&format!(
        "阶段：{}\n",
        data.get("phase").and_then(Value::as_str).unwrap_or("?")
    ));
    match data.get("frame") {
        Some(frame) => text.push_str(&format!(
            "最新帧：{}x{} · 序号 {} · {} 毫秒前\n",
            frame.get("width").and_then(Value::as_u64).unwrap_or(0),
            frame.get("height").and_then(Value::as_u64).unwrap_or(0),
            frame.get("seq").and_then(Value::as_u64).unwrap_or(0),
            frame.get("age_ms").and_then(Value::as_u64).unwrap_or(0)
        )),
        None => text.push_str("最新帧：暂无（先确认阶段已进入图形控制台）\n"),
    }
    text.push_str(&format!(
        "绝对指针：{}\n观察：{}\n键鼠写入：{}",
        if data
            .get("absolute_pointer")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            "支持"
        } else {
            "不支持（只能键盘）"
        },
        if data
            .get("can_observe")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            "可用"
        } else {
            "不可用"
        },
        if data
            .get("taken_over")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            "已被用户接管（AI 不能写入）".to_owned()
        } else {
            match data.get("writer") {
                Some(writer) => format!(
                    "{}（{}）持有，租约 {}，空闲 {} 毫秒{}",
                    writer.get("label").and_then(Value::as_str).unwrap_or("?"),
                    writer.get("kind").and_then(Value::as_str).unwrap_or("?"),
                    writer
                        .get("lease_id")
                        .and_then(Value::as_str)
                        .unwrap_or("?"),
                    writer.get("idle_ms").and_then(Value::as_u64).unwrap_or(0),
                    if writer
                        .get("holding")
                        .and_then(Value::as_bool)
                        .unwrap_or(false)
                    {
                        "，连接保持中"
                    } else {
                        ""
                    }
                ),
                None => "无人持有（只有用户可以写入）".to_owned(),
            }
        }
    ));
    if let Some(ended) = data.get("ended").and_then(Value::as_str) {
        text.push_str(&format!("\n结束原因：{ended}"));
    }
    if let Some(error) = data.get("last_error") {
        text.push_str(&format!(
            "\n最近错误：{}（{}）",
            error.get("code").and_then(Value::as_str).unwrap_or("?"),
            error.get("message").and_then(Value::as_str).unwrap_or("")
        ));
    }
    text.push_str(&format!(
        "\n画面来源：{}（已验证真实桌面：否）",
        data.get("pixel_source")
            .and_then(Value::as_str)
            .unwrap_or("?")
    ));
    text
}

/// 截图回执。绝不打印 base64：终端记录与日志不应出现画面内容。
fn screen_capture(data: &Value) -> String {
    let frame = data.get("frame");
    let width = frame
        .and_then(|frame| frame.get("width"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let height = frame
        .and_then(|frame| frame.get("height"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let seq = frame
        .and_then(|frame| frame.get("seq"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let session = frame
        .and_then(|frame| frame.get("session"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let age = frame
        .and_then(|frame| frame.get("age_ms"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let bytes = data
        .get("image")
        .and_then(|image| image.get("bytes"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    format!(
        "已取到 {width}x{height} 画面（会话 {session} · 帧 {seq} · {age} 毫秒前）\nPNG：{bytes} 字节，画面来源 QMP screendump 单帧"
    )
}

/// 局部截图回执：写明原图尺寸、区域原点/尺寸与输入坐标关系，绝不打印 base64。
///
/// 为什么要把换算写进人类输出：局部图看起来是一张完整小图，不说明原点很容易让
/// 人把局部坐标直接当成 `vm input` 坐标。这里固定给出 frame_seq 与
/// `(region.x + rx, region.y + ry)` 关系，终端输出就能独立自解释。
fn screen_region(data: &Value) -> String {
    let frame = data.get("frame");
    let frame_width = frame
        .and_then(|frame| frame.get("width"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let frame_height = frame
        .and_then(|frame| frame.get("height"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let seq = frame
        .and_then(|frame| frame.get("seq"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let session = frame
        .and_then(|frame| frame.get("session"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let age = frame
        .and_then(|frame| frame.get("age_ms"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let region = data.get("region");
    let x = region
        .and_then(|region| region.get("x"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let y = region
        .and_then(|region| region.get("y"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let width = region
        .and_then(|region| region.get("width"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let height = region
        .and_then(|region| region.get("height"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let bytes = data
        .get("image")
        .and_then(|image| image.get("bytes"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    format!(
        "已取到区域 {width}x{height}（原图 {frame_width}x{frame_height}，原点 ({x}, {y})；会话 {session} · 帧 {seq} · {age} 毫秒前）\nPNG：{bytes} 字节，只含所选区域；帧标记与原图坐标仍用于输入（局部图 ({x}+rx, {y}+ry) 对应输入坐标）"
    )
}

/// 取权回执：只说明“已持有”，不暴露令牌。
fn input_claim(data: &Value) -> String {
    let lease = data.get("lease");
    let mut text = format!(
        "已取得键鼠写入权：租约 {} · 会话 {} · 帧 {}",
        lease
            .and_then(|lease| lease.get("lease_id"))
            .and_then(Value::as_str)
            .unwrap_or("?"),
        lease
            .and_then(|lease| lease.get("session"))
            .and_then(Value::as_u64)
            .unwrap_or(0),
        lease
            .and_then(|lease| lease.get("frame_seq"))
            .and_then(Value::as_u64)
            .unwrap_or(0)
    );
    if data.get("release_warning").is_some() {
        text.push_str("\n上一个目标的按键释放未获确认，见 release_warning");
    }
    text
}

/// 释放回执：区分“已释放”与“释放未确认”。
fn input_release(data: &Value) -> String {
    if data.get("released").is_none() {
        return "当前没有持有键鼠写入权，无需释放".to_owned();
    }
    let mut text = "已交回键鼠写入权".to_owned();
    text.push_str(
        if data
            .get("release_acknowledged")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            "，并释放按住的键"
        } else {
            "；释放回执未确认，请用 vm screen 核对"
        },
    );
    text
}

/// 单条键鼠回执。只有真实发生的动作才写出来，不把“尝试”写成“完成”。
fn input_receipt(op: ControlOp, data: &Value) -> String {
    let mut text = format!(
        "已发送 {}（会话 {} · 帧 {}）",
        match op {
            ControlOp::MouseMove => "指针移动",
            ControlOp::MouseClick => "单击",
            ControlOp::MouseDrag => "拖拽",
            ControlOp::Scroll => "滚轮",
            ControlOp::KeyPress => "按键",
            _ => "组合键",
        },
        data.get("session").and_then(Value::as_u64).unwrap_or(0),
        data.get("frame_seq").and_then(Value::as_u64).unwrap_or(0)
    );
    if let Some(point) = data.get("pointer_guest").and_then(Value::as_array) {
        let x = point.first().and_then(Value::as_u64).unwrap_or(0);
        let y = point.get(1).and_then(Value::as_u64).unwrap_or(0);
        text.push_str(&format!("\n来宾像素位置：({x}, {y})"));
    }
    text
}

/// Table of machines. Uses the full id on its own line so a copy-paste target
/// cannot be confused by a shortened prefix.
fn vm_list(data: &Value) -> String {
    let machines = data
        .get("machines")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if machines.is_empty() {
        let mut text = "还没有虚拟机；用 vm create 创建配置".to_owned();
        text.push_str(&issues_text(data));
        return text;
    }
    let mut text = format!("共 {} 台虚拟机：", machines.len());
    for machine in &machines {
        text.push_str(&format!(
            "\n  {}  {}\n    {} · {} · {} 核 / {} MiB / {} GiB · 修订 {} · 支持级别 {}",
            machine.get("name").and_then(Value::as_str).unwrap_or("?"),
            machine
                .get("state_label")
                .and_then(Value::as_str)
                .unwrap_or("?"),
            machine
                .get("guest")
                .and_then(|guest| guest.get("label"))
                .and_then(Value::as_str)
                .unwrap_or("?"),
            machine.get("id").and_then(Value::as_str).unwrap_or("?"),
            machine
                .get("cpu_count")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            machine
                .get("memory_mib")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            machine.get("disk_gib").and_then(Value::as_u64).unwrap_or(0),
            machine.get("revision").and_then(Value::as_u64).unwrap_or(0),
            machine
                .get("support")
                .and_then(|support| support.get("label"))
                .and_then(Value::as_str)
                .unwrap_or("?"),
        ));
        let pending = machine
            .get("pending_changes")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        if pending > 0 {
            text.push_str(&format!(" · {pending} 项待下次启动生效"));
        }
        if let Some(tasks) = machine.get("tasks")
            && tasks.get("total").and_then(Value::as_u64).unwrap_or(0) > 0
        {
            text.push_str(&format!(
                " · 任务 {} 个（排队 {} / 运行 {} / 中断 {}）",
                tasks.get("total").and_then(Value::as_u64).unwrap_or(0),
                tasks.get("queued").and_then(Value::as_u64).unwrap_or(0),
                tasks.get("running").and_then(Value::as_u64).unwrap_or(0),
                tasks
                    .get("interrupted")
                    .and_then(Value::as_u64)
                    .unwrap_or(0),
            ));
        }
    }
    text.push_str(&issues_text(data));
    text
}

/// Damaged records are listed, never silently filtered out.
fn issues_text(data: &Value) -> String {
    let issues = data
        .get("issues")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if issues.is_empty() {
        return String::new();
    }
    let mut text = format!("\n注意：{} 条记录无法读取：", issues.len());
    for issue in issues {
        text.push_str(&format!(
            "\n  {}  {}",
            issue.get("vm_id").and_then(Value::as_str).unwrap_or("?"),
            issue.get("message").and_then(Value::as_str).unwrap_or("?"),
        ));
    }
    text
}

/// Full machine record: the fields an operator checks before changing anything.
fn vm_detail(data: &Value) -> String {
    let spec = data.get("spec").unwrap_or(data);
    let mut text = String::new();
    text.push_str(&format!(
        "虚拟机：{}\n  标识：{}\n  状态：{}\n  系统：{} {}\n  处理器：{} 核\n  内存：{} MiB\n  磁盘：{} GiB\n  网络：{}\n  修订：{}\n  代次：{}\n  运行时绑定：{}",
        spec.get("name").and_then(Value::as_str).unwrap_or("?"),
        data.get("id").and_then(Value::as_str).unwrap_or("?"),
        observed_label(data),
        spec.get("guest")
            .and_then(|guest| guest.get("family"))
            .and_then(Value::as_str)
            .unwrap_or("?"),
        spec.get("guest")
            .and_then(|guest| guest.get("arch"))
            .and_then(Value::as_str)
            .unwrap_or("?"),
        spec.get("cpu_count").and_then(Value::as_u64).unwrap_or(0),
        spec.get("memory_mib").and_then(Value::as_u64).unwrap_or(0),
        spec.get("disk_gib").and_then(Value::as_u64).unwrap_or(0),
        spec.get("network")
            .and_then(|network| network.get("mode"))
            .and_then(Value::as_str)
            .unwrap_or("?"),
        data.get("revision").and_then(Value::as_u64).unwrap_or(0),
        data.get("generation").and_then(Value::as_u64).unwrap_or(0),
        if data
            .get("runtime_bound")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            "已绑定"
        } else {
            "未绑定（未安装运行时）"
        },
    ));
    if let Some(pending) = data
        .get("pending")
        .and_then(|pending| pending.get("changes"))
        && pending.as_array().is_some_and(|items| !items.is_empty())
    {
        text.push_str(&format!(
            "\n  待下次启动生效：{} 项",
            pending.as_array().map(Vec::len).unwrap_or(0)
        ));
    }
    let operations = data
        .get("operations")
        .and_then(Value::as_array)
        .map(Vec::len)
        .unwrap_or(0);
    if operations > 0 {
        text.push_str(&format!(
            "\n  任务记录：{operations} 个（用 task list 查看）"
        ));
    }
    text
}

/// 资源监控摘要。只打印真实字段；没有值时只打印原因与新鲜度说明。
///
/// 为什么单独写：`vm_metrics` 的“没有数值”是正常结果（未运行/尚未采样/窗口
/// 未打开），不能走失败路径，也不能打印 0%。
fn vm_metrics(data: &Value) -> String {
    let mut text = format!(
        "虚拟机：{}（{}）",
        data.get("vm_name").and_then(Value::as_str).unwrap_or("?"),
        data.get("vm_id").and_then(Value::as_str).unwrap_or("?")
    );
    let available = data
        .get("available")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if !available {
        text.push_str(&format!(
            "\n资源：无可用采样（{}）",
            data.get("reason_code")
                .and_then(Value::as_str)
                .unwrap_or("no_sample")
        ));
        if let Some(reason) = data.get("reason").and_then(Value::as_str) {
            text.push_str(&format!("\n原因：{reason}"));
        }
        return text;
    }
    let metrics = data.get("metrics").unwrap_or(&Value::Null);
    let cpu = metrics
        .get("cpu_percent")
        .and_then(Value::as_f64)
        .map(|value| format!("{value:.1}%"))
        .unwrap_or_else(|| "—（首个采样点）".to_owned());
    text.push_str(&format!(
        "\n处理器：{cpu}（单核口径，可超 100%）\n内存：{}\n磁盘 I/O：读 {} · 写 {}",
        metrics
            .get("memory_bytes")
            .and_then(Value::as_u64)
            .map(format_bytes)
            .unwrap_or_else(|| "—".to_owned()),
        metrics
            .get("disk_read_bytes")
            .and_then(Value::as_u64)
            .map(format_bytes)
            .unwrap_or_else(|| "—".to_owned()),
        metrics
            .get("disk_written_bytes")
            .and_then(Value::as_u64)
            .map(format_bytes)
            .unwrap_or_else(|| "—".to_owned()),
    ));
    if let Some(age) = metrics.get("age_ms").and_then(Value::as_i64) {
        text.push_str(&format!(
            "\n采样：{} · pid {} · 代次 {}",
            age_label(age),
            metrics.get("pid").and_then(Value::as_u64).unwrap_or(0),
            metrics
                .get("generation")
                .and_then(Value::as_u64)
                .unwrap_or(0)
        ));
    }
    text
}

/// 字节数的紧凑人类可读形式（1024 进位，保留一位小数）。
fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut value = bytes as f64;
    let mut unit = 0usize;
    while value >= 1024.0 && unit + 1 < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

/// 采样年龄。超过一秒不显示“0 秒前”，让用户看到真实的新鲜度。
fn age_label(millis: i64) -> String {
    let millis = millis.max(0);
    if millis < 1_000 {
        format!("{millis} 毫秒前")
    } else if millis < 60_000 {
        format!("{} 秒前", millis / 1_000)
    } else {
        format!("{} 分钟前", millis / 60_000)
    }
}

/// Create/start/stop/pause/resume share one shape: a message plus the machine.
fn machine_change(data: &Value, headline: &str) -> String {
    let machine = data.get("machine").unwrap_or(data);
    let mut text = format!(
        "{headline}：{}\n  标识：{}\n  当前状态：{}",
        machine.get("name").and_then(Value::as_str).unwrap_or("?"),
        machine.get("id").and_then(Value::as_str).unwrap_or("?"),
        observed_label(machine),
    );
    if let Some(applied) = data
        .get("applied_pending")
        .and_then(Value::as_array)
        .filter(|items| !items.is_empty())
    {
        text.push_str(&format!("\n  本次生效的待改项：{}", applied.len()));
    }
    if let Some(generation) = data.get("generation").and_then(Value::as_u64) {
        text.push_str(&format!("\n  运行代次：{generation}"));
    }
    text
}

/// Update result: which fields applied now and which wait for the next start.
fn update_detail(data: &Value) -> String {
    let mut text = machine_change(data, "已保存虚拟机配置修改");
    if let Some(outcomes) = data.get("outcomes").and_then(Value::as_array) {
        for outcome in outcomes {
            text.push_str(&format!(
                "\n  · {}：{}（{}）",
                outcome.get("field").and_then(Value::as_str).unwrap_or("?"),
                if outcome
                    .get("applied")
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
                {
                    "已生效"
                } else {
                    "已记录待生效"
                },
                outcome.get("effect").and_then(Value::as_str).unwrap_or("?"),
            ));
        }
    }
    text
}

/// Tasks across machines, or one machine's tasks.
fn task_list(data: &Value) -> String {
    let tasks = data
        .get("tasks")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if tasks.is_empty() {
        return "没有任务记录".to_owned();
    }
    let mut text = format!("共 {} 个任务：", tasks.len());
    for entry in &tasks {
        let task = entry.get("task").unwrap_or(&Value::Null);
        text.push_str(&format!(
            "\n  {}  {}  {}（{}）  {}%",
            entry.get("vm_name").and_then(Value::as_str).unwrap_or("?"),
            task.get("id").and_then(Value::as_str).unwrap_or("?"),
            task.get("status").and_then(Value::as_str).unwrap_or("?"),
            task.get("stage").and_then(Value::as_str).unwrap_or("?"),
            task.get("progress").and_then(Value::as_u64).unwrap_or(0),
        ));
    }
    text
}

/// One task with kind/stage/status/progress for `task get`.
fn task_detail(data: &Value) -> String {
    let task = data.get("task").unwrap_or(&Value::Null);
    format!(
        "任务：{}\n  虚拟机：{}（{}）\n  类型：{}\n  阶段：{}\n  状态：{}\n  进度：{}%\n  可取消：{}",
        task.get("id").and_then(Value::as_str).unwrap_or("?"),
        data.get("vm_name").and_then(Value::as_str).unwrap_or("?"),
        data.get("vm_id").and_then(Value::as_str).unwrap_or("?"),
        task.get("kind").and_then(Value::as_str).unwrap_or("?"),
        task.get("stage").and_then(Value::as_str).unwrap_or("?"),
        task.get("status").and_then(Value::as_str).unwrap_or("?"),
        task.get("progress").and_then(Value::as_u64).unwrap_or(0),
        task.get("cancellable")
            .and_then(Value::as_bool)
            .unwrap_or(false),
    )
}

/// Cancellation acknowledgement: reports the recorded intent and the resulting
/// status, never "cancelled and finished".
fn task_cancel(data: &Value) -> String {
    let task = data.get("operation").unwrap_or(&Value::Null);
    format!(
        "已记录取消意图：任务 {} 现在为 {}；执行器会在安全检查点停止",
        task.get("id").and_then(Value::as_str).unwrap_or("?"),
        task.get("status").and_then(Value::as_str).unwrap_or("?"),
    )
}

/// Image catalog summary. The absolute path is not part of the answer; the id,
/// trust state and usage are what a caller needs to pick or explain a medium.
fn image_list(data: &Value) -> String {
    let images = data
        .get("images")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if images.is_empty() {
        return "镜像库为空；在管理器 → 镜像库中导入本地镜像".to_owned();
    }
    let mut text = format!("镜像库：{} 个引用", images.len());
    for image in &images {
        let architectures = image
            .get("architectures")
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>()
                    .join("/")
            })
            .unwrap_or_default();
        text.push_str(&format!(
            "\n  #{} {}  {} {}  {}  {}",
            image
                .get("reference_id")
                .and_then(Value::as_i64)
                .unwrap_or(0),
            image
                .get("display_name")
                .and_then(Value::as_str)
                .unwrap_or("?"),
            image
                .get("product_version")
                .and_then(Value::as_str)
                .unwrap_or("?"),
            architectures,
            image
                .get("trust_label")
                .and_then(Value::as_str)
                .unwrap_or("?"),
            image
                .get("presence_label")
                .and_then(Value::as_str)
                .unwrap_or("?"),
        ));
        if image
            .get("in_use")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            let names = image
                .get("used_by")
                .and_then(Value::as_array)
                .map(|items| {
                    items
                        .iter()
                        .filter_map(|item| item.get("vm_name").and_then(Value::as_str))
                        .collect::<Vec<_>>()
                        .join("、")
                })
                .unwrap_or_default();
            text.push_str(&format!(" · 被 {names} 使用"));
        }
    }
    let issues = data
        .get("issues")
        .and_then(Value::as_array)
        .map(Vec::len)
        .unwrap_or(0);
    if issues > 0 {
        text.push_str(&format!("\n注意：{issues} 条镜像记录无法读取"));
    }
    text
}

/// Install/recovery status. It never says "已安装"; the stage and the next action
/// are the state machine's own words.
fn install_status(data: &Value) -> String {
    let status = data.get("status").unwrap_or(&Value::Null);
    let mut text = format!(
        "虚拟机：{}（{}）\n恢复目录：{}\n阶段：{}\n安装状态：{}\n下一步：{}",
        data.get("vm_name").and_then(Value::as_str).unwrap_or("?"),
        data.get("vm_id").and_then(Value::as_str).unwrap_or("?"),
        if status
            .get("recovery_exists")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            "已准备"
        } else {
            "未准备"
        },
        status
            .get("stage_label")
            .and_then(Value::as_str)
            .unwrap_or("未开始"),
        status
            .get("installation_label")
            .and_then(Value::as_str)
            .unwrap_or("未知"),
        status
            .get("next_action")
            .and_then(Value::as_str)
            .unwrap_or("无"),
    );
    text.push_str(&format!(
        "\n进程对账：{}\n可重新启动/继续：{}",
        status
            .get("reconciliation_detail")
            .and_then(Value::as_str)
            .unwrap_or("无"),
        if status
            .get("may_launch")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            "是"
        } else {
            "否（需先处理对账结果）"
        },
    ));
    if status
        .get("active")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        text.push_str("\n本进程内安装任务：运行中（可在机器页面取消）");
    }
    if let Some(retry) = status.get("retry").filter(|value| !value.is_null()) {
        text.push_str(&format!(
            "\n重试提议：第 {} 次{}（需用户确认，可能再次擦写系统盘）",
            retry
                .get("next_attempt")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            retry.get("phase").and_then(Value::as_str).unwrap_or("?"),
        ));
    }
    text.push_str("\n控制接口不提供 install_start/install_retry：安装与破坏性重试必须由用户在机器页面逐项确认");
    text
}

/// Manager and authorization overview. No host paths: they belong to the manager
/// window, not to a transcript.
fn host_info(data: &Value) -> String {
    let engine = data.get("engine").unwrap_or(&Value::Null);
    let mut text = format!(
        "管理器：{} {}（协议 {}）\n宿主：{}\n存储：{} 台虚拟机，schema {}，{}，quick_check {}",
        data.get("server")
            .and_then(|server| server.get("name"))
            .and_then(Value::as_str)
            .unwrap_or("?"),
        data.get("server")
            .and_then(|server| server.get("version"))
            .and_then(Value::as_str)
            .unwrap_or("?"),
        data.get("server")
            .and_then(|server| server.get("protocol"))
            .and_then(Value::as_u64)
            .unwrap_or(0),
        data.get("host_platform")
            .and_then(|platform| platform.get("label"))
            .and_then(Value::as_str)
            .unwrap_or("?"),
        data.get("storage")
            .and_then(|storage| storage.get("machine_count"))
            .and_then(Value::as_u64)
            .unwrap_or(0),
        data.get("storage")
            .and_then(|storage| storage.get("schema_version"))
            .and_then(Value::as_i64)
            .unwrap_or(0),
        data.get("storage")
            .and_then(|storage| storage.get("journal_mode"))
            .and_then(Value::as_str)
            .unwrap_or("?"),
        data.get("storage")
            .and_then(|storage| storage.get("quick_check"))
            .and_then(Value::as_str)
            .unwrap_or("?"),
    );
    text.push_str(&format!("\n运行引擎：{}", engine_line(engine)));
    text.push_str(&format!(
        "\nAI 控制入口：{}\nAI 控制：{}（授权范围：{}）",
        entry_line(data.get("control").unwrap_or(&Value::Null)),
        if data
            .get("control")
            .and_then(|control| control.get("paused"))
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            "用户已接管，写入暂停"
        } else {
            "正常"
        },
        data.get("control")
            .and_then(|control| control.get("scope"))
            .and_then(Value::as_str)
            .unwrap_or("?"),
    ));
    text
}

/// Capability answer: engine truth plus the measured probe headline.
fn capabilities(data: &Value) -> String {
    let mut text = format!(
        "运行引擎：{}",
        engine_line(data.get("engine").unwrap_or(&Value::Null))
    );
    if let Some(report) = data.get("host") {
        let state = report
            .get("host")
            .and_then(|host| host.get("state"))
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        let duration = report
            .get("duration_ms")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        text.push_str(&format!(
            "\n宿主探测：{}（{} ms）",
            probe_state_label(state),
            duration
        ));
        if let Some(reason) = report
            .get("host")
            .and_then(|host| host.get("reason"))
            .and_then(Value::as_str)
        {
            text.push_str(&format!("\n  原因：{reason}"));
        }
        if let Some(advisories) = report.get("advisories").and_then(Value::as_array)
            && !advisories.is_empty()
        {
            text.push_str(&format!("\n兼容性建议：{} 条", advisories.len()));
            for advisory in advisories.iter().take(5) {
                text.push_str(&format!(
                    "\n  · [{}] {}",
                    advisory
                        .get("severity")
                        .and_then(Value::as_str)
                        .unwrap_or("?"),
                    advisory
                        .get("message")
                        .and_then(Value::as_str)
                        .unwrap_or("?"),
                ));
            }
        }
    }
    if let Some(caps) = data.get("capabilities").and_then(Value::as_array) {
        text.push_str(&format!("\n可用操作：{} 个", caps.len()));
    }
    if let Some(withheld) = data.get("withheld").and_then(Value::as_array)
        && !withheld.is_empty()
    {
        text.push_str(&format!(
            "\n按设计不提供：{} 项（见 --json 明细）",
            withheld.len()
        ));
    }
    text
}

/// Authorization overview for `status`.
fn control_status(data: &Value) -> String {
    let mut text = String::new();
    text.push_str(&format!(
        "管理器：{} {}（协议 {}）\n宿主：{}\n运行引擎：{}",
        data.get("server")
            .and_then(|server| server.get("name"))
            .and_then(Value::as_str)
            .unwrap_or("?"),
        data.get("server")
            .and_then(|server| server.get("version"))
            .and_then(Value::as_str)
            .unwrap_or("?"),
        data.get("server")
            .and_then(|server| server.get("protocol"))
            .and_then(Value::as_u64)
            .unwrap_or(0),
        data.get("host_platform")
            .and_then(|platform| platform.get("label"))
            .and_then(Value::as_str)
            .unwrap_or("?"),
        engine_line(data.get("engine").unwrap_or(&Value::Null)),
    ));
    text.push_str(&format!(
        "\nAI 控制入口：{}\nAI 控制：{}\n本次调用：{}（{}）\n授权范围：{}",
        entry_line(data.get("control").unwrap_or(&Value::Null)),
        if data
            .get("control")
            .and_then(|control| control.get("paused"))
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            "用户已接管（写入暂停）"
        } else {
            "正常"
        },
        data.get("caller")
            .and_then(|caller| caller.get("label"))
            .and_then(Value::as_str)
            .unwrap_or("?"),
        data.get("caller")
            .and_then(|caller| caller.get("client_id"))
            .and_then(Value::as_str)
            .unwrap_or("?"),
        data.get("authorization")
            .and_then(|auth| auth.get("scope"))
            .and_then(Value::as_str)
            .unwrap_or("?"),
    ));
    if let Some(clients) = data.get("clients").and_then(Value::as_array) {
        text.push_str(&format!("\n已配对客户端：{} 个", clients.len()));
        for client in clients {
            text.push_str(&format!(
                "\n  {}  {}（{}）",
                client
                    .get("client_id")
                    .and_then(Value::as_str)
                    .unwrap_or("?"),
                client.get("label").and_then(Value::as_str).unwrap_or("?"),
                client.get("kind").and_then(Value::as_str).unwrap_or("?"),
            ));
        }
    }
    if let Some(caps) = data.get("capabilities").and_then(Value::as_array) {
        text.push_str(&format!("\n可用操作：{} 个", caps.len()));
    }
    text
}

/// One line describing whether the AI entry is open.
///
/// The entry state is shown separately from the takeover state: "closed" and
/// "paused" are different user decisions, and collapsing them would hide why a
/// call was refused.
fn entry_line(control: &Value) -> &'static str {
    if control
        .get("enabled")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        "已启用"
    } else {
        "已关闭（需在管理器窗口执行 enable）"
    }
}

/// Engine line for human output: keeps the adapter's own message and hint so a
/// user sees why an action is unavailable.
fn engine_line(engine: &Value) -> String {
    let available = engine
        .get("available")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let message = engine
        .get("message")
        .and_then(Value::as_str)
        .unwrap_or("未报告");
    if available {
        message.to_string()
    } else {
        let hint = engine.get("hint").and_then(Value::as_str).unwrap_or("");
        if hint.is_empty() {
            format!("不可用：{message}")
        } else {
            format!("不可用：{message}（{hint}）")
        }
    }
}

/// Human lifecycle label for either a full record (`observed.state`) or a list
/// summary (`state`). Unknown codes are passed through rather than guessed.
fn observed_label(machine: &Value) -> String {
    machine
        .get("observed")
        .and_then(|observed| observed.get("state"))
        .and_then(Value::as_str)
        .or_else(|| machine.get("state").and_then(Value::as_str))
        .map(|state| match state {
            "STOPPED" => "已关机".to_owned(),
            "STARTING" => "正在启动".to_owned(),
            "RUNNING" => "运行中".to_owned(),
            "PAUSING" => "正在暂停".to_owned(),
            "PAUSED" => "已暂停".to_owned(),
            "RESUMING" => "正在继续".to_owned(),
            "STOPPING" => "正在关机".to_owned(),
            "UNKNOWN" => "状态待确认".to_owned(),
            "CRASHED" => "异常退出".to_owned(),
            other => other.to_owned(),
        })
        .unwrap_or_else(|| "?".to_owned())
}

/// Probe state label from the report's stable codes.
fn probe_state_label(state: &str) -> &'static str {
    match state {
        "available" => "已完成",
        "unavailable" => "不可用",
        "unknown" => "未确认",
        _ => "未知",
    }
}

/// 快照库的人类可读输出。
///
/// 为什么把阻断项放在列表前面：快照页的主要问题是“为什么现在不能拍”，只列出已有
/// 条目会让用户以为按钮坏了。条目保留完整标识，便于直接用于 retry_of。
fn snapshot_list(data: &Value) -> String {
    let mut text = String::new();
    let ready = data.get("ready").and_then(Value::as_bool).unwrap_or(false);
    text.push_str(if ready {
        "\n状态：当前可以创建停机一致性快照"
    } else {
        "\n状态：当前无法创建快照"
    });
    if let Some(entries) = data.get("blockers").and_then(Value::as_array) {
        for blocker in entries {
            let message = blocker.get("message").and_then(Value::as_str).unwrap_or("");
            let hint = blocker.get("hint").and_then(Value::as_str).unwrap_or("");
            text.push_str(&format!("\n  阻断：{message}"));
            if !hint.is_empty() {
                text.push_str(&format!("\n    下一步：{hint}"));
            }
        }
    }
    if let Some(entries) = data.get("entries").and_then(Value::as_array) {
        text.push_str(&format!("\n快照：{} 个", entries.len()));
        for entry in entries {
            text.push_str(&format!(
                "\n  {}  {}  {} GiB（写入 {}）  {}",
                entry.get("label").and_then(Value::as_str).unwrap_or("?"),
                entry
                    .get("state_label")
                    .and_then(Value::as_str)
                    .unwrap_or("?"),
                bytes_gib(entry.get("disk_bytes").and_then(Value::as_u64).unwrap_or(0)),
                bytes_gib(
                    entry
                        .get("stored_bytes")
                        .and_then(Value::as_u64)
                        .unwrap_or(0)
                ),
                entry
                    .get("snapshot_id")
                    .and_then(Value::as_str)
                    .unwrap_or("?"),
            ));
            if let Some(issue) = entry.get("issue").and_then(Value::as_str) {
                text.push_str(&format!("\n    {issue}"));
            }
            // 已发布但有辅助步骤告警：成功仍成立，提示用户重新校验。
            if let Some(warnings) = entry.get("warnings").and_then(Value::as_array) {
                for warning in warnings {
                    if let Some(warning) = warning.as_str() {
                        text.push_str(&format!("\n    告警：{warning}"));
                    }
                }
            }
            if entry.get("can_retry").and_then(Value::as_bool) == Some(true) {
                text.push_str("\n    可用 snapshot create --vm <id> --retry <snapshot_id> 重试");
            }
        }
    }
    if let Some(issues) = data.get("issues").and_then(Value::as_array)
        && !issues.is_empty()
    {
        text.push_str(&format!(
            "\n目录问题：{} 项（未删除任何条目）",
            issues.len()
        ));
        for issue in issues {
            text.push_str(&format!(
                "\n  {}：{}",
                issue.get("name").and_then(Value::as_str).unwrap_or("?"),
                issue.get("message").and_then(Value::as_str).unwrap_or("?")
            ));
        }
    }
    if let Some(task) = data.get("running").filter(|value| !value.is_null()) {
        text.push_str(&format!("\n正在复制：{}", snapshot_task_line(task)));
    }
    // 上一条终态必须显示：受理之后被门禁拒绝时，磁盘上什么都没写，这是唯一能看到
    // “刚才那次到底怎么了”的地方。
    if let Some(last) = data.get("last_run").filter(|value| !value.is_null()) {
        let task_id = last
            .get("task_id")
            .and_then(Value::as_u64)
            .map(|id| format!("#{id} "))
            .unwrap_or_default();
        text.push_str(&format!(
            "\n上一条：{task_id}{} · {} · {}",
            last.get("state_label")
                .and_then(Value::as_str)
                .unwrap_or("?"),
            last.get("phase_label")
                .and_then(Value::as_str)
                .unwrap_or("?"),
            last.get("origin")
                .and_then(Value::as_str)
                .map(|origin| if origin == "desktop" {
                    "工作台"
                } else {
                    "控制入口"
                })
                .unwrap_or("?"),
        ));
        if let Some(message) = last.get("message").and_then(Value::as_str) {
            text.push_str(&format!("\n  {message}"));
        }
        if let Some(hint) = last.get("hint").and_then(Value::as_str) {
            text.push_str(&format!("\n  下一步：{hint}"));
        }
        if last.get("cancel_requested").and_then(Value::as_bool) == Some(true) {
            text.push_str("（由取消/接管停止）");
        }
        text.push_str("\n  说明：这是本进程事实，不跨管理器重启；磁盘上的条目才是持久记录");
    }
    if let Some(limits) = data.get("limits") {
        text.push_str(&format!(
            "\n上限：每机 {} 个快照，同时 {} 个复制，名称 {} 字符",
            limits
                .get("max_per_machine")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            limits
                .get("max_concurrent")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            limits
                .get("label_max_chars")
                .and_then(Value::as_u64)
                .unwrap_or(0),
        ));
    }
    text
}

/// 受理回执：明确“已受理”不等于“已完成”。
fn snapshot_create(data: &Value) -> String {
    let mut text = "已受理快照复制".to_owned();
    if let Some(task) = data.get("task") {
        text.push_str(&format!("：{}", snapshot_task_line(task)));
    }
    if let Some(next) = data.get("next").and_then(Value::as_str) {
        text.push_str(&format!("\n{next}"));
    }
    text
}

/// 取消回执：说明在哪里生效、现场如何保留。
fn snapshot_cancel(data: &Value) -> String {
    let mut text = "已请求取消快照复制".to_owned();
    if let Some(task) = data.get("task") {
        text.push_str(&format!("：{}", snapshot_task_line(task)));
    }
    if let Some(next) = data.get("next").and_then(Value::as_str) {
        text.push_str(&format!("\n{next}"));
    }
    text
}

/// 克隆受理回执：明确“受理不等于完成”，并指出终态字段。
fn snapshot_clone(data: &Value) -> String {
    let mut text = "已受理克隆".to_owned();
    if let Some(task) = data.get("task") {
        text.push_str(&format!("：{}", snapshot_task_line(task)));
    }
    if let Some(next) = data.get("next").and_then(Value::as_str) {
        text.push_str(&format!("\n{next}"));
    }
    text
}

/// 一行任务描述：入口 + 阶段 + 已写入量。`bytes_total` 为 0 时只说阶段，不编造百分比。
fn snapshot_task_line(task: &Value) -> String {
    let origin = match task.get("origin").and_then(Value::as_str) {
        Some("desktop") => "工作台",
        _ => "控制入口",
    };
    let phase = task
        .get("phase_label")
        .and_then(Value::as_str)
        .unwrap_or("?");
    let kind = task
        .get("task_kind_label")
        .and_then(Value::as_str)
        .unwrap_or("快照任务");
    let task_id = task
        .get("task_id")
        .and_then(Value::as_u64)
        .map(|id| format!("#{id} "))
        .unwrap_or_default();
    let done = task.get("bytes_done").and_then(Value::as_u64).unwrap_or(0);
    let total = task.get("bytes_total").and_then(Value::as_u64).unwrap_or(0);
    let written = task
        .get("written_bytes")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let mut text = if total > 0 {
        format!(
            "{task_id}{kind} · {origin} · {phase} · {:.0}% · 已写入 {:.1} GiB",
            (done as f64 / total as f64) * 100.,
            bytes_gib(written)
        )
    } else {
        format!("{task_id}{kind} · {origin} · {phase}")
    };
    if task.get("cancel_requested").and_then(Value::as_bool) == Some(true) {
        text.push_str(" · 已请求取消");
    }
    text
}

/// 字节转 GiB（一位小数），与快照页的显示口径一致。
fn bytes_gib(bytes: u64) -> f64 {
    bytes as f64 / (1024.0 * 1024.0 * 1024.0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// 端口应答与认证登录是不同事实，未知连接状态不能被摘要包装为已连接。
    #[test]
    fn remote_login_summary_does_not_claim_ssh_login_from_banner() {
        let unanswered = summarize(
            ControlOp::RemoteLoginVerify,
            &json!({
                "outcome": "unreachable", "accepted": true, "service_running": null,
                "ssh_connected": null, "ssh_probe": null
            }),
        );
        assert!(unanswered.contains("SSH=未验证连接"));
        let answered = summarize(
            ControlOp::RemoteLoginVerify,
            &json!({
                "outcome": "ssh_service_answered", "accepted": true, "service_running": true,
                "ssh_connected": null, "ssh_probe": {"ssh_answered": true}
            }),
        );
        assert!(answered.contains("SSH=服务已应答，尚未验证登录"));
        assert!(!answered.contains("SSH=已连接"));
    }

    /// The `--json` envelope is the scripting contract: one line, `ok`, and
    /// either `data` or a structured `error`. A prose-only failure would force
    /// scripts to parse Chinese messages.
    #[test]
    fn json_envelopes_carry_data_or_structured_error() {
        let success = json_success(&json!({"count": 0}));
        let parsed: Value = serde_json::from_str(&success).expect("valid json");
        assert_eq!(parsed["ok"], json!(true));
        assert_eq!(parsed["data"]["count"], json!(0));

        let error = ControlError::new("PAIRING_REQUIRED", "尚未配对")
            .with_hint("运行 taovm-cli pair")
            .retryable(false);
        let failure = json_failure(&error);
        let parsed: Value = serde_json::from_str(&failure).expect("valid json");
        assert_eq!(parsed["ok"], json!(false));
        assert_eq!(parsed["error"]["code"], json!("PAIRING_REQUIRED"));
        assert_eq!(parsed["error"]["hint"], json!("运行 taovm-cli pair"));

        assert!(human_error(&error).contains("PAIRING_REQUIRED"));
        assert!(human_error(&error).contains("处理建议"));
    }

    /// An empty catalog must say where to add images instead of printing an empty
    /// table with a zero count.
    #[test]
    fn image_list_messages_keep_empty_and_redacted_states_distinct() {
        let empty = summarize(ControlOp::ImageList, &json!({"count": 0, "images": []}));
        assert!(empty.contains("镜像库为空"));

        let one = summarize(
            ControlOp::ImageList,
            &json!({
                "count": 1,
                "images": [{
                    "reference_id": 3,
                    "display_name": "mac.ipsw",
                    "product_version": "27.2.1",
                    "architectures": ["arm64"],
                    "trust_label": "已计算 SHA-256",
                    "presence_label": "可用",
                    "in_use": true,
                    "used_by": [{"vm_name": "开发机"}]
                }]
            }),
        );
        assert!(one.contains("mac.ipsw"));
        assert!(one.contains("被 开发机 使用"));
    }

    /// 受理后被门禁拒绝的尝试必须在人类输出里可见。
    ///
    /// 这是“受理完什么都没发生”缺陷的回归点：磁盘上没有记录时，`last_run` 是唯一
    /// 能看到原因与下一步的地方；输出必须把“本进程事实、不跨重启”一并说清。
    #[test]
    fn snapshot_list_reports_the_last_run() {
        let text = summarize(
            ControlOp::SnapshotList,
            &json!({
                "vm_id": "11111111-1111-4111-8111-111111111111",
                "ready": false,
                "blockers": [],
                "evidence": [],
                "entries": [],
                "issues": [],
                "running": null,
                "last_run": {
                    "vm_id": "11111111-1111-4111-8111-111111111111",
                    "origin": "control",
                    "label": null,
                    "state": "failed",
                    "state_label": "未成功",
                    "snapshot_id": null,
                    "phase": "preparing",
                    "phase_label": "核对来源",
                    "code": "TAOVM_APP_SNAPSHOT_BLOCKED",
                    "message": "这台机器正在运行，来宾可能正在写系统盘",
                    "hint": "先正常关机",
                    "cancel_requested": false,
                    "started_at_ms": 1,
                    "finished_at_ms": 2,
                    "persisted": false
                },
                "limits": {"max_per_machine": 16, "max_concurrent": 2, "label_max_chars": 60}
            }),
        );
        assert!(text.contains("上一条"), "{text}");
        assert!(text.contains("未成功"), "{text}");
        assert!(text.contains("这台机器正在运行"), "{text}");
        assert!(text.contains("先正常关机"), "{text}");
        assert!(text.contains("不跨管理器重启"), "{text}");
    }

    /// Install status must state the control boundary; a caller who reads "尚未准备"
    /// must not conclude the CLI can start the install.
    #[test]
    fn install_status_repeats_the_confirmation_boundary() {
        let text = summarize(
            ControlOp::InstallStatus,
            &json!({
                "vm_id": "11111111-1111-4111-8111-111111111111",
                "vm_name": "安装机",
                "status": {
                    "recovery_exists": false,
                    "stage_label": "尚未准备",
                    "installation_label": "未安装",
                    "next_action": "先在机器页面准备恢复目录",
                    "reconciliation_detail": "尚无恢复目录",
                    "may_launch": false,
                    "active": false
                }
            }),
        );
        assert!(text.contains("尚未准备"));
        assert!(text.contains("需先处理对账结果"));
        assert!(text.contains("不提供 install_start"));
    }

    /// Human machine output names the id and state; the engine gap is passed
    /// through instead of being replaced by a generic "failed".
    #[test]
    fn machine_and_engine_messages_keep_the_real_reason() {
        let list = summarize(
            ControlOp::VmList,
            &json!({
                "machines": [{
                    "id": "11111111-1111-4111-8111-111111111111",
                    "name": "开发机",
                    "state_label": "已关机",
                    "guest": {"label": "macOS ARM64"},
                    "cpu_count": 8,
                    "memory_mib": 16384,
                    "disk_gib": 100,
                    "revision": 2,
                    "support": {"label": "实验性"},
                    "pending_changes": 1,
                    "tasks": {"total": 0, "queued": 0, "running": 0, "interrupted": 0}
                }],
                "issues": []
            }),
        );
        assert!(list.contains("开发机"));
        assert!(list.contains("11111111-1111-4111-8111-111111111111"));
        assert!(list.contains("1 项待下次启动生效"));

        let info = summarize(
            ControlOp::HostInfo,
            &json!({
                "server": {"name": "taovm-manager-host", "version": "0.1.0", "protocol": 2},
                "host_platform": {"label": "Windows x64"},
                "storage": {
                    "machine_count": 0,
                    "schema_version": 1,
                    "journal_mode": "wal",
                    "quick_check": "ok"
                },
                "engine": {
                    "available": false,
                    "message": "尚未接入运行引擎",
                    "hint": "接入运行引擎前，只能读写配置与任务记录"
                },
                "control": {"enabled": false, "paused": false, "scope": "all_machines"}
            }),
        );
        assert!(info.contains("尚未接入运行引擎"));
        assert!(info.contains("已关闭"));
    }

    /// 局部截图的人类输出必须写明原图尺寸、区域矩形与输入坐标关系，且不含 base64。
    #[test]
    fn region_summary_explains_original_coordinates() {
        let text = summarize(
            ControlOp::ScreenRegion,
            &json!({
                "frame": {
                    "session": 3,
                    "seq": 9,
                    "width": 800,
                    "height": 600,
                    "age_ms": 4
                },
                "region": {"x": 10, "y": 20, "width": 30, "height": 40},
                "image": {"mime": "image/png", "bytes": 1234, "base64": "QUJD"}
            }),
        );
        assert!(text.contains("30x40"), "{text}");
        assert!(text.contains("800x600"), "{text}");
        assert!(text.contains("10, 20"), "{text}");
        assert!(text.contains("只含所选区域"), "{text}");
        assert!(text.contains("10+rx"), "{text}");
        assert!(!text.contains("QUJD"), "{text}");
    }

    /// CLI 摘要必须把“已受理”与“执行成功”分开：没有 result 时不得写成功。
    #[test]
    fn exec_summary_separates_acceptance_from_result() {
        let accepted_only = serde_json::json!({
            "accepted": true,
            "operation": "guest_exec",
            "terminal": {
                "terminal": "b0c0d1e2-1111-4222-8333-444455556666",
                "program": "uname",
                "state": "queued",
                "finished": false,
                "succeeded": false
            },
            "result": null,
            "output": null
        });
        let text = summarize(ControlOp::GuestExec, &accepted_only);
        assert!(text.contains("已受理"), "{text}");
        assert!(text.contains("尚无终局"), "{text}");
        assert!(!text.contains("执行结果：成功"), "{text}");

        let failed = serde_json::json!({
            "accepted": true,
            "operation": "guest_exec",
            "terminal": {
                "terminal": "b0c0d1e2-1111-4222-8333-444455556666",
                "program": "uname",
                "state": "exited",
                "finished": true,
                "succeeded": false
            },
            "result": {
                "finished": true,
                "state": "exited",
                "code": null,
                "exit_code": 2,
                "succeeded": false,
                "truncated": false
            },
            "output": {
                "chunks": [{"seq": 1, "stream": "stderr", "data": "boom\n"}],
                "next_seq": 1,
                "finished": true,
                "truncated": false
            }
        });
        let text = summarize(ControlOp::GuestExec, &failed);
        assert!(text.contains("执行结果：未成功"), "{text}");
        assert!(text.contains("exit=2"), "{text}");
        assert!(text.contains("boom"), "{text}");

        let succeeded = serde_json::json!({
            "terminal": {
                "terminal": "b0c0d1e2-1111-4222-8333-444455556666",
                "state": "exited",
                "finished": true,
                "succeeded": true
            },
            "output": {
                "chunks": [{"seq": 1, "stream": "stdout", "data": "Darwin\n"}],
                "next_seq": 1,
                "finished": true,
                "truncated": false
            }
        });
        let text = summarize(ControlOp::TerminalRead, &succeeded);
        assert!(text.contains("succeeded=true"), "{text}");
        assert!(text.contains("Darwin"), "{text}");
    }

    /// 资源查询摘要：没有数值时只写原因，不打印 0%；有数值时带新鲜度。
    #[test]
    fn metrics_summary_keeps_missing_values_visible() {
        let unavailable = summarize(
            ControlOp::VmMetrics,
            &json!({
                "vm_id": "11111111-1111-4111-8111-111111111111",
                "vm_name": "开发机",
                "state": "stopped",
                "available": false,
                "reason_code": "not_running",
                "reason": "虚拟机未运行；没有可归属的引擎进程，不提供资源数值",
                "metrics": null,
            }),
        );
        assert!(unavailable.contains("开发机"));
        assert!(unavailable.contains("not_running"));
        assert!(unavailable.contains("没有可归属的引擎进程"));
        assert!(!unavailable.contains("0.0%"));

        let live = summarize(
            ControlOp::VmMetrics,
            &json!({
                "vm_id": "11111111-1111-4111-8111-111111111111",
                "vm_name": "开发机",
                "state": "running",
                "available": true,
                "reason": null,
                "metrics": {
                    "pid": 4321,
                    "generation": 3,
                    "sampled_at_ms": 1_000,
                    "age_ms": 800,
                    "cpu_percent": 12.34,
                    "cpu_history_percent": [1.0, 12.34],
                    "memory_bytes": 3_221_225_472u64,
                    "disk_read_bytes": 4_194_304,
                    "disk_written_bytes": 2_097_152,
                },
            }),
        );
        assert!(live.contains("12.3%"), "{live}");
        assert!(live.contains("3.0 GiB"), "{live}");
        assert!(live.contains("800 毫秒前"), "{live}");
        assert!(live.contains("pid 4321"), "{live}");

        // 计数器不可读时显示破折号，不能打印 0 B。
        let unknown = summarize(
            ControlOp::VmMetrics,
            &json!({
                "vm_id": "11111111-1111-4111-8111-111111111111",
                "vm_name": "开发机",
                "state": "running",
                "available": true,
                "reason": null,
                "metrics": {
                    "pid": 4321,
                    "generation": 3,
                    "paused": false,
                    "sampled_at_ms": 1_000,
                    "age_ms": 800,
                    "cpu_percent": 0.0,
                    "cpu_history_percent": [0.0],
                    "memory_bytes": null,
                    "disk_read_bytes": null,
                    "disk_written_bytes": null,
                },
            }),
        );
        assert!(unknown.contains("处理器：0.0%"), "{unknown}");
        assert!(unknown.contains("内存：—"), "{unknown}");
        assert!(unknown.contains("读 — · 写 —"), "{unknown}");
        assert!(
            !unknown.contains("0 B"),
            "unknown counters must not print 0 B: {unknown}"
        );
    }

    /// 文件摘要只输出根标识、相对路径与校验信息，不回显任何宿主路径。
    #[test]
    fn file_summaries_are_path_free_and_show_commit_state() {
        let list = summarize(
            ControlOp::FileList,
            &json!({
                "root": "work",
                "path": "docs",
                "entries": [{"name": "a.txt", "kind": "file", "size": 3}],
                "truncated": false,
                "skipped": 0
            }),
        );
        assert!(list.contains("work/docs"), "{list}");
        assert!(list.contains("a.txt"), "{list}");
        let read = summarize(
            ControlOp::FileRead,
            &json!({
                "root": "work",
                "path": "docs/a.txt",
                "offset": 0,
                "next_offset": 3,
                "eof": true,
                "size": 3,
                "chunk_sha256": "abc",
                "data_base64": "YWJj"
            }),
        );
        assert!(read.contains("next_offset=3"), "{read}");
        assert!(!read.contains("YWJj"), "summary must not dump content");
        let uploaded = summarize(
            ControlOp::FileUpload,
            &json!({
                "root": "work",
                "path": "docs/a.bin",
                "upload_id": "11111111-1111-4111-8111-111111111111",
                "next_offset": 6,
                "committed": true,
                "bytes": 6,
                "sha256": "abc",
                "overwritten": false
            }),
        );
        assert!(uploaded.contains("已提交"), "{uploaded}");
        let moved = summarize(
            ControlOp::FileMove,
            &json!({"root": "work", "from": "a", "to": "b", "overwritten": false}),
        );
        assert!(moved.contains("a -> b"), "{moved}");
    }

    /// P15/P16 只读诊断的人类摘要不打印任何宿主路径，并保留关键事实与原因。
    #[test]
    fn diagnostic_summaries_are_path_free() {
        let runtime = summarize(
            ControlOp::RuntimeList,
            &json!({"count": 1, "runtimes": [{"runtime_id": "r1", "kind": "stambha", "version": "preview.3", "api": "0.1.0", "verified": true}]}),
        );
        assert!(runtime.contains("r1"), "{runtime}");
        let network = summarize(
            ControlOp::NetworkGet,
            &json!({
                "vm_name": "机",
                "state": "stopped",
                "network": {"mode": "nat"},
                "port_forwards": [{"host_address": "127.0.0.1", "host_port": 2222, "guest_port": 22}],
                "forwarding": {"state_label": "已确认监听", "usable": true, "detail": "<路径>"}
            }),
        );
        assert!(network.contains("127.0.0.1:2222"), "{network}");
        let tools = summarize(
            ControlOp::ToolsStatus,
            &json!({
                "vm_name": "机",
                "connected": true,
                "channel": {"listening": true, "pairing_window_open": false, "session": {"capabilities": ["guest_exec"]}},
                "exec": {"enabled": true, "connected": true},
                "files": {"enabled": true, "connected": false},
                "blockers": []
            }),
        );
        assert!(tools.contains("guest_exec"), "{tools}");
        let logs = summarize(
            ControlOp::VmLogs,
            &json!({"vm_name": "机", "entries": [{"id": 1, "kind": "machine_created", "kind_label": "虚拟机已创建", "severity": "info"}]}),
        );
        assert!(logs.contains("machine_created"), "{logs}");
        let diagnose = summarize(
            ControlOp::VmDiagnose,
            &json!({
                "vm_id": "id",
                "vm_name": "机",
                "state": "stopped",
                "read_only": true,
                "engine": {"available": true, "message": "已接入"},
                "storage": {"schema_version": 1, "journal_mode": "wal", "quick_check": "ok"},
                "runtime": {"bound": false, "ready": false},
                "metrics": {"available": false, "reason_code": "no_sample"},
                "tools": {"connected": false, "blockers": []},
                "network": {"network": {"mode": "nat"}, "forwarding": {"state_label": "待确认", "usable": false}},
                "logs": {"count": 1}
            }),
        );
        assert!(diagnose.contains("只读聚合"), "{diagnose}");
        assert!(!diagnose.contains("C:\\"), "{diagnose}");
    }
}
