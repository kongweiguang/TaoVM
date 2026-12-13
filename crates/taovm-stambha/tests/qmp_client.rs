// @author kongweiguang
//! QMP 层回归：正常、事件、拒绝、超时、畸形、提前退出、未发出。
//!
//! 这些用例用固定绝对路径的 `fake-engine` 替身，不需要真实 QEMU，也不接触任何磁盘或
//! 固件；真实引擎的同类验证见 `tests/real_probe.rs`（默认忽略，需显式提供运行时路径）。

mod support;

use std::time::Duration;
use taovm_stambha::error::QmpFail;
use taovm_stambha::process::EngineProcess;
use taovm_stambha::qmp::{QmpClient, QmpOptions, QuitOutcome};

/// 用替身建立 QMP 会话。`mode` 决定替身行为，`args` 为空时由 mode 文件决定。
fn session(mode: &str, options: QmpOptions) -> (EngineProcess, QmpClient) {
    let engine = support::fake_engine_source();
    let mut process = support::spawn_engine(&engine, &["--mode", mode]);
    let stdout = process.take_stdout().expect("stdout");
    let stdin = process.take_stdin().expect("stdin");
    (process, QmpClient::start(stdout, stdin, options))
}

/// 正常路径：握手 → query-status → quit 回包 → 进程退出 0。
#[test]
fn handshake_status_and_quit_round_trip() {
    let (mut process, mut client) = session("normal", QmpOptions::default());
    let greeting = client.handshake().expect("handshake");
    assert_eq!(greeting.qemu_major, Some(11));
    assert_eq!(greeting.package, "fake-engine");

    let status = client.query_status().expect("query-status");
    assert_eq!(status.status, "prelaunch");
    assert_eq!(client.quit().expect("quit"), QuitOutcome::Replied);

    let exit = process
        .wait_exit(Duration::from_secs(10))
        .expect("wait")
        .expect("exit");
    assert!(exit.success, "exit={:?}", exit);
    assert!(!process.identity().is_same_process_running());
}

/// 异步事件必须先被记录，再继续匹配同一个 id 的回包。
#[test]
fn events_do_not_break_id_matching() {
    let (mut process, mut client) = session("event", QmpOptions::default());
    client.handshake().expect("handshake");
    let status = client.query_status().expect("query-status after event");
    assert_eq!(status.status, "prelaunch");
    assert!(
        client.events().iter().any(|event| event.name == "RESET"),
        "events: {:?}",
        client.events()
    );
    let _ = client.quit();
    let _ = process.wait_exit(Duration::from_secs(5));
}

/// QEMU 明确拒绝的命令是"已发出且被拒绝"，不是"未发出"，也不能标成可重试。
#[test]
fn command_rejection_is_definite_failure() {
    let (mut process, mut client) = session("normal", QmpOptions::default());
    client.handshake().expect("handshake");
    let err = client
        .execute("device-does-not-exist")
        .expect_err("must fail");
    assert_eq!(err.code(), "qmp_command_rejected");
    assert!(!err.is_ambiguous());
    match &err {
        taovm_stambha::Error::Qmp { kind, .. } => assert_eq!(*kind, QmpFail::CommandRejected),
        other => panic!("unexpected error {other:?}"),
    }
    let _ = client.quit();
    let _ = process.wait_exit(Duration::from_secs(5));
}

/// 沉默的引擎：握手超时。此时还没发出任何命令，因此不是"已发出未确认"。
#[test]
fn silent_engine_times_out_before_handshake() {
    let options = QmpOptions {
        handshake_timeout: support::SHORT,
        ..QmpOptions::default()
    };
    let (mut process, mut client) = session("silent", options);
    let err = client.handshake().expect_err("must time out");
    assert_eq!(err.code(), "timeout");
    assert!(err.is_timeout());
    assert!(!err.is_ambiguous(), "nothing was sent yet");
    let exit = process.terminate().expect("terminate");
    assert!(exit.terminated);
}

/// greeting 不是 JSON：必须判为畸形，且不能把内容当命令回包。
#[test]
fn garbage_greeting_is_malformed() {
    let (mut process, mut client) = session("garbage", QmpOptions::default());
    let err = client.handshake().expect_err("must fail");
    assert_eq!(err.code(), "qmp_malformed");
    let _ = process.terminate();
}

/// 超长单行（无换行）必须在有界读取处失败，而不是继续吃内存。
#[test]
fn oversized_frame_is_rejected() {
    let options = QmpOptions {
        max_line_bytes: 64 * 1024,
        handshake_timeout: Duration::from_secs(5),
        ..QmpOptions::default()
    };
    let (mut process, mut client) = session("oversize", options);
    let err = client.handshake().expect_err("must fail");
    assert_eq!(err.code(), "qmp_malformed");
    assert!(err.to_string().contains("exceeded") || err.to_string().contains("limit"));
    let _ = process.terminate();
}

/// 进程在 greeting 前退出：客户端一个字节都没写出去，因此是 NotSent（可安全重试），
/// 不能笼统地都说成"已发出未确认"。
#[test]
fn early_exit_is_not_sent() {
    let (mut process, mut client) = session("exit", QmpOptions::default());
    let err = client.handshake().expect_err("must fail");
    assert_eq!(err.code(), "qmp_not_sent");
    assert!(!err.is_ambiguous());
    let exit = process.wait_exit(Duration::from_secs(10)).expect("wait");
    assert_eq!(exit.and_then(|exit| exit.code), Some(3));
}

/// 子进程已退出后再发命令：一个字节都没写出去，必须是 NotSent（可安全重试）。
#[test]
fn write_after_exit_is_not_sent() {
    let (mut process, mut client) = session("normal", QmpOptions::default());
    client.handshake().expect("handshake");
    let _ = client.quit();
    let _ = process.wait_exit(Duration::from_secs(10));
    let err = client.execute("query-status").expect_err("write must fail");
    assert_eq!(err.code(), "qmp_not_sent");
    assert!(!err.is_ambiguous());
}

/// quit 无应答：结果未知，必须如实标为 ambiguous，让调用方以进程退出为准。
#[test]
fn unanswered_quit_is_ambiguous() {
    let options = QmpOptions {
        command_timeout: support::SHORT,
        ..QmpOptions::default()
    };
    let (mut process, mut client) = session("no-quit", options);
    client.handshake().expect("handshake");
    let outcome = client.quit().expect("quit returns status, not error");
    assert!(matches!(outcome, QuitOutcome::Ambiguous(_)), "{outcome:?}");
    assert_eq!(outcome.as_str(), "ambiguous");
    let exit = process.terminate().expect("terminate");
    assert!(exit.terminated);
}

/// 命令回包超时：请求已写出，因此是 SentUnacknowledged（不可重试）。
#[test]
fn slow_reply_is_sent_unacknowledged() {
    let engine = support::fake_engine_source();
    let mut process = support::spawn_engine(&engine, &["--mode", "normal", "--delay-ms", "1500"]);
    let stdout = process.take_stdout().expect("stdout");
    let stdin = process.take_stdin().expect("stdin");
    let options = QmpOptions {
        handshake_timeout: Duration::from_secs(5),
        command_timeout: Duration::from_millis(300),
        ..QmpOptions::default()
    };
    let mut client = QmpClient::start(stdout, stdin, options);
    client.handshake().expect("handshake");
    let err = client.query_status().expect_err("must time out");
    assert_eq!(err.code(), "qmp_sent_unacknowledged");
    assert!(err.is_timeout());
    assert!(err.is_ambiguous());
    // 会话已作废：后续命令一律 NotSent，不能悄悄复用。
    let err = client.execute("query-status").expect_err("poisoned");
    assert_eq!(err.code(), "qmp_not_sent");
    let _ = process.terminate();
}
