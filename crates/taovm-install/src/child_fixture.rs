// @author kongweiguang
//!
//! 子进程测试替身。父测试用 `current_exe --exact child_fixture::<name> --ignored`
//! 重新进入测试二进制；每个函数只在被显式选中时执行，正常 `cargo test` 因
//! `#[ignore]` 不会运行它们，也不会启动真实引擎/QEMU/网络。

use std::time::Duration;

/// 立刻以退出码 7 结束，并向 stderr 写标记；用于验证非零退出与 stderr 追加。
#[test]
#[ignore = "child fixture only"]
fn child_exit7() {
    eprintln!("taovm-child-exit7");
    std::process::exit(7);
}

/// 向 stdout 写固定标记后正常退出；用于验证有界 stdout 捕获。
#[test]
#[ignore = "child fixture only"]
fn child_echo() {
    println!("taovm-child-echo");
}

/// 长时间睡眠；用于验证超时、取消、terminate 与 Drop。父测试负责按句柄终止，
/// 本函数不接触任何用户数据/网络。
#[test]
#[ignore = "child fixture only"]
fn child_sleep() {
    std::thread::sleep(Duration::from_secs(600));
}
