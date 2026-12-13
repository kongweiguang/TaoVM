// @author kongweiguang
//! 集成测试共用夹具。被多个测试二进制各自 `mod support;` 引入，因此允许未使用的辅助函数。
//!
//! 关键点：`probe` 在生产路径上**不接受**外部指定的引擎，只执行
//! `<runtime>/qemu/bin/qemu-system-x86_64.exe`。所以回归替身也必须以"运行时"的身份出现：
//! 把 `fake-engine` 复制成该路径，再为它写一份清单与批准策略。这样正常、取消、故障、
//! 超时四类回归跑的是与真实探测完全相同的代码路径。
#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::time::Duration;
use taovm_stambha::fsutil;
use taovm_stambha::integrity::{VerifyOptions, stage_verified_copy};
use taovm_stambha::manifest::{
    Manifest, REL_ENGINE, REL_FIRMWARE_CODE, REL_FIRMWARE_EFI, REL_FIRMWARE_VARS, REL_QEMU,
    REL_QEMU_IMG,
};
use taovm_stambha::policy::{ApprovalPolicy, ApprovedRuntime, POLICY_SCHEMA};
use taovm_stambha::process::{EngineProcess, EngineSpec, isolated_env};
use taovm_stambha::sha256;

/// 测试产物统一落在 crate 内的 `tmp/tests/`，不写系统临时目录、不写用户目录。
pub fn tmp_root() -> PathBuf {
    let base = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tmp")
        .join("tests");
    fsutil::create_dir_all(&base).expect("create test tmp root");
    base
}

pub fn unique_dir(prefix: &str) -> PathBuf {
    fsutil::unique_dir(&tmp_root(), prefix).expect("unique dir")
}

/// 集成测试编译 `examples/fake-engine`，从当前测试可执行文件推导它的绝对路径。
/// 这里刻意不使用 `CARGO_BIN_EXE_`：替身不是产品 bin target，也不应作为发布程序。
pub fn fake_engine_source() -> PathBuf {
    let test_exe = std::env::current_exe().expect("current test executable");
    // target/<profile>/deps/<test>.exe -> target/<profile>/examples/fake-engine.exe
    let profile_dir = test_exe
        .parent()
        .and_then(|deps| deps.parent())
        .expect("target profile directory");
    let path = profile_dir
        .join("examples")
        .join(format!("fake-engine{}", std::env::consts::EXE_SUFFIX));
    assert!(
        path.is_file(),
        "missing example binary {path:?}; run the tests through cargo so examples are built"
    );
    path
}

/// 把 `fake-engine` 写到目标路径（作为运行时里的"QEMU"），并在同目录写下模式文件。
fn install_fake_engine(target: &Path, mode: &str) {
    std::fs::create_dir_all(target.parent().expect("parent")).expect("mkdir");
    std::fs::copy(fake_engine_source(), target).expect("copy fake engine");
    std::fs::write(target.with_file_name("fake-engine.mode"), mode).expect("write mode file");
}

/// 构造一个最小运行时目录：假 QEMU（替身）、规划器占位、三件固件与清单。
pub fn fixture_runtime(root: &Path, mode: &str) -> Manifest {
    let files: &[(&str, &[u8])] = &[
        (REL_ENGINE, b"planner-placeholder"),
        (REL_QEMU_IMG, b"qemu-img-placeholder"),
        (REL_FIRMWARE_CODE, b"code"),
        (REL_FIRMWARE_VARS, b"vars"),
        (REL_FIRMWARE_EFI, b"efi"),
    ];
    let mut entries = Vec::new();
    for (rel, bytes) in files {
        let path = root.join(rel);
        std::fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
        std::fs::write(&path, bytes).expect("write fixture file");
        entries.push(format!("\"{rel}\":\"{}\"", sha256::hash_bytes(bytes)));
    }
    // 引擎是真实的替身二进制，必须出现在清单里，否则执行前闸门会把它当"清单外文件"。
    install_fake_engine(&root.join(REL_QEMU), mode);
    let engine_hash = sha256::hash_file(&root.join(REL_QEMU), sha256::MAX_HASH_FILE_BYTES)
        .expect("hash engine")
        .0;
    entries.push(format!("\"{REL_QEMU}\":\"{engine_hash}\""));
    // 模式文件也必须被清单覆盖：它决定替身行为，等价于"运行时的一部分"。
    let mode_rel = "qemu/bin/fake-engine.mode";
    let mode_hash = sha256::hash_file(&root.join(mode_rel), 4096)
        .expect("hash mode")
        .0;
    entries.push(format!("\"{mode_rel}\":\"{mode_hash}\""));
    // 每次构造带唯一时间戳：两份“看起来一样”的 fixture 也有不同清单摘要，
    // 于是“用 A 的批准策略去跑 B”能真的被拦下，而不是碰巧同一个哈希。
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);

    let text = format!(
        "{{\"schema_version\":2,\"name\":\"fixture-{mode}\",\"platform\":\"windows-x86_64\",\"commit\":\"fixture-{mode}\",\"full_commit\":\"fixture-{mode}-full\",\"qemu_version\":\"QEMU fixture\",\"built_at\":\"{stamp}\",\"kind\":\"stambha-hosted\",\"runtime_api\":\"0.1.0\",\"file_count\":{},\"sha256\":{{{}}}}}",
        entries.len(),
        entries.join(",")
    );
    std::fs::write(root.join("manifest.json"), &text).expect("write manifest");
    Manifest::parse(text.as_bytes(), sha256::hash_bytes(text.as_bytes())).expect("fixture manifest")
}

/// 为已构造的运行时生成批准策略（测试中的"主控批准"，正常流程由外部提供）。
pub fn approve(root: &Path, manifest: &Manifest) -> ApprovalPolicy {
    let (engine_sha256, _) =
        sha256::hash_file(&root.join(REL_QEMU), sha256::MAX_HASH_FILE_BYTES).expect("hash engine");
    ApprovalPolicy {
        schema: POLICY_SCHEMA,
        runtimes: vec![ApprovedRuntime::stambha(
            manifest.manifest_sha256.clone(),
            manifest.commit.clone(),
            engine_sha256,
            manifest.firmware_hashes().expect("firmware"),
        )],
    }
}

/// 一个已经完成 stage 的 fixture：源目录、校验副本、清单、批准策略与工作目录。
pub struct StagedFixture {
    pub source: PathBuf,
    pub copy: PathBuf,
    pub manifest: Manifest,
    pub policy: ApprovalPolicy,
    pub work: PathBuf,
}

pub fn stage_fixture(mode: &str) -> StagedFixture {
    let source = unique_dir(&format!("fixture-{mode}"));
    let manifest = fixture_runtime(&source, mode);
    let copy = unique_dir(&format!("copy-{mode}"));
    stage_verified_copy(&source, &copy, &manifest, &VerifyOptions::default())
        .expect("stage fixture");
    let policy = approve(&source, &manifest);
    let work = unique_dir(&format!("probe-{mode}"));
    StagedFixture {
        source,
        copy,
        manifest,
        policy,
        work,
    }
}

/// 把批准策略写成文件（CLI 要求策略文件位于运行时目录之外）。
pub fn write_policy(path: &Path, policy: &ApprovalPolicy) {
    std::fs::write(path, policy.to_text()).expect("write policy");
}

/// 直接以显式参数启动替身：只用于 QMP 层测试，不经过探测计划。
pub fn spawn_engine(engine: &Path, args: &[&str]) -> EngineProcess {
    let work = unique_dir("engine-work");
    let mut spec = EngineSpec::new(
        engine,
        args.iter().map(|arg| (*arg).to_owned()).collect(),
        &work,
    )
    .expect("engine spec");
    let engine_dir = engine.parent().expect("engine parent").to_path_buf();
    for (key, value) in isolated_env(&engine_dir, &work) {
        spec = spec.with_env(key, value);
    }
    EngineProcess::spawn(spec).expect("spawn engine")
}

pub const SHORT: Duration = Duration::from_millis(400);
