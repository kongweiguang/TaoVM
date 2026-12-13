// @author kongweiguang
//!
//! 最小真实接线示例：打开一个显式临时数据根，核对并导入受信任的
//! Stambha preview.3，绑定到已由 P07 建机流程创建好的机器，执行无盘 QMP
//! 检查与恢复预检。
//!
//! 恢复预检由用户主动发起，会创建并立即释放一个临时空 WHPX 分区用于自检；
//! 不创建 VP、不分配来宾内存、不运行分区。不制作介质、不创建磁盘、不启动
//! 安装/恢复、不访问旧 Reims-Go 系统盘，也不接受任何许可或授权。示例不提供
//! 默认数据根；所有路径必须显式给出。
//!
//! 用法：
//! ```text
//! cargo run -p taovm-manager --example runtime_wiring -- \
//!   --data-root <隔离临时数据根> \
//!   --runtime <已解包的 preview.3 目录> \
//!   --machine <P07 创建的机器 UUID> \
//!   --restore-mode development|standard \
//!   --confirm-trusted-source
//! ```

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use taovm_application::restore::{RestoreMode, RestorePreflightRequest, RestorePreflightResult};
use taovm_application::runtime::RuntimeImportRequest;
use taovm_application::{CancelToken, WorkbenchBackend};
use taovm_domain::MachineId;

/// Parsed command line. Kept tiny so the example has no CLI dependency.
struct Arguments {
    data_root: PathBuf,
    runtime: PathBuf,
    machine: MachineId,
    mode: RestoreMode,
    trusted_source_confirmed: bool,
}

/// Parse the explicit arguments; missing or unknown values are errors, not
/// defaults, because the example must never touch the real user data root.
fn parse_args(raw: impl IntoIterator<Item = OsString>) -> Result<Arguments, String> {
    let mut data_root = None;
    let mut runtime = None;
    let mut machine = None;
    let mut mode = None;
    let mut confirmed = false;
    let mut iter = raw.into_iter();
    while let Some(arg) = iter.next() {
        let arg = arg.to_string_lossy();
        let mut value = |name: &str| -> Result<String, String> {
            iter.next()
                .map(|value| value.to_string_lossy().into_owned())
                .ok_or_else(|| format!("{name} 缺少参数值"))
        };
        match arg.as_ref() {
            "--data-root" => data_root = Some(PathBuf::from(value("--data-root")?)),
            "--runtime" => runtime = Some(PathBuf::from(value("--runtime")?)),
            "--machine" => {
                let text = value("--machine")?;
                machine = Some(
                    MachineId::parse(&text).map_err(|error| format!("机器 UUID 无效：{error}"))?,
                );
            }
            "--restore-mode" => {
                mode = Some(match value("--restore-mode")?.as_str() {
                    "development" => RestoreMode::Development,
                    "standard" => RestoreMode::Standard,
                    other => {
                        return Err(format!(
                            "未知恢复模式 {other:?}；使用 development 或 standard"
                        ));
                    }
                })
            }
            "--confirm-trusted-source" => confirmed = true,
            "--help" | "-h" => {
                return Err(
                    "用法：--data-root <目录> --runtime <目录> --machine <UUID> \
                            --restore-mode development|standard --confirm-trusted-source"
                        .to_owned(),
                );
            }
            other => return Err(format!("未知参数 {other:?}")),
        }
    }
    let data_root = data_root.ok_or("必须显式给出 --data-root")?;
    if !data_root.is_absolute() {
        return Err("--data-root 必须是绝对路径；示例不会使用默认用户目录".to_owned());
    }
    let runtime = runtime.ok_or("必须显式给出 --runtime")?;
    if !runtime.is_absolute() {
        return Err("--runtime 必须是绝对路径".to_owned());
    }
    let machine = machine.ok_or("必须显式给出 --machine")?;
    let mode = mode.ok_or("必须显式给出 --restore-mode")?;
    if !confirmed {
        return Err("必须显式传 --confirm-trusted-source；示例不会替用户信任任意目录".to_owned());
    }
    Ok(Arguments {
        data_root,
        runtime,
        machine,
        mode,
        trusted_source_confirmed: confirmed,
    })
}

/// Find a machine in the live list; missing means the P07 root was not prepared
/// for this smoke or the UUID is wrong.
fn find_machine(
    backend: &dyn WorkbenchBackend,
    id: MachineId,
) -> Result<taovm_domain::Machine, String> {
    let list = backend
        .list_machines()
        .map_err(|error| format!("读取机器列表失败：{error}"))?;
    list.machines
        .into_iter()
        .find(|machine| machine.id() == id)
        .ok_or_else(|| format!("数据根中没有机器 {id}"))
}

/// Print preflight gates without claiming an install. A `Fail` is an error; a
/// `Warn`/`Unverified` stays visible for the main control to inspect.
fn print_preflight(result: &RestorePreflightResult) -> Result<(), String> {
    println!(
        "preflight: overall={:?} prepare_allowed={} digest_recheck_required={} actual_digest_verified={} historical_digest_matches={} source_trusted={} media_execution_authorized={}",
        result.overall,
        result.prepare_allowed,
        result.digest_recheck_required,
        result.actual_digest_verified,
        result.historical_digest_matches,
        result.source_trusted,
        result.media_execution_authorized
    );
    println!(
        "preflight gates: media_plan_ready={} media_execution_allowed={} launch_prerequisites_met={} installed={}",
        result.media_plan_ready,
        result.media_execution_allowed,
        result.launch_prerequisites_met,
        result.installed
    );
    for check in &result.checks {
        println!("  {} {:?}: {}", check.id, check.status, check.summary);
    }
    if result.overall == taovm_application::restore::RestoreCheckStatus::Fail {
        return Err("恢复预检存在 Fail；未创建 recovery，也未启动任何虚拟机".to_owned());
    }
    Ok(())
}

/// Run the wiring smoke. This is intentionally not an install entry point.
fn run(args: Arguments) -> Result<(), String> {
    if !Path::new(&args.data_root).is_dir() {
        return Err("--data-root 必须已存在；示例不会创建或迁移用户数据根".to_owned());
    }
    let manager = taovm_manager::Manager::open(args.data_root)
        .map_err(|error| format!("打开数据根失败：{error}"))?;
    let backend = manager.backend();

    let inspection = backend
        .inspect_runtime_source(args.runtime.to_string_lossy().as_ref())
        .map_err(|error| format!("运行时检查失败：{error}"))?;
    println!(
        "runtime inspect: approved={} manifest={} engine={} files={}",
        inspection.approved,
        inspection.manifest_sha256,
        inspection.engine_sha256,
        inspection.verified_files
    );
    if !inspection.approved {
        return Err("运行时不是已核对的 preview.3；停止".to_owned());
    }

    let registration = backend
        .import_runtime(
            RuntimeImportRequest {
                source_dir: args.runtime.to_string_lossy().into_owned(),
                trusted_source_confirmed: args.trusted_source_confirmed,
                user_firmware_path: None,
            },
            &CancelToken::new(),
        )
        .map_err(|error| format!("运行时导入/登记失败：{error}"))?;
    println!(
        "runtime registered: id={} version={} build={} already_registered={}",
        registration.runtime_id,
        registration.version,
        registration.build,
        registration.already_registered
    );

    let machine = find_machine(backend.as_ref(), args.machine)?;
    if machine.runtime().is_none() {
        let bound = backend
            .bind_machine_runtime(
                machine.id(),
                machine.revision(),
                registration.runtime_id,
                None,
                false,
            )
            .map_err(|error| format!("绑定运行时失败：{error}"))?;
        println!(
            "runtime bound: machine={} revision={}",
            bound.id(),
            bound.revision()
        );
    } else {
        println!("runtime already bound; 示例不会替换已有锁");
    }

    let status = backend
        .machine_runtime_status(machine.id())
        .map_err(|error| format!("读取运行环境状态失败：{error}"))?;
    println!(
        "runtime status: ready={} manifest_matches={} engine_hash_matches={} firmware_matches={} blockers={:?}",
        status.ready,
        status.manifest_matches,
        status.engine_hash_matches,
        status.firmware_matches,
        status.blockers
    );
    if !status.ready {
        return Err("运行环境未就绪；不执行 QMP 或预检".to_owned());
    }

    let diskless = backend
        .run_diskless_qmp_check(machine.id(), &CancelToken::new())
        .map_err(|error| format!("无盘 QMP 检查失败：{error}"))?;
    println!(
        "diskless: outcome={} ok={} status_queries={} cleaned_up={} engine={:?}",
        diskless.outcome,
        diskless.ok,
        diskless.status_queries,
        diskless.cleaned_up,
        diskless.engine_sha256
    );
    if !diskless.ok {
        return Err(format!("无盘 QMP 未完成：{}", diskless.summary));
    }

    let preflight = backend
        .restore_preflight(
            RestorePreflightRequest {
                machine_id: machine.id(),
                mode: args.mode,
            },
            &CancelToken::new(),
        )
        .map_err(|error| format!("恢复预检失败：{error}"))?;
    print_preflight(&preflight)?;
    println!("注意：示例未创建 recovery、未制作介质、未安装系统；实际安装由主控另行安排");
    Ok(())
}

/// Entry point with a plain exit code for scripting.
fn main() -> ExitCode {
    match parse_args(std::env::args_os().skip(1)).and_then(run) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("runtime_wiring: {message}");
            ExitCode::FAILURE
        }
    }
}
