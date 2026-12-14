// @author kongweiguang

//! TaoVM repository tasks. This crate is intentionally independent of the UI,
//! manager and execution/adaptation layers; the only shared workspace edge is
//! the pure Linux media pack/verify library (`taovm-linux-media`), which keeps
//! product startup from depending back on xtask.

pub mod architecture;
pub mod ci;
pub mod linux_media;
mod metadata;
pub mod windows_package;

use std::{
    env,
    error::Error,
    path::{Path, PathBuf},
};

/// Dispatch the supported tasks.
///
/// Rejecting unknown or extra arguments keeps the gate predictable: a typo can
/// never be interpreted as "run everything" or as an arbitrary cargo command.
/// `windows-package` 把剩余参数原样交给自己解析，因此它的子命令开关不会在
/// 这里被误当成 xtask 参数。
pub fn run<I>(arguments: I) -> Result<(), Box<dyn Error>>
where
    I: IntoIterator<Item = String>,
{
    let arguments: Vec<String> = arguments.into_iter().collect();
    let root = workspace_root()?;

    match arguments.as_slice() {
        [task] if task == "architecture" => architecture::check(&root),
        [task] if task == "ci" => ci::run(&root),
        [task, rest @ ..] if task == "windows-package" => windows_package::run(&root, rest),
        [task, rest @ ..] if task == "linux-media" => linux_media::run(&root, rest),
        [task] if task == "help" || task == "--help" || task == "-h" => {
            print_help();
            Ok(())
        }
        [] => {
            print_help();
            Ok(())
        }
        _ => Err(format!(
            "未知参数 `{}`；可用命令：architecture、ci、linux-media、windows-package、help",
            arguments.join(" ")
        )
        .into()),
    }
}

/// Locate the repository root from the current directory.
///
/// Walking upward supports running from a crate directory; the compile-time
/// manifest directory is only a fallback for unusual launchers. The marker is
/// the adjacent `xtask/Cargo.toml`, not just any `Cargo.toml`, so a nested
/// workspace cannot be mistaken for this repository.
pub fn workspace_root() -> Result<PathBuf, Box<dyn Error>> {
    let mut directory = env::current_dir()?;
    loop {
        if is_workspace_root(&directory) {
            return Ok(directory);
        }
        if !directory.pop() {
            break;
        }
    }

    let manifest_directory = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    if let Some(parent) = manifest_directory.parent()
        && is_workspace_root(parent)
    {
        return Ok(parent.to_path_buf());
    }

    Err("无法定位 TaoVM workspace 根目录；请从仓库内运行 cargo xtask".into())
}

/// A root owns both the workspace manifest and this xtask crate.
fn is_workspace_root(path: &Path) -> bool {
    path.join("Cargo.toml").is_file() && path.join("xtask/Cargo.toml").is_file()
}

/// Print the stable command surface without opening a native window.
fn print_help() {
    println!("TaoVM xtask");
    println!("  cargo xtask architecture   检查真实 Cargo 依赖图、固定版本、平台与仓库配置");
    println!("  cargo xtask ci             串行运行 fmt、clippy、test、architecture、桌面构建");
    println!("  cargo xtask windows-package build|pack|verify|help");
    println!("                             离线生成并校验 Windows x64 本地分发包（P21）");
    println!("  cargo xtask linux-media build|pack|verify|help");
    println!("                             离线生成并校验 Linux Tools 只读 ISO 介质（P12/P20）");
    println!("  cargo xtask help           显示本说明");
}
