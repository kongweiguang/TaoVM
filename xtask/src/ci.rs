// @author kongweiguang

//! Serial local CI.
//!
//! The steps are deliberately explicit and run one at a time. A failure stops
//! the chain with the child's exit status, so a red gate cannot be reported as
//! green by a later step or by a blanket `--no-fail-fast`.

use crate::architecture;
use std::{env, error::Error, path::Path, process::Command};

/// One serialized verification step. `Architecture` runs in-process instead of
/// spawning `cargo xtask architecture`, which would recurse through this same
/// binary and could compete for the target directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CiStep {
    Cargo {
        label: &'static str,
        args: &'static [&'static str],
    },
    Architecture,
}

/// The ordered P03 gate. Formatting and linting come before tests because they
/// fail fastest; the desktop build and its headless smoke check are last because
/// they are the heaviest steps.
pub fn steps() -> [CiStep; 6] {
    [
        CiStep::Cargo {
            label: "cargo fmt",
            args: &["fmt", "--all", "--", "--check"],
        },
        CiStep::Cargo {
            label: "cargo clippy",
            args: &[
                "clippy",
                "--workspace",
                "--all-targets",
                "--locked",
                "--",
                "-D",
                "warnings",
            ],
        },
        CiStep::Cargo {
            label: "cargo test",
            args: &["test", "--workspace", "--locked"],
        },
        CiStep::Architecture,
        CiStep::Cargo {
            label: "desktop build",
            args: &["build", "--locked", "-p", "taovm-desktop"],
        },
        CiStep::Cargo {
            label: "headless check",
            args: &["run", "--locked", "-p", "taovm-desktop", "--", "--check"],
        },
    ]
}

/// Execute the CI chain in order and stop on the first failure.
pub fn run(root: &Path) -> Result<(), Box<dyn Error>> {
    for step in steps() {
        match step {
            CiStep::Cargo { label, args } => run_cargo(root, label, args)?,
            CiStep::Architecture => {
                println!("\n==> architecture");
                architecture::check(root)?;
            }
        }
    }

    println!("\nTaoVM ci: ok (fmt, clippy, test, architecture, desktop build, headless check)");
    Ok(())
}

/// Run one Cargo command with inherited stdio.
///
/// stdout/stderr are inherited so the author and the supervising reviewer see
/// the real compiler diagnostics; capturing and re-printing would risk hiding
/// progress on a long first build.
fn run_cargo(root: &Path, label: &str, args: &[&str]) -> Result<(), Box<dyn Error>> {
    let cargo = env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    println!(
        "\n==> {label}: {} {}",
        cargo.to_string_lossy(),
        args.join(" ")
    );

    let status = Command::new(&cargo)
        .current_dir(root)
        .args(args)
        .status()
        .map_err(|error| format!("无法启动 `{label}`: {error}"))?;

    if !status.success() {
        return Err(format!("`{label}` 失败（{status}）；ci 已停止，后续步骤未执行").into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    /// The reviewer-facing order is part of the contract: a later architecture
    /// check must not run after a failed compile and appear to pass. The final
    /// headless run proves the built entry point starts without a visible window.
    fn ci_runs_steps_in_reviewed_order() {
        let steps = steps();
        assert_eq!(steps.len(), 6);
        assert!(matches!(steps[0], CiStep::Cargo { label, .. } if label.contains("fmt")));
        assert!(matches!(steps[1], CiStep::Cargo { label, .. } if label.contains("clippy")));
        assert!(matches!(steps[2], CiStep::Cargo { label, .. } if label.contains("test")));
        assert_eq!(steps[3], CiStep::Architecture);
        assert!(matches!(steps[4], CiStep::Cargo { label, .. } if label.contains("build")));
        assert!(matches!(steps[5], CiStep::Cargo { label, args, .. }
            if label.contains("headless") && args.contains(&"--check")));
    }

    #[test]
    /// Recursing through `cargo xtask` while this binary is running risks a
    /// rebuild of its own executable and hides the real step boundary.
    fn ci_never_spawns_the_xtask_alias() {
        for step in steps() {
            if let CiStep::Cargo { args, .. } = step {
                assert!(!args.contains(&"xtask"), "ci 不得递归调用 xtask：{args:?}");
            }
        }
    }
}
