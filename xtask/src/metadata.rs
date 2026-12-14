// @author kongweiguang

//! Read-only adapters around `cargo metadata` and `Cargo.lock`.
//!
//! The architecture gate must judge the graph Cargo actually resolved, not the
//! text of our manifests. Reading metadata also makes dependency aliases
//! harmless: a dependency key may be renamed, while the package name and the
//! resolved package id remain authoritative.

use serde::Deserialize;
use std::{
    env,
    path::{Path, PathBuf},
    process::Command,
};

/// The subset of `cargo metadata --format-version 1` the gate consumes.
///
/// Unknown fields are intentionally ignored so a newer Cargo can add metadata
/// without forcing this tool to change in lockstep.
#[derive(Debug, Deserialize)]
pub struct Metadata {
    pub packages: Vec<Package>,
    pub workspace_members: Vec<String>,
    pub resolve: Option<Resolve>,
    pub workspace_root: PathBuf,
}

/// A resolved package, including both workspace packages and transitive ones.
#[derive(Debug, Deserialize)]
pub struct Package {
    pub name: String,
    pub version: String,
    pub id: String,
    #[serde(default)]
    pub edition: String,
    pub manifest_path: PathBuf,
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    pub targets: Vec<Target>,
    #[serde(default)]
    pub dependencies: Vec<Dependency>,
}

/// A declared dependency. `name` is the package name; `rename` is the manifest
/// key, which is the only place an alias can appear.
#[derive(Debug, Deserialize)]
pub struct Dependency {
    pub name: String,
    #[serde(default)]
    pub rename: Option<String>,
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub path: Option<PathBuf>,
}

/// A build target. The gate uses these to ensure only the desktop crate is a
/// binary and only the UI crate is a library.
#[derive(Debug, Deserialize)]
pub struct Target {
    #[serde(default)]
    pub kind: Vec<String>,
    #[serde(default)]
    pub name: String,
    /// Absolute source path Cargo resolved for this target. The architecture
    /// gate uses it to bound the `unsafe` scan to real project sources: a
    /// custom build script or an out-of-tree target path must be scanned, while
    /// runtime copies under the package root must not.
    #[serde(default)]
    pub src_path: PathBuf,
}

/// The resolve graph, which carries the enabled feature set per package.
#[derive(Debug, Deserialize)]
pub struct Resolve {
    #[serde(default)]
    pub nodes: Vec<ResolveNode>,
}

/// One resolved package node.
#[derive(Debug, Deserialize)]
pub struct ResolveNode {
    pub id: String,
    #[serde(default)]
    pub features: Vec<String>,
}

/// A package entry in `Cargo.lock`.
#[derive(Debug, Clone, Deserialize)]
pub struct LockPackage {
    pub name: String,
    pub version: String,
}

/// The lockfile package list. The gate reads the lock separately from metadata
/// so stale or duplicate GPUI snapshots are visible even when the resolve graph
/// only selected one of them.
#[derive(Debug, Deserialize)]
struct Lockfile {
    #[serde(default)]
    package: Vec<LockPackage>,
}

/// Run `cargo metadata` from the workspace root.
///
/// `--locked` is deliberate: an architecture check must never rewrite the
/// lockfile as a side effect, and a stale lock is itself a repository defect.
pub fn load_metadata(root: &Path) -> Result<Metadata, String> {
    let cargo = env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let output = Command::new(&cargo)
        .current_dir(root)
        .args(["metadata", "--format-version", "1", "--locked"])
        .output()
        .map_err(|error| format!("failed to launch cargo metadata: {error}"))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "cargo metadata failed with {}: {}",
            output.status,
            stderr.trim()
        ));
    }

    serde_json::from_slice(&output.stdout)
        .map_err(|error| format!("failed to parse cargo metadata JSON: {error}"))
}

/// Read `Cargo.lock` as a package list.
///
/// The gate requires the file to exist. A missing lock means the pinned GPUI
/// snapshot is not reproducible yet, so the check must fail before compiling.
pub fn load_lock(root: &Path) -> Result<Vec<LockPackage>, String> {
    let path = root.join("Cargo.lock");
    let text = std::fs::read_to_string(&path).map_err(|error| {
        format!(
            "cannot read {}: {error}; run `cargo generate-lockfile` and commit Cargo.lock",
            path.display()
        )
    })?;

    let lockfile: Lockfile =
        toml::from_str(&text).map_err(|error| format!("cannot parse Cargo.lock: {error}"))?;
    Ok(lockfile.package)
}
