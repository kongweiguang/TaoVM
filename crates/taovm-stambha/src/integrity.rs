// @author kongweiguang
//! 运行时完整性校验、执行前闸门与"校验后再执行"的副本制作。
//!
//! 为什么必须先校验再复制、再执行副本：
//! - 参考实现直接在导入目录里跑引擎；本任务要求"优先使用全新目录中完整性校验后的
//!   运行时副本"，避免探测过程对原包产生任何写入（例如固件 vars、QEMU 缓存）。
//! - 复制前后各做一次哈希：只校验源再复制，无法排除复制期间被替换/截断。
//!
//! 为什么还需要"执行前闸门"（`execution_gate`）：stage 之后目录仍可能被追加文件。
//! 在 Windows 上，向 `qemu/bin/` 放一个同名 DLL 或建立目录联接就能改变实际加载的代码，
//! 而清单只覆盖"被列出的文件"。因此执行前要求：全部哈希一致 + 无清单外文件 +
//! 无重解析点 + 扫描未截断。

use crate::error::{Error, Result};
use crate::fsutil;
use crate::json::{self, to_compact};
use crate::manifest::Manifest;
use crate::sha256;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::Instant;

/// 复制副本时写入的标记文件名。`probe` 要求它存在，用来证明"这是 stage 复制并复核过的副本"。
pub const COPY_MARKER_FILE: &str = "taovm-verified-copy.json";
/// 扫描清单外文件时的条目上限。超过即判定"无法证明没有注入"，执行前拒绝。
pub const MAX_SCAN_ENTRIES: usize = 8192;
/// 报告里最多列出的清单外文件条数，避免异常目录把报告撑爆。
const MAX_UNLISTED_REPORT: usize = 64;

/// 一次校验的范围与上限。
#[derive(Debug, Clone)]
pub struct VerifyOptions {
    /// 单文件哈希上限，默认 `sha256::MAX_HASH_FILE_BYTES`。
    pub max_file_bytes: u64,
    /// 只校验这些相对路径；`None` 表示校验清单里全部条目。
    pub subset: Option<Vec<String>>,
    /// 扫描并报告清单未列出的文件与重解析点（执行前闸门依赖它）。
    pub report_unlisted: bool,
}

impl Default for VerifyOptions {
    fn default() -> Self {
        VerifyOptions {
            max_file_bytes: sha256::MAX_HASH_FILE_BYTES,
            subset: None,
            report_unlisted: true,
        }
    }
}

/// 单个文件的校验结论。`kind` 是稳定标签，供报告与断言使用。
#[derive(Debug, Clone)]
pub struct FileIssue {
    pub kind: &'static str,
    pub path: String,
    pub expected: Option<String>,
    pub actual: Option<String>,
    pub message: String,
}

impl FileIssue {
    fn to_json(&self) -> Value {
        json!({
            "kind": self.kind,
            "path": self.path,
            "expected": self.expected,
            "actual": self.actual,
            "message": self.message,
        })
    }
}

/// 目录扫描结果。重解析点单独列出来，因为它们能改变"文件实际来自哪里"。
#[derive(Debug, Clone, Default)]
struct ScanResult {
    unlisted: Vec<String>,
    reparse_points: Vec<String>,
    truncated: bool,
}

/// 校验报告。`ok == false` 时 `issues` 至少一项，调用方不得继续启动。
#[derive(Debug, Clone)]
pub struct VerifyReport {
    pub runtime_root: PathBuf,
    pub manifest_sha256: String,
    pub kind: String,
    pub commit: String,
    pub runtime_api: String,
    pub checked_files: usize,
    pub checked_bytes: u64,
    pub elapsed_ms: u128,
    pub issues: Vec<FileIssue>,
    pub unlisted: Vec<String>,
    pub reparse_points: Vec<String>,
    pub scan_truncated: bool,
}

impl VerifyReport {
    pub fn ok(&self) -> bool {
        self.issues.is_empty()
    }

    /// 报告序列化。字段名直接进命令行输出与交付证据，视为对外契约。
    pub fn to_json(&self) -> Value {
        json!({
            "runtime_root": self.runtime_root.display().to_string(),
            "manifest_sha256": self.manifest_sha256,
            "kind": self.kind,
            "commit": self.commit,
            "runtime_api": self.runtime_api,
            "ok": self.ok(),
            "checked_files": self.checked_files,
            "checked_bytes": self.checked_bytes,
            "elapsed_ms": self.elapsed_ms.min(u64::MAX as u128) as u64,
            "issues": self.issues.iter().map(FileIssue::to_json).collect::<Vec<_>>(),
            "unlisted": self.unlisted,
            "reparse_points": self.reparse_points,
            "scan_truncated": self.scan_truncated,
        })
    }

    /// 执行前闸门：允许启动后端进程的**唯一**判据。
    ///
    /// 允许清单外文件只有 stage 自己写的标记，其它任何新增文件都视为可能的 DLL 注入；
    /// 重解析点与截断扫描同样拒绝，因为两者都会让"清单覆盖了全部文件"这句话失效。
    pub fn execution_gate(&self) -> std::result::Result<(), String> {
        if !self.ok() {
            return Err(format!(
                "{} integrity issue(s); first: {}",
                self.issues.len(),
                self.issues[0].message
            ));
        }
        if self.scan_truncated {
            return Err(format!(
                "file scan exceeded {MAX_SCAN_ENTRIES} entries; cannot prove the copy has no extra files"
            ));
        }
        if let Some(point) = self.reparse_points.first() {
            return Err(format!(
                "staged copy contains a reparse point ({point}); link redirection is not allowed"
            ));
        }
        if let Some(extra) = self
            .unlisted
            .iter()
            .find(|path| path.as_str() != COPY_MARKER_FILE)
        {
            return Err(format!(
                "staged copy contains {} file(s) not covered by the manifest; first: {extra} (an injected DLL would land here)",
                self.unlisted
                    .iter()
                    .filter(|path| path.as_str() != COPY_MARKER_FILE)
                    .count()
            ));
        }
        Ok(())
    }
}

/// 逐文件比对清单哈希。问题按文件收集而不是遇错即停：
/// 一次报告全部不一致项，才能判断是"整包被替换"还是"个别文件损坏"。
pub fn verify_runtime(
    root: &Path,
    manifest: &Manifest,
    opts: &VerifyOptions,
) -> Result<VerifyReport> {
    let started = Instant::now();
    let targets: Vec<String> = match &opts.subset {
        Some(list) => list.clone(),
        None => manifest.hashes.keys().cloned().collect(),
    };
    let mut issues = Vec::new();
    let mut checked_files = 0usize;
    let mut checked_bytes = 0u64;

    for rel in &targets {
        let expected = match manifest.expected_hash(rel) {
            Some(hash) => hash,
            None => {
                issues.push(FileIssue {
                    kind: "not_in_manifest",
                    path: rel.clone(),
                    expected: None,
                    actual: None,
                    message: "requested file is not covered by the manifest sha256 map".to_owned(),
                });
                continue;
            }
        };
        let path = match crate::manifest::resolve_within(root, rel) {
            Ok(path) => path,
            Err(err) => {
                issues.push(FileIssue {
                    kind: "path_unsafe",
                    path: rel.clone(),
                    expected: Some(expected.to_owned()),
                    actual: None,
                    message: err.to_string(),
                });
                continue;
            }
        };
        match sha256::hash_file(&path, opts.max_file_bytes) {
            Ok((actual, size)) => {
                checked_files += 1;
                checked_bytes += size;
                if !actual.eq_ignore_ascii_case(expected) {
                    issues.push(FileIssue {
                        kind: "hash_mismatch",
                        path: rel.clone(),
                        expected: Some(expected.to_owned()),
                        actual: Some(actual),
                        message: "file content does not match the manifest".to_owned(),
                    });
                }
            }
            Err(Error::MissingFile { .. }) => issues.push(FileIssue {
                kind: "missing",
                path: rel.clone(),
                expected: Some(expected.to_owned()),
                actual: None,
                message: "file is listed in the manifest but absent on disk".to_owned(),
            }),
            Err(err) => issues.push(FileIssue {
                kind: "unreadable",
                path: rel.clone(),
                expected: Some(expected.to_owned()),
                actual: None,
                message: err.to_string(),
            }),
        }
    }

    let scan = if opts.report_unlisted {
        scan_extra_entries(root, manifest)?
    } else {
        ScanResult::default()
    };

    Ok(VerifyReport {
        runtime_root: root.to_path_buf(),
        manifest_sha256: manifest.manifest_sha256.clone(),
        kind: manifest.kind().to_owned(),
        commit: manifest.commit.clone(),
        runtime_api: manifest.runtime_api().to_owned(),
        checked_files,
        checked_bytes,
        elapsed_ms: started.elapsed().as_millis(),
        issues,
        unlisted: scan.unlisted,
        reparse_points: scan.reparse_points,
        scan_truncated: scan.truncated,
    })
}

/// 执行前完整校验：全量哈希 + 扫描 + `execution_gate`。
///
/// 之所以做成独立入口而不是让调用方自己组合：只要有一步漏掉，就等于允许了
/// "stage 之后被追加 DLL"这条注入路径。
pub fn verify_for_execution(root: &Path, manifest: &Manifest) -> Result<VerifyReport> {
    let report = verify_runtime(root, manifest, &VerifyOptions::default())?;
    report.execution_gate().map_err(Error::verification)?;
    Ok(report)
}

/// 扫描清单之外的文件与重解析点。不跟随重解析点（跟随会读到运行时目录之外）。
fn scan_extra_entries(root: &Path, manifest: &Manifest) -> Result<ScanResult> {
    let known: BTreeSet<&str> = manifest.hashes.keys().map(String::as_str).collect();
    let mut scan = ScanResult::default();
    let mut visited = 0usize;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = match std::fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(_) => continue,
        };
        for entry in entries.flatten() {
            visited += 1;
            if visited > MAX_SCAN_ENTRIES {
                scan.truncated = true;
                return Ok(scan);
            }
            let path = entry.path();
            let rel = match path.strip_prefix(root) {
                Ok(rel) => rel.to_string_lossy().replace('\\', "/"),
                Err(_) => continue,
            };
            let meta = match std::fs::symlink_metadata(&path) {
                Ok(meta) => meta,
                Err(_) => continue,
            };
            if fsutil::is_reparse_point(&meta) {
                if scan.reparse_points.len() < MAX_UNLISTED_REPORT {
                    scan.reparse_points.push(rel);
                }
                continue;
            }
            if meta.is_dir() {
                stack.push(path);
                continue;
            }
            if rel == "manifest.json" || known.contains(rel.as_str()) {
                continue;
            }
            if scan.unlisted.len() < MAX_UNLISTED_REPORT {
                scan.unlisted.push(rel);
            }
        }
    }
    scan.unlisted.sort();
    Ok(scan)
}

/// 副本标记。它白名单式记录来源与清单摘要，供执行前复核。
#[derive(Debug, Clone)]
pub struct CopyMarker {
    pub component: String,
    pub source: String,
    pub manifest_sha256: String,
    pub copied_files: usize,
    pub copied_bytes: u64,
    pub verified_at_unix: u64,
}

impl CopyMarker {
    /// 写入新副本。`create_new` 保证不覆盖：重复 stage 到同一目录会先因目录非空被拒。
    pub fn write_new(dest: &Path, report: &StageReport) -> Result<()> {
        let marker = json!({
            "component": crate::COMPONENT,
            "source": report.source.display().to_string(),
            "manifest_sha256": report.manifest_sha256,
            "copied_files": report.copied_files,
            "copied_bytes": report.copied_bytes,
            "verified_at_unix": std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0),
            "verified": report.verified,
        });
        let path = dest.join(COPY_MARKER_FILE);
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .map_err(|err| Error::io(format!("create {}", path.display()), &err))?;
        use std::io::Write;
        file.write_all(to_compact(&marker).as_bytes())
            .map_err(|err| Error::io(format!("write {}", path.display()), &err))
    }

    /// 读取标记。缺失、不可读或字段不合法都报错：宁可要求重新 stage，
    /// 也不能把"看起来像副本"的目录当成校验过的副本去执行。
    pub fn read(dest: &Path) -> Result<Self> {
        let path = dest.join(COPY_MARKER_FILE);
        let bytes = fsutil::read_bounded(&path, 64 * 1024).map_err(|err| match err {
            Error::MissingFile { .. } => Error::verification(format!(
                "{} is not a staged runtime copy; run `stage` first",
                dest.display()
            )),
            other => other,
        })?;
        let value = json::parse_strict(&bytes, COPY_MARKER_FILE)?;
        let manifest_sha256 = json::str_field(&value, "manifest_sha256")
            .ok_or_else(|| Error::verification("copy marker is missing manifest_sha256"))?
            .to_owned();
        if !sha256::is_sha256_hex(&manifest_sha256) {
            return Err(Error::verification(
                "copy marker manifest_sha256 is not a hex digest",
            ));
        }
        if value.get("verified").and_then(Value::as_bool) != Some(true) {
            return Err(Error::verification(
                "copy marker does not attest a verified copy",
            ));
        }
        Ok(CopyMarker {
            component: json::str_field(&value, "component")
                .unwrap_or("")
                .to_owned(),
            source: json::str_field(&value, "source").unwrap_or("").to_owned(),
            manifest_sha256,
            copied_files: value
                .get("copied_files")
                .and_then(Value::as_u64)
                .unwrap_or(0) as usize,
            copied_bytes: value
                .get("copied_bytes")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            verified_at_unix: value
                .get("verified_at_unix")
                .and_then(Value::as_u64)
                .unwrap_or(0),
        })
    }
}

/// 制作副本的结果。`verified` 只有在校验源、复制、校验副本三步全部通过后才为 `true`。
#[derive(Debug, Clone)]
pub struct StageReport {
    pub source: PathBuf,
    pub dest: PathBuf,
    pub manifest_sha256: String,
    pub copied_files: usize,
    pub copied_bytes: u64,
    pub elapsed_ms: u128,
    pub verified: bool,
}

impl StageReport {
    pub fn to_json(&self) -> Value {
        json!({
            "source": self.source.display().to_string(),
            "dest": self.dest.display().to_string(),
            "manifest_sha256": self.manifest_sha256,
            "copied_files": self.copied_files,
            "copied_bytes": self.copied_bytes,
            "elapsed_ms": self.elapsed_ms.min(u64::MAX as u128) as u64,
            "verified": self.verified,
        })
    }
}

/// 校验源 → 复制到全新目录 → 校验副本。
///
/// 目标目录约束：
/// - 必须不存在或为空目录（拒绝混入既有文件，避免"只覆盖了一部分"的假通过）；
/// - 源目录与目标目录不能互相包含，避免把副本写回源、或复制进自身。
pub fn stage_verified_copy(
    src_root: &Path,
    dest: &Path,
    manifest: &Manifest,
    opts: &VerifyOptions,
) -> Result<StageReport> {
    let started = Instant::now();
    let src_abs = absolute(src_root)?;
    let dest_abs = absolute(dest)?;
    if src_abs == dest_abs || is_within(&dest_abs, &src_abs) || is_within(&src_abs, &dest_abs) {
        return Err(Error::verification(format!(
            "runtime copy destination {} must be outside the source {}",
            dest_abs.display(),
            src_abs.display()
        )));
    }

    // 1) 先校验源：任一文件不一致就停止，绝不把不可信内容复制出去。
    //    目录创建放在校验之后，这样源不合格时目标目录不会被创建（不留下半成品）。
    let pre = verify_runtime(&src_abs, manifest, opts)?;
    if !pre.ok() {
        return Err(Error::verification(format!(
            "runtime source failed integrity check ({} issue(s)); first: {}",
            pre.issues.len(),
            pre.issues[0].message
        )));
    }
    prepare_empty_dir(&dest_abs)?;

    // 2) 复制清单覆盖的文件与 manifest.json 本身。
    let mut copied_files = 0usize;
    let mut copied_bytes = 0u64;
    for rel in manifest.hashes.keys() {
        let src = crate::manifest::resolve_within(&src_abs, rel)?;
        let dst = dest_abs.join(rel);
        copied_bytes += fsutil::copy_file_new(&src, &dst)?;
        copied_files += 1;
    }
    let manifest_src = src_abs.join("manifest.json");
    fsutil::copy_file_new(&manifest_src, &dest_abs.join("manifest.json"))?;

    // 3) 校验副本：复制过程本身也要被证明没有丢字节。
    let post = verify_runtime(
        &dest_abs,
        manifest,
        &VerifyOptions {
            subset: None,
            report_unlisted: false,
            ..opts.clone()
        },
    )?;
    if !post.ok() {
        return Err(Error::verification(format!(
            "runtime copy failed post-copy verification ({} issue(s)); first: {}",
            post.issues.len(),
            post.issues[0].message
        )));
    }

    let report = StageReport {
        source: src_abs,
        dest: dest_abs.clone(),
        manifest_sha256: manifest.manifest_sha256.clone(),
        copied_files,
        copied_bytes,
        elapsed_ms: started.elapsed().as_millis(),
        verified: true,
    };
    CopyMarker::write_new(&dest_abs, &report)?;
    Ok(report)
}

/// 目标目录必须是"空目录"或"不存在"。这里不用 `remove_dir_all`：
/// 误删用户目录的代价远高于多要求一次显式清理。
fn prepare_empty_dir(dir: &Path) -> Result<()> {
    match std::fs::metadata(dir) {
        Ok(meta) => {
            if !meta.is_dir() {
                return Err(Error::verification(format!(
                    "{} exists and is not a directory",
                    dir.display()
                )));
            }
            let mut entries = std::fs::read_dir(dir)
                .map_err(|err| Error::io(format!("read_dir {}", dir.display()), &err))?;
            if entries.next().is_some() {
                return Err(Error::verification(format!(
                    "{} is not empty; choose a fresh directory",
                    dir.display()
                )));
            }
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => fsutil::create_dir_all(dir),
        Err(err) => Err(Error::io(format!("stat {}", dir.display()), &err)),
    }
}

/// 词法绝对化：不访问文件系统、不展开符号链接，只把相对路径按当前目录补齐。
fn absolute(path: &Path) -> Result<PathBuf> {
    if path.is_absolute() {
        return Ok(path.to_path_buf());
    }
    let cwd = std::env::current_dir().map_err(|err| Error::io("current_dir", &err))?;
    Ok(cwd.join(path))
}

fn is_within(child: &Path, parent: &Path) -> bool {
    use std::path::Component;
    let child: Vec<Component<'_>> = child.components().collect();
    let parent: Vec<Component<'_>> = parent.components().collect();
    child.len() >= parent.len() && child[..parent.len()] == parent[..parent.len()]
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    /// 在隔离目录里造一个最小运行时：两个可执行文件 + 三个固件占位 + 清单。
    fn build_fixture(root: &Path) -> Manifest {
        let files: &[(&str, &[u8])] = &[
            ("bin/stambha-engine.exe", b"engine-bytes"),
            ("qemu/bin/qemu-system-x86_64.exe", b"qemu-bytes"),
            ("firmware/edk2-code.fd", b"code"),
            ("firmware/edk2-vars.fd", b"vars"),
            ("firmware/stambha.efi", b"efi"),
        ];
        let mut entries = Vec::new();
        for (rel, bytes) in files {
            let path = root.join(rel);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, bytes).unwrap();
            entries.push(format!("\"{rel}\":\"{}\"", sha256::hash_bytes(bytes)));
        }
        let manifest_text = format!(
            "{{\"schema_version\":2,\"name\":\"fixture\",\"commit\":\"fixture.1\",\"kind\":\"stambha-hosted\",\"runtime_api\":\"0.1.0\",\"file_count\":5,\"sha256\":{{{}}}}}",
            entries.join(",")
        );
        fs::write(root.join("manifest.json"), &manifest_text).unwrap();
        Manifest::parse(
            manifest_text.as_bytes(),
            sha256::hash_bytes(manifest_text.as_bytes()),
        )
        .expect("fixture manifest")
    }

    #[test]
    fn verify_detects_tamper_and_missing() {
        let dir = fsutil::unique_dir(&std::env::temp_dir(), "taovm-verify").expect("dir");
        let manifest = build_fixture(&dir);
        let report = verify_runtime(&dir, &manifest, &VerifyOptions::default()).expect("verify");
        assert!(report.ok(), "fixture must verify: {:?}", report.issues);
        assert_eq!(report.checked_files, 5);

        fs::write(dir.join("firmware/stambha.efi"), b"tampered").unwrap();
        fs::remove_file(dir.join("firmware/edk2-code.fd")).unwrap();
        let report = verify_runtime(&dir, &manifest, &VerifyOptions::default()).expect("verify");
        assert!(!report.ok());
        let kinds: Vec<&str> = report.issues.iter().map(|i| i.kind).collect();
        assert!(kinds.contains(&"hash_mismatch"));
        assert!(kinds.contains(&"missing"));
        fs::remove_dir_all(&dir).ok();
    }

    /// 执行前闸门必须拦下"stage 之后被追加的文件"——这是 DLL 注入最直接的形态。
    #[test]
    fn execution_gate_rejects_injected_file_and_link() {
        let base = fsutil::unique_dir(&std::env::temp_dir(), "taovm-gate").expect("dir");
        let src = base.join("src");
        let dest = base.join("dest");
        fs::create_dir_all(&src).unwrap();
        let manifest = build_fixture(&src);
        stage_verified_copy(&src, &dest, &manifest, &VerifyOptions::default()).expect("stage");
        // stage 写的标记文件必须放行。
        verify_for_execution(&dest, &manifest).expect("clean copy passes the gate");

        // 追加一个清单外 DLL：必须拒绝。
        fs::write(dest.join("qemu/bin/injected.dll"), b"payload").unwrap();
        let err = verify_for_execution(&dest, &manifest).expect_err("injected dll");
        assert_eq!(err.code(), "verification");
        assert!(err.to_string().contains("injected.dll"), "{err}");
        fs::remove_file(dest.join("qemu/bin/injected.dll")).unwrap();

        // 静默放行标记文件之外的东西都不行：这里再验证"扫描被截断"也要拒绝。
        let report = verify_runtime(&dest, &manifest, &VerifyOptions::default()).expect("verify");
        let mut truncated = report.clone();
        truncated.scan_truncated = true;
        assert!(truncated.execution_gate().is_err());

        let mut linked = report;
        linked.reparse_points = vec!["qemu/bin".to_owned()];
        assert!(linked.execution_gate().is_err());
        fs::remove_dir_all(&base).ok();
    }

    /// 副本必须通过复制后的二次校验，且源目录内容不得改变（不写原运行时）。
    #[test]
    fn stage_copy_is_verified_and_leaves_source_untouched() {
        let base = fsutil::unique_dir(&std::env::temp_dir(), "taovm-stage").expect("dir");
        let src = base.join("src");
        let dest = base.join("dest");
        fs::create_dir_all(&src).unwrap();
        let manifest = build_fixture(&src);
        let before: Vec<(String, String)> = manifest
            .hashes
            .keys()
            .map(|rel| {
                (
                    rel.clone(),
                    sha256::hash_file(&src.join(rel), u64::MAX).unwrap().0,
                )
            })
            .collect();

        let report =
            stage_verified_copy(&src, &dest, &manifest, &VerifyOptions::default()).expect("stage");
        assert!(report.verified);
        assert_eq!(report.copied_files, manifest.hashes.len());
        assert!(dest.join("manifest.json").is_file());
        for (rel, hash) in &before {
            let after = sha256::hash_file(&src.join(rel), u64::MAX).unwrap().0;
            assert_eq!(&after, hash, "source file {rel} was modified by staging");
        }

        // 目标已存在且非空时必须拒绝，避免部分覆盖。
        fs::write(dest.join("stray.txt"), b"x").unwrap();
        assert!(stage_verified_copy(&src, &dest, &manifest, &VerifyOptions::default()).is_err());
        fs::remove_dir_all(&base).ok();
    }

    /// 源校验失败时不得创建副本，否则等于把损坏内容带进执行路径。
    #[test]
    fn stage_refuses_broken_source() {
        let base = fsutil::unique_dir(&std::env::temp_dir(), "taovm-stage").expect("dir");
        let src = base.join("src");
        let dest = base.join("dest");
        fs::create_dir_all(&src).unwrap();
        let manifest = build_fixture(&src);
        fs::write(src.join("bin/stambha-engine.exe"), b"swapped").unwrap();
        assert!(stage_verified_copy(&src, &dest, &manifest, &VerifyOptions::default()).is_err());
        assert!(!dest.exists());
        fs::remove_dir_all(&base).ok();
    }
}
