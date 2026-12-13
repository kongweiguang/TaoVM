// @author kongweiguang
//! 运行时锁、实际固件、计划与未就绪状态的区分。
//!
//! 现状缺口（技术验证清单 §5）：参考实现只按 kind 保存"全局活跃运行时"，每台机器
//! 仅记录 macOS 版本，没有 per-machine 的 runtime/firmware 指纹，因此会出现"换包后
//! 同一台机器换了固件却无人察觉"。本模块把三件不同的事分开表达：
//!
//! | 概念 | 含义 | 可信来源 |
//! |---|---|---|
//! | `RuntimeLock` | 这台机器**应该**绑定哪个运行时与固件 | 我们的锁文件 |
//! | `FirmwareState` | 磁盘上**实际**这三个固件文件的哈希 | 现场测量 |
//! | `PlanningState` | 启动计划**是否**已具备输入 | 预检结果 |
//! | `Readiness` | 三者是否同时成立 | 上面三项的交集 |
//!
//! 这样报告能区分"锁没写"、"锁写了但固件被换"、"固件没问题但计划还缺输入"，
//! 而不是笼统的一个 `ready=false`。

use crate::error::{Error, Result};
use crate::json::{self, to_compact};
use crate::manifest::{
    FirmwareHashes, Manifest, REL_FIRMWARE_CODE, REL_FIRMWARE_EFI, REL_FIRMWARE_VARS,
};
use crate::sha256;
use serde_json::{Value, json};
use std::path::Path;

/// 锁文件 schema 版本。字段变化必须升版本，避免旧程序误读新锁。
pub const LOCK_SCHEMA: u64 = 1;
/// 锁文件大小上限。锁文件只有几十个字段，64 KiB 足够。
const MAX_LOCK_BYTES: u64 = 64 * 1024;

/// 引导用 EFI 的来源。区分"包内自带"与"用户覆盖"是 §5 的明确要求：
/// 参考实现会把运行时 `firmware/stambha.efi` 覆盖到暂存目录，TaoVM 必须先声明来源。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootSource {
    Runtime,
    User,
}

impl BootSource {
    pub fn as_str(self) -> &'static str {
        match self {
            BootSource::Runtime => "runtime",
            BootSource::User => "user",
        }
    }

    fn parse(value: &str) -> Result<Self> {
        match value {
            "runtime" => Ok(BootSource::Runtime),
            "user" => Ok(BootSource::User),
            other => Err(Error::Lock {
                message: format!("boot.source must be runtime or user, got {other:?}"),
            }),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockedBoot {
    pub efi_sha256: String,
    pub source: BootSource,
}

/// 安装进度。只有真正进入恢复链路才写；预检阶段为 `None`，表示"还没有安装状态"。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockedInstall {
    pub media_id: String,
    pub stage: String,
}

#[derive(Debug, Clone)]
pub struct RuntimeLock {
    pub schema: u64,
    pub kind: String,
    pub commit: String,
    pub full_commit: String,
    pub runtime_api: String,
    pub manifest_sha256: String,
    pub qemu_version: String,
    pub firmware: FirmwareHashes,
    pub boot: LockedBoot,
    pub install: Option<LockedInstall>,
}

impl RuntimeLock {
    /// 从清单生成锁。默认把 boot 记为 runtime 自带的 stambha.efi；
    /// 用户覆盖的 EFI 必须由调用方显式传入自己的哈希与 `BootSource::User`。
    pub fn from_manifest(manifest: &Manifest, boot: Option<LockedBoot>) -> Result<Self> {
        let firmware = manifest.firmware_hashes().map_err(|missing| Error::Lock {
            message: format!(
                "runtime manifest does not pin all firmware files; missing {}",
                missing.join(", ")
            ),
        })?;
        let boot = boot.unwrap_or(LockedBoot {
            efi_sha256: firmware.stambha_efi.clone(),
            source: BootSource::Runtime,
        });
        if !sha256::is_sha256_hex(&boot.efi_sha256) {
            return Err(Error::Lock {
                message: "boot.efi_sha256 must be a 64-character hex digest".to_owned(),
            });
        }
        Ok(RuntimeLock {
            schema: LOCK_SCHEMA,
            kind: manifest.kind().to_owned(),
            commit: manifest.commit.clone(),
            full_commit: manifest.full_commit.clone(),
            runtime_api: manifest.runtime_api().to_owned(),
            manifest_sha256: manifest.manifest_sha256.clone(),
            qemu_version: manifest.qemu_version.clone(),
            firmware,
            boot,
            install: None,
        })
    }

    /// 锁的结构化表示。锁文件文本与报告输出共用同一份结构，避免两处字段漂移。
    pub fn to_json(&self) -> Value {
        json!({
            "schema": self.schema,
            "runtime": {
                "kind": self.kind,
                "commit": self.commit,
                "full_commit": self.full_commit,
                "api": self.runtime_api,
                "manifest_sha256": self.manifest_sha256,
                "qemu_version": self.qemu_version,
            },
            "firmware": {
                "edk2_code": self.firmware.edk2_code,
                "edk2_vars": self.firmware.edk2_vars,
                "stambha_efi": self.firmware.stambha_efi,
            },
            "boot": {
                "efi_sha256": self.boot.efi_sha256,
                "source": self.boot.source.as_str(),
            },
            "install": match &self.install {
                Some(install) => json!({
                    "media_id": install.media_id,
                    "stage": install.stage,
                }),
                None => Value::Null,
            },
        })
    }

    /// 可直接写入磁盘的稳定文本（键序固定为字典序，便于 diff 与人工核对）。
    pub fn to_lock_text(&self) -> String {
        let mut text = to_compact(&self.to_json());
        text.push('\n');
        text
    }

    /// 解析锁文件文本。所有哈希字段都必须是 64 位 hex，缺字段即报错：
    /// 半份锁比没有锁更危险（会让人以为已经绑定）。
    pub fn parse(text: &str) -> Result<Self> {
        let value = json::parse_strict(text.as_bytes(), "runtime lock")?;
        let schema = value.get("schema").and_then(Value::as_u64).unwrap_or(0);
        if schema != LOCK_SCHEMA {
            return Err(Error::Lock {
                message: format!("unsupported lock schema {schema} (expected {LOCK_SCHEMA})"),
            });
        }
        let section = |name: &str| -> Result<&Value> {
            value.get(name).ok_or_else(|| Error::Lock {
                message: format!("lock file is missing the {name} section"),
            })
        };
        let text_field = |section: &Value, name: &str| -> Result<String> {
            json::str_field(section, name)
                .map(str::to_owned)
                .ok_or_else(|| Error::Lock {
                    message: format!("lock file is missing {name}"),
                })
        };
        let hash_field = |section: &Value, name: &str| -> Result<String> {
            let value = text_field(section, name)?;
            if !sha256::is_sha256_hex(&value) {
                return Err(Error::Lock {
                    message: format!("{name} must be a 64-character hex digest"),
                });
            }
            Ok(value)
        };

        let runtime = section("runtime")?;
        let firmware = section("firmware")?;
        let boot = section("boot")?;
        let install = match value.get("install") {
            Some(Value::Null) | None => None,
            Some(section) => Some(LockedInstall {
                media_id: text_field(section, "media_id")?,
                stage: text_field(section, "stage")?,
            }),
        };
        Ok(RuntimeLock {
            schema,
            kind: text_field(runtime, "kind")?,
            commit: text_field(runtime, "commit")?,
            full_commit: text_field(runtime, "full_commit").unwrap_or_default(),
            runtime_api: text_field(runtime, "api")?,
            manifest_sha256: hash_field(runtime, "manifest_sha256")?,
            qemu_version: text_field(runtime, "qemu_version").unwrap_or_default(),
            firmware: FirmwareHashes {
                edk2_code: hash_field(firmware, "edk2_code")?,
                edk2_vars: hash_field(firmware, "edk2_vars")?,
                stambha_efi: hash_field(firmware, "stambha_efi")?,
            },
            boot: LockedBoot {
                efi_sha256: hash_field(boot, "efi_sha256")?,
                source: BootSource::parse(&text_field(boot, "source")?)?,
            },
            install,
        })
    }

    pub fn load(path: &Path) -> Result<Self> {
        let bytes = crate::fsutil::read_bounded(path, MAX_LOCK_BYTES)?;
        let text = String::from_utf8(bytes).map_err(|_| Error::Lock {
            message: "lock file is not valid UTF-8".to_owned(),
        })?;
        Self::parse(&text)
    }

    /// 写入锁文件。只在调用方给出的隔离目录内使用；已存在即失败，避免覆盖既有绑定。
    pub fn save_new(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            crate::fsutil::create_dir_all(parent)?;
        }
        use std::io::Write;
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .map_err(|err| Error::io(format!("create {}", path.display()), &err))?
            .write_all(self.to_lock_text().as_bytes())
            .map_err(|err| Error::io(format!("write {}", path.display()), &err))
    }
}

/// 现场测量三个固件文件的实际哈希。`FirmwareHashes` 在这里的含义是"磁盘上就是这些"，
/// 与"清单声明"分开命名，避免把两者混为一谈。
pub fn observe_firmware(runtime_root: &Path) -> Result<FirmwareHashes> {
    let hash_of = |rel: &str| -> Result<String> {
        let path = crate::manifest::resolve_within(runtime_root, rel)?;
        Ok(sha256::hash_file(&path, sha256::MAX_HASH_FILE_BYTES)?.0)
    };
    Ok(FirmwareHashes {
        edk2_code: hash_of(REL_FIRMWARE_CODE)?,
        edk2_vars: hash_of(REL_FIRMWARE_VARS)?,
        stambha_efi: hash_of(REL_FIRMWARE_EFI)?,
    })
}

/// 运行时锁的状态。
#[derive(Debug, Clone)]
pub enum LockState {
    Absent,
    Matches,
    Mismatch { reasons: Vec<String> },
}

impl LockState {
    pub fn as_str(&self) -> &'static str {
        match self {
            LockState::Absent => "absent",
            LockState::Matches => "matches",
            LockState::Mismatch { .. } => "mismatch",
        }
    }
}

/// 实际固件的状态。
#[derive(Debug, Clone)]
pub enum FirmwareState {
    Verified,
    Mismatch { fields: Vec<String> },
}

impl FirmwareState {
    pub fn as_str(&self) -> &'static str {
        match self {
            FirmwareState::Verified => "verified",
            FirmwareState::Mismatch { .. } => "mismatch",
        }
    }
}

/// 计划状态。预检只给"参数是否齐备"，不给"能否启动"的结论。
#[derive(Debug, Clone)]
pub enum PlanningState {
    NotEvaluated,
    Ready,
    NotReady { reasons: Vec<String> },
}

impl PlanningState {
    pub fn as_str(&self) -> &'static str {
        match self {
            PlanningState::NotEvaluated => "not_evaluated",
            PlanningState::Ready => "ready",
            PlanningState::NotReady { .. } => "not_ready",
        }
    }
}

/// 三态汇总。`ready` 只在三段都成立时为真；任一不成立都进 `blockers`。
#[derive(Debug, Clone)]
pub struct Readiness {
    pub lock: LockState,
    pub firmware: FirmwareState,
    pub planning: PlanningState,
    pub ready: bool,
    pub blockers: Vec<String>,
    pub notes: Vec<String>,
}

impl Readiness {
    pub fn to_json(&self) -> Value {
        json!({
            "runtime_lock": self.lock.as_str(),
            "firmware_actual": self.firmware.as_str(),
            "plan": self.planning.as_str(),
            "ready": self.ready,
            "blockers": self.blockers,
            "notes": self.notes,
        })
    }
}

/// 汇总评估。设计取舍：不把"锁缺失"当成错误——首次绑定时它就是缺失；
/// 但也绝不把它当成"已就绪"。
pub fn evaluate(
    lock: Option<&RuntimeLock>,
    manifest: &Manifest,
    observed: &FirmwareHashes,
    planning: PlanningState,
) -> Readiness {
    let mut blockers = Vec::new();
    let lock_state = match lock {
        None => {
            blockers.push(
                "no runtime.lock: the machine is not bound to a runtime or firmware set".to_owned(),
            );
            LockState::Absent
        }
        Some(lock) => {
            let mut reasons = Vec::new();
            if lock.kind != manifest.kind() {
                reasons.push(format!(
                    "lock kind {} != runtime kind {}",
                    lock.kind,
                    manifest.kind()
                ));
            }
            if lock.commit != manifest.commit {
                reasons.push(format!(
                    "lock commit {} != runtime commit {}",
                    lock.commit, manifest.commit
                ));
            }
            if lock.runtime_api != manifest.runtime_api() {
                reasons.push(format!(
                    "lock api {} != runtime api {}",
                    lock.runtime_api,
                    manifest.runtime_api()
                ));
            }
            if !lock
                .manifest_sha256
                .eq_ignore_ascii_case(&manifest.manifest_sha256)
            {
                reasons.push("lock manifest_sha256 does not match this runtime".to_owned());
            }
            if let Ok(expected) = manifest.firmware_hashes()
                && lock.firmware != expected
            {
                reasons.push(
                    "lock firmware hashes differ from the runtime manifest firmware hashes"
                        .to_owned(),
                );
            }
            if reasons.is_empty() {
                LockState::Matches
            } else {
                blockers.extend(reasons.iter().cloned());
                LockState::Mismatch { reasons }
            }
        }
    };

    let mut firmware_fields = Vec::new();
    match manifest.firmware_hashes() {
        Ok(expected) => {
            if !observed.edk2_code.eq_ignore_ascii_case(&expected.edk2_code) {
                firmware_fields.push("edk2_code".to_owned());
            }
            if !observed.edk2_vars.eq_ignore_ascii_case(&expected.edk2_vars) {
                firmware_fields.push("edk2_vars".to_owned());
            }
            if !observed
                .stambha_efi
                .eq_ignore_ascii_case(&expected.stambha_efi)
            {
                firmware_fields.push("stambha_efi".to_owned());
            }
        }
        Err(missing) => {
            firmware_fields.push(format!("missing from manifest: {}", missing.join(", ")));
        }
    }
    if let Some(lock) = lock
        && !observed
            .stambha_efi
            .eq_ignore_ascii_case(&lock.boot.efi_sha256)
        && lock.boot.source == BootSource::Runtime
    {
        firmware_fields.push("boot.efi_sha256".to_owned());
    }
    let firmware_state = if firmware_fields.is_empty() {
        FirmwareState::Verified
    } else {
        blockers.push(format!(
            "firmware on disk does not match the runtime: {}",
            firmware_fields.join(", ")
        ));
        FirmwareState::Mismatch {
            fields: firmware_fields,
        }
    };

    match &planning {
        PlanningState::Ready => {}
        PlanningState::NotEvaluated => {
            blockers.push("startup plan has not been evaluated for this machine".to_owned())
        }
        PlanningState::NotReady { reasons } => {
            blockers.push(format!("startup plan is not ready: {}", reasons.join("; ")));
        }
    }

    Readiness {
        ready: matches!(lock_state, LockState::Matches)
            && matches!(firmware_state, FirmwareState::Verified)
            && matches!(planning, PlanningState::Ready),
        lock: lock_state,
        firmware: firmware_state,
        planning,
        blockers,
        notes: vec![
            "a ready lock only means the runtime and firmware are pinned; it says nothing about installing or booting macOS".to_owned(),
        ],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn manifest() -> Manifest {
        let firmware = |rel: &str, seed: u8| (rel.to_owned(), sha256::hash_bytes(&[seed]));
        let entries: Vec<(String, String)> = vec![
            firmware(REL_FIRMWARE_CODE, b'c'),
            firmware(REL_FIRMWARE_VARS, b'v'),
            firmware(REL_FIRMWARE_EFI, b'e'),
        ];
        let mut parts = Vec::new();
        for (rel, hash) in &entries {
            parts.push(format!("\"{rel}\":\"{hash}\""));
        }
        let text = format!(
            "{{\"commit\":\"stambha-arm64-preview.3\",\"full_commit\":\"c3f4\",\"kind\":\"stambha-hosted\",\"runtime_api\":\"0.1.0\",\"qemu_version\":\"QEMU 11.1.90\",\"sha256\":{{{}}}}}",
            parts.join(",")
        );
        Manifest::parse(text.as_bytes(), sha256::hash_bytes(text.as_bytes())).expect("manifest")
    }

    fn observed_ok(manifest: &Manifest) -> FirmwareHashes {
        manifest.firmware_hashes().expect("firmware")
    }

    /// 锁文件必须能原样读回；哈希字段非法或 schema 不符都要报错。
    #[test]
    fn lock_round_trips_and_validates() {
        let m = manifest();
        let lock = RuntimeLock::from_manifest(&m, None).expect("lock");
        let text = lock.to_lock_text();
        let parsed = RuntimeLock::parse(&text).expect("parse");
        assert_eq!(parsed.kind, "stambha-hosted");
        assert_eq!(
            parsed.firmware.edk2_code,
            m.firmware_hashes().unwrap().edk2_code
        );
        assert_eq!(parsed.boot.source, BootSource::Runtime);
        assert!(parsed.install.is_none());
        assert!(RuntimeLock::parse("{\"schema\":99}").is_err());
        assert!(RuntimeLock::parse("not json").is_err());
        let broken = text.replace(&m.manifest_sha256, "zz");
        assert!(RuntimeLock::parse(&broken).is_err());
    }

    /// 锁文件里的重复字段必须被拒绝（替代旧实现"后者覆盖"的隐式行为）。
    #[test]
    fn lock_rejects_duplicate_fields() {
        let m = manifest();
        let lock = RuntimeLock::from_manifest(&m, None).expect("lock");
        let text = lock.to_lock_text();
        // serde_json 的 Map 按字典序输出，直接在开头插一个 `schema` 就能造出重复键。
        let duplicate = format!("{{\"schema\":1,{}", text.trim_start_matches('{'));
        let err = RuntimeLock::parse(&duplicate).expect_err("duplicate schema");
        assert!(err.to_string().contains("duplicate"), "{err}");
    }

    /// 三种状态必须能分别表达：锁缺失 / 固件被换 / 计划未就绪。
    #[test]
    fn readiness_separates_lock_firmware_and_plan() {
        let m = manifest();
        let lock = RuntimeLock::from_manifest(&m, None).expect("lock");
        let observed = observed_ok(&m);

        let ready = evaluate(Some(&lock), &m, &observed, PlanningState::Ready);
        assert!(ready.ready, "blockers: {:?}", ready.blockers);
        assert_eq!(ready.lock.as_str(), "matches");
        assert_eq!(ready.firmware.as_str(), "verified");

        let absent = evaluate(None, &m, &observed, PlanningState::Ready);
        assert!(!absent.ready);
        assert_eq!(absent.lock.as_str(), "absent");

        let mut tampered = observed.clone();
        tampered.stambha_efi = sha256::hash_bytes(b"user-efi");
        let mismatch = evaluate(Some(&lock), &m, &tampered, PlanningState::Ready);
        assert!(!mismatch.ready);
        assert_eq!(mismatch.firmware.as_str(), "mismatch");
        match &mismatch.firmware {
            FirmwareState::Mismatch { fields } => {
                assert!(fields.contains(&"stambha_efi".to_owned()))
            }
            other => panic!("unexpected {other:?}"),
        }

        let not_planned = evaluate(
            Some(&lock),
            &m,
            &observed,
            PlanningState::NotReady {
                reasons: vec!["missing boot media".to_owned()],
            },
        );
        assert!(!not_planned.ready);
        assert_eq!(not_planned.planning.as_str(), "not_ready");
    }

    /// 用户覆盖 EFI 时，锁里的 boot 哈希与包内固件不同是**预期**状态，不应报固件不符。
    #[test]
    fn user_boot_efi_is_not_reported_as_runtime_firmware_drift() {
        let m = manifest();
        let user_hash = sha256::hash_bytes(b"stambha-amd-wire3");
        let lock = RuntimeLock::from_manifest(
            &m,
            Some(LockedBoot {
                efi_sha256: user_hash.clone(),
                source: BootSource::User,
            }),
        )
        .expect("lock");
        let observed = observed_ok(&m);
        let readiness = evaluate(Some(&lock), &m, &observed, PlanningState::Ready);
        assert!(readiness.ready, "blockers: {:?}", readiness.blockers);
        assert_eq!(lock.boot.efi_sha256, user_hash);
    }

    /// `save_new` 不允许覆盖既有锁文件：绑定变更必须是显式动作。
    #[test]
    fn lock_file_is_never_overwritten() {
        let dir = crate::fsutil::unique_dir(&std::env::temp_dir(), "taovm-lock").expect("dir");
        let path: PathBuf = dir.join("runtime.lock");
        let m = manifest();
        let lock = RuntimeLock::from_manifest(&m, None).expect("lock");
        lock.save_new(&path).expect("first save");
        assert!(lock.save_new(&path).is_err());
        let loaded = RuntimeLock::load(&path).expect("load");
        assert_eq!(loaded.manifest_sha256, lock.manifest_sha256);
        std::fs::remove_dir_all(&dir).ok();
    }
}
