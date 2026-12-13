// @author kongweiguang
//! 已批准运行时清单（approval policy）。
//!
//! 为什么必须有它：`probe` 会执行运行时包里的可执行文件。如果只校验"清单自己声明的哈希"，
//! 那么任何人只要连同 `manifest.json` 一起改写就能通过。批准清单把
//! `(kind, runtime_api, commit, manifest 摘要, 引擎哈希, 固件哈希)` 固化在运行时目录
//! **之外**，由主控或发布流程提供。
//!
//! 本组件刻意**没有**"从运行时自动生成批准清单"的代码路径：一旦能自证，这道门就等于没有。
//! 产品层加载策略时同样要求它位于运行时目录**之外**；库本身只接受已构造的策略对象。

use crate::error::{Error, Result};
use crate::json::{self, to_compact};
use crate::manifest::{FirmwareHashes, Manifest, REL_QEMU, matches_range};
use crate::sha256;
use serde_json::{Value, json};
use std::path::Path;

/// 策略文件 schema 版本。字段变化必须升版本，避免旧程序误读新策略。
pub const POLICY_SCHEMA: u64 = 1;
/// 策略文件大小上限。策略只有少量条目，256 KiB 足够。
pub const MAX_POLICY_BYTES: u64 = 256 * 1024;

/// 一条被批准的运行时。字段与 `Manifest` 的对应项逐一比对。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovedRuntime {
    pub kind: String,
    pub api_range: String,
    pub commit: String,
    pub manifest_sha256: String,
    /// 必须正好是本组件会执行的相对路径（`qemu/bin/qemu-system-x86_64.exe`）。
    pub engine_rel_path: String,
    pub engine_sha256: String,
    pub firmware: FirmwareHashes,
}

impl ApprovedRuntime {
    /// 构造 Stambha 批准条目。`engine_rel_path` 固定为 `REL_QEMU`，
    /// 这样"批准的是哪个可执行文件"与"实际执行哪个"不可能不一致。
    pub fn stambha(
        manifest_sha256: impl Into<String>,
        commit: impl Into<String>,
        engine_sha256: impl Into<String>,
        firmware: FirmwareHashes,
    ) -> Self {
        ApprovedRuntime {
            kind: "stambha-hosted".to_owned(),
            api_range: "0.1.0".to_owned(),
            commit: commit.into(),
            manifest_sha256: manifest_sha256.into(),
            engine_rel_path: REL_QEMU.to_owned(),
            engine_sha256: engine_sha256.into(),
            firmware,
        }
    }

    fn to_json(&self) -> Value {
        json!({
            "kind": self.kind,
            "runtime_api": self.api_range,
            "commit": self.commit,
            "manifest_sha256": self.manifest_sha256,
            "engine_rel_path": self.engine_rel_path,
            "engine_sha256": self.engine_sha256,
            "firmware": {
                "edk2_code": self.firmware.edk2_code,
                "edk2_vars": self.firmware.edk2_vars,
                "stambha_efi": self.firmware.stambha_efi,
            },
        })
    }
}

/// 批准清单。`runtimes` 为空时视为"未批准任何运行时"，而不是"全部放行"。
#[derive(Debug, Clone, Default)]
pub struct ApprovalPolicy {
    pub schema: u64,
    pub runtimes: Vec<ApprovedRuntime>,
}

impl ApprovalPolicy {
    /// 解析策略文本。任何一条条目不合法都整体失败：半个策略比没有策略更危险。
    pub fn parse(text: &str) -> Result<Self> {
        let value = json::parse_strict(text.as_bytes(), "approval policy")?;
        let schema = value.get("schema").and_then(Value::as_u64).unwrap_or(0);
        if schema != POLICY_SCHEMA {
            return Err(Error::policy(format!(
                "unsupported policy schema {schema} (expected {POLICY_SCHEMA})"
            )));
        }
        let entries = value
            .get("runtimes")
            .and_then(Value::as_array)
            .ok_or_else(|| Error::policy("policy is missing the runtimes array"))?;
        if entries.is_empty() {
            return Err(Error::policy("policy approves no runtimes"));
        }
        let mut runtimes = Vec::with_capacity(entries.len());
        for entry in entries {
            let field = |name: &str| -> Result<String> {
                json::str_field(entry, name)
                    .map(str::to_owned)
                    .ok_or_else(|| Error::policy(format!("policy entry is missing {name}")))
            };
            let hash = |name: &str| -> Result<String> {
                let value = field(name)?;
                if !sha256::is_sha256_hex(&value) {
                    return Err(Error::policy(format!(
                        "policy {name} must be a 64-character hex digest"
                    )));
                }
                Ok(value)
            };
            let engine_rel_path = field("engine_rel_path")?;
            // 只批准本组件真正会执行的那条路径；换成别的路径等于批准了另一个程序。
            if engine_rel_path != REL_QEMU {
                return Err(Error::policy(format!(
                    "policy engine_rel_path must be {REL_QEMU:?}, got {engine_rel_path:?}"
                )));
            }
            let firmware = entry
                .get("firmware")
                .ok_or_else(|| Error::policy("policy entry is missing firmware"))?;
            let firmware_hash = |name: &str| -> Result<String> {
                let value = json::str_field(firmware, name)
                    .ok_or_else(|| Error::policy(format!("policy firmware is missing {name}")))?;
                if !sha256::is_sha256_hex(value) {
                    return Err(Error::policy(format!(
                        "policy firmware {name} must be a 64-character hex digest"
                    )));
                }
                Ok(value.to_owned())
            };
            runtimes.push(ApprovedRuntime {
                kind: field("kind")?,
                api_range: field("runtime_api")?,
                commit: field("commit")?,
                manifest_sha256: hash("manifest_sha256")?,
                engine_rel_path,
                engine_sha256: hash("engine_sha256")?,
                firmware: FirmwareHashes {
                    edk2_code: firmware_hash("edk2_code")?,
                    edk2_vars: firmware_hash("edk2_vars")?,
                    stambha_efi: firmware_hash("stambha_efi")?,
                },
            });
        }
        Ok(ApprovalPolicy { schema, runtimes })
    }

    /// 从文件加载策略（有界读取）。
    pub fn load(path: &Path) -> Result<Self> {
        let bytes = crate::fsutil::read_bounded(path, MAX_POLICY_BYTES)?;
        let text = String::from_utf8(bytes)
            .map_err(|_| Error::policy("approval policy is not valid UTF-8"))?;
        Self::parse(&text)
    }

    pub fn to_json(&self) -> Value {
        json!({
            "schema": self.schema,
            "runtimes": self.runtimes.iter().map(ApprovedRuntime::to_json).collect::<Vec<_>>(),
        })
    }

    /// 便于测试与人工核对的稳定文本输出。
    pub fn to_text(&self) -> String {
        to_compact(&self.to_json())
    }

    /// 判断本次运行时是否被批准。所有维度都必须命中同一条条目：
    /// 只命中一部分（例如清单摘要对但引擎哈希换了）视为未批准。
    pub fn approve<'a>(
        &'a self,
        manifest: &Manifest,
        engine_sha256: &str,
        observed: &FirmwareHashes,
    ) -> Result<&'a ApprovedRuntime> {
        for entry in &self.runtimes {
            if !entry.kind.eq_ignore_ascii_case(manifest.kind()) {
                continue;
            }
            if !matches_range(manifest.runtime_api(), &entry.api_range) {
                continue;
            }
            if entry.commit != manifest.commit {
                continue;
            }
            if !entry
                .manifest_sha256
                .eq_ignore_ascii_case(&manifest.manifest_sha256)
            {
                continue;
            }
            if !entry.engine_sha256.eq_ignore_ascii_case(engine_sha256) {
                continue;
            }
            if entry.firmware != *observed {
                continue;
            }
            return Ok(entry);
        }
        Err(Error::policy(format!(
            "no approved runtime matches kind={} api={} commit={} manifest={} engine={}",
            manifest.kind(),
            manifest.runtime_api(),
            manifest.commit,
            manifest.manifest_sha256,
            engine_sha256
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn firmware(seed: u8) -> FirmwareHashes {
        FirmwareHashes {
            edk2_code: sha256::hash_bytes(&[seed, b'c']),
            edk2_vars: sha256::hash_bytes(&[seed, b'v']),
            stambha_efi: sha256::hash_bytes(&[seed, b'e']),
        }
    }

    fn manifest() -> Manifest {
        let fw = firmware(1);
        let text = format!(
            "{{\"commit\":\"stambha-arm64-preview.3\",\"kind\":\"stambha-hosted\",\"runtime_api\":\"0.1.0\",\"sha256\":{{\"firmware/edk2-code.fd\":\"{}\",\"firmware/edk2-vars.fd\":\"{}\",\"firmware/stambha.efi\":\"{}\"}}}}",
            fw.edk2_code, fw.edk2_vars, fw.stambha_efi
        );
        Manifest::parse(text.as_bytes(), sha256::hash_bytes(text.as_bytes())).expect("manifest")
    }

    fn policy_for(manifest: &Manifest, engine: &str) -> ApprovalPolicy {
        ApprovalPolicy {
            schema: POLICY_SCHEMA,
            runtimes: vec![ApprovedRuntime::stambha(
                manifest.manifest_sha256.clone(),
                manifest.commit.clone(),
                engine,
                firmware(1),
            )],
        }
    }

    /// 策略文本必须能原样读回，且拒绝不合法条目（空、schema 不符、哈希格式错）。
    #[test]
    fn policy_round_trips_and_rejects_invalid_entries() {
        let manifest = manifest();
        let policy = policy_for(&manifest, &sha256::hash_bytes(b"engine"));
        let text = policy.to_text();
        let parsed = ApprovalPolicy::parse(&text).expect("parse");
        assert_eq!(parsed.runtimes.len(), 1);
        assert_eq!(parsed.runtimes[0].engine_rel_path, REL_QEMU);

        assert!(ApprovalPolicy::parse("{\"schema\":99,\"runtimes\":[]}").is_err());
        assert!(ApprovalPolicy::parse("{\"schema\":1,\"runtimes\":[]}").is_err());
        let bad_hash = text.replace(&sha256::hash_bytes(b"engine"), "zz");
        assert!(ApprovalPolicy::parse(&bad_hash).is_err());
        // 引擎路径被换掉：等于批准了另一个程序，必须拒绝。
        let bad_path = text.replace(REL_QEMU, "bin/stambha-engine.exe");
        assert!(ApprovalPolicy::parse(&bad_path).is_err());
    }

    /// 任何一项不匹配都不得通过：清单摘要相同但引擎/固件不同也不行。
    #[test]
    fn approve_requires_every_field_to_match() {
        let manifest = manifest();
        let engine = sha256::hash_bytes(b"engine");
        let policy = policy_for(&manifest, &engine);
        let observed = firmware(1);
        assert!(policy.approve(&manifest, &engine, &observed).is_ok());

        let other_engine = sha256::hash_bytes(b"other-engine");
        let err = policy
            .approve(&manifest, &other_engine, &observed)
            .expect_err("engine mismatch");
        assert_eq!(err.code(), "policy");

        let err = policy
            .approve(&manifest, &engine, &firmware(2))
            .expect_err("firmware mismatch");
        assert_eq!(err.code(), "policy");

        // 换一份清单（摘要不同）：策略不该放行。
        let mut other = manifest.clone();
        other.manifest_sha256 = sha256::hash_bytes(b"other-manifest");
        assert!(policy.approve(&other, &engine, &observed).is_err());
    }

    /// 策略文件读取必须有界，缺失文件要给可读错误。
    #[test]
    fn policy_load_is_bounded_and_reports_missing_file() {
        let dir = crate::fsutil::unique_dir(&std::env::temp_dir(), "taovm-policy").expect("dir");
        let path = dir.join("policy.json");
        assert!(ApprovalPolicy::load(&path).is_err());
        std::fs::write(&path, vec![b' '; (MAX_POLICY_BYTES + 1) as usize]).unwrap();
        let err = ApprovalPolicy::load(&path).expect_err("too large");
        assert_eq!(err.code(), "too_large");
        let _ = PathBuf::from(&path);
        std::fs::remove_dir_all(&dir).ok();
    }
}
