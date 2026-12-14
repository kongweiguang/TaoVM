// @author kongweiguang

//! Stambha runtime import, per-machine lock status and diskless QMP checks.
//!
//! The manager is the only layer allowed to touch the data root, the P04
//! registry and a child process. Every entry point starts from an explicit user
//! path, verifies the reviewed preview.3 constants before copying, and never lets
//! the UI name an executable. The only process that can be spawned is the QEMU
//! engine inside a staged, marker-verified copy, with `plan::PROBE_ARGS` and the
//! built-in approval policy.

use crate::{ManagerBackend, absolute_asset_path};
use std::path::{Path, PathBuf};
use taovm_application::runtime::{
    DisklessCheckResult, MachineRuntimeStatus, RuntimeFirmware, RuntimeImportRequest,
    RuntimeInspection, RuntimeRegistration, UserFirmwareInfo,
};
use taovm_application::{CancelToken, Clock, ServiceError, ServiceErrorCode};
use taovm_domain::{
    FirmwareDigests, FirmwareSelection, GuestFamily, Machine, RuntimeChannel, RuntimeDescriptor,
    RuntimeId, RuntimeKind, RuntimeVersion, Sha256Hex,
};
use taovm_infrastructure::SystemClock;
use taovm_stambha as stambha;
use taovm_stambha::integrity::verify_runtime;
use taovm_stambha::manifest::{Manifest, REL_QEMU, RuntimeRequirement};
use taovm_stambha::preview3;

/// Runtime directory ownership check used before any read or execution. A
/// junction/reparse root could redirect every hash and the future engine path.
pub(crate) fn ensure_real_runtime_dir(path: &Path) -> Result<(), ServiceError> {
    let metadata = std::fs::symlink_metadata(path).map_err(|error| {
        ServiceError::new(
            ServiceErrorCode::RuntimeSourceRejected,
            format!("无法读取运行时目录 {}：{error}", path.display()),
        )
        .with_hint("重新导入同一份已核对副本；TaoVM 不跟随链接或重解析点")
    })?;
    if taovm_stambha::fsutil::is_reparse_point(&metadata) || !metadata.is_dir() {
        return Err(ServiceError::new(
            ServiceErrorCode::RuntimeSourceRejected,
            "运行时目录是链接/重解析点或不是目录",
        )
        .with_hint("删除被替换的目录并重新导入；不会跟随重定向执行"));
    }
    Ok(())
}

/// Read-only inspection shared by `inspect_runtime_source` and `import_runtime`.
///
/// The verification is full-manifest and scans for unlisted files. It returns
/// facts even when the package is not preview.3, so the UI can explain the
/// mismatch instead of treating every non-preview package as corrupt.
pub(crate) fn inspect_runtime_dir(source: &Path) -> Result<RuntimeInspection, stambha::Error> {
    let manifest_path = source.join("manifest.json");
    let manifest = Manifest::load(&manifest_path)?;
    let mut requirement = RuntimeRequirement::stambha_hosted();
    requirement.commit = Some(preview3::PREVIEW3_COMMIT.to_owned());
    stambha::manifest::check_compatibility(&requirement, &manifest)?;
    let report = verify_runtime(source, &manifest, &stambha::VerifyOptions::default())?;
    if !report.ok() {
        return Err(stambha::Error::verification(format!(
            "runtime integrity check failed ({} issue(s)); first: {}",
            report.issues.len(),
            report.issues[0].message
        )));
    }
    let engine_path = source.join(REL_QEMU);
    let (engine_sha256, _) =
        stambha::sha256::hash_file(&engine_path, stambha::sha256::MAX_HASH_FILE_BYTES)?;
    let firmware = manifest.firmware_hashes().map_err(|missing| {
        stambha::Error::verification(format!(
            "runtime manifest is missing firmware hashes: {}",
            missing.join(", ")
        ))
    })?;
    let approved = manifest
        .manifest_sha256
        .eq_ignore_ascii_case(preview3::PREVIEW3_MANIFEST_SHA256)
        && engine_sha256.eq_ignore_ascii_case(preview3::PREVIEW3_ENGINE_SHA256)
        && firmware
            .stambha_efi
            .eq_ignore_ascii_case(preview3::PREVIEW3_STAMBHA_EFI_SHA256)
        && firmware
            .edk2_code
            .eq_ignore_ascii_case(preview3::PREVIEW3_EDK2_CODE_SHA256)
        && firmware
            .edk2_vars
            .eq_ignore_ascii_case(preview3::PREVIEW3_EDK2_VARS_SHA256);
    let mut warnings = Vec::new();
    if let Some(declared) = manifest.file_count
        && declared != manifest.hashes.len() as u64
    {
        warnings.push(format!(
            "manifest file_count={declared}，哈希条目 {}；差值通常是 manifest.json 自身",
            manifest.hashes.len()
        ));
    }
    for unlisted in report
        .unlisted
        .iter()
        .filter(|path| path.as_str() != stambha::integrity::COPY_MARKER_FILE)
    {
        warnings.push(format!("清单未覆盖的文件：{unlisted}"));
    }
    let mut notes = vec![
        "只读检查：未复制、未登记、未执行任何运行时程序".to_owned(),
        format!("引擎固定路径：{REL_QEMU}"),
    ];
    if !approved {
        notes.push(
            "该目录不是已核对的 preview.3（清单/QEMU/固件至少一项不同）；不能导入为受信运行时"
                .to_owned(),
        );
    }
    Ok(RuntimeInspection {
        source: source.display().to_string(),
        kind: manifest.kind().to_owned(),
        version: manifest.commit.clone(),
        commit: manifest.commit.clone(),
        full_commit: manifest.full_commit.clone(),
        runtime_api: manifest.runtime_api().to_owned(),
        manifest_sha256: manifest.manifest_sha256.clone(),
        engine_sha256,
        engine_path: engine_path.display().to_string(),
        firmware: RuntimeFirmware {
            stambha_efi: firmware.stambha_efi.clone(),
            edk2_code: firmware.edk2_code.clone(),
            edk2_vars: firmware.edk2_vars.clone(),
            official_efi: firmware
                .stambha_efi
                .eq_ignore_ascii_case(stambha::firmware::OFFICIAL_STAMBHA_EFI_SHA256),
        },
        verified_files: report.checked_files,
        total_bytes: report.checked_bytes,
        warnings,
        approved,
        notes,
    })
}

/// Absolute, real directory. A relative path or a file is rejected rather than
/// resolved against an invisible process working directory.
fn runtime_source_dir(value: &str) -> Result<PathBuf, ServiceError> {
    let path = absolute_asset_path(value, "运行时目录")?;
    let metadata = std::fs::symlink_metadata(&path).map_err(|error| {
        ServiceError::new(
            ServiceErrorCode::RuntimeSourceRejected,
            format!("无法读取运行时目录 {}：{error}", path.display()),
        )
        .with_hint("选择已解包并确认来源的 stambha-arm64-preview.3 目录")
    })?;
    if taovm_stambha::fsutil::is_reparse_point(&metadata) || !metadata.is_dir() {
        return Err(ServiceError::new(
            ServiceErrorCode::RuntimeSourceRejected,
            "运行时来源必须是普通目录，不能是链接或重解析点",
        )
        .with_hint("把运行时解包到本机普通目录后再选择"));
    }
    Ok(path)
}

/// Map an adapter failure onto one stable application code. Inspect/import use
/// `RuntimeSourceRejected`; the diskless check uses its own code so the UI does
/// not imply the runtime was corrupt when QMP merely timed out.
fn map_stambha(error: stambha::Error, code: ServiceErrorCode) -> ServiceError {
    if matches!(error, stambha::Error::Cancelled { .. }) {
        return ServiceError::cancelled();
    }
    let message = error.to_string();
    let hint = match &error {
        stambha::Error::Policy { .. } => {
            "该运行时未通过内置 preview.3 批准条目；不要修改策略去匹配未核对的文件"
        }
        stambha::Error::Verification { .. } | stambha::Error::HashMismatch { .. } => {
            "重新获取同一预览包，或选择已核对的那一份；不要编辑 manifest 去匹配"
        }
        stambha::Error::PathUnsafe { .. } => "运行时清单包含不安全路径，整包拒绝",
        stambha::Error::Timeout { .. } => "可重试；检查失败时不会留下引擎进程",
        stambha::Error::Qmp { .. } => "QMP 通道未按预期响应；查看诊断报告中的阶段与是否已发出",
        _ => "确认路径、清单与文件完整性后重试",
    };
    ServiceError::new(code, message).with_hint(hint)
}

/// Whether a registered descriptor is already present for the same content.
fn existing_registration(
    backend: &ManagerBackend,
    kind: RuntimeKind,
    version: &str,
    build: &str,
    manifest_sha256: &str,
) -> Result<Option<RuntimeDescriptor>, ServiceError> {
    let catalog = backend.service.list_runtimes()?;
    Ok(catalog
        .runtimes()
        .iter()
        .find(|descriptor| {
            descriptor.kind == kind
                && descriptor.version.as_str() == version
                && descriptor.build == build
                && descriptor
                    .manifest_sha256
                    .as_str()
                    .eq_ignore_ascii_case(manifest_sha256)
        })
        .cloned())
}

/// Stable directory token. `install_rel` is persisted and used as a path, so
/// only portable characters survive; the manifest hash suffix prevents two
/// preview packages with the same commit from colliding.
fn install_rel(version: &str, manifest_sha256: &str) -> String {
    let mut token: String = version
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_') {
                ch.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    if token.is_empty() {
        token.push_str("stambha");
    }
    let suffix = &manifest_sha256[..12.min(manifest_sha256.len())];
    format!("stambha/{token}-{suffix}")
}

/// Convert a descriptor to the view contract. No file is read here; presence is
/// reported by `machine_runtime_status`.
fn registration_of(
    backend: &ManagerBackend,
    descriptor: &RuntimeDescriptor,
    already_registered: bool,
    user_firmware: Option<UserFirmwareInfo>,
) -> RuntimeRegistration {
    let destination = backend
        .store
        .data_root()
        .runtimes_dir()
        .join(&descriptor.install_rel);
    RuntimeRegistration {
        runtime_id: descriptor.id,
        kind: descriptor.kind.label().to_owned(),
        version: descriptor.version.as_str().to_owned(),
        build: descriptor.build.clone(),
        api: descriptor.api.as_str().to_owned(),
        commit: descriptor.version.as_str().to_owned(),
        manifest_sha256: descriptor.manifest_sha256.as_str().to_owned(),
        install_rel: descriptor.install_rel.clone(),
        destination: destination.display().to_string(),
        verified: descriptor.verified,
        already_registered,
        user_firmware,
    }
}

impl ManagerBackend {
    /// Inspect one user-selected directory without copying or registering.
    pub(crate) fn inspect_runtime_source(
        &self,
        source_dir: &str,
    ) -> Result<RuntimeInspection, ServiceError> {
        let source = runtime_source_dir(source_dir)?;
        inspect_runtime_dir(&source)
            .map_err(|error| map_stambha(error, ServiceErrorCode::RuntimeSourceRejected))
    }

    /// Verify, stage and register preview.3. The order is deliberate: the
    /// approved constants are checked before a destination exists, the staged
    /// copy is re-verified by `stage_verified_copy`, and only then is the
    /// registry row inserted. Existing destinations are a hard failure.
    pub(crate) fn import_runtime(
        &self,
        request: RuntimeImportRequest,
        cancel: &CancelToken,
    ) -> Result<RuntimeRegistration, ServiceError> {
        cancel.check()?;
        if !request.trusted_source_confirmed {
            return Err(ServiceError::new(
                ServiceErrorCode::RuntimeSourceRejected,
                "尚未确认所选目录是可信的运行时来源",
            )
            .with_hint("由用户确认来源后再导入；TaoVM 不会自动信任任意目录"));
        }
        let source = runtime_source_dir(&request.source_dir)?;
        let inspection = inspect_runtime_dir(&source)
            .map_err(|error| map_stambha(error, ServiceErrorCode::RuntimeSourceRejected))?;
        if !inspection.approved {
            return Err(ServiceError::new(
                ServiceErrorCode::RuntimeSourceRejected,
                "该目录不是已核对的 Stambha preview.3：清单摘要、QEMU 哈希或固件哈希不一致",
            )
            .with_hint("只导入来源明确且与已批准条目完全一致的 preview.3；不修改清单去凑哈希"));
        }
        let user_firmware = match request.user_firmware_path.as_deref() {
            None | Some("") => None,
            Some(value) => {
                let path = absolute_asset_path(value, "用户固件文件")?;
                let observed = stambha::firmware::inspect_user_firmware(&path)
                    .map_err(|error| map_stambha(error, ServiceErrorCode::RuntimeSourceRejected))?;
                if !observed.origin.can_bind_as_user_override() {
                    return Err(ServiceError::new(
                        ServiceErrorCode::RuntimeSourceRejected,
                        format!(
                            "固件来源为「{}」，不是本机已知的 AMD wire3 样本；不会被记录为可绑定固件",
                            observed.origin.label()
                        ),
                    )
                    .with_hint("只读核对 SHA-256；不复制、不替换、不执行用户固件"));
                }
                Some(UserFirmwareInfo {
                    origin: observed.origin.as_str().to_owned(),
                    label: observed.origin.label().to_owned(),
                    sha256: observed.sha256,
                    size_bytes: observed.size_bytes,
                    bindable: true,
                })
            }
        };
        let manifest = Manifest::load(&source.join("manifest.json"))
            .map_err(|error| map_stambha(error, ServiceErrorCode::RuntimeSourceRejected))?;
        let build = manifest
            .full_commit
            .get(..12)
            .unwrap_or(&manifest.full_commit)
            .to_owned();
        if let Some(existing) = existing_registration(
            self,
            RuntimeKind::Stambha,
            &manifest.commit,
            &build,
            &manifest.manifest_sha256,
        )? {
            let destination = self
                .store
                .data_root()
                .runtimes_dir()
                .join(&existing.install_rel);
            if !destination.is_dir() {
                return Err(ServiceError::new(
                    ServiceErrorCode::RuntimeImportFailed,
                    format!("运行时已登记，但数据根内缺少目录 {}", existing.install_rel),
                )
                .with_hint("不要删除登记行；先恢复同一份已校验副本，或请主控核对数据根"));
            }
            return Ok(registration_of(self, &existing, true, user_firmware));
        }
        cancel.check()?;
        let rel = install_rel(&manifest.commit, &manifest.manifest_sha256);
        let destination = self.store.data_root().runtimes_dir().join(&rel);
        let staged = stambha::integrity::stage_verified_copy(
            &source,
            &destination,
            &manifest,
            &stambha::VerifyOptions::default(),
        )
        .map_err(|error| map_stambha(error, ServiceErrorCode::RuntimeImportFailed))?;
        if !staged.verified {
            return Err(ServiceError::new(
                ServiceErrorCode::RuntimeImportFailed,
                "运行时副本未通过复制后的二次校验",
            )
            .with_hint("删除本次新副本后重新导入；不要在原目录上继续"));
        }
        let descriptor = RuntimeDescriptor {
            id: RuntimeId::new_v4(),
            kind: RuntimeKind::Stambha,
            version: RuntimeVersion::parse(&manifest.commit).map_err(ServiceError::from)?,
            build,
            api: taovm_domain::RuntimeApiVersion::parse(manifest.runtime_api())
                .map_err(ServiceError::from)?,
            channel: RuntimeChannel::Custom,
            manifest_sha256: Sha256Hex::parse(&manifest.manifest_sha256)
                .map_err(ServiceError::from)?,
            install_rel: rel,
            verified: true,
            registered_at: SystemClock.now(),
        };
        self.service.register_runtime(descriptor.clone(), cancel)?;
        Ok(registration_of(self, &descriptor, false, user_firmware))
    }

    /// Registered Stambha runtimes. This is a registry read; it does not stat the
    /// directories, so a moved data root cannot make the settings page hang.
    pub(crate) fn registered_runtimes(&self) -> Result<Vec<RuntimeRegistration>, ServiceError> {
        let catalog = self.service.list_runtimes()?;
        Ok(catalog
            .runtimes()
            .iter()
            .filter(|descriptor| descriptor.kind == RuntimeKind::Stambha)
            .map(|descriptor| registration_of(self, descriptor, true, None))
            .collect())
    }

    /// Read-only comparison of the stored lock against the staged copy. The
    /// engine hash check is the preview.3 approval check, not a new policy file.
    pub(crate) fn machine_runtime_status(
        &self,
        id: taovm_domain::MachineId,
    ) -> Result<MachineRuntimeStatus, ServiceError> {
        let machine = self.service.get_machine(id)?;
        self.runtime_status_for(&machine)
    }

    /// Shared status implementation that also serves restore preflight without
    /// re-entering the public method and losing the concrete machine value.
    pub(crate) fn runtime_status_for(
        &self,
        machine: &Machine,
    ) -> Result<MachineRuntimeStatus, ServiceError> {
        // macOS ARM64 走 IPSW/Stambha 链；Linux x86_64 只在同一份受信运行时里
        // 取 QEMU 与 EDK2（P20c），两者的绑定与闸门相同，但后续执行不同。
        let linux = crate::ubuntu::supports_guest(machine);
        if machine.spec().guest.family != GuestFamily::Macos && !linux {
            // A Windows or ARM64 Linux machine must not be told to import or bind
            // Stambha preview.3; the UI also avoids this call, and this guard
            // keeps CLI/MCP callers honest.
            return Ok(MachineRuntimeStatus {
                bound: false,
                runtime_id: None,
                runtime_label: None,
                manifest_sha256: None,
                install_rel: None,
                runtime_present: false,
                manifest_matches: false,
                engine_hash_matches: false,
                firmware_matches: false,
                firmware_label: "不适用".to_owned(),
                ready: false,
                blockers: vec![if machine.spec().guest.family == GuestFamily::Windows {
                    "Windows 11 x64 运行环境与安装执行尚未接入；缺少经核验的 UEFI、Secure Boot 与 TPM 2.0 组件"
                        .to_owned()
                } else {
                    format!(
                        "{} 运行环境与安装执行尚未接入",
                        machine.spec().guest.family.label()
                    )
                }],
                notes: vec![if machine.spec().guest.family == GuestFamily::Windows {
                    "Windows 11 只支持镜像识别、建机绑定与只读预检；preview.3 仅包含用于 Ubuntu 的 EDK2，不能冒用为经核验的 Windows 固件；不会把仅保存配置称为可安装"
                        .to_owned()
                } else {
                    "当前版本只支持 macOS ARM64 与 Linux x86_64 的运行环境；其它组合尚未接入"
                        .to_owned()
                }],
            });
        }
        let firmware_label = firmware_label(&machine.spec().firmware);
        let Some(lock) = machine.runtime() else {
            return Ok(MachineRuntimeStatus {
                bound: false,
                runtime_id: None,
                runtime_label: None,
                manifest_sha256: None,
                install_rel: None,
                runtime_present: false,
                manifest_matches: false,
                engine_hash_matches: false,
                firmware_matches: false,
                firmware_label,
                ready: false,
                blockers: vec!["这台虚拟机还没有绑定运行环境".to_owned()],
                notes: vec!["绑定只记录版本与哈希，不会安装或启动系统".to_owned()],
            });
        };
        let catalog = self.service.list_runtimes()?;
        let Some(descriptor) = catalog.get(lock.runtime) else {
            return Err(ServiceError::new(
                ServiceErrorCode::RuntimeUnavailable,
                format!("运行时 {} 不在已登记列表中", lock.runtime),
            )
            .with_hint("重新登记同一份已校验运行时；不会自动选择最新版本"));
        };
        let staged = self
            .store
            .data_root()
            .runtimes_dir()
            .join(&descriptor.install_rel);
        let mut blockers = Vec::new();
        let mut notes =
            vec!["就绪只表示运行时/固件已锁定；不代表已安装系统，也不代表可以启动".to_owned()];
        if linux {
            // Linux 直接使用同一份受信运行时里的 QEMU 与 EDK2；安装是否完成只能
            // 由用户在安装器中确认，所以状态页不提供“已安装”字段。
            notes.push(
                "Linux 使用该运行时内的 QEMU 与 EDK2；安装完成后需你手动从系统盘启动".to_owned(),
            );
        }
        let runtime_present = match ensure_real_runtime_dir(&staged) {
            Ok(()) => true,
            Err(error) => {
                blockers.push(error.message().to_owned());
                false
            }
        };
        let manifest = if runtime_present {
            match Manifest::load(&staged.join("manifest.json")) {
                Ok(manifest) => Some(manifest),
                Err(error) => {
                    blockers.push(format!("运行时清单不可读：{error}"));
                    None
                }
            }
        } else {
            blockers.push(format!("数据根内缺少运行时副本 {}", descriptor.install_rel));
            None
        };
        let manifest_matches = manifest.as_ref().is_some_and(|manifest| {
            manifest
                .manifest_sha256
                .eq_ignore_ascii_case(lock.manifest_sha256.as_str())
                && manifest
                    .manifest_sha256
                    .eq_ignore_ascii_case(descriptor.manifest_sha256.as_str())
        });
        if manifest.is_some() && !manifest_matches {
            blockers.push("运行时清单摘要与机器锁不一致".to_owned());
        }
        let mut engine_hash_matches = false;
        if manifest.is_some() {
            match stambha::sha256::hash_file(
                &staged.join(REL_QEMU),
                stambha::sha256::MAX_HASH_FILE_BYTES,
            ) {
                Ok((hash, _)) => {
                    engine_hash_matches =
                        hash.eq_ignore_ascii_case(preview3::PREVIEW3_ENGINE_SHA256);
                    if !engine_hash_matches {
                        blockers.push("QEMU 引擎哈希不在已批准条目中".to_owned());
                    }
                }
                Err(error) => blockers.push(format!("无法读取 QEMU 引擎：{error}")),
            }
        }
        let mut firmware_matches = false;
        if manifest.is_some() {
            match stambha::lock::observe_firmware(&staged) {
                Ok(observed) => {
                    let digests = &lock.firmware_digests;
                    let mut ok = observed
                        .edk2_code
                        .eq_ignore_ascii_case(digests.edk2_code.as_str())
                        && digests.edk2_vars.as_ref().is_some_and(|expected| {
                            observed.edk2_vars.eq_ignore_ascii_case(expected.as_str())
                        });
                    match &lock.firmware {
                        FirmwareSelection::RuntimeDefault => {
                            ok &= observed
                                .stambha_efi
                                .eq_ignore_ascii_case(preview3::PREVIEW3_STAMBHA_EFI_SHA256);
                        }
                        FirmwareSelection::UserOverride { sha256, .. } => {
                            // The user EFI is a separate read-only sample; P04 stores
                            // only its digest. The package EFI must still be official.
                            ok &= observed
                                .stambha_efi
                                .eq_ignore_ascii_case(preview3::PREVIEW3_STAMBHA_EFI_SHA256);
                            ok &= digests
                                .boot_efi
                                .as_ref()
                                .is_some_and(|actual| actual.as_str() == sha256.as_str());
                        }
                    }
                    firmware_matches = ok;
                    if !ok {
                        blockers.push("实际固件哈希与机器锁不一致".to_owned());
                    }
                }
                Err(error) => blockers.push(format!("无法读取固件：{error}")),
            }
        }
        if matches!(lock.firmware, FirmwareSelection::UserOverride { .. }) {
            notes.push(
                "AMD wire3 固件按用户覆盖记录，只读复用；实际执行仍需单独校验与批准，本阶段不会启动"
                    .to_owned(),
            );
        }
        let ready = manifest_matches && engine_hash_matches && firmware_matches;
        Ok(MachineRuntimeStatus {
            bound: true,
            runtime_id: Some(lock.runtime),
            runtime_label: Some(descriptor.display_identity()),
            manifest_sha256: Some(lock.manifest_sha256.as_str().to_owned()),
            install_rel: Some(descriptor.install_rel.clone()),
            runtime_present,
            manifest_matches,
            engine_hash_matches,
            firmware_matches,
            firmware_label,
            ready,
            blockers,
            notes,
        })
    }

    /// Bind a registered runtime after re-checking the staged copy. A rebind is
    /// refused here unless the caller explicitly passes `allow_rebind`; the UI
    /// never sets it implicitly.
    pub(crate) fn bind_machine_runtime(
        &self,
        id: taovm_domain::MachineId,
        expected_revision: u64,
        runtime_id: RuntimeId,
        user_firmware_path: Option<String>,
        allow_rebind: bool,
    ) -> Result<Machine, ServiceError> {
        let machine = self.service.get_machine(id)?;
        let linux = crate::ubuntu::supports_guest(&machine);
        if machine.spec().guest.family != GuestFamily::Macos && !linux {
            let hint = if machine.spec().guest.family == GuestFamily::Windows {
                "Windows 11 需要经核验的 UEFI/Secure Boot/TPM 2.0 组件；preview.3 仅包含用于 Ubuntu 的 EDK2，不能复用。请在概览运行 Windows 11 只读预检查看缺口与下一步"
            } else {
                "其它系统目前只支持镜像识别、校验与建机绑定；不要绑定 Stambha"
            };
            return Err(ServiceError::new(
                ServiceErrorCode::InvalidRequest,
                "运行环境与安装执行只支持 macOS ARM64 与 Linux x86_64",
            )
            .with_hint(hint));
        }
        if user_firmware_path
            .as_deref()
            .is_some_and(|path| !path.is_empty())
            && !linux
        {
            // 用户覆盖固件是 macOS 的 AMD wire3 样本；Linux 必须用运行时默认 EDK2。
            return Err(ServiceError::new(
                ServiceErrorCode::InvalidRequest,
                "Linux 机器只能使用运行时默认固件",
            )
            .with_hint("清除用户固件选择后再绑定"));
        }
        let status = self.runtime_status_for(&machine)?;
        if status.runtime_id == Some(runtime_id) && status.ready {
            return Err(ServiceError::new(
                ServiceErrorCode::InvalidState,
                "这台虚拟机已绑定该运行环境，无需重复绑定",
            )
            .with_hint("已有绑定不会被静默改写"));
        }
        let catalog = self.service.list_runtimes()?;
        let descriptor = catalog.get(runtime_id).ok_or_else(|| {
            ServiceError::new(
                ServiceErrorCode::RuntimeUnavailable,
                format!("运行时 {runtime_id} 未登记"),
            )
        })?;
        let staged = self
            .store
            .data_root()
            .runtimes_dir()
            .join(&descriptor.install_rel);
        ensure_real_runtime_dir(&staged)?;
        let manifest = Manifest::load(&staged.join("manifest.json"))
            .map_err(|error| map_stambha(error, ServiceErrorCode::RuntimeSourceRejected))?;
        if !manifest
            .manifest_sha256
            .eq_ignore_ascii_case(descriptor.manifest_sha256.as_str())
        {
            return Err(ServiceError::new(
                ServiceErrorCode::RuntimeSourceRejected,
                "已登记目录的清单摘要与登记行不一致；拒绝绑定",
            )
            .with_hint("不要用同名目录替换已登记运行时"));
        }
        // The runtime directory is the future execution directory. Re-run the
        // full hash set plus the unlisted-file/reparse scan before recording a
        // binding; a post-import injected DLL must not become launchable.
        stambha::integrity::verify_for_execution(&staged, &manifest)
            .map_err(|error| map_stambha(error, ServiceErrorCode::RuntimeSourceRejected))?;
        let observed = stambha::lock::observe_firmware(&staged)
            .map_err(|error| map_stambha(error, ServiceErrorCode::RuntimeSourceRejected))?;
        let manifest_firmware = manifest.firmware_hashes().map_err(|missing| {
            ServiceError::new(
                ServiceErrorCode::RuntimeSourceRejected,
                format!("运行时清单缺少固件哈希：{}", missing.join(", ")),
            )
        })?;
        if !observed
            .edk2_code
            .eq_ignore_ascii_case(&manifest_firmware.edk2_code)
            || !observed
                .edk2_vars
                .eq_ignore_ascii_case(&manifest_firmware.edk2_vars)
            || !observed
                .stambha_efi
                .eq_ignore_ascii_case(&manifest_firmware.stambha_efi)
        {
            return Err(ServiceError::new(
                ServiceErrorCode::RuntimeSourceRejected,
                "已登记副本的实际固件与清单不一致；拒绝绑定",
            )
            .with_hint("重新导入同一份已校验运行时；不要用替换后的文件继续"));
        }
        let (engine_sha256, _) = stambha::sha256::hash_file(
            &staged.join(REL_QEMU),
            stambha::sha256::MAX_HASH_FILE_BYTES,
        )
        .map_err(|error| map_stambha(error, ServiceErrorCode::RuntimeSourceRejected))?;
        if !engine_sha256.eq_ignore_ascii_case(preview3::PREVIEW3_ENGINE_SHA256) {
            return Err(ServiceError::new(
                ServiceErrorCode::RuntimeSourceRejected,
                "已登记副本的 QEMU 引擎哈希不在批准条目中；拒绝绑定",
            )
            .with_hint("只登记并绑定已核对的那一份 preview.3"));
        }
        let (firmware, digests) = match user_firmware_path.as_deref() {
            None | Some("") => (
                FirmwareSelection::RuntimeDefault,
                FirmwareDigests {
                    edk2_code: Sha256Hex::parse(&observed.edk2_code).map_err(ServiceError::from)?,
                    edk2_vars: Some(
                        Sha256Hex::parse(&observed.edk2_vars).map_err(ServiceError::from)?,
                    ),
                    boot_efi: None,
                },
            ),
            Some(value) => {
                let path = absolute_asset_path(value, "用户固件文件")?;
                let firmware = stambha::firmware::inspect_user_firmware(&path)
                    .map_err(|error| map_stambha(error, ServiceErrorCode::RuntimeSourceRejected))?;
                if !firmware.origin.can_bind_as_user_override() {
                    return Err(ServiceError::new(
                        ServiceErrorCode::RuntimeSourceRejected,
                        "用户固件不是本机已知的 AMD wire3 样本；拒绝绑定",
                    )
                    .with_hint("TaoVM 只按哈希记录该样本，不声称它已被验证兼容"));
                }
                (
                    FirmwareSelection::user_override(
                        Sha256Hex::parse(&firmware.sha256).map_err(ServiceError::from)?,
                        "stambha-amd-wire3.efi",
                    )
                    .map_err(ServiceError::from)?,
                    FirmwareDigests {
                        edk2_code: Sha256Hex::parse(&observed.edk2_code)
                            .map_err(ServiceError::from)?,
                        edk2_vars: Some(
                            Sha256Hex::parse(&observed.edk2_vars).map_err(ServiceError::from)?,
                        ),
                        boot_efi: Some(
                            Sha256Hex::parse(&firmware.sha256).map_err(ServiceError::from)?,
                        ),
                    },
                )
            }
        };
        // The boot EFI must be either the official package EFI or the known
        // sample; an unclassified hash never reaches a persisted lock.
        if let FirmwareSelection::UserOverride { sha256, .. } = &firmware
            && !sha256
                .as_str()
                .eq_ignore_ascii_case(stambha::firmware::KNOWN_AMD_WIRE3_EFI_SHA256)
        {
            return Err(ServiceError::new(
                ServiceErrorCode::RuntimeSourceRejected,
                "只有已知的 AMD wire3 样本可以被记录为用户覆盖固件",
            ));
        }
        self.service.bind_runtime(
            id,
            expected_revision,
            taovm_application::BindRuntimeRequest {
                runtime_id,
                firmware,
                digests,
                allow_rebind,
            },
            &CancelToken::new(),
        )
    }

    /// The only engine execution in this phase. Requirements are checked before
    /// `run_probe`; the probe itself re-verifies the marker, approval policy and
    /// execution gate immediately before spawning.
    pub(crate) fn run_diskless_qmp_check(
        &self,
        id: taovm_domain::MachineId,
        cancel: &CancelToken,
    ) -> Result<DisklessCheckResult, ServiceError> {
        cancel.check()?;
        self.ensure_no_install_session(id, "执行无盘检查")?;
        let machine = self.service.get_machine(id)?;
        if machine.spec().guest.family != GuestFamily::Macos {
            return Err(ServiceError::new(
                ServiceErrorCode::InvalidRequest,
                "无盘检查只针对 macOS ARM64 运行环境",
                // Linux 的无盘路径是“安装卡片里的只读试用”，不是 P08 的无盘
                // QMP 诊断；两者不能互相替代。
            )
            .with_hint("Linux 的只读试用在概览的安装卡片里；这里不执行 Stambha 引导计划"));
        }
        let status = self.runtime_status_for(&machine)?;
        if !status.ready {
            return Err(ServiceError::new(
                ServiceErrorCode::DisklessCheckFailed,
                "运行环境尚未就绪，不能进行无盘检查",
            )
            .with_hint(status.blockers.join("；")));
        }
        let install_rel = status.install_rel.clone().ok_or_else(|| {
            ServiceError::new(
                ServiceErrorCode::RuntimeUnavailable,
                "运行时目录缺失，不能进行无盘检查",
            )
        })?;
        let runtime_root = self.store.data_root().runtimes_dir().join(install_rel);
        let work_dir = self
            .store
            .data_root()
            .root()
            .join("cache")
            .join("stambha-diagnostics")
            .join(id.canonical());
        std::fs::create_dir_all(&work_dir).map_err(|error| {
            ServiceError::new(
                ServiceErrorCode::DisklessCheckFailed,
                format!("无法创建诊断目录：{error}"),
            )
            .with_hint("确认数据根可写后重试；不会写入用户虚拟机目录")
        })?;
        let settings = stambha::ProbeSettings::new(runtime_root, work_dir)
            .with_approval(preview3::approval_policy());
        let report = stambha::run_probe(
            &settings,
            &stambha::CancelToken::from_flag(cancel.shared_flag()),
        );
        let ok = report.outcome == "completed" && report.cleaned_up;
        let summary = match &report.failure {
            Some(failure) => format!("{}：{}", failure.phase, failure.message),
            None if ok => {
                "QMP 握手与状态查询完成；只证明后端控制通道可用，未启动任何虚拟机".to_owned()
            }
            None => format!("结论：{}", report.outcome),
        };
        let mut notes = report.notes.clone();
        notes.push("无盘、无固件、无网络、无显示、无默认设备；未访问任何用户磁盘".to_owned());
        Ok(DisklessCheckResult {
            outcome: report.outcome.to_owned(),
            ok,
            summary,
            engine_sha256: report.engine_sha256.clone(),
            expected_engine_sha256: report.engine_sha256_expected.clone(),
            verified_files: report.preflight.as_ref().map(|value| value.verified_files),
            status_queries: report.statuses.len(),
            elapsed_ms: report.total_ms.min(u64::MAX as u128) as u64,
            cleaned_up: report.cleaned_up,
            notes,
        })
    }
}

/// Stable firmware source text; the AMD sample is never presented as official.
fn firmware_label(selection: &FirmwareSelection) -> String {
    match selection {
        FirmwareSelection::RuntimeDefault => "官方预览包 EFI".to_owned(),
        FirmwareSelection::UserOverride { sha256, label } => {
            let origin = stambha::firmware::classify_efi_hash(sha256.as_str());
            format!("{}（{}）", origin.label(), label)
        }
    }
}
