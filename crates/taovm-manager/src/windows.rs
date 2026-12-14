// @author kongweiguang
//!
//! P20win：Windows 11 x64 只读预检与授权门禁的装配层。
//!
//! 这一层只做三件事：
//!
//! 1. 把机器记录、镜像库当前绑定与只读宿主探测组装成 `WindowsPreflightInput`；
//! 2. 用应用层的纯函数计算预检结论，缺任何已核验组件时明确返回缺口与下一步；
//! 3. 在任何读取/探测/写盘之前校验安装授权，并把“仅已保存配置”与“可安装”分开。
//!
//! 当前产品没有经核验的 Windows 11 UEFI/Secure Boot/TPM 2.0 组件，也没有
//! Windows 安装执行器；因此生产路径固定传入空组件集，绝不复用 preview.3 中只用于
//! Ubuntu 的 EDK2 固件，也不关闭或绕过 Secure Boot / TPM 2.0。预检本身不读取或
//! 执行镜像内容，只使用镜像库已解析的 WIM/ESD/EFI 元数据。

use crate::ManagerBackend;
use taovm_application::host::HostReport;
use taovm_application::{
    CancelToken, ServiceError, ServiceErrorCode, WindowsCheck, WindowsCheckStatus,
    WindowsComponentEvidence, WindowsHostFacts, WindowsImageEvidence, WindowsInstallRequest,
    WindowsPreflightInput, WindowsPreflightResult, evaluate_windows_preflight,
};
use taovm_domain::{GuestArch, GuestFamily, Machine, MachineId};

/// 绑定中的本地摘要必须是完整 64 位十六进制；空值/截断值只能报“未计算”，
/// 不能因为数据库里有字符串就声称已经算过 SHA-256。
fn windows_local_digest_present(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// 预检只使用只读宿主探测：不传运行时/固件路径，不创建临时 WHPX 分区，不改
/// 系统设置；会启动固定的只读 PowerShell/Vulkan 探测子进程，取消令牌会传给
/// HostProbe 并在阶段边界停止。探测失败/超时降级为明确未知事实，而不是虚构
/// 宿主能力；取消保持独立错误码，不伪装成事实缺失。
fn probe_windows_host_facts(
    data_root: &std::path::Path,
    cancel: &CancelToken,
) -> Result<WindowsHostFacts, ServiceError> {
    cancel.check()?;
    let options = taovm_host::ProbeOptions::new().with_data_dir(data_root.to_path_buf());
    match taovm_host::HostProbe::new(options).probe_with_cancel(cancel) {
        Ok(report) => Ok(WindowsHostFacts::from_report(&report)),
        Err(taovm_host::ProbeError::Cancelled) => Err(ServiceError::cancelled()),
        Err(error) => Ok(WindowsHostFacts::unmeasured(format!(
            "宿主探测失败：{error}"
        ))),
    }
}

impl ManagerBackend {
    /// 从镜像库读取当前 Windows 安装镜像证据，只做 stat/目录读取，不重新读取
    /// 或哈希 ISO。绑定失效时仍返回带明确原因的不可绑定证据，供预检列出下一步。
    fn windows_image_evidence(&self, machine: &Machine) -> Option<WindowsImageEvidence> {
        let snapshot = machine.spec().image.as_ref()?;
        let current = self.images.current_binding(snapshot);
        let record = match self.images.record(snapshot.reference_id) {
            Ok(record) => record,
            Err(error) => {
                return Some(WindowsImageEvidence {
                    name: snapshot.display_name.clone(),
                    version: snapshot.product_version.clone(),
                    build: snapshot.product_build.clone(),
                    architectures: snapshot.architectures.clone(),
                    trust: snapshot.trust,
                    has_local_digest: windows_local_digest_present(&snapshot.content_sha256),
                    media: None,
                    boot_uefi: false,
                    efi_boot_file: None,
                    bindable: false,
                    bind_note: Some(format!("镜像库无法读取该镜像引用：{}", error.message())),
                });
            }
        };
        let Some(record) = record else {
            return Some(WindowsImageEvidence {
                name: snapshot.display_name.clone(),
                version: snapshot.product_version.clone(),
                build: snapshot.product_build.clone(),
                architectures: snapshot.architectures.clone(),
                trust: snapshot.trust,
                has_local_digest: windows_local_digest_present(&snapshot.content_sha256),
                media: None,
                boot_uefi: false,
                efi_boot_file: None,
                bindable: false,
                bind_note: Some("镜像库中找不到这台虚拟机绑定的镜像引用".to_owned()),
            });
        };
        let media = record.windows_media.clone();
        let boot_uefi = record.boot.is_some_and(|boot| boot.uefi);
        let efi_boot_file = record.efi_boot_file.clone();
        let current_ok = current.is_ok();
        let binding_matches = current.as_ref().ok().is_some_and(|binding| {
            binding.family == GuestFamily::Windows
                && !binding.architectures.is_empty()
                && binding
                    .architectures
                    .iter()
                    .all(|arch| *arch == taovm_domain::ImageArch::X86_64)
        });
        let media_ok = media.as_ref().is_some_and(|media| {
            media.is_windows_11
                && !media.format_label.is_empty()
                && !media.entry.is_empty()
                && media.version == "Windows 11"
        });
        let bindable = record.is_selectable()
            && current_ok
            && binding_matches
            && record.container == taovm_application::ImageContainer::Iso
            && media_ok
            && boot_uefi
            && efi_boot_file.is_some();
        let bind_note = if bindable {
            None
        } else if let Err(error) = current {
            Some(error.message().to_owned())
        } else if let Some(note) = record.bind_note.clone() {
            Some(note)
        } else if !binding_matches {
            Some("镜像绑定与当前 Windows x64 来宾不匹配；重新选择镜像".to_owned())
        } else if !media_ok {
            Some("镜像不是可验证的 Windows 11 x64 安装卷".to_owned())
        } else if !boot_uefi || efi_boot_file.is_none() {
            Some("镜像缺少可验证的 UEFI/EFI 启动证据".to_owned())
        } else {
            Some("镜像当前不可用；在镜像库重新校验或重新定位后再试".to_owned())
        };
        Some(WindowsImageEvidence {
            name: if current_ok {
                record.display_name.clone()
            } else {
                snapshot.display_name.clone()
            },
            version: if current_ok {
                record.product_version.clone()
            } else {
                snapshot.product_version.clone()
            },
            build: if current_ok {
                record.product_build.clone()
            } else {
                snapshot.product_build.clone()
            },
            architectures: if current_ok {
                record.binding.as_ref().map_or_else(
                    || snapshot.architectures.clone(),
                    |binding| binding.architectures.clone(),
                )
            } else {
                snapshot.architectures.clone()
            },
            trust: record.trust,
            has_local_digest: windows_local_digest_present(&snapshot.content_sha256),
            media,
            boot_uefi,
            efi_boot_file,
            bindable,
            bind_note,
        })
    }

    /// 公共只读预检。对非 Windows x64 机器直接返回不适用结果，不启动宿主探测；
    /// 对 Windows x64 机器读取只读宿主事实和镜像库元数据，不执行介质。
    pub(crate) fn windows_preflight(
        &self,
        id: MachineId,
    ) -> Result<WindowsPreflightResult, ServiceError> {
        self.windows_preflight_cancellable(id, &CancelToken::new())
    }

    /// 可取消的只读预检。取消令牌传入 HostProbe；切机/重试/显式取消时旧任务
    /// 会共享同一取消标志并尽快收敛，晚到的结果由调用方按代次丢弃。
    pub(crate) fn windows_preflight_cancellable(
        &self,
        id: MachineId,
        cancel: &CancelToken,
    ) -> Result<WindowsPreflightResult, ServiceError> {
        cancel.check()?;
        let machine = self.service.get_machine(id)?;
        if machine.spec().guest.family != GuestFamily::Windows
            || machine.spec().guest.arch != GuestArch::X86_64
            || self.host != taovm_domain::HostPlatform::WindowsX64
        {
            return Ok(WindowsPreflightResult::unavailable(
                id,
                format!(
                    "Windows 11 x64 预检只适用于 Windows x64 宿主上的 Windows x86_64 来宾；当前宿主 {} / 来宾 {}",
                    self.host,
                    machine.spec().guest
                ),
            ));
        }
        let host = probe_windows_host_facts(&self.data_root, cancel)?;
        cancel.check()?;
        self.windows_preflight_with_facts(
            &machine,
            host,
            // Production has no verified Windows UEFI/Secure Boot/TPM 2.0
            // components and no install execution adapter. Never reuse
            // preview.3's Ubuntu EDK2 as Windows firmware.
            WindowsComponentEvidence::none(),
            None,
        )
    }

    /// Pure assembly step kept separate from the host probe so tests can supply
    /// measured-style facts without spawning a process or touching a machine.
    pub(crate) fn windows_preflight_with_facts(
        &self,
        machine: &Machine,
        host: WindowsHostFacts,
        components: WindowsComponentEvidence,
        authorization: Option<taovm_application::WindowsInstallAuthorization>,
    ) -> Result<WindowsPreflightResult, ServiceError> {
        let image = self.windows_image_evidence(machine);
        let spec = machine.spec();
        let input = WindowsPreflightInput {
            machine_id: machine.id(),
            guest: spec.guest,
            host_platform: self.host,
            cpu_count: spec.cpu_count,
            memory_mib: spec.memory_mib,
            disk_gib: spec.disk_gib,
            image,
            host,
            components,
        };
        Ok(evaluate_windows_preflight(&input, authorization))
    }

    /// 授权门禁优先于机器读取、宿主探测与任何写入；授权齐全后仍要求所有
    /// 前置证据通过。当前没有 Windows 安装执行器，因此通过预检也不会伪造执行。
    pub(crate) fn start_windows_install(
        &self,
        request: WindowsInstallRequest,
    ) -> Result<WindowsPreflightResult, ServiceError> {
        let missing = request.authorization.missing_items();
        if !missing.is_empty() {
            return Err(ServiceError::new(
                ServiceErrorCode::WindowsInstallAuthorizationRequired,
                "尚未确认本次 Windows 安装授权，未开始安装",
            )
            .with_hint(format!(
                "请逐项确认后再试：{}；本次未读取机器、未探测宿主、未写入任何文件",
                missing.join("；")
            )));
        }
        let machine = self.service.get_machine(request.machine_id)?;
        if machine.revision() != request.expected_revision {
            return Err(ServiceError::stale_revision(machine.revision()));
        }
        if machine.spec().guest.family != GuestFamily::Windows
            || machine.spec().guest.arch != GuestArch::X86_64
            || self.host != taovm_domain::HostPlatform::WindowsX64
        {
            return Err(ServiceError::new(
                ServiceErrorCode::InvalidRequest,
                "Windows 11 x64 安装只适用于 Windows x64 宿主上的 Windows x86_64 来宾",
            ));
        }
        let host = probe_windows_host_facts(&self.data_root, &CancelToken::new())?;
        let result = self.windows_preflight_with_facts(
            &machine,
            host,
            WindowsComponentEvidence::none(),
            Some(request.authorization),
        )?;
        if !result.installable {
            let details: Vec<String> = result
                .gaps
                .iter()
                .map(|gap| format!("{}：{}", gap.summary, gap.next_step))
                .chain(
                    result
                        .blocking
                        .iter()
                        .filter(|line| !result.gaps.iter().any(|gap| gap.summary == **line))
                        .cloned(),
                )
                .collect();
            return Err(ServiceError::new(
                ServiceErrorCode::WindowsInstallBlocked,
                "Windows 11 安装前置条件未满足，未开始安装",
            )
            .with_hint(if details.is_empty() {
                "查看概览的 Windows 11 预检并补齐缺口后再试；不会关闭 Secure Boot 或绕过 TPM 2.0"
                    .to_owned()
            } else {
                format!(
                    "{}；不会关闭 Secure Boot 或绕过 TPM 2.0",
                    details.join("；")
                )
            }));
        }
        // Unreachable in the current product because execution_connected is
        // always false, but fail closed if a future adapter ever flips it before
        // an actual engine is wired here.
        Err(ServiceError::new(
            ServiceErrorCode::WindowsInstallBlocked,
            "Windows 11 安装执行器尚未接入当前装配；未开始安装",
        )
        .with_hint("仅保存配置或预检通过不等于已安装；接入并验收执行器后再开始"))
    }
}

/// Keep a small helper for tests and diagnostics to read host facts from an
/// already-produced report without spawning anything.
#[allow(dead_code)]
pub(crate) fn windows_host_facts_from_report(report: &HostReport) -> WindowsHostFacts {
    WindowsHostFacts::from_report(report)
}

/// Keep check helpers linked in diagnostics builds without changing the public
/// contract: UI tests may use these to explain a status label.
#[allow(dead_code)]
pub(crate) fn windows_check_passed(check: &WindowsCheck) -> bool {
    check.status == WindowsCheckStatus::Pass
}
