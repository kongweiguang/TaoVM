// @author kongweiguang
//! 恢复阶段的介质身份与同卷空间核算；不枚举安装目录中的其他文件。

use crate::command::LaunchPhase;
use crate::error::{Error, ErrorCode, Result};
use crate::fsx::same_canonical_path;
use crate::layout::RecoveryLayout;
use crate::state::{MediaFileRole, MediaReceipt};
use taovm_images::{CancelToken as ImageCancelToken, ProgressSink};

impl MediaReceipt {
    /// 空间抵扣只接受当前机器布局与固定角色；持久化回执不能把其他文件或目录
    /// 重新标成介质，硬链接身份的路径也必须是本安装目录内的固定名称。
    fn validate_space_binding(&self, layout: &RecoveryLayout) -> Result<()> {
        if !same_canonical_path(
            &self.install_dir,
            &layout.install_dir(),
            "media accounting directory",
        )? || self.installer != "installer.raw"
            || self.disk != "system.raw"
            || self.boot_volume != "installed-boot"
            || self.installer_path != self.install_dir.join("installer.raw")
            || self.system_path != self.install_dir.join("system.raw")
            || self.boot_volume_path != self.install_dir.join("installed-boot")
            || self.system_disk_link.as_ref() != Some(&self.install_dir.join("system.raw.taovm-id"))
            || (!self.installer_retired
                && self
                    .installer_disk_link
                    .as_ref()
                    .is_some_and(|link| *link != self.install_dir.join("installer.raw.taovm-id")))
        {
            return Err(Error::new(
                ErrorCode::MediaReceiptMismatch,
                "media accounting paths do not match this machine",
            ));
        }
        Ok(())
    }

    /// 每个计入角色必须恰有一个固定路径；避免伪造角色列表累加无关文件。
    fn validate_space_role(&self, role: MediaFileRole, relative: &str) -> Result<u64> {
        let mut files = self.files.iter().filter(|file| file.role == role);
        match (files.next(), files.next()) {
            (Some(file), None) if file.relative == relative => Ok(file.bytes),
            _ => Err(Error::new(
                ErrorCode::MediaReceiptMismatch,
                "media accounting role is missing, duplicated or has an unexpected path",
            )),
        }
    }

    /// 安装盘内容经摘要核对后才绑定对象身份；后续即使文件原位改变，也只按
    /// 已核验的占用上限抵扣。既有同名文件只接受同一对象，绝不覆盖或删除。
    fn bind_installer_identity(&mut self) -> Result<()> {
        let link = self.install_dir.join("installer.raw.taovm-id");
        match std::fs::symlink_metadata(&link) {
            Ok(metadata) => {
                if crate::fsx::is_link_like(&metadata) || !metadata.is_file() {
                    return Err(Error::new(
                        ErrorCode::PathConflict,
                        "installer identity is not a regular file",
                    ));
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                std::fs::hard_link(&self.installer_path, &link)
                    .map_err(|error| Error::io("bind installer identity", &error))?;
            }
            Err(error) => return Err(Error::io("stat installer identity", &error)),
        }
        if !same_file::is_same_file(&self.installer_path, &link)
            .map_err(|error| Error::io("compare installer identity", &error))?
        {
            return Err(Error::new(
                ErrorCode::MediaReceiptMismatch,
                "installer identity changed",
            ));
        }
        self.installer_disk_link = Some(link);
        Ok(())
    }

    /// 调用方先保活两条路径的句柄，再比较它们；不能先比较、后打开并把换入的
    /// 其他文件实占当成安装盘额度。
    fn verify_bound_installer_identity(&self) -> Result<()> {
        if let Some(link) = self
            .installer_disk_link
            .as_ref()
            .filter(|_| !self.installer_retired)
            && !same_file::is_same_file(&self.installer_path, link)
                .map_err(|error| Error::io("compare installer identity", &error))?
        {
            return Err(Error::new(
                ErrorCode::MediaReceiptMismatch,
                "installer identity changed",
            ));
        }
        Ok(())
    }

    /// 身份链接可能在退场中断时已删除而原文件仍在。缺失时只撤销抵扣资格，
    /// 后续若仍需要额度必须重新验证摘要；其他 I/O 错误不能伪装成缺失。
    fn discard_missing_installer_identity(&mut self) -> Result<()> {
        if self.installer_retired {
            return Ok(());
        }
        if let Some(link) = &self.installer_disk_link {
            match std::fs::symlink_metadata(link) {
                Ok(_) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    self.installer_disk_link = None;
                    self.installer_verified_allocation = None;
                }
                Err(error) => return Err(Error::io("stat installer identity", &error)),
            }
        }
        Ok(())
    }

    /// 安装盘身份保持但文件后续增长时，只抵扣核验时已分配的部分；若它与其他
    /// 角色意外指向同一对象，整体扣除超出部分只会保守低估，不会重复计数。
    fn capped_space_credit(&self, layout: &RecoveryLayout, total: u64) -> Result<u64> {
        let Some(limit) = self
            .installer_verified_allocation
            .filter(|_| !self.installer_retired && self.installer_disk_link.is_some())
        else {
            return Ok(total);
        };
        let limit = limit.min(self.validate_space_role(MediaFileRole::Installer, "installer.raw")?);
        let installer = layout.install_dir().join("installer.raw");
        let current = crate::space::measure_allocated_bytes(
            layout.data_root(),
            std::slice::from_ref(&installer),
        )?;
        Ok(total.saturating_sub(current.bytes.saturating_sub(limit)))
    }

    /// 在原有阶段校验完成后、写 Launching 前核算空间。恢复阶段复用原有安装盘
    /// 哈希；后续阶段对已绑定对象比较硬链接。旧回执只有在空间不足且需要安装盘
    /// 抵扣时才可取消地验证一次旧摘要并补绑，不把未知内容或额外文件计入。
    pub(crate) fn verify_and_check_space(
        &mut self,
        phase: LaunchPhase,
        verify_system_source: bool,
        layout: &RecoveryLayout,
        policy: &crate::space::SpacePolicy,
        cancel: &ImageCancelToken,
        progress: &mut dyn ProgressSink,
    ) -> Result<()> {
        if cancel.is_cancelled() {
            return Err(Error::new(
                ErrorCode::Cancelled,
                "media verification cancelled",
            ));
        }
        self.validate_space_binding(layout)?;
        self.discard_missing_installer_identity()?;
        self.validate_space_role(MediaFileRole::SystemDisk, "system.raw")?;
        let install = layout.install_dir();
        let boot_relative = "installed-boot/EFI/stela/stela.cfg";
        let mut paths = vec![install.join("system.raw")];
        if phase == LaunchPhase::Restore {
            self.validate_space_role(MediaFileRole::Installer, "installer.raw")?;
            paths.push(install.join("installer.raw"));
        } else {
            self.validate_space_role(MediaFileRole::BootVolume, boot_relative)?;
            paths.push(
                install
                    .join("installed-boot")
                    .join("EFI")
                    .join("stela")
                    .join("stela.cfg"),
            );
        }
        if self.installer_disk_link.is_some()
            && self.installer_verified_allocation.is_some()
            && !self.installer_retired
        {
            self.validate_space_role(MediaFileRole::Installer, "installer.raw")?;
            if phase != LaunchPhase::Restore {
                paths.push(install.join("installer.raw"));
            }
            paths.push(install.join("installer.raw.taovm-id"));
        }
        // 在内容摘要前取安装盘实际分配，避免摘要之后新增占用扩大可抵扣上限。
        let installer_before = if phase == LaunchPhase::Restore {
            let installer = install.join("installer.raw");
            Some(crate::space::measure_allocated_bytes(
                layout.data_root(),
                std::slice::from_ref(&installer),
            )?)
        } else {
            None
        };
        // 保活同卷句柄至校验和最终核算完成；不枚举目录里的无关对象。
        let _phase_pins = crate::space::measure_allocated_bytes(layout.data_root(), &paths)?;
        self.verify_for_phase_with_policy(phase, verify_system_source, cancel, progress)?;
        if cancel.is_cancelled() {
            return Err(Error::new(
                ErrorCode::Cancelled,
                "media verification cancelled",
            ));
        }
        if phase == LaunchPhase::Restore {
            if self.installer_disk_link.is_none() {
                self.bind_installer_identity()?;
            }
            let logical = self.validate_space_role(MediaFileRole::Installer, "installer.raw")?;
            let before = installer_before.as_ref().ok_or_else(|| {
                Error::new(
                    ErrorCode::MediaReceiptMismatch,
                    "missing installer allocation evidence",
                )
            })?;
            self.installer_verified_allocation = Some(before.bytes.min(logical));
            let identity = install.join("installer.raw.taovm-id");
            if !paths.contains(&identity) {
                paths.push(identity);
            }
        }
        let mut allocation = crate::space::measure_allocated_bytes(layout.data_root(), &paths)?;
        if self.installer_verified_allocation.is_some() {
            self.verify_bound_installer_identity()?;
        }
        let mut credit = self.capped_space_credit(layout, allocation.bytes)?;
        let mut budget = crate::space::check_space_with_media(layout.data_root(), policy, credit)?;
        if budget.status == crate::space::SpaceStatus::Fail
            && phase != LaunchPhase::Restore
            && !self.installer_retired
            && (self.installer_disk_link.is_none() || self.installer_verified_allocation.is_none())
        {
            self.validate_space_role(MediaFileRole::Installer, "installer.raw")?;
            let installer = install.join("installer.raw");
            let _installer_pin = crate::space::measure_allocated_bytes(
                layout.data_root(),
                std::slice::from_ref(&installer),
            )?;
            self.verify_roles(&[MediaFileRole::Installer], cancel, progress)?;
            self.bind_installer_identity()?;
            let logical = self.validate_space_role(MediaFileRole::Installer, "installer.raw")?;
            self.installer_verified_allocation = Some(_installer_pin.bytes.min(logical));
            paths.push(installer);
            paths.push(install.join("installer.raw.taovm-id"));
            allocation = crate::space::measure_allocated_bytes(layout.data_root(), &paths)?;
            self.verify_bound_installer_identity()?;
            credit = self.capped_space_credit(layout, allocation.bytes)?;
            budget = crate::space::check_space_with_media(layout.data_root(), policy, credit)?;
        }
        if budget.status == crate::space::SpaceStatus::Fail {
            return Err(Error::new(ErrorCode::DiskSpaceInsufficient, format!(
                "data root has {:.1} GiB free; {:.1} GiB of verified media is allocated, and this stage requires {:.1} GiB of real free space",
                crate::space::gib(budget.free_bytes), crate::space::gib(budget.verified_media_bytes), crate::space::gib(budget.required_free_bytes),
            )).with_remediation("free space and retry; existing media is retained"));
        }
        if cancel.is_cancelled() {
            return Err(Error::new(
                ErrorCode::Cancelled,
                "media verification cancelled",
            ));
        }
        Ok(())
    }
}
