// @author kongweiguang
//!
//! 调用层显式传入的用户授权。
//!
//! 设计约束：
//! - 字段私有，没有 `Default`，也没有 `true` 常量；只能在调用层收到真实用户
//!   动作后调用 [`InstallAuthorization::explicit`] 构造。
//! - 三项介质授权（许可、网络、来源可信）必须同时成立；只确认其中一项不能进入
//!   `stela-dev`，因为它会写数 GB 介质并联系 Apple 签名服务。
//! - 授权绑定机器 UUID 与恢复模式。重新打开或重试时，Manager 必须再次提供
//!   同一机器、同一模式的授权；适配器不会从旧状态推断“用户已经同意”。
//! - 授权不是可信度的替代：运行时副本、P04 锁、介质回执与引导计划仍要现场
//!   复核。调用方伪造一个 `explicit` 调用不会让错误文件通过哈希检查。

use crate::error::{Result, authorization_required, blocked};
use taovm_restore::command::LaunchPhase;
use taovm_restore::preflight::MediaAuthorization;
use taovm_restore::time::Timestamp;
use taovm_restore::{ErrorCode, InstallRecord};
use uuid::Uuid;

/// 用户选择的恢复模式。没有默认值，必须由调用层从预检页面显式取得。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestoreMode {
    Development,
    Standard,
}

impl RestoreMode {
    /// 稳定的持久化/日志标签。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Development => "development",
            Self::Standard => "standard",
        }
    }

    /// `stela-dev hosted-install` 的 `--development-restore` 参数值。
    pub const fn development_restore(self) -> bool {
        matches!(self, Self::Development)
    }

    /// 从已持久化的介质回执恢复模式，供重开对账使用。
    pub const fn from_development_restore(value: bool) -> Self {
        if value {
            Self::Development
        } else {
            Self::Standard
        }
    }
}

/// 一次安装动作的用户授权。它不是“能力令牌”，伪造它仍然过不了运行时/介质校验；
/// 它的作用是禁止产品在没有用户确认时自动开始写盘或联网。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallAuthorization {
    machine_id: Uuid,
    mode: RestoreMode,
    media: MediaAuthorization,
    confirmed_at: Timestamp,
}

impl InstallAuthorization {
    /// 唯一构造入口。调用方只能在 UI/CLI 收到用户明确确认后调用；所有三项
    /// 介质授权都必须为 true，否则直接拒绝，而不是记录一个“部分授权”。
    pub fn explicit(
        machine_id: Uuid,
        mode: RestoreMode,
        media: MediaAuthorization,
        confirmed_at: Timestamp,
    ) -> Result<Self> {
        if !media.all_confirmed() {
            return Err(authorization_required(
                "media terms, network use and trusted source must all be confirmed",
            ));
        }
        Ok(Self {
            machine_id,
            mode,
            media,
            confirmed_at,
        })
    }

    /// 授权针对的机器 UUID；准备、介质制作与每次启动都必须与 P04 目录一致。
    pub const fn machine_id(&self) -> Uuid {
        self.machine_id
    }

    /// 用户选择的恢复模式。
    pub const fn mode(&self) -> RestoreMode {
        self.mode
    }

    /// 交给 P09 预检/介质制作的授权事实。
    pub const fn media(&self) -> MediaAuthorization {
        self.media
    }

    /// 用户确认时间；仅用于审计展示，不参与“授权是否过期”的推断。
    pub const fn confirmed_at(&self) -> &Timestamp {
        &self.confirmed_at
    }

    /// 每次写盘/启动前复核机器身份。只比较调用方字符串是不够的：调用方还必须
    /// 先通过 P04 目录读取，本方法只负责“这次授权是不是给这台机器”。
    pub(crate) fn ensure_machine(&self, actual: Uuid) -> Result<()> {
        if self.machine_id != actual {
            return Err(blocked(
                ErrorCode::P04MachineMismatch,
                format!(
                    "authorization is for machine {}, but the P04 directory is {}",
                    self.machine_id, actual
                ),
                "ask the user to confirm the operation for this machine again",
            ));
        }
        Ok(())
    }

    /// 复核模式与已持久化计划一致，避免“预检时选开发恢复、启动时换成标准恢复”。
    pub(crate) fn ensure_mode(&self, record: &InstallRecord) -> Result<()> {
        let persisted = RestoreMode::from_development_restore(record.resources.development_restore);
        if self.mode != persisted {
            return Err(blocked(
                ErrorCode::InvalidInput,
                format!(
                    "authorization mode {} does not match persisted mode {}",
                    self.mode.as_str(),
                    persisted.as_str()
                ),
                "reopen the recovery page and choose the same restore mode; do not switch modes in place",
            ));
        }
        Ok(())
    }

    /// 启动阶段必须显式受本次授权覆盖；恢复/首次启动/设置助理使用同一次用户
    /// 确认，但每次进程启动仍要重新核对机器与模式。
    pub(crate) fn ensure_phase(&self, phase: LaunchPhase) -> Result<()> {
        // 目前三个阶段的授权条件相同；保留该入口是为了让未来“设置助理需要额外
        // 用户在场”之类的策略有明确落点，而不是散落在监督循环里。
        match phase {
            LaunchPhase::Restore | LaunchPhase::FirstBoot | LaunchPhase::SetupAssistant => Ok(()),
        }
    }
}

/// 一次显式重试授权。`RetryAuthorization` 与首次 `InstallAuthorization` 分开：
/// 恢复/首次启动/设置助理的 `Retry*` 动作可能再次擦写系统盘，不能仅凭会话级
/// 授权自动执行。调用层必须在用户点击“重试”后构造，并绑定下一次尝试号。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetryAuthorization {
    machine_id: Uuid,
    phase: LaunchPhase,
    expected_attempt: u32,
    confirmed_at: Timestamp,
}

impl RetryAuthorization {
    /// 显式构造。`expected_attempt` 必须是从当前状态计算出的下一次尝试号
    /// （`current + 1`）；0 不是合法尝试号。
    pub fn explicit(
        machine_id: Uuid,
        phase: LaunchPhase,
        expected_attempt: u32,
        confirmed_at: Timestamp,
    ) -> Result<Self> {
        if expected_attempt == 0 {
            return Err(blocked(
                ErrorCode::InvalidInput,
                "retry attempt must be greater than zero",
                "compute the next attempt from the persisted state; do not guess",
            ));
        }
        Ok(Self {
            machine_id,
            phase,
            expected_attempt,
            confirmed_at,
        })
    }

    /// 授权针对的机器。
    pub const fn machine_id(&self) -> Uuid {
        self.machine_id
    }

    /// 授权针对的阶段。
    pub const fn phase(&self) -> LaunchPhase {
        self.phase
    }

    /// 授权针对的下一次尝试号。
    pub const fn expected_attempt(&self) -> u32 {
        self.expected_attempt
    }

    /// 用户确认时间；仅作审计。
    pub const fn confirmed_at(&self) -> &Timestamp {
        &self.confirmed_at
    }

    /// 与持久化状态核对机器、阶段与下一次尝试号。任何不一致都拒绝，防止一张
    /// 旧授权被重复用于第 2/3 次破坏性恢复。
    pub(crate) fn ensure(&self, record: &InstallRecord) -> Result<()> {
        if self.machine_id != record.machine_id {
            return Err(blocked(
                ErrorCode::P04MachineMismatch,
                "retry authorization is for another machine",
                "ask the user to confirm retry for this machine again",
            ));
        }
        let next = match self.phase {
            LaunchPhase::Restore => record
                .restore
                .as_ref()
                .map_or(1, |restore| restore.attempt.saturating_add(1)),
            LaunchPhase::FirstBoot | LaunchPhase::SetupAssistant => record
                .post_install
                .as_ref()
                .map_or(1, |post| post.attempt.saturating_add(1)),
        };
        if next != self.expected_attempt {
            return Err(blocked(
                ErrorCode::RetryNotAllowed,
                format!(
                    "retry authorization is for attempt {}, but the next attempt is {next}",
                    self.expected_attempt
                ),
                "refresh the machine status and ask the user to confirm this attempt",
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn media() -> MediaAuthorization {
        MediaAuthorization {
            user_confirmed_terms: true,
            network_confirmed: true,
            trusted_source_confirmed: true,
        }
    }

    /// 缺少任一项授权都必须拒绝构造；不能生成“半授权”对象。
    #[test]
    fn every_media_flag_is_required() {
        let id = Uuid::new_v4();
        let now = Timestamp::from_unix_ms(1);
        assert!(
            InstallAuthorization::explicit(id, RestoreMode::Standard, media(), now.clone()).is_ok()
        );
        for broken in [
            MediaAuthorization {
                user_confirmed_terms: false,
                ..media()
            },
            MediaAuthorization {
                network_confirmed: false,
                ..media()
            },
            MediaAuthorization {
                trusted_source_confirmed: false,
                ..media()
            },
        ] {
            let error =
                InstallAuthorization::explicit(id, RestoreMode::Standard, broken, now.clone())
                    .expect_err("partial authorization");
            assert_eq!(error.code(), ErrorCode::MediaAuthorizationRequired);
        }
    }

    /// 授权不能被另一台机器复用。
    #[test]
    fn authorization_is_bound_to_one_machine() {
        let id = Uuid::new_v4();
        let authorization = InstallAuthorization::explicit(
            id,
            RestoreMode::Development,
            media(),
            Timestamp::from_unix_ms(2),
        )
        .expect("authorization");
        assert!(authorization.ensure_machine(id).is_ok());
        let error = authorization
            .ensure_machine(Uuid::new_v4())
            .expect_err("other machine");
        assert_eq!(error.code(), ErrorCode::P04MachineMismatch);
    }
}
