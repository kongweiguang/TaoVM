// @author kongweiguang

//! macOS 远程登录的宿主侧连接验证适配。
//!
//! 验证操作只复用连接区域里已保存且来源已确认的目标虚拟机端点：NAT 必须有
//! 引擎受控会话确认的同机同代次回环转发，来宾地址必须由用户在本进程会话内
//! 确认归属。`remote_login_verify` 不接受调用方传入 host/port，因此不会成为
//! 任意宿主地址探测入口。服务运行状态由来宾内固定探测单独报告，宿主到目标
//! 的 SSH 首行应答只证明服务响应，不能证明已认证或登录。

use crate::ManagerBackend;
use taovm_application::{
    CancelToken, MachineId, RemoteLoginAdmission, RemoteLoginSshProbe, RemoteLoginView,
    ServiceError, SshProbeOutcome, SshSavedProbeOutcome,
};
use taovm_domain::GuestFamily;

impl ManagerBackend {
    /// 验证宿主到目标虚拟机的 SSH 服务应答。
    ///
    /// 先经已配对 Tools 读取来宾状态；若授权被撤销或状态查询失败则停止，避免
    /// 撤销后继续探测。SSH 标识不证明登录，因此 `ssh_connected` 保持未知。
    pub(crate) fn remote_login_verify(
        &self,
        id: MachineId,
        owner: &str,
        cancel: &CancelToken,
        admission: &dyn RemoteLoginAdmission,
    ) -> Result<RemoteLoginView, ServiceError> {
        let machine = self.service.get_machine(id)?;
        let capabilities = self.guest.remote_login_capabilities_read_only(id)?;
        if machine.spec().guest.family != GuestFamily::Macos {
            return Ok(RemoteLoginView::unsupported(capabilities));
        }
        let status = self
            .guest
            .remote_login_status(id, owner, cancel, admission)?;
        // 状态查询被拒或能力缺失时不能丢弃阻断，再把首行响应包装成验证成功。
        if !status_allows_probe(&status) {
            return Ok(status);
        }
        let service_running = status.service_running;
        let persistence = status.persistence;
        let capabilities = status.capabilities;
        let context = self.ssh_context(id)?;
        let saved = self.ssh.probe_saved(id, &context, cancel)?;
        match saved.outcome {
            SshSavedProbeOutcome::Disabled
            | SshSavedProbeOutcome::EndpointMissing
            | SshSavedProbeOutcome::EndpointInvalid => Ok(RemoteLoginView {
                accepted: true,
                completed: true,
                changed: Some(false),
                outcome: "endpoint_unconfigured".to_owned(),
                service_running,
                persistence,
                ssh_connected: None,
                capabilities,
                ssh_probe: None,
                reason_code: Some("ssh_endpoint_unconfigured".to_owned()),
                detail: Some(
                    "这台虚拟机还没有可验证的已保存 SSH 连接端点；verify 不接受调用方地址"
                        .to_owned(),
                ),
                guidance: Vec::new(),
                next: "先在连接区域为这台虚拟机保存合法地址并确认来源，再调用 remote_login_verify"
                    .to_owned(),
            }),
            SshSavedProbeOutcome::NetworkUnsupported => Ok(RemoteLoginView {
                accepted: true,
                completed: true,
                changed: Some(false),
                outcome: "network_unsupported".to_owned(),
                service_running,
                persistence,
                ssh_connected: None,
                capabilities,
                ssh_probe: None,
                reason_code: Some("ssh_address_source_unsupported".to_owned()),
                detail: Some("当前网络模式与已保存地址来源不相容，不能验证".to_owned()),
                guidance: Vec::new(),
                next: "在连接区域按当前网络模式选择相容的地址来源并重新保存后再验证".to_owned(),
            }),
            SshSavedProbeOutcome::UsernameMissing => Ok(RemoteLoginView {
                accepted: true,
                completed: true,
                changed: Some(false),
                outcome: "username_missing".to_owned(),
                service_running,
                persistence,
                ssh_connected: None,
                capabilities,
                ssh_probe: None,
                reason_code: Some("ssh_username_missing".to_owned()),
                detail: Some("已保存的连接记录缺少合法来宾用户".to_owned()),
                guidance: Vec::new(),
                next: "在连接区域为这台虚拟机保存合法用户后再验证".to_owned(),
            }),
            SshSavedProbeOutcome::AddressUnverified => Ok(RemoteLoginView {
                accepted: true,
                completed: true,
                changed: Some(false),
                outcome: "endpoint_unverified".to_owned(),
                service_running,
                persistence,
                ssh_connected: None,
                capabilities,
                ssh_probe: None,
                reason_code: Some("ssh_address_unverified".to_owned()),
                detail: Some(
                    "已保存地址尚未确认属于这台虚拟机（NAT 需受控转发报告，来宾地址需用户确认）"
                        .to_owned(),
                ),
                guidance: Vec::new(),
                next: "在连接区域确认地址来源后再验证；TaoVM 不会把任意宿主地址当作目标虚拟机"
                    .to_owned(),
            }),
            SshSavedProbeOutcome::Probed(outcome) => {
                let probe = RemoteLoginSshProbe::from_outcome(&outcome);
                let detail = Some(probe.detail.clone());
                let (code, reason_code, next) = match &outcome {
                    SshProbeOutcome::SshService { .. } => (
                        "ssh_service_answered",
                        None,
                        "SSH 服务已在目标虚拟机端点应答；这不等同于已登录或主机指纹已核对",
                    ),
                    SshProbeOutcome::NotSsh { .. } => (
                        "not_ssh",
                        Some("ssh_service_not_answered"),
                        "端口有响应但不是 SSH 标识；检查该端点是否属于这台虚拟机的 SSH 服务",
                    ),
                    SshProbeOutcome::Refused => (
                        "refused",
                        Some("ssh_connection_refused"),
                        "目标端点拒绝连接；确认服务已运行且目标虚拟机端口转发或地址有效",
                    ),
                    SshProbeOutcome::TimedOut => (
                        "timed_out",
                        Some("ssh_probe_timed_out"),
                        "目标端点在限定时间内未应答；确认虚拟机仍在运行且网络可达",
                    ),
                    SshProbeOutcome::Unreachable { .. } => (
                        "unreachable",
                        Some("ssh_target_unreachable"),
                        "当前无法连接目标虚拟机端点；检查网络、地址来源或回环转发状态",
                    ),
                    SshProbeOutcome::Cancelled => (
                        "cancelled",
                        Some("ssh_probe_cancelled"),
                        "验证已取消；需要时重新调用 remote_login_verify",
                    ),
                };
                Ok(RemoteLoginView {
                    accepted: true,
                    completed: true,
                    changed: Some(false),
                    outcome: code.to_owned(),
                    service_running,
                    persistence,
                    ssh_connected: None,
                    capabilities,
                    ssh_probe: Some(probe),
                    reason_code: reason_code.map(str::to_owned),
                    detail,
                    guidance: Vec::new(),
                    next: next.to_owned(),
                })
            }
        }
    }
}

/// 只有得到有效的回环探测事实后才探测宿主端点，避免掩盖能力或复测阻断。
fn status_allows_probe(status: &RemoteLoginView) -> bool {
    status.accepted && matches!(status.outcome.as_str(), "reported" | "loopback_refused")
}

#[cfg(test)]
mod tests {
    use super::*;
    use taovm_application::RemoteLoginCapabilities;

    /// 只有状态查询真正受理后才可能探测，缺程序与接管均必须先返回。
    #[test]
    fn remote_login_verify_stops_when_tools_capability_is_missing() {
        let caps = RemoteLoginCapabilities::from_family(GuestFamily::Macos, true, true);
        assert!(!status_allows_probe(&RemoteLoginView::capability_missing(
            caps.clone()
        )));
        assert!(!status_allows_probe(&RemoteLoginView::blocked_by_takeover(
            caps.clone()
        )));
        let mut status = RemoteLoginView::unsupported(caps);
        status.outcome = "unknown".to_owned();
        assert!(!status_allows_probe(&status));
        status.outcome = "loopback_refused".to_owned();
        assert!(status_allows_probe(&status));
        status.outcome = "reported".to_owned();
        assert!(status_allows_probe(&status));
    }
}
