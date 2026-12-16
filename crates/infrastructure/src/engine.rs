// @author kongweiguang

//! Engine/time adapters.
//!
//! [`NoEngine`] is the truthful placeholder used when no reviewed backend is
//! wired (unsupported hosts, tests). Every operation returns `Unavailable`,
//! `probe` fails, and no observation is ever produced. A fake `Running` here would
//! defeat the "no fake success" rule the whole lifecycle is built around; the
//! normal-run engine lives in `taovm-install::runtime` and is exposed through
//! `taovm-manager`.

use std::time::{SystemTime, UNIX_EPOCH};
use taovm_application::{
    Clock, ControlRequest, EngineError, EngineGateway, NetworkScope, ObserveRequest, ProbeRequest,
    StartRequest,
};
use taovm_domain::{CapabilityReport, EngineObservation, Timestamp};

/// Placeholder engine for builds without an integrated backend (P04/P05).
#[derive(Debug, Clone, Copy, Default)]
pub struct NoEngine;

const UNAVAILABLE: &str = "当前版本尚未接入运行引擎，无法启动或控制虚拟机";

impl EngineGateway for NoEngine {
    /// 占位引擎不声明网络范围：它不实现任何网络，因此不凭占位适配器缩小用户可
    /// 保存的配置；真正的引擎接入后再声明支持范围。
    fn network_scope(&self) -> NetworkScope {
        NetworkScope::unrestricted()
    }

    /// 占位引擎在构建层面也不可用：CLI/MCP 的能力发现必须说明“这台机器没有接
    /// 引擎”，而不是只靠一次机器范围探测失败去猜。文案沿用适配器长期使用的
    /// 拒绝原因，使用户在设置页、命令行与 MCP 结果里看到同一句话。
    fn availability(&self) -> taovm_application::EngineAvailability {
        taovm_application::EngineAvailability::unavailable(
            UNAVAILABLE,
            "接入运行引擎前，只能读写配置与任务记录",
        )
    }
    /// 占位引擎只返回不可用；真实能力必须由后续适配器提供。参数保留是为了让
    /// 上层在探测失败时区分“没有引擎”和“这台机器不满足条件”，而不是把二者
    /// 都压成同一个不可用结论。
    fn probe(&self, _request: &ProbeRequest) -> Result<CapabilityReport, EngineError> {
        Err(EngineError::unavailable(UNAVAILABLE))
    }

    /// 占位引擎不产生启动观测，绝不伪造 Running。
    fn start(&self, _request: &StartRequest) -> Result<EngineObservation, EngineError> {
        Err(EngineError::unavailable(UNAVAILABLE))
    }

    /// 占位引擎不产生停止观测，状态只能由真实引擎确认。
    fn stop(&self, _request: &ControlRequest) -> Result<EngineObservation, EngineError> {
        Err(EngineError::unavailable(UNAVAILABLE))
    }

    /// 占位引擎不产生暂停观测，避免虚假生命周期。
    fn pause(&self, _request: &ControlRequest) -> Result<EngineObservation, EngineError> {
        Err(EngineError::unavailable(UNAVAILABLE))
    }

    /// 占位引擎不产生继续观测，避免虚假生命周期。
    fn resume(&self, _request: &ControlRequest) -> Result<EngineObservation, EngineError> {
        Err(EngineError::unavailable(UNAVAILABLE))
    }

    /// 占位引擎不产生重启观测：没有进程可复位，成功与否不得靠推断。
    fn restart(&self, _request: &ControlRequest) -> Result<EngineObservation, EngineError> {
        Err(EngineError::unavailable(UNAVAILABLE))
    }

    /// 占位引擎不返回状态，调用方必须看到不可用而不是猜测。
    fn observe(&self, _request: &ObserveRequest) -> Result<EngineObservation, EngineError> {
        Err(EngineError::unavailable(UNAVAILABLE))
    }
}

/// System wall clock for production wiring. The domain never calls it; the
/// application passes the resulting timestamp down.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    /// 统一时间来源；领域层不直接读系统时钟。
    fn now(&self) -> Timestamp {
        let millis = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_millis() as i64)
            .unwrap_or_default();
        Timestamp::from_millis(millis)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use taovm_domain::{
        FirmwareDigests, FirmwareSelection, GuestArch, GuestFamily, GuestProfile, HostPlatform,
        MachineId, MachineName, MachineSpec, RuntimeApiVersion, RuntimeChannel, RuntimeDescriptor,
        RuntimeId, RuntimeKind, RuntimeVersion, Sha256Hex,
    };

    /// 测试用确定摘要，避免依赖真实固件或凭据。
    fn digest(seed: &str) -> Sha256Hex {
        let byte = seed.bytes().fold(0u8, |acc, value| acc.wrapping_add(value));
        Sha256Hex::parse(&format!("{byte:02x}").repeat(32)).unwrap()
    }

    /// 测试装配一个合法启动请求，覆盖占位引擎的全部拒绝路径。
    fn start_request() -> StartRequest {
        let spec = MachineSpec::new(
            MachineName::parse("macOS 开发").unwrap(),
            GuestProfile::new(GuestFamily::Macos, GuestArch::Aarch64),
        )
        .with_memory_mib(16_384);
        let runtime = RuntimeDescriptor {
            id: RuntimeId::new_v4(),
            kind: RuntimeKind::Stambha,
            version: RuntimeVersion::parse("preview.3").unwrap(),
            build: "c3f40085".to_owned(),
            api: RuntimeApiVersion::parse("0.1.0").unwrap(),
            channel: RuntimeChannel::Alpha,
            manifest_sha256: digest("manifest"),
            install_rel: "stambha/preview.3".to_owned(),
            verified: true,
            registered_at: Timestamp::from_millis(1),
        };
        let lock = taovm_domain::RuntimeLock::pin(
            &runtime,
            FirmwareSelection::RuntimeDefault,
            FirmwareDigests {
                edk2_code: digest("edk2"),
                edk2_vars: None,
                boot_efi: None,
            },
            Timestamp::from_millis(2),
        )
        .unwrap();
        StartRequest {
            machine_id: MachineId::new_v4(),
            generation: 1,
            spec,
            runtime: lock,
            macos_tools: None,
        }
    }

    /// Every operation must fail with `Unavailable`; no observation is ever
    /// produced by the placeholder.
    #[test]
    fn no_engine_never_reports_a_state() {
        let engine = NoEngine;
        let request = start_request();
        let probe = ProbeRequest {
            machine_id: request.machine_id,
            spec: request.spec.clone(),
            runtime: request.runtime.clone(),
        };
        assert_eq!(
            engine.probe(&probe).unwrap_err().code(),
            taovm_application::EngineErrorCode::Unavailable
        );
        assert!(engine.start(&request).is_err());
        assert!(
            engine
                .stop(&ControlRequest {
                    machine_id: request.machine_id,
                    generation: 1
                })
                .is_err()
        );
        assert!(
            engine
                .pause(&ControlRequest {
                    machine_id: request.machine_id,
                    generation: 1
                })
                .is_err()
        );
        assert!(
            engine
                .resume(&ControlRequest {
                    machine_id: request.machine_id,
                    generation: 1
                })
                .is_err()
        );
        assert!(
            engine
                .restart(&ControlRequest {
                    machine_id: request.machine_id,
                    generation: 1
                })
                .is_err()
        );
        assert!(
            engine
                .observe(&ObserveRequest {
                    machine_id: request.machine_id,
                    generation: Some(1)
                })
                .is_err()
        );
        assert!(HostPlatform::WindowsX64.label().contains("Windows"));
    }

    /// System clock must produce a non-zero Unix timestamp; the exact value is not
    /// asserted because it depends on the test machine.
    #[test]
    fn system_clock_is_after_2020() {
        let now = SystemClock.now();
        assert!(now.millis() > 1_577_836_800_000);
    }
}
