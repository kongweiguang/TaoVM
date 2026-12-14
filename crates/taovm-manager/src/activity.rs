// @author kongweiguang

//! 管理器级活动记录接线。
//!
//! 所有真实动作都围绕同一个 `Manager` 执行，因此在这里把成功与失败收敛为
//! 封闭事件类型写入现有 `events` 表：
//! - 记录失败被刻意吞掉（best effort）：审计写入失败不能反向阻断启停、安装
//!   或快照，也不能篡改动作本身的真实结果；
//! - 失败只带稳定错误码，不带 `message()`/`hint()` 原文；路径、命令行与
//!   敏感内容没有进入参数的机会；
//! - 读取走 `WorkbenchBackend::machine_activity`，界面在后台执行器上调用。

use crate::ManagerBackend;
use std::sync::Arc;
use taovm_application::{ActivityEvent, ActivityKind, ServiceError};
use taovm_domain::MachineId;
use taovm_infrastructure::SqliteStore;

/// 活动写入回调类型：供后台快照线程把终态交回同一个管理器存储。
pub(crate) type ActivitySink = Arc<dyn Fn(ActivityEvent) + Send + Sync>;

/// 构造绑定到同一 SQLite 存储的回调；写入失败静默忽略，不阻塞后台任务。
pub(crate) fn store_activity_sink(store: Arc<SqliteStore>) -> ActivitySink {
    Arc::new(move |event| {
        let _ = store.record_activity(&event);
    })
}

/// 在管理器尚未装配完成（启动恢复阶段）时直接写存储；同样忽略失败。
pub(crate) fn record_activity_in_store(store: &SqliteStore, event: ActivityEvent) {
    let _ = store.record_activity(&event);
}

impl ManagerBackend {
    /// 记录一条无结果码的真实动作事件。
    pub(crate) fn record_activity(&self, machine_id: MachineId, kind: ActivityKind) {
        let _ = self
            .store
            .record_activity(&ActivityEvent::new(machine_id, kind));
    }

    /// 记录带稳定结果码的事件；非法码由应用层白名单丢弃。
    pub(crate) fn record_activity_code(
        &self,
        machine_id: MachineId,
        kind: ActivityKind,
        code: &str,
    ) {
        let _ = self
            .store
            .record_activity(&ActivityEvent::with_detail_code(machine_id, kind, code));
    }

    /// 记录失败事件：只保存服务层稳定 wire code，绝不保存错误原文。
    pub(crate) fn record_activity_error(
        &self,
        machine_id: MachineId,
        kind: ActivityKind,
        error: &ServiceError,
    ) {
        let _ = self
            .store
            .record_activity(&ActivityEvent::from_error(machine_id, kind, error));
    }

    /// 按结果写入成功或失败事件，保持调用方返回值不变。
    pub(crate) fn record_activity_result<T>(
        &self,
        machine_id: MachineId,
        success: ActivityKind,
        failure: ActivityKind,
        result: &Result<T, ServiceError>,
    ) {
        match result {
            Ok(_) => self.record_activity(machine_id, success),
            Err(error) => self.record_activity_error(machine_id, failure, error),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use taovm_application::{CancelToken, MachineRepository, ServiceErrorCode};
    use taovm_domain::{
        GuestArch, GuestFamily, GuestProfile, HostPlatform, Machine, MachineName, MachineSpec,
        Timestamp,
    };

    /// 记录失败事件时数据库里只能出现稳定码，不能出现错误原文或路径。
    #[test]
    fn manager_failure_code_is_stored_without_raw_error_text() {
        let temp = tempfile::tempdir().unwrap();
        let store = SqliteStore::open(temp.path()).unwrap();
        let record = Machine::create(
            MachineId::new_v4(),
            MachineSpec::new(
                MachineName::parse("失败事件机").unwrap(),
                GuestProfile::new(GuestFamily::Windows, GuestArch::X86_64),
            ),
            HostPlatform::WindowsX64,
            Timestamp::from_millis(1),
        )
        .unwrap();
        store.insert(&record, &CancelToken::new()).unwrap();
        let machine = record.id();
        let error = ServiceError::new(
            ServiceErrorCode::EngineFailed,
            r"原始错误 C:\Users\secret\vm.qcow2 --password hunter2",
        )
        .with_hint("检查 /home/me/secret");
        store
            .record_activity(&ActivityEvent::from_error(
                machine,
                ActivityKind::PowerFailed,
                &error,
            ))
            .unwrap();
        let records = store.machine_activity(machine).unwrap();
        let failed: Vec<_> = records
            .iter()
            .filter(|entry| entry.kind == ActivityKind::PowerFailed)
            .collect();
        assert_eq!(failed.len(), 1);
        assert_eq!(
            failed[0].detail_code.as_deref(),
            Some("TAOVM_APP_ENGINE_FAILED")
        );
        let serialized = serde_json::to_string(&records).unwrap();
        assert!(!serialized.contains("secret"));
        assert!(!serialized.contains("hunter2"));
        assert!(!serialized.contains("原始错误"));
    }
}
