// @author kongweiguang
//!
//! Ubuntu 运行许可（`ubuntu/session.json`）与只读快照。
//!
//! 为什么需要持久化许可：QEMU 是独立进程，客户端崩溃、断电或用户直接关掉工作台
//! 都不会结束它。重开客户端后能依赖的只有磁盘上的事实：PID、进程启动时间、argv
//! 指纹与本次运行的路径。没有这些，第二次启动会与仍在写盘的旧进程抢同一块系统盘。
//!
//! 规则与 P10c 的 `run-session.json` 保持同一语义：
//! - `Launching` 表示“许可已写、尚未确认进程身份”，此时拒绝第二次启动；
//! - `Running` 只有在 PID + 启动时间仍匹配时才算“同一个进程”；
//! - 只有真正拿到退出事实才写 `Exited`，并且要能与记录的 pid 对账；
//! - 记录损坏或不一致时按“无法证明”处理，绝不猜成“已停止”。

use crate::error::{Result, blocked};
use crate::runtime::RunExitReason;
use crate::ubuntu::UbuntuMode;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use taovm_restore::ErrorCode;
use taovm_restore::fsx;

/// 许可 schema；新增带默认值的可选字段保持旧记录可读，不递增；删除或改变
/// 已有字段语义才必须递增。
pub const UBUNTU_SESSION_SCHEMA: u32 = 1;
/// 许可文件相对机器目录的位置。
pub const UBUNTU_SESSION_FILE: &str = "ubuntu/session.json";
/// 许可文件上限；它只保存身份与摘要，不保存日志或凭据。
pub const MAX_SESSION_BYTES: u64 = 128 * 1024;

/// 许可阶段。三个值与 P10c 相同：只有 `Exited` 是“证明已结束”。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UbuntuRunPhase {
    Launching,
    Running,
    Exited,
}

impl UbuntuRunPhase {
    /// 稳定的持久化与日志文本；未知值不会被接受。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Launching => "launching",
            Self::Running => "running",
            Self::Exited => "exited",
        }
    }
}

/// 一次 Ubuntu 运行的持久化事实。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UbuntuRunRecord {
    pub schema: u32,
    /// 许可标识；重复启动会得到新的 id，旧 id 的迟到写回不能覆盖新记录。
    pub permit_id: String,
    pub machine_id: String,
    pub mode: UbuntuMode,
    pub phase: UbuntuRunPhase,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    /// 进程启动时间（sysinfo 口径）。同 pid 不同启动时间即 PID 复用。
    ///
    /// **缺省不等于已退出**：子进程刚创建时系统可能还读不到启动时间，写入的
    /// 许可就会没有这个值。对账必须把“没有时间”当成“无法证明身份”而拒绝
    /// 放行，只有“该 PID 已不存在”或“时间可比且不同”才能认定退出。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_start_time: Option<u64>,
    pub args_sha256: String,
    pub engine_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iso_sha256: Option<String>,
    /// 本次 Continue 实际挂载的 Tools 只读介质证据；旧许可/未挂载时为 None。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tools_iso_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tools_iso_manifest_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tools_iso_version: Option<String>,
    pub vars_sha256: String,
    pub runtime_manifest_sha256: String,
    /// 运行时相对 `<data-root>/runtimes/` 的路径。存储相对路径，数据根可整体搬移；
    /// 同映像进程扫描需要它重新拼出要核对的 QEMU 程序。
    #[serde(default)]
    pub runtime_rel: String,
    /// 系统盘相对机器目录的路径；不持久化绝对路径，数据根可以整体移动。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_rel: Option<String>,
    /// 创建这块系统盘时声明的容量（GiB）。
    ///
    /// 为什么需要它：一次在 spawn 之前失败的安装会留下一块未被任何进程打开过的
    /// 空盘。重试只能在“容量相同”时原样沿用——绝不改写、绝不清空。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_gib: Option<u32>,
    /// 是否已写入“即将 spawn”的意图。
    ///
    /// 这是崩溃窗口的一个关键区分：写为 true 之前，进程不可能存在；写为 true
    /// 之后（即使尚未记录 PID），QEMU 可能已经启动。能否无损复用系统盘还要看
    /// `guest_started`：`Some(false)` 表示仅以 `-S` 暂停启动、从未写 cont 意图，
    /// 来宾没有执行过；旧许可 `None` 或 `Some(true)` 不能据此推断未运行。
    #[serde(default)]
    pub spawn_intent: bool,
    /// 来宾是否可能已开始执行固件/安装器。
    ///
    /// 新许可以 `-S` 暂停态 spawn，初始化此字段为 `Some(false)`；只有写入
    /// `cont` 意图前才置 `Some(true)`。因此 `Some(false)` 加进程已回收可以证明
    /// “来宾没有运行”，允许复用本次创建的自有盘。
    ///
    /// 旧许可缺省 `None`：旧版本没有暂停启动保证，不能据此推断来宾未运行，
    /// 必须按已运行保守处理。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guest_started: Option<bool>,
    /// 启动失败时从引擎 stderr 提取的脱敏原因；旧许可没有该字段。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_detail: Option<String>,
    /// 本次尝试开始前，这块盘的可证程度。
    ///
    /// 为什么要固化它：一次失败的 `Continue` 不能在写回失败记录时把“已被安装器
    /// 使用过的盘”降级成“空盘”。盘的归属只能由许可传承，不能由本次尝试的
    /// 阶段/路径/长度重新推断。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_prior: Option<DiskProvenance>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_reason: Option<RunExitReason>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_success: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    pub updated_at_ms: i64,
}

/// 启动时已知的证据。独立成一个值，避免 `launch` 变成十几个位置参数：
/// 位置参数一多，`iso_sha256` 与 `vars_sha256` 很容易被写反，而这两个值正是
/// 启动前复核的比对对象。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UbuntuLaunchEvidence {
    pub args_sha256: String,
    pub engine_sha256: String,
    pub iso_sha256: Option<String>,
    pub tools_iso_sha256: Option<String>,
    pub tools_iso_manifest_sha256: Option<String>,
    pub tools_iso_version: Option<String>,
    pub vars_sha256: String,
    pub runtime_manifest_sha256: String,
    /// 运行时相对 `<data-root>/runtimes/` 的路径。
    pub runtime_rel: String,
    pub disk_rel: Option<String>,
    /// 本次请求的系统盘容量；只有 `Install` 时出现。
    pub disk_gib: Option<u32>,
}

impl UbuntuRunRecord {
    /// 新建 `Launching` 许可。此时还没有 pid，任何第二次启动都会被拒绝。
    pub fn launch(
        permit_id: String,
        machine_id: String,
        mode: UbuntuMode,
        evidence: UbuntuLaunchEvidence,
    ) -> Self {
        Self {
            schema: UBUNTU_SESSION_SCHEMA,
            permit_id,
            machine_id,
            mode,
            phase: UbuntuRunPhase::Launching,
            pid: None,
            process_start_time: None,
            args_sha256: evidence.args_sha256,
            engine_sha256: evidence.engine_sha256,
            iso_sha256: evidence.iso_sha256,
            tools_iso_sha256: evidence.tools_iso_sha256,
            tools_iso_manifest_sha256: evidence.tools_iso_manifest_sha256,
            tools_iso_version: evidence.tools_iso_version,
            vars_sha256: evidence.vars_sha256,
            runtime_manifest_sha256: evidence.runtime_manifest_sha256,
            runtime_rel: evidence.runtime_rel,
            disk_rel: evidence.disk_rel,
            disk_gib: evidence.disk_gib,
            spawn_intent: false,
            guest_started: Some(false),
            failure_detail: None,
            disk_prior: None,
            exit_reason: None,
            exit_success: None,
            exit_code: None,
            note: None,
            updated_at_ms: now_ms(),
        }
    }

    /// 结构性自检。损坏的许可不能被当作“没有运行”。
    pub fn validate(&self) -> Result<()> {
        if self.schema != UBUNTU_SESSION_SCHEMA {
            return Err(blocked(
                ErrorCode::StateCorrupt,
                format!("Ubuntu 运行许可 schema {} 不受支持", self.schema),
                "升级客户端后重试；不要手工编辑许可文件",
            ));
        }
        if uuid::Uuid::parse_str(&self.machine_id).is_err() {
            return Err(blocked(
                ErrorCode::StateCorrupt,
                "Ubuntu 运行许可的机器标识无效",
                "检查这台机器的 ubuntu/session.json；不要跨机器复制许可",
            ));
        }
        for (label, value) in [
            ("argv 指纹", &self.args_sha256),
            ("QEMU 摘要", &self.engine_sha256),
            ("vars 摘要", &self.vars_sha256),
            ("运行时清单", &self.runtime_manifest_sha256),
        ] {
            if value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                return Err(blocked(
                    ErrorCode::StateCorrupt,
                    format!("Ubuntu 运行许可的{label}不是 64 位十六进制"),
                    "重新生成启动方案；不要手写许可字段",
                ));
            }
        }
        if let Some(iso) = &self.iso_sha256
            && (iso.len() != 64 || !iso.bytes().all(|byte| byte.is_ascii_hexdigit()))
        {
            return Err(blocked(
                ErrorCode::StateCorrupt,
                "Ubuntu 运行许可的介质摘要不是 64 位十六进制",
                "重新导入并校验 ISO",
            ));
        }
        for (label, digest) in [
            ("Tools 只读介质摘要", &self.tools_iso_sha256),
            ("Tools 清单摘要", &self.tools_iso_manifest_sha256),
        ] {
            if let Some(value) = digest
                && (value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()))
            {
                return Err(blocked(
                    ErrorCode::StateCorrupt,
                    format!("Ubuntu 运行许可的{label}不是 64 位十六进制"),
                    "重新选择并验证 Tools 只读介质后重试",
                ));
            }
        }
        if self.phase == UbuntuRunPhase::Running && self.pid.is_none() {
            return Err(blocked(
                ErrorCode::StateCorrupt,
                "运行许可标记为 running 但缺少 PID",
                "按未确认处理：先在任务管理器确认没有该 QEMU，再使用放弃入口",
            ));
        }
        if self.runtime_rel.is_empty() {
            return Err(blocked(
                ErrorCode::StateCorrupt,
                "运行许可缺少运行时相对路径",
                "重新生成启动方案；不要手写许可字段",
            ));
        }
        fsx::safe_relative_path(&self.runtime_rel, "运行时相对路径")?;
        Ok(())
    }

    /// 许可是否仍可能对应一个存活进程（`Launching` 也可能已经有进程）。
    pub fn may_have_process(&self) -> bool {
        matches!(
            self.phase,
            UbuntuRunPhase::Launching | UbuntuRunPhase::Running
        )
    }

    /// 这块系统盘是否被证明从未交付给任何进程。
    ///
    /// 两种情况可以证明：许可在“即将 spawn”意图写入之前就失败了（没有 PID、没有
    /// spawn 意图），或新许可在 `-S` 暂停态已经 spawn 但从未写入 `cont` 意图
    /// （`guest_started=Some(false)`）。旧许可的 `guest_started=None` 没有暂停启动
    /// 保证，即使失败也不能推断为空盘。
    pub fn disk_provably_unused(&self, disk_rel: &str) -> bool {
        self.disk_provenance(disk_rel) == DiskProvenance::Unused
    }

    /// 系统盘内容的可证程度。不从路径、长度或文件名推断：只看许可。
    ///
    /// 本次尝试在 `guest_started=Some(false)` 时保持意图里记录的 `disk_prior`；
    /// 写了 `cont` 意图（`Some(true)`）后记录过 PID → `Used`；旧许可没有暂停
    /// 启动证据，按 PID/意图保守升级；其余情况保持 `disk_prior`。
    pub fn disk_provenance(&self, disk_rel: &str) -> DiskProvenance {
        if self.disk_rel.as_deref() != Some(disk_rel) {
            return DiskProvenance::Unknown;
        }
        let prior = self.disk_prior.unwrap_or(DiskProvenance::Unknown);
        // 新许可在 `-S` 暂停态启动；未写 `cont` 意图时，来宾没有执行过，
        // 本次尝试不能把盘升级成已使用。`None` 是旧许可，必须保守按已运行处理。
        if self.guest_started == Some(false) {
            return prior;
        }
        // 已写 cont 意图：即使随后回收/清掉 PID，来宾也可能已经执行并写盘。
        if self.guest_started == Some(true) {
            return DiskProvenance::Used;
        }
        // 旧版本没有暂停启动证据：它留下的“启动失败”安装盘既不能证明为空，
        // 也没有已运行 PID 的明确证据；归为 PossiblyUsed，保留“从系统盘观察”
        // 的入口，但不允许覆盖重装。已用过（prior=Used）的盘绝不降级。
        if self.guest_started.is_none()
            && prior == DiskProvenance::Unused
            && self.pid.is_some()
            && self.exit_reason == Some(RunExitReason::LaunchFailed)
        {
            return DiskProvenance::PossiblyUsed;
        }
        if self.pid.is_some() {
            return DiskProvenance::Used;
        }
        if self.spawn_intent {
            return match prior {
                DiskProvenance::Used => DiskProvenance::Used,
                _ => DiskProvenance::PossiblyUsed,
            };
        }
        prior
    }
}

/// 系统盘内容的可证程度。
///
/// `Unknown` 包括“许可根本不存在”与“许可不是为这块盘写的”：两种情况都不能
/// 推断盘是空的或可覆盖。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiskProvenance {
    /// 可证明从未交付给任何进程：可无损重复使用。
    Unused,
    /// 已写过 spawn 意图但没有 PID：可能已启动过，内容未知。
    PossiblyUsed,
    /// 至少记录过一个 PID：安装器可能已写入。
    Used,
    /// 无法归属到这块盘。
    Unknown,
}

/// 本机系统盘的观察结果。相对路径与字节数都是实际 stat 的事实。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UbuntuDiskInfo {
    /// 相对机器目录的固定路径（`disks/system.raw`）。
    pub rel_path: String,
    /// 文件长度。稀疏文件的长度是声明容量，不等于实际占用。
    pub size_bytes: u64,
}

/// 一台机器的只读快照：持久化许可、系统盘与（可选）内存会话观测。
///
/// 三者一起返回，界面才能区分“上次启动过”“系统盘已创建”“现在正在运行”三种
/// 不同事实；只看其中一个都会导致“安装完成”这类未经证实的结论。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UbuntuSnapshot {
    pub machine_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub record: Option<UbuntuRunRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk: Option<UbuntuDiskInfo>,
}

impl UbuntuSnapshot {
    /// 系统盘是否存在（只据此提示“可以尝试从系统盘启动”，不代表已安装）。
    pub fn has_system_disk(&self) -> bool {
        self.disk.is_some()
    }
}

impl UbuntuDiskInfo {
    /// 界面展示容量。只用于显示，不参与任何判断。
    pub fn size_label(&self) -> String {
        let bytes = self.size_bytes;
        if bytes >= 1024 * 1024 * 1024 {
            format!("{} GiB", bytes / (1024 * 1024 * 1024))
        } else if bytes >= 1024 * 1024 {
            format!("{} MiB", bytes / (1024 * 1024))
        } else {
            format!("{bytes} B")
        }
    }
}

/// 许可文件路径。
pub fn session_path(machine_dir: &Path) -> PathBuf {
    machine_dir.join(UBUNTU_SESSION_FILE)
}

/// 读取许可；缺失返回 None，损坏/超限返回错误（不能当成“没运行过”）。
pub fn read_session_record(machine_dir: &Path) -> Result<Option<UbuntuRunRecord>> {
    let path = session_path(machine_dir);
    match std::fs::symlink_metadata(&path) {
        Ok(metadata) => {
            if fsx::is_link_like(&metadata) || !metadata.is_file() {
                return Err(blocked(
                    ErrorCode::PathConflict,
                    format!("Ubuntu 运行许可不是普通文件：{}", path.display()),
                    "检查机器目录；不要把许可指向宿主文件",
                ));
            }
            if metadata.len() > MAX_SESSION_BYTES {
                return Err(blocked(
                    ErrorCode::StateCorrupt,
                    "Ubuntu 运行许可文件异常过大",
                    "重新生成许可：不要写入日志或大对象",
                ));
            }
            let record: UbuntuRunRecord = fsx::read_json(&path, MAX_SESSION_BYTES)?;
            record.validate()?;
            Ok(Some(record))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(blocked(
            ErrorCode::Io,
            format!("读取 Ubuntu 运行许可失败：{error}"),
            "检查机器目录权限",
        )),
    }
}

/// 原子写入许可。目录必须是真实目录，避免把许可写到链接目标。
pub fn write_session_record(machine_dir: &Path, record: &UbuntuRunRecord) -> Result<()> {
    let directory = machine_dir.join("ubuntu");
    match std::fs::symlink_metadata(&directory) {
        Ok(metadata) => {
            if fsx::is_link_like(&metadata) || !metadata.is_dir() {
                return Err(blocked(
                    ErrorCode::PathConflict,
                    format!("{} 不是真实目录", directory.display()),
                    "检查机器目录；不要用链接重定向运行记录",
                ));
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            std::fs::create_dir_all(&directory).map_err(|error| {
                blocked(
                    ErrorCode::Io,
                    format!("创建 {} 失败：{error}", directory.display()),
                    "确认机器目录可写",
                )
            })?;
        }
        Err(error) => {
            return Err(blocked(
                ErrorCode::Io,
                format!("读取 {} 失败：{error}", directory.display()),
                "检查机器目录权限",
            ));
        }
    }
    fsx::write_json_atomic(&session_path(machine_dir), record)
}

/// 把一条“用户确认进程已不在”的退出事实写回许可。
///
/// 为什么需要单独的函数：这是唯一一种“没有看到进程退出，但用户明确确认”的
/// 记录。它必须写入一个可区分的退出原因（`ExplicitAbandon`），界面与对账才能
/// 区分“来宾关机”和“用户放弃观察”。
pub fn write_abandoned_record(machine_dir: &Path, record: &mut UbuntuRunRecord) -> Result<()> {
    record.phase = UbuntuRunPhase::Exited;
    record.exit_reason = Some(RunExitReason::ExplicitAbandon);
    record.exit_success = Some(false);
    record.exit_code = None;
    record.note = Some("用户确认进程已不在，写回放弃记录".to_owned());
    record.updated_at_ms = now_ms();
    write_session_record(machine_dir, record)
}

/// 当前 Unix 毫秒时间戳。许可只是证据，不需要可注入时钟。
pub fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| i64::try_from(duration.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ubuntu::UbuntuMode;

    /// 构造一份最小合法许可。
    fn sample_record() -> UbuntuRunRecord {
        UbuntuRunRecord::launch(
            "00000000-0000-4000-8000-000000000001".to_owned(),
            uuid::Uuid::nil().to_string(),
            UbuntuMode::Trial,
            UbuntuLaunchEvidence {
                args_sha256: "a".repeat(64),
                engine_sha256: "b".repeat(64),
                iso_sha256: Some("c".repeat(64)),
                tools_iso_sha256: None,
                tools_iso_manifest_sha256: None,
                tools_iso_version: None,
                vars_sha256: "d".repeat(64),
                runtime_manifest_sha256: "e".repeat(64),
                runtime_rel: "stambha/synthetic".to_owned(),
                disk_rel: None,
                disk_gib: None,
            },
        )
    }

    /// 隔离临时目录；测试结束就删，不触碰用户数据或共享路径。
    struct TempDir(std::path::PathBuf);

    impl TempDir {
        fn new(prefix: &str) -> Self {
            let root = std::env::temp_dir()
                .join(format!("taovm-ubuntu-{prefix}-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&root).unwrap();
            Self(root)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.0).ok();
        }
    }

    /// 缺 PID 的 running 许可是自相矛盾的，必须当成损坏而不是“正在运行”。
    #[test]
    fn running_record_without_pid_is_corrupt() {
        let mut record = sample_record();
        record.phase = UbuntuRunPhase::Running;
        assert_eq!(
            record.validate().unwrap_err().code(),
            ErrorCode::StateCorrupt
        );
        record.pid = Some(4321);
        assert!(record.validate().is_ok());
    }

    /// schema 与摘要格式都要自检；旧版本或手写记录不能被当成“没有运行”。
    #[test]
    fn schema_and_digests_are_checked() {
        let mut record = sample_record();
        record.schema = 99;
        assert!(record.validate().is_err());

        let mut record = sample_record();
        record.engine_sha256 = "abc".to_owned();
        assert!(record.validate().is_err());

        let mut record = sample_record();
        record.machine_id = "not-a-uuid".to_owned();
        assert!(record.validate().is_err());
    }

    /// 许可按机器目录读写，缺目录时返回 None，损坏时不返回 None。
    #[test]
    fn record_roundtrips_through_the_machine_directory() {
        let root = TempDir::new("session");
        let machine = root
            .path()
            .join("machines")
            .join(uuid::Uuid::nil().to_string());
        std::fs::create_dir_all(&machine).unwrap();
        assert!(read_session_record(&machine).unwrap().is_none());

        let mut record = sample_record();
        record.machine_id = uuid::Uuid::nil().to_string();
        write_session_record(&machine, &record).unwrap();
        let read = read_session_record(&machine).unwrap().unwrap();
        assert_eq!(read, record);

        std::fs::write(
            session_path(&machine),
            b"{\"schema\":1,\"permit_id\":\"x\"}",
        )
        .unwrap();
        assert!(read_session_record(&machine).is_err());
    }

    /// 只有“spawn 意图写入之前”或“新许可暂停启动且未写 cont 意图”能证明系统盘
    /// 未被使用；旧许可没有该证据，已有 PID/意图仍必须保守处理。
    #[test]
    fn only_proven_paused_start_or_pre_spawn_proves_the_disk_unused() {
        let mut record = sample_record();
        record.disk_rel = Some("disks/system.raw".to_owned());
        record.disk_gib = Some(20);
        record.pid = None;
        record.phase = UbuntuRunPhase::Exited;
        record.exit_reason = Some(RunExitReason::LaunchFailed);
        // 归属来自意图：没有 `disk_prior` 的许可不能证明这块盘是我们的。
        assert_eq!(
            record.disk_provenance("disks/system.raw"),
            DiskProvenance::Unknown
        );
        record.disk_prior = Some(DiskProvenance::Unused);
        assert!(record.disk_provably_unused("disks/system.raw"));

        // 放弃也可能发生在 spawn 前；写回后仍可无损重试。
        record.exit_reason = Some(RunExitReason::ExplicitAbandon);
        assert!(record.disk_provably_unused("disks/system.raw"));

        // 停在 Launching（没有 spawn 意图）：可证明未交付。
        record.phase = UbuntuRunPhase::Launching;
        record.exit_reason = None;
        assert!(record.disk_provably_unused("disks/system.raw"));

        // 新许可已写 spawn 意图，但 `guest_started=Some(false)`：QEMU 以 -S
        // 暂停启动，未写 cont 意图前来宾不可能执行，盘仍可无损复用。
        record.spawn_intent = true;
        record.phase = UbuntuRunPhase::Running;
        assert!(record.disk_provably_unused("disks/system.raw"));

        // 旧许可缺省 guest_started=None；同样有 spawn 意图时只能按可能使用。
        record.guest_started = None;
        assert!(!record.disk_provably_unused("disks/system.raw"));
        assert_eq!(
            record.disk_provenance("disks/system.raw"),
            DiskProvenance::PossiblyUsed
        );

        // 原本已用过（Continue 失败后写回）：不得降级成空盘。
        record.spawn_intent = false;
        record.pid = None;
        record.phase = UbuntuRunPhase::Exited;
        record.exit_reason = Some(RunExitReason::LaunchFailed);
        record.disk_prior = Some(DiskProvenance::Used);
        assert_eq!(
            record.disk_provenance("disks/system.raw"),
            DiskProvenance::Used
        );
        assert!(!record.disk_provably_unused("disks/system.raw"));
        record.disk_prior = Some(DiskProvenance::Unused);

        // 新许可已有 PID 但仍未写 cont 意图：来宾仍未运行，盘保持原归属。
        record.pid = Some(4242);
        record.guest_started = Some(false);
        assert_eq!(
            record.disk_provenance("disks/system.raw"),
            DiskProvenance::Unused
        );

        // 已写 cont 意图（guest_started=Some(true)）或旧许可有 PID：已使用。
        record.guest_started = Some(true);
        assert_eq!(
            record.disk_provenance("disks/system.raw"),
            DiskProvenance::Used
        );
        record.guest_started = None;
        assert_eq!(
            record.disk_provenance("disks/system.raw"),
            DiskProvenance::PossiblyUsed
        );
        record.disk_prior = Some(DiskProvenance::Used);
        assert_eq!(
            record.disk_provenance("disks/system.raw"),
            DiskProvenance::Used
        );
        record.disk_prior = Some(DiskProvenance::Unused);

        // 路径不同：无法归属。
        assert_eq!(
            record.disk_provenance("disks/other.raw"),
            DiskProvenance::Unknown
        );
        // 没有归属记录且没有 PID：无法证明这块盘是我们的。
        record.pid = None;
        record.spawn_intent = false;
        record.disk_prior = None;
        assert_eq!(
            record.disk_provenance("disks/system.raw"),
            DiskProvenance::Unknown
        );
    }

    /// 放弃记录必须写成可区分的退出原因，而不是“正常关机”。
    #[test]
    fn abandoned_record_is_marked_as_explicit() {
        let root = TempDir::new("abandon");
        let machine = root.path().join("m");
        std::fs::create_dir_all(&machine).unwrap();
        let mut record = sample_record();
        record.machine_id = uuid::Uuid::nil().to_string();
        write_session_record(&machine, &record).unwrap();
        write_abandoned_record(&machine, &mut record).unwrap();
        let read = read_session_record(&machine).unwrap().unwrap();
        assert_eq!(read.phase, UbuntuRunPhase::Exited);
        assert_eq!(read.exit_reason, Some(RunExitReason::ExplicitAbandon));
        assert_eq!(read.exit_success, Some(false));
    }
}
