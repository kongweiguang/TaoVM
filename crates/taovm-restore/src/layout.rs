// @author kongweiguang
//!
//! P09 的 recovery 子布局。
//!
//! P04 拥有 `machines/<uuid>/` 及 `.taovm-machine`、`machine.json`、`runtime.lock`。
//! P09 只在已有的 `machines/<uuid>/recovery/` 下创建自己的文件；prepare 先在
//! `machines/<uuid>/` 下的唯一暂存目录构建，再在按机器 OS 锁保护下发布为
//! `recovery/`。系统盘与安装资料走 preview.3 真实 `stela-dev --output` 的
//! `recovery/install/`，P08 的 `--vm-dir` 使用 `recovery/`，从而让
//! `serial.log`、`qemu.log`、`qmp.sock` 与变量固件副本和 P08 计划契约一致。

use crate::error::{Error, ErrorCode, Result};
use crate::fsx::{create_dir_new, ensure_existing_dir};
use crate::p04::{P04Binding, RECOVERY_DIR};
use std::path::{Path, PathBuf};
use uuid::Uuid;

/// 每机恢复状态 schema。
pub const RECOVERY_SCHEMA_VERSION: u32 = 1;
/// 按机器的 prepare 互斥锁；位于机器目录，不随 recovery 删除或重建。
pub const PREPARE_LOCK_FILE: &str = "recovery.prepare.lock";
/// 每次 prepare 独有的暂存目录前缀。
pub const STAGING_PREFIX: &str = ".recovery-prepare-";

/// 基于一个已核对的 P04 机器目录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryLayout {
    p04: P04Binding,
    recovery_dir: PathBuf,
}

impl RecoveryLayout {
    /// 读取并核对 P04 目录；不创建任何文件。
    pub fn open(machine_dir: &Path) -> Result<Self> {
        let p04 = P04Binding::read(machine_dir)?;
        Ok(Self::from_binding(p04))
    }

    /// 从已核对的绑定构造；recovery 路径必须仍在 P04 机器目录内。
    pub fn from_binding(p04: P04Binding) -> Self {
        let recovery_dir = p04.recovery_dir();
        Self { p04, recovery_dir }
    }

    /// P04 只读绑定。
    pub fn p04(&self) -> &P04Binding {
        &self.p04
    }

    /// P04 机器目录。
    pub fn machine_dir(&self) -> &Path {
        &self.p04.machine_dir
    }

    /// P04 数据根。
    pub fn data_root(&self) -> &Path {
        &self.p04.data_root
    }

    /// P09 唯一可写的 recovery 根；也是 P08 的 `--vm-dir`。
    pub fn recovery_dir(&self) -> &Path {
        &self.recovery_dir
    }

    /// P08 的 `--vm-dir`。
    pub fn vm_dir(&self) -> &Path {
        &self.recovery_dir
    }

    /// 详细安装状态（P09 权威状态）。
    pub fn state_path(&self) -> PathBuf {
        self.recovery_dir.join("restore-state.json")
    }

    /// P08 可读取的运行时/安装锁，格式与 P08 `RuntimeLock` 对齐。
    pub fn restore_lock_path(&self) -> PathBuf {
        self.recovery_dir.join("restore-lock.json")
    }

    /// OS 级排它锁；只创建不删除，崩溃时由操作系统释放。
    pub fn os_lock_path(&self) -> PathBuf {
        self.recovery_dir.join("restore.lock")
    }

    /// guest serial 日志；P08 计划契约要求位于 `vm_dir/serial.log`。
    pub fn serial_log(&self) -> PathBuf {
        self.recovery_dir.join("serial.log")
    }

    /// QEMU stdout/stderr 日志；P08 计划契约使用 `vm_dir/qemu.log`。
    pub fn qemu_log(&self) -> PathBuf {
        self.recovery_dir.join("qemu.log")
    }

    /// QMP endpoint 预期路径；P08 负责创建和连接。
    pub fn qmp_socket(&self) -> PathBuf {
        self.recovery_dir.join("qmp.sock")
    }

    /// 固件变量副本目录；P08 计划要求 `vm_dir/firmware/edk2-vars.fd`。
    pub fn firmware_dir(&self) -> PathBuf {
        self.recovery_dir.join("firmware")
    }

    /// 运行时 EDK2 vars 的每机副本，避免 boot-plan 写回只读运行时。
    pub fn firmware_vars(&self) -> PathBuf {
        self.firmware_dir().join("edk2-vars.fd")
    }

    /// 真实 `stela-dev --output` 的目标目录；必须尚不存在。
    pub fn install_dir(&self) -> PathBuf {
        self.recovery_dir.join("install")
    }

    /// `install/install.json`。
    pub fn install_receipt_path(&self) -> PathBuf {
        self.install_dir().join("install.json")
    }

    /// 介质制作 stdout。
    pub fn media_stdout_log(&self) -> PathBuf {
        self.recovery_dir.join("media-prepare.stdout.log")
    }

    /// 介质制作 stderr。
    pub fn media_stderr_log(&self) -> PathBuf {
        self.recovery_dir.join("media-prepare.stderr.log")
    }

    /// 结构化阶段事件。
    pub fn orchestrator_log(&self) -> PathBuf {
        self.recovery_dir.join("orchestrator.jsonl")
    }

    /// 子进程 TEMP 隔离目录。
    pub fn temp_dir(&self) -> PathBuf {
        self.recovery_dir.join("tmp")
    }

    /// 子进程 XDG config。
    pub fn xdg_config_dir(&self) -> PathBuf {
        self.recovery_dir.join("xdg").join("config")
    }

    /// 子进程 XDG data。
    pub fn xdg_data_dir(&self) -> PathBuf {
        self.recovery_dir.join("xdg").join("data")
    }

    /// 子进程 XDG cache。
    pub fn xdg_cache_dir(&self) -> PathBuf {
        self.recovery_dir.join("xdg").join("cache")
    }

    /// 首次接入要求 P04 任务为空且 recovery 尚不存在。
    pub fn require_fresh(&self) -> Result<()> {
        self.p04.require_fresh()
    }

    /// Stable per-machine prepare lock path. The file itself is never deleted;
    /// the OS lock is the authority and is released on process exit.
    pub fn prepare_lock_path(&self) -> PathBuf {
        self.p04.machine_dir.join(PREPARE_LOCK_FILE)
    }

    /// Build a unique staging layout beside `recovery/`; the caller must first
    /// hold the per-machine prepare lock. Nothing is published until rename.
    pub fn staging(p04: &P04Binding) -> Result<Self> {
        let name = format!("{STAGING_PREFIX}{}", Uuid::new_v4());
        Self::from_staging(p04.clone(), p04.machine_dir.join(name))
    }

    /// Construct a staging layout from an explicit unique path. The parent must
    /// be the P04 machine directory and the name must use our reserved prefix;
    /// this prevents a caller from aiming cleanup at a shared directory.
    pub fn from_staging(p04: P04Binding, recovery_dir: PathBuf) -> Result<Self> {
        let parent = recovery_dir
            .parent()
            .ok_or_else(|| Error::new(ErrorCode::InvalidPath, "staging directory has no parent"))?;
        if parent != p04.machine_dir {
            return Err(Error::new(
                ErrorCode::InvalidPath,
                format!(
                    "staging directory must be a direct child of {}: {}",
                    p04.machine_dir.display(),
                    recovery_dir.display()
                ),
            ));
        }
        let name = recovery_dir
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| Error::new(ErrorCode::InvalidPath, "staging name is not UTF-8"))?;
        if !name.starts_with(STAGING_PREFIX) || name.len() == STAGING_PREFIX.len() {
            return Err(Error::new(
                ErrorCode::InvalidPath,
                format!("staging directory must start with {STAGING_PREFIX:?}"),
            ));
        }
        if let Ok(metadata) = std::fs::symlink_metadata(&recovery_dir)
            && crate::fsx::is_link_like(&metadata)
        {
            return Err(Error::new(
                ErrorCode::P04LinkRejected,
                format!(
                    "staging path is a link/reparse point: {}",
                    recovery_dir.display()
                ),
            ));
        }
        Ok(Self { p04, recovery_dir })
    }

    /// Create only the unique staging root. It must not already exist.
    pub fn create_staging_root(&self) -> Result<()> {
        create_dir_new(&self.recovery_dir)
    }

    /// Create the child directories inside the already-created staging root.
    pub fn create_children(&self) -> Result<()> {
        create_dir_new(&self.firmware_dir())?;
        create_dir_new(&self.temp_dir())?;
        create_dir_new(&self.recovery_dir.join("xdg"))?;
        create_dir_new(&self.xdg_config_dir())?;
        create_dir_new(&self.xdg_data_dir())?;
        create_dir_new(&self.xdg_cache_dir())?;
        Ok(())
    }

    /// 打开已有恢复目录；只接受真实目录，不创建。
    pub fn require_existing(&self) -> Result<()> {
        ensure_existing_dir(&self.recovery_dir, "P09 recovery directory")?;
        if !self.state_path().is_file() {
            return Err(Error::new(
                ErrorCode::StateMissing,
                format!("restore state missing: {}", self.state_path().display()),
            ));
        }
        Ok(())
    }

    /// 机器 UUID。
    pub fn machine_id(&self) -> Uuid {
        self.p04.machine_id
    }

    /// `recovery/` 在 P04 机器目录内；由 P04Binding 再核对一次。
    pub fn validate(&self) -> Result<()> {
        if self.recovery_dir.file_name().and_then(|name| name.to_str()) != Some(RECOVERY_DIR) {
            return Err(Error::new(
                ErrorCode::InvalidPath,
                "recovery directory must be named recovery",
            ));
        }
        self.p04.ensure_recovery_path(&self.state_path())?;
        Ok(())
    }
}
