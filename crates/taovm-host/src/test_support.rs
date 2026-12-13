// @author kongweiguang

//! 测试用临时目录。
//!
//! 不引入 tempfile 依赖：测试只需要一个进程内唯一、可写、退出时清理的目录。
//! 名字包含进程号与原子计数，避免并行测试互相覆盖。

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

pub(crate) struct TempDir {
    path: PathBuf,
}

impl TempDir {
    /// 创建唯一目录。`label` 只用于人工定位，不能来自不可信输入。
    pub(crate) fn new(label: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let counter = COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(0);
        let path = std::env::temp_dir().join(format!(
            "taovm-host-test-{}-{nanos}-{counter}-{label}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path).expect("创建测试临时目录");
        Self { path }
    }

    /// 临时目录根路径。
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// 写入文件并自动创建父目录。
    pub(crate) fn write(&self, relative: &str, bytes: &[u8]) -> PathBuf {
        let path = self.path.join(relative);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).expect("创建测试临时子目录");
        }
        std::fs::write(&path, bytes).expect("写入测试临时文件");
        path
    }
}

impl Drop for TempDir {
    /// 失败时忽略清理错误，避免掩盖真实断言失败。
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}
