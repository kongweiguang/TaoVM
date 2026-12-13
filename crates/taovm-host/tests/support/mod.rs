// @author kongweiguang

//! 集成测试用临时目录。与库内测试辅助代码相同，但集成测试是独立 crate，
//! 不能复用 `#[cfg(test)]` 模块，因此保留一份最小实现。

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

pub struct TempDir {
    path: PathBuf,
}

impl TempDir {
    /// 创建进程内唯一目录，避免并行测试互相覆盖。
    pub fn new(label: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let counter = COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(0);
        let path = std::env::temp_dir().join(format!(
            "taovm-host-it-{}-{nanos}-{counter}-{label}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path).expect("创建集成测试临时目录");
        Self { path }
    }

    /// 临时目录根路径。
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    /// 清理失败不覆盖真实断言失败。
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}
