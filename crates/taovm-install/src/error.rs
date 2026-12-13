// @author kongweiguang
//!
//! 适配器统一错误出口。
//!
//! 为什么不新造一套错误码：Manager 已经用 `ErrorCode` 区分预检、介质、进程和
//! 对账失败；新增一套字符串码会让同一状态在两层出现两套语义。这里把
//! `taovm-stambha` 与文件系统错误映射回既有 `ErrorCode`，并把无法归类的
//! 运行时校验失败明确标成 `RuntimeHashMismatch`/`ProcessFailed`，而不是
//! 伪装成成功或笼统的 `Unsupported`。

use taovm_restore::{Error, ErrorCode};

/// 适配器的结果别名；错误类型与 P09 状态机完全相同，便于 Manager 统一处理。
pub type Result<T> = taovm_restore::Result<T>;

/// 构造“缺少显式用户授权”的拒绝。授权字段只来自调用层的真实用户动作；
/// 这里不读取环境变量、不猜测默认值，也不把“没有拒绝”当成授权。
pub(crate) fn authorization_required(context: &str) -> Error {
    Error::new(
        ErrorCode::MediaAuthorizationRequired,
        format!("explicit user authorization is required: {context}"),
    )
    .with_remediation(
        "ask the user to confirm the operation in the product UI; never synthesize consent",
    )
}

/// 构造“前置事实不成立”的阻断。消息必须说明缺的是哪一项事实，不能只写“失败”。
pub(crate) fn blocked(code: ErrorCode, message: impl Into<String>, remediation: &str) -> Error {
    Error::new(code, message).with_remediation(remediation)
}

/// 把 `taovm-stambha` 的失败映射为 P09 错误码。QMP 的“已发出未确认”不能被
/// 当成“未执行”，因此统一归为 `ProcessFailed` 并保留原始类别文本；是否重试
/// 由状态机的串口/进程证据决定，而不是按错误字符串猜测。
pub(crate) fn map_stambha(context: &str, error: taovm_stambha::Error) -> Error {
    let code = match error.code() {
        "cancelled" => ErrorCode::Cancelled,
        "timeout" => ErrorCode::ProcessTimeout,
        "hash_mismatch" | "verification" | "policy" | "lock" => ErrorCode::RuntimeHashMismatch,
        "manifest" => ErrorCode::RuntimeManifestMismatch,
        "path_unsafe" => ErrorCode::PathEscape,
        "missing_file" => ErrorCode::RuntimeFileMissing,
        "io" => ErrorCode::Io,
        "json" => ErrorCode::Json,
        "plan" | "too_large" => ErrorCode::InvalidInput,
        _ => ErrorCode::ProcessFailed,
    };
    Error::new(code, format!("{context}: {error}"))
}

/// 把镜像哈希/检查失败映射为 P09 错误码。取消必须保持 `Cancelled`，否则上层
/// 会把用户主动停止当成介质损坏并阻止下一次安全重试。
pub(crate) fn map_image(context: &str, error: taovm_images::ImageError) -> Error {
    let code = match error {
        taovm_images::ImageError::Cancelled => ErrorCode::Cancelled,
        taovm_images::ImageError::FileChanged { .. } => ErrorCode::IpswHashMismatch,
        taovm_images::ImageError::NotRegularFile { .. }
        | taovm_images::ImageError::LinkRejected { .. } => ErrorCode::IpswNotRegular,
        taovm_images::ImageError::EmptyFile { .. } => ErrorCode::IpswTooSmall,
        _ => ErrorCode::IpswHashMismatch,
    };
    Error::new(code, format!("{context}: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 取消不能被映射成介质损坏，否则安全重试会被永久阻断。
    #[test]
    fn cancellation_keeps_its_own_code() {
        let error = map_image("hash", taovm_images::ImageError::Cancelled);
        assert_eq!(error.code(), ErrorCode::Cancelled);
        let error = map_stambha(
            "qmp",
            taovm_stambha::Error::Cancelled {
                phase: "handshake".to_owned(),
            },
        );
        assert_eq!(error.code(), ErrorCode::Cancelled);
    }

    /// 批准失败必须落在运行时哈希/清单类错误，而不是笼统的“不支持”。
    #[test]
    fn policy_failure_is_a_runtime_mismatch() {
        let error = map_stambha("approval", taovm_stambha::Error::policy("not approved"));
        assert_eq!(error.code(), ErrorCode::RuntimeHashMismatch);
    }
}
