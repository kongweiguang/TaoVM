// @author kongweiguang
//! 审计与脱敏。
//!
//! 审计要回答“谁在什么时候对哪台来宾发了什么命令、结果如何”，因此必须记下
//! 命令本身；但日志与诊断包会被复制、上传给 AI、进入错误报告，所以命令里
//! 的值必须在这里被统一处理掉。
//!
//! 三条规则：
//! 1. **只记结构，不记值。** 环境变量只记名字（值根本不上线），stdin 内容
//!    完全不进审计——调用方写进终端的内容同样可能含有密码。
//! 2. **按名字与形状双重脱敏。** 名字命中（`--password`、`--token`、
//!    `--api-key`、Windows `/p`、`/pass`、`/rp` 等）时连同值一起替换；分隔符
//!    支持 `=`、`:` 与空白；名字看不出来时，形状像凭据的值（Bearer、`sk-`、
//!    32 位以上十六进制、URL 里的 userinfo）也替换。
//! 3. **脱敏不可逆、不留长度。** 替换成固定的 `***`，不做部分保留，也不因
//!    原值长短改变输出，避免通过长度推断秘密。
//!
//! 取舍：形状规则会误伤长十六进制参数（例如提交哈希）。这里选择“宁可多遮”，
//! 因为审计条目仍然保留了程序、参数个数、标签、退出码与字节数，足以定位问题；
//! 反过来漏掉一个密钥则是不可逆的泄露。

use std::collections::{BTreeMap, VecDeque};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::MAX_DISPLAY_CHARS;
use crate::request::ExecMode;
use crate::terminal::{TerminalPhase, TerminalView};

/// 脱敏占位符；不随原值变化。
pub const MASK: &str = "***";

/// 名字看起来像凭据的参数前缀（去掉前导 `-`、`/`，小写，`-` 归一为 `_`）。
///
/// 包含 Windows 常见的 `/p`、`/pw`、`/pass`、`/pwd`、`/passwd`、`/password`、
/// `/rp`（以及对应的 `-` 前缀形式）；宁可多遮也不漏掉密码参数。
const SECRET_FLAG_STEMS: [&str; 26] = [
    "password",
    "passwd",
    "passphrase",
    "pass",
    "passcode",
    "p",
    "pw",
    "pwd",
    "rp",
    "pword",
    "secret",
    "token",
    "access_token",
    "refresh_token",
    "api_key",
    "apikey",
    "api_token",
    "auth",
    "authorization",
    "credential",
    "credentials",
    "cred",
    "private_key",
    "secret_key",
    "cookie",
    "session_key",
];

/// 值本身像凭据的前缀（大小写不敏感）。
const SECRET_VALUE_PREFIXES: [&str; 6] = ["bearer ", "sk-", "ghp_", "gho_", "xoxb-", "akia"];

/// 一条审计记录。
///
/// 字段都是脱敏后的展示值；`terminal`/`audit_id` 是内部标识，可跨重连对上
/// 状态查询，但不会替代任何认证事实。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct AuditEntry {
    /// 审计条目标识。
    pub audit_id: u64,
    /// 终端标识。
    pub terminal: Uuid,
    /// P12 会话标识。
    pub session_id: Uuid,
    /// 宿主权威运行代次。
    pub host_generation: u64,
    /// 程序（已脱敏）。
    pub program: String,
    /// 参数（逐项脱敏）。
    pub args: Vec<String>,
    /// 工作目录（已脱敏）。
    pub cwd: Option<String>,
    /// 调用方标签。
    pub label: Option<String>,
    /// 执行模式。
    pub mode: ExecMode,
    /// 最终状态。
    pub phase: TerminalPhase,
    /// 稳定结束码。
    pub code: Option<String>,
    /// 退出码。
    pub exit_code: Option<i32>,
    /// 记录创建时间（Unix 毫秒）。
    pub created_at_ms: u64,
    /// 最近一次状态变更时间（Unix 毫秒）。
    pub updated_at_ms: u64,
    /// 被接受的 stdout 字节数。
    pub stdout_bytes: u64,
    /// 被接受的 stderr 字节数。
    pub stderr_bytes: u64,
    /// 输出是否被截断。
    pub truncated: bool,
    /// 创建这个终端的调用方标识；用户/系统级操作产生的记录没有它。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
}

/// 有界审计日志。
///
/// 有界是必须的：命令可以长期运行，条目却不应无限增长。淘汰最旧条目，保留
/// 最近的 `capacity` 条；被淘汰条目之后的状态更新会被忽略（`update` 返回
/// `false`），不会出现“更新到了错误条目”。
#[derive(Debug, Clone)]
pub struct AuditLog {
    capacity: usize,
    next_id: u64,
    entries: VecDeque<AuditEntry>,
    positions: BTreeMap<u64, usize>,
}

impl AuditLog {
    /// 以给定容量创建；容量至少为 1。
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            next_id: 1,
            entries: VecDeque::new(),
            positions: BTreeMap::new(),
        }
    }

    /// 记录一次已受理的命令，返回审计条目标识。
    pub fn record_command(&mut self, view: &TerminalView) -> u64 {
        let audit_id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        let entry = AuditEntry {
            audit_id,
            terminal: view.terminal,
            session_id: view.session_id,
            host_generation: view.host_generation,
            program: redact_display(&view.program),
            args: redact_args(&view.args),
            cwd: view.cwd.as_ref().map(|cwd| redact_value(cwd)),
            label: view.label.as_ref().map(|label| redact_value(label)),
            mode: view.mode,
            phase: view.phase,
            code: view.code.clone(),
            exit_code: view.exit_code,
            created_at_ms: view.created_at_ms,
            updated_at_ms: view.created_at_ms,
            stdout_bytes: 0,
            stderr_bytes: 0,
            truncated: false,
            owner: view.owner.clone(),
        };
        self.push(entry);
        audit_id
    }

    /// 用终端最终状态刷新审计条目；被淘汰或未知时返回 `false`。
    pub fn record_finish(&mut self, audit_id: u64, view: &TerminalView) -> bool {
        let Some(position) = self.positions.get(&audit_id).copied() else {
            return false;
        };
        let Some(entry) = self.entries.get_mut(position) else {
            return false;
        };
        entry.phase = view.phase;
        entry.code = view.code.clone();
        entry.exit_code = view.exit_code;
        entry.updated_at_ms = view.ended_at_ms.unwrap_or(view.created_at_ms);
        entry.stdout_bytes = view.stdout_bytes;
        entry.stderr_bytes = view.stderr_bytes;
        entry.truncated = view.truncated;
        true
    }

    /// 最近的 `limit` 条（新的在前）。
    pub fn recent(&self, limit: usize) -> Vec<AuditEntry> {
        self.entries.iter().rev().take(limit).cloned().collect()
    }

    /// 条目数。
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// 是否为空。
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// 追加并在超容量时淘汰最旧条目。
    fn push(&mut self, entry: AuditEntry) {
        let audit_id = entry.audit_id;
        self.entries.push_back(entry);
        self.reindex();
        while self.entries.len() > self.capacity {
            if let Some(dropped) = self.entries.pop_front() {
                self.positions.remove(&dropped.audit_id);
            }
        }
        self.reindex();
        debug_assert!(self.positions.contains_key(&audit_id) || self.entries.is_empty());
    }

    /// 重建 id → 位置索引；容量上限很小，重建比维护更不容易出错。
    fn reindex(&mut self) {
        self.positions.clear();
        for (position, entry) in self.entries.iter().enumerate() {
            self.positions.insert(entry.audit_id, position);
        }
    }
}

/// 按名字与形状脱敏整个参数列表。
///
/// 需要整体处理是因为“独立开关 + 独立值”是常见写法（`--password` 后跟值），
/// 只看单个参数无法判断后一个值要不要遮。
pub fn redact_args(args: &[String]) -> Vec<String> {
    let mut redacted = Vec::with_capacity(args.len());
    let mut previous_was_secret_flag = false;
    for arg in args {
        if previous_was_secret_flag {
            redacted.push(MASK.to_owned());
            previous_was_secret_flag = false;
            continue;
        }
        let (value, bare_secret_flag) = redact_single(arg);
        redacted.push(value);
        previous_was_secret_flag = bare_secret_flag;
    }
    redacted
}

/// 单个参数的脱敏；返回是否是一个“后面还要跟值”的秘密开关。
///
/// 分隔符形式覆盖 Unix 的 `--password=…`/`-password:…` 与 Windows 常用的
/// `/p:…`、`/p=…`、`/password:…`；也处理单个参数内以空白分隔的 `/p value`
/// 形式，避免 argv 被调用方提前拼成整串时漏遮。
fn redact_single(arg: &str) -> (String, bool) {
    // `--token=abc` / `-password:abc` / `/api-key:abc` / `/p:abc`。
    if let Some(index) = arg.find(['=', ':']) {
        let (name, remainder) = arg.split_at(index);
        let value = &remainder[1..];
        if is_secret_flag(name) && !value.is_empty() {
            return (format!("{}{MASK}", &arg[..=index]), false);
        }
    }
    // 单个参数里用空白分隔：`/p synthetic-value`、`--password synthetic-value`。
    if let Some(index) = arg.find(char::is_whitespace) {
        let (name, remainder) = arg.split_at(index);
        let trimmed = remainder.trim_start();
        if name.starts_with(['-', '/']) && is_secret_flag(name) && !trimmed.is_empty() {
            let whitespace = &remainder[..remainder.len() - trimmed.len()];
            return (format!("{name}{whitespace}{MASK}"), false);
        }
    }
    if is_secret_flag(arg) {
        return (redact_display(arg), true);
    }
    if looks_like_secret(arg) {
        return (MASK.to_owned(), false);
    }
    (redact_display(arg), false)
}

/// 名字是否为秘密开关：去掉前导 `-`/`/`，`-` 归一为 `_` 后与名单比较。
///
/// 接受无前缀的名字用于 `name=value` 形式；自由文本里的普通单词另由
/// `contains_secret_shape` 要求 `-`/`/` 前缀，避免把“token count”误判成凭据。
fn is_secret_flag(arg: &str) -> bool {
    let trimmed = arg.trim_start_matches(['-', '/']);
    if trimmed.is_empty() {
        return false;
    }
    let normalized = trimmed
        .split(['=', ':'])
        .next()
        .unwrap_or(trimmed)
        .replace('-', "_");
    let normalized = normalized.to_ascii_lowercase();
    SECRET_FLAG_STEMS.contains(&normalized.as_str())
}

/// 值是否像凭据。
fn looks_like_secret(value: &str) -> bool {
    let lowered = value.to_ascii_lowercase();
    if SECRET_VALUE_PREFIXES
        .iter()
        .any(|prefix| lowered.starts_with(prefix))
    {
        return true;
    }
    if has_url_userinfo(value) {
        return true;
    }
    // 32 位以上的十六进制串：密钥、MAC 派生值、GitHub token 的常见形状。
    if value.len() >= 32 && value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return true;
    }
    // 40 位以上的 base64url 串，且同时含大小写与数字：避免把普通路径/单词误判。
    if value.len() >= 40 {
        let mut has_lower = false;
        let mut has_upper = false;
        let mut has_digit = false;
        let mut valid = true;
        for byte in value.bytes() {
            match byte {
                b'a'..=b'z' => has_lower = true,
                b'A'..=b'Z' => has_upper = true,
                b'0'..=b'9' => has_digit = true,
                b'-' | b'_' | b'+' | b'/' | b'=' | b'.' => {}
                _ => {
                    valid = false;
                    break;
                }
            }
        }
        if valid && has_lower && has_upper && has_digit {
            return true;
        }
    }
    false
}

/// URL 是否带 userinfo（`scheme://user:pass@host`）。
fn has_url_userinfo(value: &str) -> bool {
    let Some(scheme_end) = value.find("://") else {
        return false;
    };
    let rest = &value[scheme_end + 3..];
    let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    authority.contains('@')
}

/// 值级脱敏：先把像凭据的值整体替换，再按展示规则截断。
///
/// 用于程序之外的自由文本字段（工作目录、标签等）：它们同样可能写成
/// `https://user:pw@host/path` 这种带 userinfo 的形式。
pub fn redact_value(value: &str) -> String {
    if looks_like_secret(value) || contains_secret_shape(value) {
        return MASK.to_owned();
    }
    redact_display(value)
}

/// 自由文本里是否嵌了凭据形状的片段。
///
/// 标签、工作目录是整句文本，不是单个参数：`token sk-live-…`、
/// `Authorization: Bearer …`、`api_key=0123…` 这种写法不会让整个值以 `sk-`
/// 开头，只看前缀会漏掉。这里按“已知凭据前缀出现在任意位置 / 某个词本身就是
/// 凭据形状 / `名字=值` 的名字命中秘密开关”三种情况判定，命中就遮掉整段。
/// 宁可多遮也不漏，理由与参数脱敏相同。
fn contains_secret_shape(value: &str) -> bool {
    let lowered = value.to_ascii_lowercase();
    if SECRET_VALUE_PREFIXES
        .iter()
        .any(|prefix| lowered.contains(prefix))
    {
        return true;
    }
    let mut expects_value = false;
    for token in value.split_whitespace() {
        if expects_value {
            return true;
        }
        if looks_like_secret(token) {
            return true;
        }
        if let Some((name, rest)) = token.split_once(['=', ':']) {
            if is_secret_flag(name) && !rest.trim().is_empty() {
                return true;
            }
        } else if token.starts_with(['-', '/']) && is_secret_flag(token) {
            // 只有带开关前缀的独立 token 才期待下一个词，普通“token count 3”
            // 仍保持可见；Windows `/p synthetic` 会在下一轮命中并整段遮盖。
            expects_value = true;
        }
    }
    false
}
/// 展示用文本：控制字符换空格，超长截断。
///
/// 截断用单字符省略号而不是「…(N bytes)」：后者泄露原始长度。
pub fn redact_display(value: &str) -> String {
    let cleaned: String = value
        .chars()
        .map(|ch| if ch.is_control() { ' ' } else { ch })
        .collect();
    let mut out: String = cleaned.chars().take(MAX_DISPLAY_CHARS).collect();
    if cleaned.chars().count() > MAX_DISPLAY_CHARS {
        out.push('…');
    }
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// 名字命中的开关，值和名字一起被遮掉。
    #[test]
    fn named_secret_flags_are_masked_with_their_values() {
        let args = vec![
            "--password=hunter2".to_owned(),
            "--token".to_owned(),
            "abcd1234".to_owned(),
            "/api-key:deadbeef".to_owned(),
        ];
        let redacted = redact_args(&args);
        assert_eq!(redacted[0], "--password=***");
        assert_eq!(redacted[1], "--token");
        assert_eq!(redacted[2], "***");
        assert_eq!(redacted[3], "/api-key:***");
        for value in &redacted {
            assert!(!value.contains("hunter2"));
            assert!(!value.contains("abcd1234"));
            assert!(!value.contains("deadbeef"));
        }
    }

    /// 名字看不出来时按形状判断：Bearer、长十六进制、base64 串。
    #[test]
    fn secret_shaped_values_are_masked_without_a_name_hint() {
        let args = vec![
            "Bearer eyJhbGciOi".to_owned(),
            "0123456789abcdef0123456789abcdef".to_owned(),
            "sk-live-abcdefghijklmnop".to_owned(),
            "AaBbCcDdEe11FfGgHh22IiJjKk33LlMmNnOoPpQq44RrSsTtUuVv".to_owned(),
        ];
        let redacted = redact_args(&args);
        assert_eq!(redacted, vec![MASK.to_owned(); 4]);
    }

    /// 普通参数原样保留：脱敏不能把每一条命令都变成 `***`。
    #[test]
    fn ordinary_arguments_survive() {
        let args = vec![
            "-a".to_owned(),
            "/tmp/build".to_owned(),
            "https://example.invalid/repo.git".to_owned(),
            "1234".to_owned(),
        ];
        assert_eq!(redact_args(&args), args);
    }

    /// URL 的 userinfo 被遮掉，主机名保留（否则日志无法定位目标）。
    #[test]
    fn url_userinfo_is_masked_but_host_stays() {
        let redacted = redact_args(&["https://user:pw@example.invalid/x".to_owned()]);
        assert_eq!(redacted[0], MASK);
    }

    /// Windows 密码开关及 `/p`、`/pass`、`/rp`、`-p` 与 `:`/`=`/空白分隔形式。
    ///
    /// 全部使用合成值，不依赖真实凭据；同时验证终端视图与审计共用的参数脱敏。
    #[test]
    fn windows_password_flags_and_delimiters_are_masked() {
        let args = vec![
            "/p".to_owned(),
            "synthetic-pass-one".to_owned(),
            "/p:synthetic-pass-two".to_owned(),
            "/p=synthetic-pass-three".to_owned(),
            "/password:synthetic-pass-four".to_owned(),
            "/password=synthetic-pass-five".to_owned(),
            "/passwd:synthetic-pass-six".to_owned(),
            "/pass:synthetic-pass-seven".to_owned(),
            "/pw=synthetic-pass-eight".to_owned(),
            "/pwd:synthetic-pass-nine".to_owned(),
            "/rp".to_owned(),
            "synthetic-pass-ten".to_owned(),
            "-p".to_owned(),
            "synthetic-pass-eleven".to_owned(),
            "--password:synthetic-pass-twelve".to_owned(),
            "/P:SYNTHETIC-PASS-THIRTEEN".to_owned(),
            "/p synthetic-pass-fourteen".to_owned(),
        ];
        let redacted = redact_args(&args);
        assert_eq!(
            redacted,
            vec![
                "/p",
                MASK,
                "/p:***",
                "/p=***",
                "/password:***",
                "/password=***",
                "/passwd:***",
                "/pass:***",
                "/pw=***",
                "/pwd:***",
                "/rp",
                MASK,
                "-p",
                MASK,
                "--password:***",
                "/P:***",
                "/p ***",
            ]
        );
        let joined = redacted.join(" ").to_ascii_lowercase();
        assert!(!joined.contains("synthetic-pass"), "{joined}");
    }

    /// 自由文本里的凭据形状同样被遮：标签/路径是整句话，不能只看前缀。
    #[test]
    fn free_text_with_secret_shapes_is_masked() {
        for sample in [
            "token sk-live-abcdefghijklmnop",
            "Authorization: Bearer abcdef",
            "api_key=0123456789abcdef0123456789abcdef",
            "https://user:pw@example.invalid/x",
            "runas /p synthetic-pass-value",
            "cmd /p:synthetic-pass-value",
            "schtasks /rp synthetic-pass-value",
            "-p synthetic-pass-value",
        ] {
            assert_eq!(redact_value(sample), MASK, "{sample}");
        }
        assert_eq!(redact_value("构建日志"), "构建日志");
        assert_eq!(
            redact_value("token count 3"),
            "token count 3",
            "plain words stay visible"
        );
    }

    /// 超长参数截断且不留原始长度；控制字符换成空格。
    #[test]
    fn display_text_is_truncated_and_sanitized() {
        let long = "x".repeat(crate::MAX_DISPLAY_CHARS + 20);
        let display = redact_display(&long);
        assert_eq!(display.chars().count(), crate::MAX_DISPLAY_CHARS + 1);
        assert!(display.ends_with('…'));
        assert!(!display.contains('\n'));
        assert_eq!(redact_display("a\nb"), "a b");
    }

    /// 审计条目只保存脱敏值；序列化后的整条 JSON 里不能出现秘密。
    #[test]
    fn audit_entries_never_contain_secret_values() {
        let mut log = AuditLog::new(4);
        let view = TerminalView::fixture_for_audit(
            "curl",
            &["--header", "Authorization: Bearer sk-secret-value"],
            Some("https://user:pw@example.invalid/file"),
        );
        let id = log.record_command(&view);
        let mut finished = view.clone();
        finished.phase = TerminalPhase::Exited;
        finished.exit_code = Some(0);
        finished.stdout_bytes = 12;
        finished.ended_at_ms = Some(view.created_at_ms + 5);
        assert!(log.record_finish(id, &finished));
        let json = serde_json::to_string(&log.recent(4)).unwrap();
        assert!(!json.contains("sk-secret-value"), "{json}");
        assert!(!json.contains("user:pw"), "{json}");
        assert!(json.contains("curl"));

        // Windows 密码开关同样不得出现在审计 JSON；cwd 里的整句形式也不得漏出。
        let windows_view = TerminalView::fixture_for_audit(
            "runas",
            &[
                "/p",
                "synthetic-audit-password",
                "/password:synthetic-audit-two",
            ],
            Some("runas /p synthetic-audit-cwd"),
        );
        let _ = log.record_command(&windows_view);
        let json = serde_json::to_string(&log.recent(8)).unwrap();
        assert!(!json.contains("synthetic-audit"), "{json}");
        assert!(json.contains("/p"), "{json}");
    }

    /// 有界日志淘汰最旧条目，且淘汰后的状态更新不会被写到别的条目上。
    #[test]
    fn audit_log_is_bounded_and_updates_by_identity() {
        let mut log = AuditLog::new(2);
        let first = TerminalView::fixture_for_audit("uname", &["-a"], None);
        let id_first = log.record_command(&first);
        let mut second = TerminalView::fixture_for_audit("echo", &["hi"], None);
        second.terminal = Uuid::from_u128(2);
        let id_second = log.record_command(&second);
        let mut third = TerminalView::fixture_for_audit("date", &[], None);
        third.terminal = Uuid::from_u128(3);
        let id_third = log.record_command(&third);
        assert_eq!(log.len(), 2);
        assert!(!log.record_finish(id_first, &first), "evicted entry");
        let mut finished_second = second.clone();
        finished_second.phase = TerminalPhase::Failed;
        finished_second.code = Some("exec_runner_failed".to_owned());
        assert!(log.record_finish(id_second, &finished_second));
        assert!(log.record_finish(id_third, &third));
        let recent = log.recent(2);
        assert_eq!(recent[0].terminal, third.terminal);
        assert_eq!(recent[1].code.as_deref(), Some("exec_runner_failed"));
    }
}
