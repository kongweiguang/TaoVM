// @author kongweiguang
//! 执行策略与请求归一化。
//!
//! 策略是**两端共用**的：宿主在派发前校验一次，来宾在执行前用同一份规则再
//! 校验一次。重复校验不是冗余，而是必要的：宿主的允许列表可能比来宾宽
//! （或反过来），只有两边都通过，才不会出现“宿主以为不允许、来宾却照跑”的
//! 缺口。
//!
//! 设计取舍：
//! - 默认允许列表为空，等于「默认拒绝一切程序」。产品与验收都必须显式列出
//!   程序名；这个默认值让“忘记配置”变成明确阻断，而不是悄悄放开任意命令。
//! - 提权辅助程序（sudo/su/doas/pkexec/runas…）永远拒绝，没有开关：计划第七章
//!   明确“系统提权或保护性确认由用户完成”，TaoVM 不代为提权。
//! - shell 解释器默认拒绝，可用 `allow_shell_interpreters` 显式放行。请求是
//!   结构化的（程序 + 参数），放行 shell 等于把结构化请求重新变回任意脚本，
//!   因此必须是用户的显式决定，而不是默认行为。
//! - 环境变量只传**名字**，值由来宾自己的环境提供。宿主因此无法注入
//!   `LD_PRELOAD`、`DYLD_INSERT_LIBRARIES` 这类加载器变量，也无法把凭据写进
//!   子进程环境后从输出里读回来。

use serde::{Deserialize, Serialize};

use crate::error::ExecError;
use crate::request::{ExecMode, ExecRequest};

/// 提权辅助程序；永远拒绝，且不受任何策略开关影响。
///
/// 这些程序要么直接要求 root/管理员口令，要么把自己变成另一个用户的会话。
/// 允许它们等于让 AI 触达系统授权对话框，违背“系统提权由用户完成”。
const ELEVATION_PROGRAMS: [&str; 12] = [
    "sudo", "sudoedit", "su", "doas", "pkexec", "runas", "gosu", "pbrun", "pfexec", "gksu",
    "kdesu", "beesu",
];

/// shell 解释器；默认拒绝，必须显式放行。
///
/// 比较前会去掉 `.exe` 后缀（见 [`normalized_program_name`]），所以 `bash.exe`、
/// `PowerShell.EXE`、`wsl.exe` 与无后缀写法得到同一判定。允许后 `-c`/`/c` 的
/// 形式仍受参数长度与超时约束，但组合命令的语义风险由用户承担，TaoVM 不再
/// 声称“结构化”。
const SHELL_PROGRAMS: [&str; 12] = [
    "sh",
    "bash",
    "zsh",
    "fish",
    "dash",
    "ksh",
    "csh",
    "tcsh",
    "cmd",
    "powershell",
    "pwsh",
    "wsl",
];

/// Windows 脚本与启动器扩展名；即使它们出现在允许列表里也不得执行。
///
/// CreateProcess 之外的 shell/文件关联会把 `.cmd`/`.bat` 等重新解释成脚本，
/// 破坏“程序 + 参数数组、不经过 shell”的边界。这里对所有平台都做同一形状
/// 拒绝，宿主与来宾得到的结论一致；真正的固定系统目录解析由来宾执行器负责。
const BLOCKED_PROGRAM_EXTENSIONS: [&str; 23] = [
    "bat",
    "cmd",
    "com",
    "ps1",
    "psm1",
    "psd1",
    "vbs",
    "vbe",
    "js",
    "jse",
    "wsf",
    "wsh",
    "hta",
    "msi",
    "msp",
    "lnk",
    "scr",
    "pif",
    "cpl",
    "reg",
    "inf",
    "url",
    "appref-ms",
];

/// 禁止透传的环境变量名：加载器注入与解释器启动钩子。
///
/// 比较时统一转大写，覆盖 Windows 的大小写不敏感环境与 Unix 的全大写约定。
const ENV_DENYLIST: [&str; 12] = [
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "DYLD_INSERT_LIBRARIES",
    "DYLD_LIBRARY_PATH",
    "PYTHONPATH",
    "PYTHONSTARTUP",
    "NODE_OPTIONS",
    "BASH_ENV",
    "ENV",
    "SHELLOPTS",
    "PROMPT_COMMAND",
    "PERL5LIB",
];

/// 归一化后的执行计划。
///
/// 线上传输与来宾执行都只用这个类型：默认值、上限与模式已经在策略层确定，
/// 执行器不再自己决定“没写超时就用多久”，两端不会出现两套默认值。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct ExecPlan {
    /// 程序名或绝对路径（已校验形状）。
    pub program: String,
    /// 参数（逐项传递，不做 shell 展开）。
    pub args: Vec<String>,
    /// 工作目录（绝对路径）。
    pub cwd: Option<String>,
    /// 允许透传的环境变量名。
    pub env: Vec<String>,
    /// 确定的超时毫秒数。
    pub timeout_ms: u64,
    /// 确定的输出字节上限。
    pub max_output_bytes: u64,
    /// 执行模式。
    pub mode: ExecMode,
    /// 审计标签。
    pub label: Option<String>,
}

/// 执行策略与限额。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecPolicy {
    /// 允许的程序名（按 basename 比较）；空表示拒绝全部。
    pub allowed_programs: Vec<String>,
    /// 只允许无参数运行的程序名（按 basename 精确匹配，规则同允许列表）。
    ///
    /// 这不是默认限制，而是给产品策略留的窄口：Windows 的 whoami/hostname
    /// 只能作为无参数本机查询，不能通过 `/option` 或远程参数扩大行为范围；
    /// Linux/macOS 的既有允许列表不设置此项以保持原有行为。
    pub no_arguments_programs: Vec<String>,
    /// 是否允许 shell 解释器。
    pub allow_shell_interpreters: bool,
    /// 并发终端上限。
    pub max_terminals: usize,
    /// 参数个数上限。
    pub max_argv: usize,
    /// 单个参数字节上限。
    pub max_arg_bytes: usize,
    /// 程序名/路径字节上限。
    pub max_program_bytes: usize,
    /// 环境变量名个数上限。
    pub max_env_names: usize,
    /// 单个终端累计 stdin 字节上限。
    pub max_stdin_bytes: usize,
    /// 单次写入 stdin 的字节上限。
    pub max_stdin_chunk: usize,
    /// 默认超时。
    pub default_timeout_ms: u64,
    /// 超时上限。
    pub max_timeout_ms: u64,
    /// 默认输出上限（stdout + stderr 合计）。
    pub max_output_bytes: u64,
    /// 单个输出分块的字节上限（也是线上帧的实际上限）。
    pub max_output_chunk_bytes: usize,
    /// 排队等待来宾确认开始的上限；超过视为未开始。
    pub queue_deadline_ms: u64,
    /// 审计条目上限。
    pub audit_entries: usize,
    /// 单次增量读取返回的分块数上限。
    pub max_read_chunks: usize,
    /// 单个执行帧的 JSON 预算；超过就拒绝或切分。
    ///
    /// P12 的应用数据上限是 48 KiB，且转义会膨胀；在这里显式限额，
    /// 避免“请求/输出太大”变成一条协议错误把整个会话关掉。
    pub max_payload_bytes: usize,
}

impl Default for ExecPolicy {
    /// 默认策略：允许列表为空（拒绝一切），其余限额与产品默认值一致。
    fn default() -> Self {
        Self::restricted(&[])
    }
}

impl ExecPolicy {
    /// 用给定允许列表构造默认策略。
    ///
    /// 这是唯一的推荐入口：调用方必须先说明“允许哪些程序”，再谈限额。直接
    /// 构造结构体当然可以，但空列表就是全拒绝，不会退化成“无限制”。
    pub fn restricted(programs: &[&str]) -> Self {
        Self {
            allowed_programs: programs
                .iter()
                .map(|program| program.to_ascii_lowercase())
                .collect(),
            no_arguments_programs: Vec::new(),
            allow_shell_interpreters: false,
            max_terminals: 4,
            max_argv: 64,
            max_arg_bytes: 4096,
            max_program_bytes: 256,
            max_env_names: 16,
            max_stdin_bytes: 64 * 1024,
            max_stdin_chunk: 8 * 1024,
            default_timeout_ms: 30_000,
            max_timeout_ms: 600_000,
            max_output_bytes: 256 * 1024,
            max_output_chunk_bytes: 16 * 1024,
            queue_deadline_ms: 10_000,
            audit_entries: 128,
            max_read_chunks: 64,
            max_payload_bytes: crate::request::PAYLOAD_BUDGET_BYTES,
        }
    }

    /// 要求指定程序只能以空参数列表执行；用于收窄产品策略而不是放宽授权。
    ///
    /// 名称按与允许列表相同的 basename 精确匹配规则保存；大小写差异在 Windows
    /// 上忽略、在 Unix 上保持精确，避免把另一个同名文件误当成受限程序。
    pub fn with_no_arguments(mut self, programs: &[&str]) -> Self {
        self.no_arguments_programs = programs
            .iter()
            .map(|program| program.to_ascii_lowercase())
            .collect();
        self
    }

    /// 显式允许 shell 解释器；调用方必须是用户的显式选择。
    pub fn with_shell_interpreters(mut self, allowed: bool) -> Self {
        self.allow_shell_interpreters = allowed;
        self
    }

    /// 覆盖并发上限；用于收紧产品或验收配置。
    pub fn with_max_terminals(mut self, limit: usize) -> Self {
        self.max_terminals = limit;
        self
    }

    /// 覆盖输出上限；只能收紧到 1..=默认值，放大需要显式写入结构体。
    pub fn with_max_output_bytes(mut self, limit: u64) -> Self {
        self.max_output_bytes = limit.max(1);
        self
    }

    /// 校验策略自身的自洽性；构造后立即调用可以尽早暴露配置错误。
    ///
    /// 这里检查的是“策略是否可用”，不是“请求是否合法”：上限为 0、分块大于
    /// 总量、超时上下界颠倒都会让运行期出现无法满足的约束。
    pub fn validate(&self) -> Result<(), ExecError> {
        if self.max_terminals == 0 || self.max_terminals > 64 {
            return Err(ExecError::InvalidState {
                reason: "max_terminals must be within 1..=64",
            });
        }
        if self.max_output_chunk_bytes == 0 {
            return Err(ExecError::InvalidState {
                reason: "max_output_chunk_bytes must be positive",
            });
        }
        if self.max_output_bytes == 0 {
            return Err(ExecError::InvalidState {
                reason: "max_output_bytes must be positive",
            });
        }
        if self.default_timeout_ms == 0 || self.default_timeout_ms > self.max_timeout_ms {
            return Err(ExecError::InvalidState {
                reason: "timeout defaults must be within 1..=max_timeout_ms",
            });
        }
        if self.queue_deadline_ms == 0 {
            return Err(ExecError::InvalidState {
                reason: "queue_deadline_ms must be positive",
            });
        }
        if self.audit_entries == 0 || self.max_read_chunks == 0 {
            return Err(ExecError::InvalidState {
                reason: "audit and read limits must be positive",
            });
        }
        // 帧预算必须能装下一个最小事件，又不能超过协议层的应用数据上限。
        if !(1024..=48 * 1024).contains(&self.max_payload_bytes) {
            return Err(ExecError::InvalidState {
                reason: "max_payload_bytes must be within 1 KiB..=48 KiB",
            });
        }
        Ok(())
    }

    /// 校验并归一化请求。
    ///
    /// 这里只做“归一化所需”的形状判断（超时与输出上限要换成确定值，环境变量要
    /// 去重），身份与限额规则统一交给 [`Self::validate_plan`]，避免两端出现两套
    /// 规则。
    pub fn validate_request(&self, request: &ExecRequest) -> Result<ExecPlan, ExecError> {
        let timeout_ms = match request.timeout_ms {
            Some(0) => {
                return Err(ExecError::InvalidRequest {
                    reason: "timeout must be positive",
                });
            }
            Some(timeout) if timeout > self.max_timeout_ms => {
                return Err(ExecError::InvalidRequest {
                    reason: "timeout exceeds the policy limit",
                });
            }
            Some(timeout) => timeout,
            None => self.default_timeout_ms,
        };
        let max_output_bytes = match request.max_output_bytes {
            Some(0) => {
                return Err(ExecError::InvalidRequest {
                    reason: "output limit must be positive",
                });
            }
            Some(limit) if limit > self.max_output_bytes => {
                return Err(ExecError::InvalidRequest {
                    reason: "output limit exceeds the policy limit",
                });
            }
            Some(limit) => limit,
            None => self.max_output_bytes,
        };
        let label = match &request.label {
            Some(label) => Some(validate_label(label)?),
            None => None,
        };
        let plan = ExecPlan {
            program: request.program.clone(),
            args: request.args.clone(),
            cwd: request.cwd.clone(),
            env: self.validate_env(&request.env)?,
            timeout_ms,
            max_output_bytes,
            mode: request.mode,
            label,
        };
        self.validate_plan(&plan)?;
        Ok(plan)
    }

    /// 校验一个已归一化的计划。
    ///
    /// 宿主派发前与来宾执行前都走这里：两端的允许列表可能不完全一致，只有
    /// 两边都通过，才不会出现“宿主以为不允许、来宾却照跑”的缝。
    ///
    /// 顺序有意义：先身份类拒绝（提权、shell），再允许列表，最后形状与限额。
    /// 这样“请求了 sudo”永远得到 `exec_elevation_denied`，而不是因为 sudo 不在
    /// 允许列表里被误报成“程序不允许”，用户看到的下一步动作才是正确的。
    pub fn validate_plan(&self, plan: &ExecPlan) -> Result<(), ExecError> {
        let program = validate_program(&plan.program, self.max_program_bytes)?;
        if is_elevation_program(&program) {
            return Err(ExecError::ElevationDenied { program });
        }
        if is_shell_program(&program) && !self.allow_shell_interpreters {
            return Err(ExecError::ShellDenied { program });
        }
        if !self.program_allowed(&program) {
            return Err(ExecError::ProgramNotAllowed { program });
        }
        if self.program_requires_no_arguments(&program) && !plan.args.is_empty() {
            return Err(ExecError::InvalidRequest {
                reason: "program does not accept arguments",
            });
        }
        if plan.args.len() > self.max_argv {
            return Err(ExecError::InvalidRequest {
                reason: "too many arguments",
            });
        }
        for arg in &plan.args {
            if arg.len() > self.max_arg_bytes {
                return Err(ExecError::InvalidRequest {
                    reason: "argument is too long",
                });
            }
            if arg.contains('\0') {
                return Err(ExecError::InvalidRequest {
                    reason: "argument contains a NUL byte",
                });
            }
        }
        if let Some(cwd) = &plan.cwd {
            validate_cwd(cwd)?;
        }
        self.validate_env(&plan.env)?;
        if plan.timeout_ms == 0 || plan.timeout_ms > self.max_timeout_ms {
            return Err(ExecError::InvalidRequest {
                reason: "timeout out of range",
            });
        }
        if plan.max_output_bytes == 0 || plan.max_output_bytes > self.max_output_bytes {
            return Err(ExecError::InvalidRequest {
                reason: "output limit out of range",
            });
        }
        Ok(())
    }

    /// 程序是否在允许列表内。
    ///
    /// 名单按 basename 精确比较：Unix 保留大小写精确比较，Windows 大小写不敏感；
    /// 两边都不剥除 `.exe`。协议请求使用裸程序名，Windows 执行器只在解析阶段把
    /// 裸名映射到受信目录中的 `.exe` 文件；显式请求 `whoami.exe` 必须由允许列表
    /// 也显式写出同名项，避免 Linux/macOS 上“允许 whoami 却执行另一个 whoami.exe”
    /// 或策略通过而解析器拒绝的不一致。脚本/启动器扩展名无论是否写入允许列表都
    /// 直接拒绝：否则显式列出的 `.cmd`/`.bat` 仍会落回 shell 语义。这里只做
    /// 名字规则，绝对路径必须由来宾执行器解析到固定受信系统目录内。
    pub fn program_allowed(&self, program: &str) -> bool {
        if self.allowed_programs.is_empty()
            || has_blocked_program_extension(program)
            || basename(program).ends_with('.')
        {
            return false;
        }
        self.program_in_list(&self.allowed_programs, program)
    }

    /// 程序是否被要求只能无参数运行。
    ///
    /// 与允许列表共享同一名字匹配规则，策略校验顺序保证只有已放行的程序才会
    /// 到达这里；参数非空统一返回 `exec_invalid_request`，不静默丢弃参数。
    fn program_requires_no_arguments(&self, program: &str) -> bool {
        self.program_in_list(&self.no_arguments_programs, program)
    }

    /// 按平台规则在名字列表中精确匹配 basename。
    ///
    /// 抽成私有 helper 让允许列表与无参数限制使用同一结论，避免 Windows
    /// 大小写或 Unix `.exe` 语义出现两套判定。
    fn program_in_list(&self, programs: &[String], program: &str) -> bool {
        let name = basename(program);
        programs.iter().any(|allowed| {
            let allowed_name = basename(allowed);
            if cfg!(windows) {
                allowed_name.eq_ignore_ascii_case(name)
            } else {
                allowed_name == name
            }
        })
    }

    /// 校验环境变量名列表：形状、去重与禁用名单。
    fn validate_env(&self, env: &[String]) -> Result<Vec<String>, ExecError> {
        if env.len() > self.max_env_names {
            return Err(ExecError::InvalidRequest {
                reason: "too many environment names",
            });
        }
        let mut seen: Vec<String> = Vec::with_capacity(env.len());
        for name in env {
            if name.is_empty() || name.len() > 64 {
                return Err(ExecError::InvalidRequest {
                    reason: "environment name length out of range",
                });
            }
            let mut chars = name.chars();
            let first_ok = chars
                .next()
                .is_some_and(|ch| ch.is_ascii_alphabetic() || ch == '_');
            let rest_ok = chars.all(|ch| ch.is_ascii_alphanumeric() || ch == '_');
            if !first_ok || !rest_ok {
                return Err(ExecError::InvalidRequest {
                    reason: "environment name must be a plain identifier",
                });
            }
            let upper = name.to_ascii_uppercase();
            if ENV_DENYLIST.contains(&upper.as_str()) {
                return Err(ExecError::EnvDenied { name: upper });
            }
            if !seen.iter().any(|existing| existing == name) {
                seen.push(name.clone());
            }
        }
        Ok(seen)
    }
}

/// 取出路径的最后一段（同时接受 `/` 与 `\`，与平台无关）。
fn basename(program: &str) -> &str {
    program
        .rsplit(['/', '\\'])
        .find(|segment| !segment.is_empty())
        .unwrap_or(program)
}

/// 取出程序名去掉可选 `.exe` 后缀的身份形式。
///
/// 仅用于提权/shell 身份拒绝（`runas.exe`、`bash.exe` 等必须在所有平台
/// 与无后缀写法同判）；绝不能用于允许列表匹配，否则 Unix 会把 `whoami` 与
/// 另一个文件 `whoami.exe` 混为一谈。
fn strip_exe_suffix(name: &str) -> &str {
    let bytes = name.as_bytes();
    if bytes.len() > 4
        && bytes[bytes.len() - 4] == b'.'
        && bytes[bytes.len() - 3].eq_ignore_ascii_case(&b'e')
        && bytes[bytes.len() - 2].eq_ignore_ascii_case(&b'x')
        && bytes[bytes.len() - 1].eq_ignore_ascii_case(&b'e')
    {
        &name[..name.len() - 4]
    } else {
        name
    }
}

/// 是否使用 Windows 脚本/启动器扩展名。
///
/// 规则层与执行器共用这一判定：策略层在受理前拒绝，执行器解析器在落到真实
/// 文件前再拒绝一次，防止任何一侧漏掉 `.cmd`/`.bat` 之类的 shell 语义入口。
/// 尾部多余的点也折叠后再判扩展名，避免 `whoami.cmd.` 这类 Windows 别名绕过。
pub fn has_blocked_program_extension(program: &str) -> bool {
    let name = basename(program).trim_end_matches('.');
    let Some((stem, extension)) = name.rsplit_once('.') else {
        return false;
    };
    if stem.is_empty() {
        return false;
    }
    let extension = extension.to_ascii_lowercase();
    BLOCKED_PROGRAM_EXTENSIONS.contains(&extension.as_str())
}

/// 程序名或绝对路径的形状校验。
///
/// 相对路径（`./run.sh`、`../x`）一律拒绝：相对路径的解析依赖工作目录，而工作
/// 目录本身来自请求，两者组合可以让“允许列表里的 git”变成另一个文件。脚本/
/// 启动器扩展名与尾部点号同样在这里拒绝，避免进入执行器前就把结构化 argv 交给
/// shell 或 Windows 文件关联。
fn validate_program(program: &str, max_bytes: usize) -> Result<String, ExecError> {
    if program.is_empty() {
        return Err(ExecError::InvalidRequest {
            reason: "program must not be empty",
        });
    }
    if program.len() > max_bytes {
        return Err(ExecError::InvalidRequest {
            reason: "program is too long",
        });
    }
    if program.trim() != program {
        return Err(ExecError::InvalidRequest {
            reason: "program must not have surrounding whitespace",
        });
    }
    if program
        .bytes()
        .any(|byte| byte == 0 || byte == b'\r' || byte == b'\n')
    {
        return Err(ExecError::InvalidRequest {
            reason: "program contains control characters",
        });
    }
    if program.contains('/') || program.contains('\\') {
        if !is_absolute(program) {
            return Err(ExecError::InvalidRequest {
                reason: "program path must be absolute",
            });
        }
        if program.split(['/', '\\']).any(|segment| segment == "..") {
            return Err(ExecError::InvalidRequest {
                reason: "program path must not contain parent segments",
            });
        }
    }
    if program == "." || program == ".." {
        return Err(ExecError::InvalidRequest {
            reason: "program must not be a relative segment",
        });
    }
    if basename(program).ends_with('.') || has_blocked_program_extension(program) {
        return Err(ExecError::InvalidRequest {
            reason: "program must not use a script or launcher extension",
        });
    }
    Ok(program.to_owned())
}

/// 与平台无关的绝对路径判断：`/x`、`C:\x`、`\\server\x`。
///
/// 不用 `Path::is_absolute`：验收用例在 Windows 上也要能表达 `/usr/bin/uname`
/// 这种来宾路径形状，否则同一份测试会在两台机器上得出不同结论。
fn is_absolute(path: &str) -> bool {
    let bytes = path.as_bytes();
    if bytes.first() == Some(&b'/') || bytes.first() == Some(&b'\\') {
        return true;
    }
    bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
}

/// 工作目录形状：绝对路径、无父段、长度有界。
fn validate_cwd(cwd: &str) -> Result<String, ExecError> {
    if cwd.is_empty() || cwd.len() > 1024 {
        return Err(ExecError::InvalidRequest {
            reason: "working directory length out of range",
        });
    }
    if cwd.contains('\0') {
        return Err(ExecError::InvalidRequest {
            reason: "working directory contains a NUL byte",
        });
    }
    if !is_absolute(cwd) {
        return Err(ExecError::InvalidRequest {
            reason: "working directory must be absolute",
        });
    }
    if cwd.split(['/', '\\']).any(|segment| segment == "..") {
        return Err(ExecError::InvalidRequest {
            reason: "working directory must not contain parent segments",
        });
    }
    Ok(cwd.to_owned())
}

/// 审计标签：去控制字符、限长。
///
/// 标签完全由调用方提供，会进入审计与界面；保留换行会让一条记录在按行输出的
/// 诊断里伪造出多条。这里把控制字符替换为空格而不是拒绝，避免用户因为一个
/// 不可见字符就失去整条审计。
fn validate_label(label: &str) -> Result<String, ExecError> {
    let cleaned: String = label
        .chars()
        .map(|ch| if ch.is_control() { ' ' } else { ch })
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        return Err(ExecError::InvalidRequest {
            reason: "label must not be empty",
        });
    }
    if trimmed.chars().count() > crate::MAX_DISPLAY_CHARS {
        let shortened: String = trimmed.chars().take(crate::MAX_DISPLAY_CHARS).collect();
        return Ok(shortened);
    }
    Ok(trimmed.to_owned())
}

/// 程序名的归一化形式：basename、小写、去掉单个 `.exe` 后缀。
///
/// Windows 上同一个程序可以写成 `runas` 或 `runas.exe`（大小写也不定）；
/// 只按字面名单匹配会让 `runas.exe` 绕过提权拒绝，让 `bash.exe` 绕过 shell
/// 拒绝。在**所有平台**都去掉 `.exe` 后缀是刻意的：名单判定不依赖宿主系统，
/// 同一份测试与同一条请求在 Windows/macOS 上得到相同结论。
fn normalized_program_name(program: &str) -> String {
    let name = basename(program).to_ascii_lowercase();
    strip_exe_suffix(&name).to_owned()
}

/// 是否为提权辅助程序。
fn is_elevation_program(program: &str) -> bool {
    let name = normalized_program_name(program);
    ELEVATION_PROGRAMS.contains(&name.as_str())
}

/// 是否为 shell 解释器。
fn is_shell_program(program: &str) -> bool {
    let name = normalized_program_name(program);
    SHELL_PROGRAMS.contains(&name.as_str())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::error::codes;

    /// 基础请求：程序与参数分离，其余字段缺省。
    fn request(program: &str, args: &[&str]) -> ExecRequest {
        ExecRequest {
            request_id: None,
            program: program.to_owned(),
            args: args.iter().map(|arg| (*arg).to_owned()).collect(),
            cwd: None,
            env: Vec::new(),
            timeout_ms: None,
            max_output_bytes: None,
            label: None,
            mode: ExecMode::OneShot,
        }
    }

    /// 默认策略必须拒绝一切：忘记配置允许列表不能变成“任意命令”。
    #[test]
    fn default_policy_denies_every_program() {
        let policy = ExecPolicy::default();
        assert!(policy.validate().is_ok());
        assert!(!policy.program_allowed("echo"));
        let error = policy
            .validate_request(&request("echo", &["hi"]))
            .unwrap_err();
        assert_eq!(error.code(), codes::PROGRAM_NOT_ALLOWED);
    }

    /// 提权请求得到专门的原因码，且不受允许列表是否包含它影响。
    ///
    /// `runas.exe`、路径形式与大写写法与裸名同判：否则 Windows 上只要把名字
    /// 写成带 `.exe` 就能绕过提权拒绝。
    #[test]
    fn elevation_is_denied_by_name() {
        let policy = ExecPolicy::restricted(&["sudo", "uname", "runas", "runas.exe"]);
        assert!(policy.program_allowed("sudo"), "the list cannot opt in");
        for program in [
            "/usr/bin/sudo",
            "runas",
            "runas.exe",
            "RUNAS.EXE",
            "C:\\Windows\\System32\\runas.exe",
        ] {
            let error = policy
                .validate_request(&request(program, &["-n", "true"]))
                .unwrap_err();
            assert_eq!(error.code(), codes::ELEVATION_DENIED, "{program}");
        }
        assert!(policy.validate_request(&request("uname", &["-a"])).is_ok());
    }

    /// shell 默认拒绝，显式放行后才生效；带 `.exe` 的写法同样被拦。
    #[test]
    fn shell_requires_explicit_policy() {
        let policy = ExecPolicy::restricted(&["sh", "bash", "uname", "bash.exe"]);
        for program in ["sh", "bash", "bash.exe", "/bin/bash", "wsl.exe"] {
            let error = policy
                .validate_request(&request(program, &["-c", "uname -a"]))
                .unwrap_err();
            assert_eq!(error.code(), codes::SHELL_DENIED, "{program}");
        }
        let allowed = policy.clone().with_shell_interpreters(true);
        let plan = allowed
            .validate_request(&request("sh", &["-c", "uname -a"]))
            .unwrap();
        assert_eq!(plan.args, vec!["-c".to_owned(), "uname -a".to_owned()]);
    }

    /// 相对路径与父段必须拒绝：否则允许列表里的名字可以被解析成另一个文件。
    #[test]
    fn program_paths_must_be_absolute_without_parent_segments() {
        let policy = ExecPolicy::restricted(&["git", "run.sh"]);
        assert_eq!(
            policy
                .validate_request(&request("./run.sh", &[]))
                .unwrap_err()
                .code(),
            codes::INVALID_REQUEST
        );
        assert_eq!(
            policy
                .validate_request(&request("/opt/bin/../bin/git", &[]))
                .unwrap_err()
                .code(),
            codes::INVALID_REQUEST
        );
        assert!(
            policy
                .validate_request(&request("/opt/bin/git", &[]))
                .is_ok()
        );
        assert!(policy.validate_request(&request("git", &[])).is_ok());
    }

    /// 环境变量只接受标识符形状，加载器注入变量永远拒绝。
    #[test]
    fn environment_names_are_allowlisted_by_shape_and_denylist() {
        let policy = ExecPolicy::restricted(&["uname"]);
        let mut req = request("uname", &[]);
        req.env = vec!["LANG".to_owned(), "LANG".to_owned()];
        let plan = policy.validate_request(&req).unwrap();
        assert_eq!(plan.env, vec!["LANG".to_owned()], "duplicates collapse");

        req.env = vec!["LD_PRELOAD".to_owned()];
        assert_eq!(
            policy.validate_request(&req).unwrap_err().code(),
            codes::ENV_DENIED
        );

        req.env = vec!["BAD-NAME".to_owned()];
        assert_eq!(
            policy.validate_request(&req).unwrap_err().code(),
            codes::INVALID_REQUEST
        );
    }

    /// 超时与输出上限在策略范围内缺省取值，越界就是明确拒绝。
    #[test]
    fn timeouts_and_limits_are_bounded() {
        let policy = ExecPolicy::restricted(&["uname"]);
        let plan = policy.validate_request(&request("uname", &[])).unwrap();
        assert_eq!(plan.timeout_ms, policy.default_timeout_ms);
        assert_eq!(plan.max_output_bytes, policy.max_output_bytes);

        let mut req = request("uname", &[]);
        req.timeout_ms = Some(policy.max_timeout_ms + 1);
        assert_eq!(
            policy.validate_request(&req).unwrap_err().code(),
            codes::INVALID_REQUEST
        );
        req.timeout_ms = Some(0);
        assert!(policy.validate_request(&req).is_err());

        let mut req = request("uname", &[]);
        req.max_output_bytes = Some(policy.max_output_bytes + 1);
        assert!(policy.validate_request(&req).is_err());
        req.max_output_bytes = Some(32);
        assert_eq!(policy.validate_request(&req).unwrap().max_output_bytes, 32);
    }

    /// 标签去掉控制字符并限长，不会把换行带进按行输出的审计。
    #[test]
    fn labels_are_sanitized_and_bounded() {
        let policy = ExecPolicy::restricted(&["uname"]);
        let mut req = request("uname", &[]);
        req.label = Some("build\nstep\tone".to_owned());
        let plan = policy.validate_request(&req).unwrap();
        assert_eq!(plan.label.as_deref(), Some("build step one"));

        req.label = Some("x".repeat(crate::MAX_DISPLAY_CHARS + 10));
        let plan = policy.validate_request(&req).unwrap();
        assert_eq!(
            plan.label.unwrap().chars().count(),
            crate::MAX_DISPLAY_CHARS
        );
    }

    /// 参数个数与长度有界；NUL 直接拒绝（它不是合法 argv 字节）。
    #[test]
    fn argv_bounds_are_enforced() {
        let policy = ExecPolicy::restricted(&["uname"]);
        let too_many = vec!["x".to_owned(); policy.max_argv + 1];
        let mut req = request("uname", &[]);
        req.args = too_many;
        assert!(policy.validate_request(&req).is_err());

        let mut req = request("uname", &[]);
        req.args = vec!["x".repeat(policy.max_arg_bytes + 1)];
        assert!(policy.validate_request(&req).is_err());

        let mut req = request("uname", &[]);
        req.args = vec!["a\0b".to_owned()];
        assert!(policy.validate_request(&req).is_err());
    }

    /// 工作目录必须是绝对路径且不含父段。
    #[test]
    fn working_directory_is_validated() {
        let policy = ExecPolicy::restricted(&["uname"]);
        let mut req = request("uname", &[]);
        req.cwd = Some("relative/dir".to_owned());
        assert!(policy.validate_request(&req).is_err());
        req.cwd = Some("/tmp/../etc".to_owned());
        assert!(policy.validate_request(&req).is_err());
        req.cwd = Some("/tmp/taovm".to_owned());
        assert_eq!(
            policy.validate_request(&req).unwrap().cwd.as_deref(),
            Some("/tmp/taovm")
        );
    }

    /// 策略自身的越界配置要在构造后立即暴露，而不是等到运行期卡死。
    #[test]
    fn policy_self_check_rejects_unusable_values() {
        let mut policy = ExecPolicy::restricted(&["uname"]);
        policy.max_terminals = 0;
        assert!(policy.validate().is_err());
        policy.max_terminals = 4;
        policy.max_output_bytes = 0;
        assert!(policy.validate().is_err());
        policy.max_output_bytes = 1024;
        policy.default_timeout_ms = policy.max_timeout_ms + 1;
        assert!(policy.validate().is_err());
    }

    /// Windows 上程序名比较不区分大小写，其他平台保持字节精确。
    #[test]
    fn program_name_matching_follows_the_platform() {
        let policy = ExecPolicy::restricted(&["uname"]);
        assert!(policy.program_allowed("uname"));
        if cfg!(windows) {
            assert!(policy.program_allowed("UNAME"));
        } else {
            assert!(!policy.program_allowed("UNAME"));
        }
    }

    /// 允许列表按精确名字匹配且拒绝脚本/启动器扩展。
    ///
    /// Unix 不剥除 `.exe`；裸名 `whoami` 与 `whoami.exe` 是不同允许项，不能
    /// 在只有 `whoami` 名单时跨平台放行另一个文件。`.cmd`/`.bat` 等即使被显式
    /// 写进允许列表也必须拒绝，否则请求会绕过结构化 argv 进入 shell 语义。
    #[test]
    fn allowlist_matches_exact_names_and_rejects_script_extensions() {
        let bare = ExecPolicy::restricted(&["whoami", "whoami.cmd", "payload.bat", "tool.ps1"]);
        assert!(bare.program_allowed("whoami"));
        assert!(!bare.program_allowed("whoami.exe"));
        assert!(!bare.program_allowed("/usr/bin/whoami.exe"));
        assert!(!bare.program_allowed("C:\\Windows\\System32\\whoami.exe"));
        if cfg!(windows) {
            assert!(bare.program_allowed("WHOAMI"));
            assert!(!bare.program_allowed("WHOAMI.EXE"));
        }

        let explicit_exe = ExecPolicy::restricted(&["whoami.exe"]);
        assert!(explicit_exe.program_allowed("whoami.exe"));
        assert!(explicit_exe.program_allowed("C:\\Windows\\System32\\whoami.exe"));
        assert!(!explicit_exe.program_allowed("whoami"));

        for program in [
            "whoami.cmd",
            "WHOAMI.CMD",
            "C:\\Temp\\whoami.cmd",
            "payload.bat",
            "tool.ps1",
            "whoami.cmd.",
        ] {
            assert!(!bare.program_allowed(program), "{program}");
            let error = bare.validate_request(&request(program, &[])).unwrap_err();
            assert_eq!(error.code(), codes::INVALID_REQUEST, "{program}");
        }
    }

    /// 无参数限制只拒绝指定程序的任何 argv，不把其它程序也连带收窄。
    #[test]
    fn no_argument_programs_reject_any_argv_only_for_listed_names() {
        let policy = ExecPolicy::restricted(&["whoami", "uname"]).with_no_arguments(&["whoami"]);
        assert!(policy.validate_request(&request("whoami", &[])).is_ok());
        assert!(policy.validate_request(&request("uname", &["-a"])).is_ok());
        for args in [&["/all"][..], &["--help"][..], &[" "][..]] {
            let error = policy
                .validate_request(&request("whoami", args))
                .unwrap_err();
            assert_eq!(error.code(), codes::INVALID_REQUEST, "{args:?}");
        }
    }
}
