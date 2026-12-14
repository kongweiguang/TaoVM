// @author kongweiguang
//!
//! Ubuntu x64 启动参数模板与严格校验。
//!
//! 为什么把 argv 生成与校验放在一个模块：这是唯一把“受信运行时、已校验 ISO、
//! 本机新盘”翻译成 QEMU 参数的地方。参数一旦可以由用户或状态文件影响，就等于
//! 给了透传宿主任意路径的能力（`-kernel`、`-drive file=`、`-chardev`、`-netdev`
//! 都能读写宿主）。因此模板是闭合的：只允许本模块列出的选项，路径只能来自
//! [`UbuntuPlanInputs`]，并在 spawn 前按白名单再解析一次。
//!
//! 与 P10 已实测参数的对应关系：`-machine q35`、`-accel whpx,kernel-irqchip=off`、
//! `-cpu host`、`-nodefaults`、`-nic none`、`-qmp stdio`、EDK2 code 只读 + vars
//! 可写、`ide-cd` 读 ISO、`VGA` 单控制台。P20c 只增加一块 `ide-hd` 新盘，并在
//! “从系统盘启动”时去掉 CD 与 `order=d`。
//!
//! Q35 的 IDE 总线每个 bus 只有一个 unit：系统盘固定 `ide.0`，安装介质固定
//! `ide.1`，安装后继续启动仍在同一磁盘端口，不能依赖自动分配。`-S` 让 QEMU
//! 在 QMP 握手和显式 `cont` 之前保持暂停；只有确认 `cont` 后才会真正执行来宾。

use crate::error::{Result, blocked};
use std::path::{Path, PathBuf};
use taovm_restore::ErrorCode;

/// 固定图形控制台设备 id。控制台只按这个 id 截图，不从状态文件读取。
pub const CONSOLE_DEVICE_ID: &str = "ubuntu-console";

/// 控制台会话阶段文案（界面展示，不含内部阶段代号）。
pub const UBUNTU_CONSOLE_PHASE: &str = "Ubuntu 控制台";

/// 一次启动的输入。路径由调用方（引擎）在复核后给出，均为绝对路径。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UbuntuPlanInputs {
    pub mode: crate::ubuntu::UbuntuMode,
    pub cpus: u32,
    pub memory_mib: u64,
    /// 受信运行时内的 QEMU 程序。
    pub engine: PathBuf,
    /// 受信运行时内的 EDK2 code（只读）。
    pub code: PathBuf,
    /// 本机独立的 EDK2 vars 副本（可写）。
    pub vars: PathBuf,
    /// 受信运行时内的 `qemu/share`，存在时作为 `-L`。
    pub share: Option<PathBuf>,
    /// 已校验的安装介质；`Continue` 时为 None。
    pub iso: Option<PathBuf>,
    /// 本机独立系统盘；`Trial` 时为 None。
    pub disk: Option<PathBuf>,
}

/// 校验通过的启动方案。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UbuntuBootPlan {
    args: Vec<String>,
    args_sha256: String,
}

impl UbuntuBootPlan {
    /// 只读参数向量，供进程启动使用。
    pub fn args(&self) -> &[String] {
        &self.args
    }

    /// 参数指纹；写入运行许可，用来证明重开对账看到的是同一份 argv。
    pub fn args_sha256(&self) -> &str {
        &self.args_sha256
    }
}

/// 启动顺序：安装与试用从介质启动，从系统盘启动时才把硬盘放第一位。
///
/// 为什么 `Install` 也用 `d`：安装器必须从 CD 进入；安装完成后产品不会自动改成
/// `c`，用户要手动选择“从系统盘启动”，这样“装没装好”始终由人确认。
pub const fn boot_order_for(mode: crate::ubuntu::UbuntuMode) -> &'static str {
    match mode {
        crate::ubuntu::UbuntuMode::Trial | crate::ubuntu::UbuntuMode::Install => "d",
        crate::ubuntu::UbuntuMode::Continue => "c",
    }
}

/// 按固定模板生成 argv，并把结果交给 [`validate_ubuntu_args`] 再校验一次。
///
/// 双重校验是刻意的：生成逻辑与校验逻辑分别表达“应该是什么”和“允许什么”，
/// 任何一边被改动都会被另一边挡住。校验失败直接拒绝启动，不做“尽力修正”。
pub fn build_boot_plan(inputs: &UbuntuPlanInputs) -> Result<UbuntuBootPlan> {
    if inputs.cpus == 0 || inputs.cpus > 64 {
        return Err(blocked(
            ErrorCode::CpuUnsupported,
            format!("CPU 数量 {} 超出 1..=64", inputs.cpus),
            "按宿主实际核心数重新配置；不要用 0 或异常大的核数启动",
        ));
    }
    if inputs.memory_mib < 1024 || inputs.memory_mib > 262_144 {
        return Err(blocked(
            ErrorCode::MemoryUnsupported,
            format!("内存 {} MiB 超出 1 GiB..=256 GiB", inputs.memory_mib),
            "Ubuntu 安装至少需要 1 GiB；按宿主可用内存重新配置",
        ));
    }
    if inputs.mode.uses_medium() != inputs.iso.is_some() {
        return Err(blocked(
            ErrorCode::InvalidInput,
            "启动方案与安装介质的组合不一致",
            "试用/安装必须带已校验的 ISO，从系统盘启动不得再挂 ISO",
        ));
    }
    if inputs.mode.uses_system_disk() != inputs.disk.is_some() {
        return Err(blocked(
            ErrorCode::InvalidInput,
            "启动方案与系统盘的组合不一致",
            "只有安装与从系统盘启动才允许挂载系统盘",
        ));
    }
    for (label, path) in [
        ("QEMU 程序", Some(&inputs.engine)),
        ("EDK2 code", Some(&inputs.code)),
        ("EDK2 vars", Some(&inputs.vars)),
        ("QEMU share", inputs.share.as_ref()),
        ("安装介质", inputs.iso.as_ref()),
        ("系统盘", inputs.disk.as_ref()),
    ] {
        if let Some(path) = path
            && !path.is_absolute()
        {
            return Err(blocked(
                ErrorCode::InvalidPath,
                format!("{label} 必须是绝对路径：{}", path.display()),
                "由引擎在复核后给出绝对路径；界面不拼路径",
            ));
        }
    }

    let mut args: Vec<String> = Vec::with_capacity(32);
    // 逐对追加开关与取值；用一个函数而不是闭包，避免同时可变借用 args。
    fn push_pair(args: &mut Vec<String>, switch: &str, value: &str) {
        args.push(switch.to_owned());
        args.push(value.to_owned());
    }
    push_pair(&mut args, "-machine", "q35");
    push_pair(&mut args, "-accel", "whpx,kernel-irqchip=off");
    push_pair(&mut args, "-cpu", "host");
    push_pair(&mut args, "-m", &inputs.memory_mib.to_string());
    push_pair(&mut args, "-smp", &inputs.cpus.to_string());
    // `-nodefaults` 去掉默认网卡、串口、显卡与 USB 控制器：本轮两种路径都不接
    // 网络，也不给宿主任何默认设备成为数据通道。
    args.push("-nodefaults".to_owned());
    // `-S`：来宾先停在复位状态；只有 QMP 握手完成并显式 `cont` 成功后才执行。
    // 这样启动参数/设备创建失败时能证明“来宾没有跑过”，未交付的自有盘可安全重试。
    args.push("-S".to_owned());
    push_pair(&mut args, "-display", "none");
    push_pair(&mut args, "-monitor", "none");
    push_pair(&mut args, "-nic", "none");
    push_pair(&mut args, "-qmp", "stdio");
    push_pair(
        &mut args,
        "-boot",
        &format!("order={}", boot_order_for(inputs.mode)),
    );
    push_pair(
        &mut args,
        "-drive",
        &format!(
            "if=pflash,format=raw,unit=0,readonly=on,file={}",
            inputs.code.display()
        ),
    );
    push_pair(
        &mut args,
        "-drive",
        &format!("if=pflash,format=raw,unit=1,file={}", inputs.vars.display()),
    );
    if let Some(share) = &inputs.share {
        push_pair(&mut args, "-L", &share.display().to_string());
    }
    if let Some(iso) = &inputs.iso {
        // 只读 + `if=none` + 显式 `ide-cd`：QEMU 不探测格式、不写介质。
        push_pair(
            &mut args,
            "-drive",
            &format!(
                "file={},media=cdrom,format=raw,readonly=on,if=none,id=cd0",
                iso.display()
            ),
        );
        push_pair(&mut args, "-device", "ide-cd,bus=ide.1,unit=0,drive=cd0");
    }
    if let Some(disk) = &inputs.disk {
        // 显式 `format=raw`：禁止 QEMU 按内容猜格式，避免把镜像里的其它结构当磁盘。
        push_pair(
            &mut args,
            "-drive",
            &format!("file={},format=raw,if=none,id=disk0", disk.display()),
        );
        push_pair(&mut args, "-device", "ide-hd,bus=ide.0,unit=0,drive=disk0");
    }
    push_pair(&mut args, "-device", &format!("VGA,id={CONSOLE_DEVICE_ID}"));

    validate_ubuntu_args(&args, inputs)?;
    let args_sha256 = taovm_restore::command::fingerprint_args(&args);
    Ok(UbuntuBootPlan { args, args_sha256 })
}

/// 允许出现在 argv 里的选项。任何其他选项都视为拒绝，而不是忽略。
const ALLOWED_SWITCHES: &[&str] = &[
    "-machine",
    "-accel",
    "-cpu",
    "-m",
    "-smp",
    "-nodefaults",
    "-display",
    "-monitor",
    "-nic",
    "-qmp",
    "-boot",
    "-drive",
    "-L",
    "-device",
    "-S",
];

/// 按白名单解析 argv 并核对每个路径来源。
///
/// 规则：
/// - 未列出的开关一律拒绝（防止新增 `-kernel`/`-chardev`/`-netdev` 之类入口）；
/// - 单值开关的取值必须等于模板里的固定值；
/// - `-drive` 的 `file=` 只能等于本次输入里的 code/vars/ISO/系统盘之一；
/// - `-L` 只能等于受信运行时的 `qemu/share`；
/// - 不允许 `-qmp` 走 TCP/命名管道，也不允许 `-display`/`-monitor` 打开宿主窗口。
pub fn validate_ubuntu_args(args: &[String], inputs: &UbuntuPlanInputs) -> Result<()> {
    if args
        .iter()
        .any(|arg| arg.contains('\0') || arg.contains('\n'))
    {
        return Err(blocked(
            ErrorCode::InvalidInput,
            "启动参数包含控制字符",
            "参数只允许来自固定模板与已校验路径",
        ));
    }
    let mut index = 0;
    // 本模板的 argv 全部是“开关 + 单个取值”成对出现；记录已挂载的角色与设备，
    // 循环结束后再核对缺漏，避免只校验“出现过的参数”。
    let mut seen: Vec<DriveRole> = Vec::new();
    let mut attached_cd = false;
    let mut attached_disk = false;
    let mut attached_console = false;
    let mut paused_start = false;
    while index < args.len() {
        let switch = args[index].as_str();
        if !ALLOWED_SWITCHES.contains(&switch) {
            return Err(blocked(
                ErrorCode::InvalidInput,
                format!("启动参数包含未允许的选项 `{switch}`"),
                "只使用本模块的固定模板；不要透传宿主参数",
            ));
        }
        // `-nodefaults`/`-S` 是唯一不带取值的开关；不单独处理会让后续每个取值
        // 被当成开关，把一个合法方案误判成非法。
        if switch == "-nodefaults" {
            index += 1;
            continue;
        }
        if switch == "-S" {
            if paused_start {
                return Err(blocked(
                    ErrorCode::InvalidInput,
                    "`-S` 被重复声明",
                    "启动模板只能有一个暂停启动标记；重新生成启动方案",
                ));
            }
            paused_start = true;
            index += 1;
            continue;
        }
        let value = args.get(index + 1).ok_or_else(|| {
            blocked(
                ErrorCode::InvalidInput,
                format!("启动选项 `{switch}` 缺少取值"),
                "重新生成启动方案；不要手工拼 argv",
            )
        })?;
        match switch {
            "-machine" if value != "q35" => return Err(fixed_value("machine", value)),
            "-accel" if value != "whpx,kernel-irqchip=off" => {
                return Err(fixed_value("accel", value));
            }
            "-cpu" if value != "host" => return Err(fixed_value("cpu", value)),
            "-display" if value != "none" => return Err(fixed_value("display", value)),
            "-monitor" if value != "none" => return Err(fixed_value("monitor", value)),
            "-nic" if value != "none" => return Err(fixed_value("nic", value)),
            "-qmp" if value != "stdio" => return Err(fixed_value("qmp", value)),
            "-boot" if value != &format!("order={}", boot_order_for(inputs.mode)) => {
                return Err(fixed_value("boot", value));
            }
            "-drive" => {
                let fields = parse_drive(value)?;
                check_drive(&fields, inputs, &mut seen)?;
            }
            "-device" => match value.as_str() {
                "ide-cd,bus=ide.1,unit=0,drive=cd0" => {
                    if attached_cd {
                        return Err(device_repeat(value));
                    }
                    attached_cd = true;
                }
                "ide-hd,bus=ide.0,unit=0,drive=disk0" => {
                    if attached_disk {
                        return Err(device_repeat(value));
                    }
                    attached_disk = true;
                }
                value if value == format!("VGA,id={CONSOLE_DEVICE_ID}") => {
                    if attached_console {
                        return Err(device_repeat(value));
                    }
                    attached_console = true;
                }
                value => {
                    return Err(blocked(
                        ErrorCode::InvalidInput,
                        format!("设备 `{value}` 不在允许清单内"),
                        "只允许安装介质、系统盘与固定控制台；不要添加共享目录或宿主设备",
                    ));
                }
            },
            "-L" => {
                let share = inputs.share.as_ref().ok_or_else(|| {
                    blocked(
                        ErrorCode::InvalidInput,
                        "启动参数引用了未提供的 QEMU share 目录",
                        "只使用受信运行时内的 qemu/share；不要指向宿主目录",
                    )
                })?;
                if Path::new(value) != share.as_path() {
                    return Err(blocked(
                        ErrorCode::InvalidPath,
                        format!("-L 指向未知目录：{value}"),
                        "QEMU 数据目录只能来自受信运行时的 qemu/share",
                    ));
                }
            }
            _ => {}
        }
        index += 2;
    }

    // 完整性：四种角色必须恰好出现一次（按输入决定 ISO/系统盘是否存在），
    // 且每个块设备都真的被一个已核对的角色支撑。缺一个就是“少挂了东西”，
    // 多一个就是“引入了未声明的设备”。
    for role in [DriveRole::Code, DriveRole::Vars] {
        if !seen.contains(&role) {
            return Err(blocked(
                ErrorCode::InvalidInput,
                format!("启动参数缺少 {}", role.label()),
                "重新生成启动方案；固件槽位不得缺失",
            ));
        }
    }
    if inputs.iso.is_some() && !seen.contains(&DriveRole::Medium) {
        return Err(blocked(
            ErrorCode::InvalidInput,
            "启动参数缺少安装介质",
            "试用/安装必须只读挂载已校验 ISO",
        ));
    }
    if inputs.disk.is_some() && !seen.contains(&DriveRole::Disk) {
        return Err(blocked(
            ErrorCode::InvalidInput,
            "启动参数缺少系统盘",
            "安装与从系统盘启动必须挂载本次核对的系统盘",
        ));
    }
    if attached_cd != seen.contains(&DriveRole::Medium) {
        return Err(blocked(
            ErrorCode::InvalidInput,
            "光驱设备与安装介质声明不一致",
            "只读介质的设备只能是 `ide-cd,bus=ide.1,unit=0,drive=cd0`",
        ));
    }
    if attached_disk != seen.contains(&DriveRole::Disk) {
        return Err(blocked(
            ErrorCode::InvalidInput,
            "硬盘设备与系统盘声明不一致",
            "系统盘的设备只能是 `ide-hd,bus=ide.0,unit=0,drive=disk0`",
        ));
    }
    if !paused_start {
        return Err(blocked(
            ErrorCode::InvalidInput,
            "启动参数缺少暂停启动标记 `-S`",
            "来宾必须先停在 QMP 握手前；删除该标记会让失败启动无法证明来宾未运行",
        ));
    }
    Ok(())
}

/// 固定取值被改动时的统一拒绝。
fn fixed_value(switch: &str, value: &str) -> taovm_restore::Error {
    blocked(
        ErrorCode::InvalidInput,
        format!("启动选项 `-{switch}` 的取值 `{value}` 不在允许范围内"),
        "重新生成启动方案；固定参数不允许来自用户输入或状态文件",
    )
}

/// 一个 `-drive` 中与安全相关的字段。
///
/// 只解析这些字段：其它键（`cache`、`aio` 等）要么不存在于本模板，要么不影响
/// “哪个文件以什么角色被打开”。重复键视为不可判定的输入，直接拒绕。
#[derive(Debug, Default)]
struct DriveFields {
    file: Option<String>,
    media: Option<String>,
    readonly: bool,
    format: Option<String>,
    iface: Option<String>,
    id: Option<String>,
    unit: Option<String>,
}

/// 文件在本次启动中的角色。角色由**文件身份**决定，不由参数位置决定。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DriveRole {
    /// 只读 EDK2 code。
    Code,
    /// 本机可写 EDK2 vars 副本。
    Vars,
    /// 已校验 ISO，必须只读 CD-ROM。
    Medium,
    /// 本机系统盘，独占可写硬盘。
    Disk,
}

impl DriveRole {
    /// 角色名，仅用于错误文本。
    const fn label(self) -> &'static str {
        match self {
            Self::Code => "EDK2 code",
            Self::Vars => "EDK2 vars",
            Self::Medium => "安装介质",
            Self::Disk => "系统盘",
        }
    }
}

/// 拆分 `-drive` 键值；重复键直接拒绝。
fn parse_drive(value: &str) -> Result<DriveFields> {
    let mut fields = DriveFields::default();
    for field in value.split(',') {
        let (key, raw) = field.split_once('=').unwrap_or((field, ""));
        match key {
            "file" => set_once(&mut fields.file, raw, "file")?,
            "media" => set_once(&mut fields.media, raw, "media")?,
            "readonly" => {
                if fields.readonly {
                    return Err(duplicate_key("readonly"));
                }
                if raw != "on" {
                    return Err(blocked(
                        ErrorCode::InvalidInput,
                        format!("`readonly={raw}` 不是有效值"),
                        "只读标记只接受 `readonly=on`；省略表示可写",
                    ));
                }
                fields.readonly = true;
            }
            "format" => set_once(&mut fields.format, raw, "format")?,
            "if" => set_once(&mut fields.iface, raw, "if")?,
            "id" => set_once(&mut fields.id, raw, "id")?,
            "unit" => set_once(&mut fields.unit, raw, "unit")?,
            // 未知键必须拒绝：`cache=unsafe`、`snapshot=on`、`aio=…`、`detect-zeroes=…`
            // 都能改变设备的写入语义，不能因为模板里没写就忽略。
            other => {
                return Err(blocked(
                    ErrorCode::InvalidInput,
                    format!("`-drive` 包含未允许的键 `{other}`"),
                    "只使用本模块的固定模板；不要添加缓存、快照或 IO 选项",
                ));
            }
        }
    }
    Ok(fields)
}

/// 单键赋值；重复出现说明输入含糊，不能靠“后者覆盖前者”猜意图。
fn set_once(slot: &mut Option<String>, value: &str, key: &str) -> Result<()> {
    if slot.is_some() {
        return Err(duplicate_key(key));
    }
    *slot = Some(value.to_owned());
    Ok(())
}

/// 重复键的统一拒绝。
fn duplicate_key(key: &str) -> taovm_restore::Error {
    blocked(
        ErrorCode::InvalidInput,
        format!("`-drive` 重复声明了 `{key}`"),
        "每个键只能出现一次；不要用重复键改写角色或只读标记",
    )
}

/// 按**真实文件角色**核对一条 `-drive`，并把角色记账。
///
/// 这是审阅意见 2 的根因修复：旧实现只对 `media=cdrom` 要求只读，因此把 ISO
/// 改成 `if=none,id=disk0` 就能以可写硬盘挂载。现在角色来自 `UbuntuPlanInputs`
/// 的文件身份，ISO 永远只能是只读 CD-ROM，系统盘永远只能是独立可写硬盘。
fn check_drive(
    fields: &DriveFields,
    inputs: &UbuntuPlanInputs,
    seen: &mut Vec<DriveRole>,
) -> Result<()> {
    let file = fields.file.as_deref().ok_or_else(|| {
        blocked(
            ErrorCode::InvalidInput,
            "`-drive` 缺少 file=",
            "只使用本模块的固定模板；每个块设备都必须指向本次复核过的文件",
        )
    })?;
    let mut roles = Vec::new();
    if file == inputs.code.display().to_string() {
        roles.push(DriveRole::Code);
    }
    if file == inputs.vars.display().to_string() {
        roles.push(DriveRole::Vars);
    }
    if inputs
        .iso
        .as_ref()
        .is_some_and(|iso| file == iso.display().to_string())
    {
        roles.push(DriveRole::Medium);
    }
    if inputs
        .disk
        .as_ref()
        .is_some_and(|disk| file == disk.display().to_string())
    {
        roles.push(DriveRole::Disk);
    }
    let role = match roles.as_slice() {
        [role] => *role,
        [] => {
            return Err(blocked(
                ErrorCode::PathEscape,
                format!("-drive 引用了本次启动之外的宿主文件：{file}"),
                "只允许受信固件、已校验 ISO 与本机系统盘；不要透传宿主路径",
            ));
        }
        _ => {
            return Err(blocked(
                ErrorCode::PathConflict,
                "同一个文件被声明为多个角色（例如 ISO 与系统盘是同一路径）",
                "安装介质与系统盘必须是两个不同的文件；重新选择镜像后再启动",
            ));
        }
    };
    if seen.contains(&role) {
        return Err(blocked(
            ErrorCode::InvalidInput,
            format!("{} 被重复挂载", role.label()),
            "每种角色只能出现一次；不要添加第二个同类设备",
        ));
    }
    if fields.format.as_deref() != Some("raw") {
        return Err(blocked(
            ErrorCode::InvalidInput,
            format!("{} 缺少 `format=raw`", role.label()),
            "只使用显式 raw：禁止按内容猜格式",
        ));
    }
    match role {
        DriveRole::Code => {
            if fields.iface.as_deref() != Some("pflash")
                || fields.unit.as_deref().is_some_and(|unit| unit != "0")
                || !fields.readonly
                || fields.media.is_some()
                || fields.id.is_some()
            {
                return Err(role_violation(role, "必须是 pflash unit=0 的只读槽位"));
            }
        }
        DriveRole::Vars => {
            if fields.iface.as_deref() != Some("pflash")
                || fields.unit.as_deref() != Some("1")
                || fields.readonly
                || fields.media.is_some()
                || fields.id.is_some()
            {
                return Err(role_violation(role, "必须是 pflash unit=1 的可写槽位"));
            }
        }
        DriveRole::Medium => {
            if fields.media.as_deref() != Some("cdrom")
                || !fields.readonly
                || fields.iface.as_deref() != Some("none")
                || fields.id.as_deref() != Some("cd0")
                || fields.unit.is_some()
            {
                return Err(role_violation(
                    role,
                    "必须是 `media=cdrom,readonly=on,if=none,id=cd0`（只读光驱）",
                ));
            }
        }
        DriveRole::Disk => {
            if fields.media.is_some()
                || fields.readonly
                || fields.iface.as_deref() != Some("none")
                || fields.id.as_deref() != Some("disk0")
                || fields.unit.is_some()
            {
                return Err(role_violation(
                    role,
                    "必须是 `if=none,id=disk0` 的独占可写硬盘（不得为光驱或只读）",
                ));
            }
        }
    }
    seen.push(role);
    Ok(())
}

/// 角色与槽位不符的统一拒绝。
fn role_violation(role: DriveRole, expected: &str) -> taovm_restore::Error {
    blocked(
        ErrorCode::InvalidInput,
        format!("{} 的参数角色不对：{expected}", role.label()),
        "角色由文件身份决定；不要把安装介质改成硬盘、把系统盘改成光驱或去掉只读标记",
    )
}

/// 设备重复声明的统一拒绝。
fn device_repeat(value: &str) -> taovm_restore::Error {
    blocked(
        ErrorCode::InvalidInput,
        format!("设备 `{value}` 被重复声明"),
        "每种设备只能出现一次；不要添加第二个同类设备",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ubuntu::UbuntuMode;

    /// 构造一份最小输入；每个测试只改一处。
    fn inputs(mode: UbuntuMode) -> UbuntuPlanInputs {
        UbuntuPlanInputs {
            mode,
            cpus: 2,
            memory_mib: 4096,
            engine: PathBuf::from(r"C:\data\runtimes\rt\qemu\bin\qemu-system-x86_64.exe"),
            code: PathBuf::from(r"C:\data\runtimes\rt\firmware\edk2-code.fd"),
            vars: PathBuf::from(r"C:\data\machines\m\firmware\uefi-vars.fd"),
            share: Some(PathBuf::from(r"C:\data\runtimes\rt\qemu\share")),
            iso: matches!(mode, UbuntuMode::Trial | UbuntuMode::Install)
                .then(|| PathBuf::from(r"D:\images\ubuntu-24.04.5.iso")),
            disk: matches!(mode, UbuntuMode::Install | UbuntuMode::Continue)
                .then(|| PathBuf::from(r"C:\data\machines\m\disks\system.raw")),
        }
    }

    /// 审阅意见 2 的根因回归：把已校验 ISO 改成可写硬盘（role 伪装）必须被拒。
    #[test]
    fn iso_cannot_be_mounted_as_a_writable_disk() {
        let base = inputs(UbuntuMode::Trial);
        let iso = base.iso.as_ref().unwrap().display().to_string();
        let mut args = build_boot_plan(&base).unwrap().args().to_vec();
        let drive = args
            .iter()
            .position(|arg| arg.contains("media=cdrom"))
            .expect("iso drive");
        args[drive] = format!("file={iso},format=raw,if=none,id=disk0");
        let device = args
            .iter()
            .position(|arg| arg == "ide-cd,bus=ide.1,unit=0,drive=cd0")
            .expect("cd device");
        args[device] = "ide-hd,bus=ide.0,unit=0,drive=disk0".to_owned();
        let error = validate_ubuntu_args(&args, &base).unwrap_err();
        assert_eq!(error.code(), ErrorCode::InvalidInput);
        assert!(
            error.to_string().contains("安装介质"),
            "error must name the medium role: {error}"
        );
    }

    /// ISO 只能是只读光驱：去掉 `readonly=on` 必须被拒。
    #[test]
    fn iso_must_stay_read_only() {
        let base = inputs(UbuntuMode::Trial);
        let mut args = build_boot_plan(&base).unwrap().args().to_vec();
        let drive = args
            .iter()
            .position(|arg| arg.contains("media=cdrom"))
            .expect("iso drive");
        args[drive] = args[drive].replace(",readonly=on", "");
        assert_eq!(
            validate_ubuntu_args(&args, &base).unwrap_err().code(),
            ErrorCode::InvalidInput
        );
    }

    /// 同一个文件不能被声明成两个角色（例如把 ISO 再挂一块硬盘）。
    #[test]
    fn one_file_cannot_serve_two_roles() {
        let base = inputs(UbuntuMode::Trial);
        let iso = base.iso.as_ref().unwrap().display().to_string();
        let mut args = build_boot_plan(&base).unwrap().args().to_vec();
        args.push("-drive".to_owned());
        args.push(format!("file={iso},format=raw,if=none,id=disk0"));
        assert_eq!(
            validate_ubuntu_args(&args, &base).unwrap_err().code(),
            ErrorCode::InvalidInput
        );
    }

    /// 完整性闸门：少了 ISO 的 -drive（但留着光驱设备）必须被拒，不能只靠
    /// “出现过的参数都合法”。
    #[test]
    fn completeness_requires_the_medium_and_its_device() {
        let base = inputs(UbuntuMode::Trial);
        let mut args = build_boot_plan(&base).unwrap().args().to_vec();
        let drive = args
            .iter()
            .position(|arg| arg.contains("media=cdrom"))
            .expect("iso drive");
        args.drain(drive..drive + 2);
        assert_eq!(
            validate_ubuntu_args(&args, &base).unwrap_err().code(),
            ErrorCode::InvalidInput
        );
    }

    /// 重复设备与未知设备都要拒绕。
    #[test]
    fn duplicate_or_unknown_devices_are_rejected() {
        let base = inputs(UbuntuMode::Trial);
        let mut args = build_boot_plan(&base).unwrap().args().to_vec();
        args.push("-device".to_owned());
        args.push("ide-cd,bus=ide.1,unit=0,drive=cd0".to_owned());
        assert!(validate_ubuntu_args(&args, &base).is_err());

        let mut args = build_boot_plan(&base).unwrap().args().to_vec();
        args.push("-device".to_owned());
        args.push("virtio-blk-pci,drive=cd0".to_owned());
        assert!(validate_ubuntu_args(&args, &base).is_err());

        // 旧的无 bus/unit 形式也不能再被接受：Q35 会把它自动放到 unit 1。
        let mut args = build_boot_plan(&base).unwrap().args().to_vec();
        let cd = args
            .iter()
            .position(|arg| arg == "ide-cd,bus=ide.1,unit=0,drive=cd0")
            .expect("cd device");
        args[cd] = "ide-cd,drive=cd0".to_owned();
        assert!(validate_ubuntu_args(&args, &base).is_err());
    }

    /// 暂停启动标记缺失/重复都要拒绝；否则失败启动时无法证明来宾未运行。
    #[test]
    fn paused_start_marker_is_mandatory_and_unique() {
        let base = inputs(UbuntuMode::Trial);
        let mut missing = build_boot_plan(&base).unwrap().args().to_vec();
        let marker = missing.iter().position(|arg| arg == "-S").expect("-S");
        missing.remove(marker);
        assert!(validate_ubuntu_args(&missing, &base).is_err());

        let mut duplicate = build_boot_plan(&base).unwrap().args().to_vec();
        duplicate.push("-S".to_owned());
        assert!(validate_ubuntu_args(&duplicate, &base).is_err());
    }

    /// 磁盘/光盘不能互换 bus，也不能让两个设备落到同一个 IDE bus。
    #[test]
    fn disk_and_medium_buses_are_fixed() {
        let install = inputs(UbuntuMode::Install);
        for (from, to) in [
            (
                "ide-hd,bus=ide.0,unit=0,drive=disk0",
                "ide-hd,bus=ide.1,unit=0,drive=disk0",
            ),
            (
                "ide-cd,bus=ide.1,unit=0,drive=cd0",
                "ide-cd,bus=ide.0,unit=0,drive=cd0",
            ),
        ] {
            let mut args = build_boot_plan(&install).unwrap().args().to_vec();
            let device = args.iter().position(|arg| arg == from).expect(from);
            args[device] = to.to_owned();
            assert!(
                validate_ubuntu_args(&args, &install).is_err(),
                "{from} -> {to} must be rejected"
            );
        }
    }

    /// 未知键（缓存、快照、IO 选项）必须拒绝，不能因为模板里没写就忽略。
    #[test]
    fn unknown_drive_keys_are_rejected() {
        let base = inputs(UbuntuMode::Trial);
        for extra in [
            "cache=unsafe",
            "snapshot=on",
            "aio=native",
            "detect-zeroes=on",
        ] {
            let mut args = build_boot_plan(&base).unwrap().args().to_vec();
            let drive = args
                .iter()
                .position(|arg| arg.contains("media=cdrom"))
                .expect("iso drive");
            args[drive] = format!("{},{extra}", args[drive]);
            assert!(
                validate_ubuntu_args(&args, &base).is_err(),
                "{extra} must be rejected"
            );
        }
    }

    /// 试用路径必须只挂 ISO：没有系统盘、没有网络、没有宿主目录。
    #[test]
    fn trial_plan_has_no_disk_and_no_network() {
        let plan = build_boot_plan(&inputs(UbuntuMode::Trial)).unwrap();
        let joined = plan.args().join(" ");
        assert!(joined.contains("ide-cd,bus=ide.1,unit=0,drive=cd0"));
        assert!(joined.contains("-S"));
        assert!(!joined.contains("disk0"), "{joined}");
        assert!(joined.contains("-nic none"));
        assert!(joined.contains("-boot order=d"));
        assert!(!joined.contains("-virtfs"));
        assert!(!joined.contains("-netdev"));
    }

    /// 安装路径同时挂 ISO 与这块新盘，并且从介质启动。
    #[test]
    fn install_plan_boots_from_medium_with_one_new_disk() {
        let plan = build_boot_plan(&inputs(UbuntuMode::Install)).unwrap();
        let joined = plan.args().join(" ");
        assert!(joined.contains("ide-cd,bus=ide.1,unit=0,drive=cd0"));
        assert!(joined.contains("ide-hd,bus=ide.0,unit=0,drive=disk0"));
        assert!(joined.contains("-S"));
        assert!(joined.contains("order=d"));
        assert!(!joined.contains(",readonly=on,if=none,id=disk0"));
    }

    /// 从系统盘启动不得再挂安装介质，否则会重新进入安装器。
    #[test]
    fn continue_plan_boots_from_disk_without_medium() {
        let plan = build_boot_plan(&inputs(UbuntuMode::Continue)).unwrap();
        let joined = plan.args().join(" ");
        assert!(!joined.contains("cdrom"));
        assert!(!joined.contains("ide-cd"));
        assert!(joined.contains("order=c"));
        assert!(joined.contains("ide-hd,bus=ide.0,unit=0,drive=disk0"));
        assert!(joined.contains("-S"));
    }

    /// Q35 的 IDE 每个 bus 只有一个 unit：磁盘与光盘必须固定在不同 bus，且
    /// Install/Continue 的磁盘拓扑一致，不能依赖 QEMU 自动选 unit。
    #[test]
    fn three_modes_place_disk_and_medium_on_stable_q35_buses() {
        let trial = build_boot_plan(&inputs(UbuntuMode::Trial)).unwrap();
        let install = build_boot_plan(&inputs(UbuntuMode::Install)).unwrap();
        let continue_mode = build_boot_plan(&inputs(UbuntuMode::Continue)).unwrap();
        for plan in [&trial, &install, &continue_mode] {
            assert_eq!(
                plan.args()
                    .iter()
                    .filter(|arg| arg.as_str() == "-S")
                    .count(),
                1,
                "paused start must be explicit: {:?}",
                plan.args()
            );
        }
        let disk = "ide-hd,bus=ide.0,unit=0,drive=disk0";
        let cd = "ide-cd,bus=ide.1,unit=0,drive=cd0";
        assert!(install.args().iter().any(|arg| arg == disk));
        assert!(continue_mode.args().iter().any(|arg| arg == disk));
        assert!(install.args().iter().any(|arg| arg == cd));
        assert!(trial.args().iter().any(|arg| arg == cd));
        assert!(!continue_mode.args().iter().any(|arg| arg == cd));
        assert!(!trial.args().iter().any(|arg| arg == disk));
        assert!(
            !install
                .args()
                .iter()
                .any(|arg| arg.contains("ide.0") && arg.contains("cd0"))
        );
        assert!(
            !install
                .args()
                .iter()
                .any(|arg| arg.contains("ide.1") && arg.contains("disk0"))
        );
    }

    /// 拒绝把宿主任意文件塞进 `-drive`：这是最直接的路径透传口子。
    #[test]
    fn plan_validation_rejects_foreign_drive_files() {
        let base = inputs(UbuntuMode::Trial);
        let mut args = build_boot_plan(&base).unwrap().args().to_vec();
        let position = args
            .iter()
            .position(|arg| arg.starts_with("file=D:\\images"))
            .expect("iso drive");
        args[position] =
            r"file=C:\Users\public\secret.iso,media=cdrom,format=raw,readonly=on,if=none,id=cd0"
                .to_owned();
        assert_eq!(
            validate_ubuntu_args(&args, &base).unwrap_err().code(),
            ErrorCode::PathEscape
        );
    }

    /// 未列出的开关（内核、字符设备、共享目录）一律拒绝。
    #[test]
    fn plan_validation_rejects_unlisted_switches() {
        let base = inputs(UbuntuMode::Trial);
        for forbidden in ["-kernel", "-chardev", "-virtfs", "-netdev", "-append"] {
            let mut args = build_boot_plan(&base).unwrap().args().to_vec();
            args.push(forbidden.to_owned());
            args.push("x".to_owned());
            assert!(
                validate_ubuntu_args(&args, &base).is_err(),
                "{forbidden} must be rejected"
            );
        }
    }

    /// 只读试用不得把介质变成可写，也不得改用 TCP 的 QMP。
    #[test]
    fn plan_validation_keeps_medium_readonly_and_qmp_on_stdio() {
        let base = inputs(UbuntuMode::Trial);
        let mut writable = build_boot_plan(&base).unwrap().args().to_vec();
        let position = writable
            .iter()
            .position(|arg| arg.contains("media=cdrom"))
            .expect("iso drive");
        writable[position] = writable[position].replace(",readonly=on", "");
        assert!(validate_ubuntu_args(&writable, &base).is_err());

        let mut tcp = build_boot_plan(&base).unwrap().args().to_vec();
        let position = tcp.iter().position(|arg| arg == "stdio").expect("qmp");
        tcp[position] = "tcp:127.0.0.1:4444".to_owned();
        assert!(validate_ubuntu_args(&tcp, &base).is_err());
    }

    /// 方案与介质/磁盘组合不一致时必须拒绝，而不是悄悄补一个设备。
    #[test]
    fn inconsistent_mode_is_rejected_before_spawn() {
        let mut trial = inputs(UbuntuMode::Trial);
        trial.disk = Some(PathBuf::from(r"C:\data\machines\m\disks\system.raw"));
        assert!(build_boot_plan(&trial).is_err());

        let mut continue_mode = inputs(UbuntuMode::Continue);
        continue_mode.iso = Some(PathBuf::from(r"D:\images\ubuntu-24.04.5.iso"));
        assert!(build_boot_plan(&continue_mode).is_err());
    }

    /// 资源取值必须在可用范围内；0 核或异常内存不能进入 argv。
    #[test]
    fn resource_bounds_are_enforced() {
        let mut plan = inputs(UbuntuMode::Trial);
        plan.cpus = 0;
        assert_eq!(
            build_boot_plan(&plan).unwrap_err().code(),
            ErrorCode::CpuUnsupported
        );
        plan.cpus = 2;
        plan.memory_mib = 512;
        assert_eq!(
            build_boot_plan(&plan).unwrap_err().code(),
            ErrorCode::MemoryUnsupported
        );
    }
}
