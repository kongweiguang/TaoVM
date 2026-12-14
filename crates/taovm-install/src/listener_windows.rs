// @author kongweiguang
#![allow(unsafe_code)]

//! Windows 平台模块：用窄 API `GetExtendedTcpTable` 核实回环监听归属。
//!
//! 为什么需要这个模块：转发报告能证明“端口被占用”，但只有“占用者就是启动证据里
//! 那个 QEMU”才说明这条转发属于本次启动。此前没有这一点时，报告一律把“无法查询
//! 归属”写进 `missing`，界面只能停在 `Observed`。P11d 经主控批准，只在本模块打开
//! `unsafe`，用系统 TCP 监听表核对 pid，其余 crate 与模块仍被 workspace lint 拒绝。
//!
//! 边界（任务与设计的硬约束）：
//! - 只调用一个 API：`GetExtendedTcpTable` 的 `TCP_TABLE_OWNER_PID_LISTENER` 表，
//!   只查 IPv4；不枚举 IPv6、不读连接、不读远端地址、不发包、不建连。
//! - 不调用 netsh、PowerShell、CIM 或任何外部命令：外部输出格式与权限窗口都不可控。
//! - 只回答“这张表此刻把这个端口的监听归给哪个 pid”。不证明 QEMU 自己报告了该规则，
//!   不证明来宾 SSHD 在听，也不把结论持久化；这些仍由启动证据与受控会话补齐。
//! - 查不到、读失败、多个归属都是明确的错误，绝不猜测“没有别的监听者”。
//!
//! 安全依据集中在本文件：
//! - `GetExtendedTcpTable` 的签名与 Win32 头文件一致（`iphlpapi.dll`）；
//! - 缓冲区用零初始化的 `Vec<u32>`，长度按 API 返回的字节数向上取整，
//!   因此 API 写入的每个字节都落在这段已初始化、可写、对齐的内存里；
//! - 解析只做整数切片读取，不把裸指针转成结构体引用，也没有未对齐访问；
//! - 每次调用前都重新取大小，表在两次调用之间增长时重试而不是读短表。

use crate::forward::ListenerOwnership;
use std::ffi::c_void;
use std::net::Ipv4Addr;

/// `MIB_TCP_STATE` 的 LISTEN。监听表理论上只会返回该状态；仍然显式过滤，
/// 避免将来换表类型时把非监听行当成监听者。
const TCP_STATE_LISTEN: u32 = 2;

/// `TCP_TABLE_CLASS::TCP_TABLE_OWNER_PID_LISTENER`。
const TCP_TABLE_OWNER_PID_LISTENER: u32 = 3;

/// `AF_INET`：只查 IPv4。回环转发固定绑定 `127.0.0.1`，IPv6 表不参与判定。
const AF_INET: u32 = 2;

const NO_ERROR: u32 = 0;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;

/// `MIB_TCPROW_OWNER_PID` 在表里的 DWORD 个数。
///
/// 布局（Win32 头文件，全部是 4 字节字段）：`dwState`、`dwLocalAddr`、
/// `dwLocalPort`、`dwRemoteAddr`、`dwRemotePort`、`dwOwningPid`。没有填充，
/// 因此这里不定义 `#[repr(C)]` 结构体也能按整数切片精确解析。
const ROW_WORDS: usize = 6;

/// `MIB_TCPTABLE_OWNER_PID` 的表头：一个 DWORD 的条目数，随后是连续的行。
const TABLE_HEADER_WORDS: usize = 1;

#[link(name = "iphlpapi")]
unsafe extern "system" {
    /// 见 <https://learn.microsoft.com/windows/win32/api/iphlpapi/nf-iphlpapi-getextendedtcptable>。
    ///
    /// 参数顺序与 `DWORD GetExtendedTcpTable(PVOID, PDWORD, BOOL, ULONG,
    /// TCP_TABLE_CLASS, ULONG)` 一致；`BOOL` 用 `i32`，`DWORD`/`ULONG` 用 `u32`。
    fn GetExtendedTcpTable(
        table: *mut c_void,
        size: *mut u32,
        sort: i32,
        address_family: u32,
        table_class: u32,
        reserved: u32,
    ) -> u32;
}

/// 生产归属查询：读一次系统 IPv4 TCP 监听表，按宿主端口找监听 pid。
///
/// 为什么一次调用只查一个端口：调用方按规则逐个端口取证，报告需要逐条解释
/// “谁在听”。把整张表缓存起来会让“报告刷新”与“表快照”产生时间差，归因结论
/// 就变成两个时刻的混合事实。
#[derive(Debug, Default, Clone, Copy)]
pub struct WindowsListenerOwnership;

impl ListenerOwnership for WindowsListenerOwnership {
    /// 查询 `127.0.0.1:<host_port>` 的监听 pid。
    ///
    /// 接受 `0.0.0.0:<port>` 的行：绑定在所有接口上的监听同样占住回环地址，
    /// 而真实独占绑定探测也会因此失败。若同一端口被多个不同 pid 覆盖，拒绝
    /// 给出唯一结论——那正是“归属不明”，不能挑选一个看起来合理的 pid。
    fn owner_of(&self, host_port: u16) -> std::result::Result<u32, String> {
        if host_port == 0 {
            return Err("端口 0 不是可核对的监听端点".to_owned());
        }
        let table = ListenerTable::read()?;
        let mut owners: Vec<u32> = Vec::new();
        let mut matched = false;
        for row in table.rows() {
            if !row.covers_loopback(host_port) {
                continue;
            }
            matched = true;
            if !owners.contains(&row.owning_pid) {
                owners.push(row.owning_pid);
            }
        }
        if !matched {
            return Err(format!(
                "系统 IPv4 TCP 监听表里没有 127.0.0.1:{host_port} 的 LISTEN 行；本查询不看 IPv6"
            ));
        }
        match owners.as_slice() {
            [pid] => Ok(*pid),
            _ => Err(format!(
                "端口 {host_port} 被多个不同进程覆盖（pid {owners:?}）：无法给出唯一归属"
            )),
        }
    }
}

/// 一次读取到的监听表（只保留本次判定需要的整数）。
struct ListenerTable {
    /// 表头 + 行数据；长度按 API 返回的字节数向上取整到 DWORD。
    words: Vec<u32>,
}

impl ListenerTable {
    /// 读取 IPv4 TCP 监听表。
    ///
    /// 先以空指针取所需大小，再按该大小分配并读取。Windows 允许表在两次调用
    /// 之间变化：若第二次仍报缓冲区不足，重新取大小；连续 3 次都变化则放弃，
    /// 把“无法取得一致快照”报成不可用，而不是截断后继续解析。
    fn read() -> std::result::Result<Self, String> {
        for _ in 0..3 {
            let mut size = 0u32;
            // SAFETY: 第一次调用按 API 约定接收空表指针，只把所需字节数写回
            // `size`；`size` 是本栈上有效的可写 u32。空指针不会解引用。
            let status = unsafe {
                GetExtendedTcpTable(
                    std::ptr::null_mut(),
                    &mut size,
                    0,
                    AF_INET,
                    TCP_TABLE_OWNER_PID_LISTENER,
                    0,
                )
            };
            if status != ERROR_INSUFFICIENT_BUFFER && status != NO_ERROR {
                return Err(format!(
                    "GetExtendedTcpTable 取监听表大小时失败（Win32 错误码 {status}）"
                ));
            }
            // 空表：有的 Windows 版本在无监听时直接返回 NO_ERROR 与 0 字节。
            // 这时的正确结论是“表里没有行”，不是查询失败；交给上层按无匹配处理。
            if status == NO_ERROR && size == 0 {
                return Ok(Self { words: vec![0] });
            }
            if (size as usize) < TABLE_HEADER_WORDS * 4 {
                return Err(format!(
                    "GetExtendedTcpTable 返回的监听表大小异常（{size} 字节）"
                ));
            }
            let words = (size as usize).div_ceil(4);
            // 零初始化：即便 API 写入的字节少于分配量，后续读取也不会碰到未初始化内存。
            let mut buffer = vec![0u32; words];
            let mut capacity = size;
            // SAFETY: `buffer` 是已初始化、可写、DWORD 对齐的 `words` 个 u32，
            // 字节容量 `words * 4 >= size`；指针在调用期间有效且独占。
            // `capacity` 是指向局部变量的有效指针，初值为分配容量。
            // 其余参数是上文的常量。API 至多写入 `capacity` 字节，不会越过分配。
            let status = unsafe {
                GetExtendedTcpTable(
                    buffer.as_mut_ptr().cast(),
                    &mut capacity,
                    0,
                    AF_INET,
                    TCP_TABLE_OWNER_PID_LISTENER,
                    0,
                )
            };
            match status {
                NO_ERROR => {
                    let bytes = capacity as usize;
                    if bytes < TABLE_HEADER_WORDS * 4 || bytes > words * 4 {
                        return Err(format!(
                            "GetExtendedTcpTable 返回的表大小与缓冲区不一致（{bytes} 字节，缓冲区 {} 字节）",
                            words * 4
                        ));
                    }
                    let count = buffer[0] as usize;
                    let needed = (TABLE_HEADER_WORDS + count * ROW_WORDS) * 4;
                    if needed > bytes {
                        return Err(format!(
                            "系统 IPv4 TCP 监听表被截断：表头声明 {count} 条，但只读到 {bytes} 字节"
                        ));
                    }
                    return Ok(Self { words: buffer });
                }
                // 表在两次调用之间增长：重新取大小，不截断解析。
                ERROR_INSUFFICIENT_BUFFER => continue,
                other => {
                    return Err(format!(
                        "GetExtendedTcpTable 读取监听表失败（Win32 错误码 {other}）"
                    ));
                }
            }
        }
        Err("系统 IPv4 TCP 监听表在连续三次读取中持续变化，无法取得一致快照".to_owned())
    }

    /// 遍历表头声明的条目；长度已在 [`Self::read`] 里校验过。
    fn rows(&self) -> impl Iterator<Item = ListenerRow> + '_ {
        (0..self.words[0] as usize).map(|index| {
            let base = TABLE_HEADER_WORDS + index * ROW_WORDS;
            ListenerRow::from_words(&self.words[base..base + ROW_WORDS])
        })
    }
}

/// 一条监听行的可判定字段。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ListenerRow {
    state: u32,
    local_addr: Ipv4Addr,
    local_port: u16,
    owning_pid: u32,
}

impl ListenerRow {
    /// 这一行是否覆盖 `127.0.0.1:<host_port>`。
    ///
    /// 单独抽出是为了能在不打开任何全接口监听的前提下测试 `0.0.0.0` 行的
    /// 覆盖语义：绑定所有接口同样占住回环地址，但测试不应该临时对外监听。
    fn covers_loopback(&self, host_port: u16) -> bool {
        self.state == TCP_STATE_LISTEN
            && self.local_port == host_port
            && (self.local_addr == Ipv4Addr::LOCALHOST || self.local_addr == Ipv4Addr::UNSPECIFIED)
    }

    /// 从 6 个 DWORD 解码一行。
    ///
    /// 地址与端口在 Windows 结构体里都是网络字节序：地址按内存字节解成 IPv4，
    /// 端口取低 16 位的两个内存字节按大端解释。用 `to_ne_bytes` 而不是手写
    /// 小端假设，读写两端保持同一份字节即可跨字节序正确。
    fn from_words(words: &[u32]) -> Self {
        let local = words[1].to_ne_bytes();
        let port = words[2] as u16;
        Self {
            state: words[0],
            local_addr: Ipv4Addr::new(local[0], local[1], local[2], local[3]),
            local_port: u16::from_be_bytes(port.to_ne_bytes()),
            owning_pid: words[5],
        }
    }
}

// 报告层的归属判定已经在 [`crate::forward::build_report`] 里完成：本模块只回答
// “此刻是哪个 pid”，不替调用方下“属于本次启动”的结论，因此不另设转换函数。
#[cfg(test)]
mod tests {
    use super::*;
    use crate::forward::{
        ForwardEvidence, ForwardEvidenceSource, ForwardReportState, LiveFacts, build_report,
    };
    use crate::ports::SystemLoopbackProbe;
    use std::net::{SocketAddr, TcpListener};
    use taovm_restore::network::LoopbackForward;
    use taovm_restore::time::Timestamp;
    use uuid::Uuid;

    /// 验收证据（`forward-whpx-04.json`）里的真实行：QEMU pid 7844 监听
    /// 127.0.0.1:57979。用确切值钉住解码，避免端口字节序写反后仍然“看起来能用”。
    #[test]
    fn decodes_the_acceptance_evidence_row() {
        let words = [
            TCP_STATE_LISTEN,
            u32::from_ne_bytes([127, 0, 0, 1]),
            u16::from_be(57_979) as u32,
            u32::from_ne_bytes([10, 0, 2, 15]),
            u16::from_be(22) as u32,
            7_844,
        ];
        let row = ListenerRow::from_words(&words);
        assert_eq!(row.state, TCP_STATE_LISTEN);
        assert_eq!(row.local_addr, Ipv4Addr::LOCALHOST);
        assert_eq!(row.local_port, 57_979);
        assert_eq!(row.owning_pid, 7_844);
    }

    /// 本进程自己建立的回环监听必须归给本进程。
    ///
    /// 只绑定回环、只读系统表，不建连、不发包；监听在断言前释放。
    #[test]
    fn attributes_a_loopback_listener_to_this_process() {
        let listener =
            TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).expect("bind loopback");
        let port = listener.local_addr().expect("local addr").port();
        let owner = WindowsListenerOwnership.owner_of(port);
        drop(listener);
        assert_eq!(owner, Ok(std::process::id()));
    }

    /// 绑定在所有接口（`0.0.0.0`）的监听同样占住回环地址，必须判为覆盖；
    /// 其它具体地址不覆盖回环。这里只测判定函数，不为此打开全接口监听。
    #[test]
    fn any_address_row_covers_loopback() {
        let word = |address: Ipv4Addr| {
            [
                u32::from_ne_bytes(address.octets()),
                u16::from_be(2_200) as u32,
            ]
        };
        let row = |address: Ipv4Addr| {
            let [addr, port] = word(address);
            ListenerRow::from_words(&[TCP_STATE_LISTEN, addr, port, 0, 0, 7_844])
        };
        assert!(row(Ipv4Addr::UNSPECIFIED).covers_loopback(2_200));
        assert!(row(Ipv4Addr::LOCALHOST).covers_loopback(2_200));
        assert!(!row(Ipv4Addr::new(10, 0, 2, 15)).covers_loopback(2_200));
        assert!(!row(Ipv4Addr::LOCALHOST).covers_loopback(2_201));
    }

    /// 端口释放后不能再声称有监听者；错误文本要说清“表里没有这一行”，
    /// 不能写成“无人监听”之外的成功结论。
    #[test]
    fn released_port_reports_a_missing_row() {
        let listener =
            TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).expect("bind loopback");
        let port = listener.local_addr().expect("local addr").port();
        drop(listener);
        let error = WindowsListenerOwnership
            .owner_of(port)
            .expect_err("端口已释放");
        assert!(error.contains("没有"), "unexpected error: {error}");
    }

    /// 端口 0 不是可核对的端点。
    #[test]
    fn port_zero_is_rejected() {
        assert!(WindowsListenerOwnership.owner_of(0).is_err());
    }

    /// P11d 的边界：真实归属只能补上“谁在听”，不能把重开后的观察升级成受控确认。
    ///
    /// 没有 QMP 通道时，即使系统表证明 pid 一致，报告也必须停在 `Observed`，
    /// 并把“缺 QEMU 自报”留在 `missing` 里；连接区域据此仍不允许确认 NAT 来源。
    #[test]
    fn ownership_does_not_upgrade_an_uncontrolled_session() {
        let listener =
            TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).expect("bind loopback");
        let port = listener.local_addr().expect("local addr").port();
        let evidence = ForwardEvidence {
            source: ForwardEvidenceSource::PersistedRun { generation: 4 },
            pid: Some(std::process::id()),
            process_start_time: Some(99),
            rules: vec![LoopbackForward::new(port, 22).expect("rule")],
            launcher_checked: true,
            identity_verified: true,
        };
        let report = build_report(
            Uuid::new_v4(),
            4,
            Some(&evidence),
            LiveFacts {
                process_alive: true,
                control_channel: false,
                slirp: None,
                probe: &SystemLoopbackProbe,
                ownership: &WindowsListenerOwnership,
            },
            Timestamp::from_unix_ms(1),
        );
        drop(listener);
        assert_eq!(report.state, ForwardReportState::Observed);
        assert!(!report.is_confirmed());
        assert!(
            report
                .facts
                .iter()
                .any(|fact| fact.contains("监听者是记录中的 pid")),
            "facts: {:?}",
            report.facts
        );
        assert!(
            report
                .missing
                .iter()
                .any(|item| item.contains("QMP 控制通道"))
        );
    }
}
