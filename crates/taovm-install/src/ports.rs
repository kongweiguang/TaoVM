// @author kongweiguang

//! 宿主回环端口探测与进程内预留（执行层实现）。
//!
//! 为什么实现放在这里而不是计划层：`taovm-restore` 的职责是生成可核对的 argv，
//! 打开套接字属于执行侧副作用；契约 [`LoopbackPortProbe`] 留在计划层，真实探测
//! 实现只由本适配器提供。单元测试用假探测，环境里不会真的绑定任何端口。
//!
//! 语义边界：
//! - 只绑定 127.0.0.1 后立即释放，不监听、不接受连接、也不向外发包；
//! - 探测只是“此刻能否绑定”的瞬时事实，和真正启动之间存在 TOCTOU 竞争；
//!   最终权威仍然是 QEMU 自己的 hostfwd 建立结果，这里只是把可预见的冲突提前成
//!   一条用户能处理的明确原因；
//! - 无法判断（权限拒绝、系统错误）一律按不可用处理，绝不把未知当成空闲；
//! - 本模块不调用 netsh、PowerShell 或任何外部命令，也不读连接列表：那类探测既
//!   不可靠（看不到别的用户/时间窗）又会把外部输出当成事实。

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::sync::{Arc, Mutex, OnceLock};
use taovm_restore::Result;
use taovm_restore::command::LaunchPhase;
use taovm_restore::error::{Error, ErrorCode};
use taovm_restore::network::{LoopbackForward, LoopbackPortProbe, NetworkPlan, PortAvailability};
use uuid::Uuid;

/// 生产探测：对 `127.0.0.1:<port>` 做一次即时绑定并释放。
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemLoopbackProbe;

impl LoopbackPortProbe for SystemLoopbackProbe {
    /// 绑定成功即释放；`AddrInUse` 是明确冲突，其余错误按“无法判断”处理。
    ///
    /// 不主动设置 `SO_REUSEADDR`：目的是发现真正的占用，而不是绕过它。Windows 上
    /// 标准库不默认设置该选项，已独占端口的监听会让本次绑定得到 `AddrInUse`；
    /// 若系统拒绝绑定，用户看到的是“无法确认”而不是“可用”。Unix 上标准库会设置
    /// `SO_REUSEADDR`，但它不能接管仍在监听的端口，因此在目标平台（Windows）之外
    /// 仍需真实环境验证。
    fn probe(&self, host_port: u16) -> PortAvailability {
        let address = SocketAddr::from((Ipv4Addr::LOCALHOST, host_port));
        match TcpListener::bind(address) {
            Ok(listener) => {
                drop(listener);
                PortAvailability::Free
            }
            Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => {
                PortAvailability::InUse {
                    detail: error.to_string(),
                }
            }
            Err(error) => PortAvailability::Undetermined {
                detail: error.to_string(),
            },
        }
    }
}

/// 仅探测、不占位的端口检查（诊断与单测用）。
///
/// **不是启动路径**：启动必须走 [`PortReservations::reserve`]（原子占位 + 探测 +
/// 回滚），否则两个并发启动可以都探测到空闲。安装与正常运行两条路径都使用
/// [`PortReservations::shared`]。
///
/// 返回值是实际探测过的端口；安装器阶段返回空列表且不绑定。
pub fn ensure_forward_ports(plan: &NetworkPlan, phase: LaunchPhase) -> Result<Vec<u16>> {
    ensure_forward_ports_with(plan, phase, &SystemLoopbackProbe)
}

/// 与 [`ensure_forward_ports`] 相同，但允许注入探测实现（隔离测试使用）。
///
/// 不做任何“降级为不转发”：端口冲突必须阻断启动，由用户换端口；否则用户以为
/// 端口已转发、实际连不上，比直接失败更难排查。
pub fn ensure_forward_ports_with(
    plan: &NetworkPlan,
    phase: LaunchPhase,
    probe: &dyn LoopbackPortProbe,
) -> Result<Vec<u16>> {
    taovm_restore::network::ensure_forward_ports_free(plan, phase, probe)
}

/// 预留持有者属于哪条启动路径。
///
/// 为什么需要它：安装阶段的“尝试号”与领域运行代次是两个独立编号，可能同时为 1。
/// 只按 (机器, 编号) 去重会把安装启动与正常运行当成同一个持有者，从而放行两个
/// QEMU 抢同一端口。因此归属必须包含路径。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReservationRole {
    /// 正常运行会话（领域运行代次）。
    Run,
    /// 安装/首次启动监督会话（安装尝试号）。
    Install,
}

/// 一个预留持有者的身份：同一台机器、同一路径、同一次启动代次。
///
/// 为什么不是“进程号”或“端口集合”：报告与释放都必须绑定到具体会话，否则
/// 旧会话的清理会把新会话的预留删掉，或者两台机器互相覆盖。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ReservationOwner {
    machine_id: Uuid,
    role: ReservationRole,
    generation: u64,
}

/// 进程内的回环端口预留账本。
///
/// 为什么需要它：真实独占绑定只能证明“此刻没人监听”，两个并发启动（同一进程内
/// 两台机器，或同一台机器被快速连点）可以先后探测成功，然后由 QEMU 去抢同一个
/// 端口——失败发生在 spawn 之后，已经写下了启动许可。账本在**探测前**占位，
/// 使第二个启动在“写许可之前”就得到明确的端口冲突。
///
/// 边界：账本只覆盖本进程。跨进程冲突仍然由真实独占绑定发现；账本不代替它，
/// 也不代替 QEMU 自己的绑定结果。
static SHARED: OnceLock<Arc<PortReservations>> = OnceLock::new();

#[derive(Debug, Default)]
pub struct PortReservations {
    inner: Mutex<BTreeMap<u16, ReservationOwner>>,
}

impl PortReservations {
    /// 空账本；测试各自持有独立实例。
    pub fn new() -> Self {
        Self::default()
    }

    /// 进程内共用账本。生产装配（安装监督与正常运行引擎）只能用它。
    ///
    /// 单例是刻意的：只要有一条启动路径漏掉共用账本，跨路径互斥就不成立。
    pub fn shared() -> Arc<Self> {
        SHARED.get_or_init(|| Arc::new(Self::new())).clone()
    }

    /// 预留本次启动要建立的端口。
    ///
    /// 正确顺序是“**原子占位 → 真实探测 → 确认或回滚**”：
    /// 1. 在同一把锁里检查全部端口并写入占位，检查与登记之间不存在窗口；
    /// 2. 锁外做真实独占绑定（慢操作，不能阻塞其它会话）；
    /// 3. 任一端口不可用时，把本次写入的全部占位移除。
    ///
    /// 早期版本是“先逐个探测、最后统一登记”，两个并发启动可以都探测到空闲再各自
    /// 插入，于是两个 QEMU 抢同一端口。占位必须先写，第二个调用才会立即得到冲突。
    ///
    /// 同一机器同一代次一旦已经持有预留，重复调用会直接拒绝（不做幂等的二次租约）；
    /// 属于其它会话的端口同样冲突。
    ///
    /// 为什么拒绝而不幂等：两个 `PortLease` 共享同一组占位时，丢掉任意一个都会
    /// 释放另一个仍在使用的端口，“一个租约失效不释放他人端口”的承诺就不成立。
    /// 现有调用路径每次启动只预留一次，不需要重入。
    pub fn reserve(
        self: &Arc<Self>,
        machine_id: Uuid,
        generation: u64,
        plan: &NetworkPlan,
        phase: LaunchPhase,
        probe: &dyn LoopbackPortProbe,
    ) -> Result<PortLease> {
        self.reserve_as(
            ReservationRole::Run,
            machine_id,
            generation,
            plan,
            phase,
            probe,
        )
    }

    /// 带路径的预留（安装路径用 [`ReservationRole::Install`]）。
    ///
    /// 两条路径共用同一账本，但归属带路径：安装尝试号与运行代次不会互相冒充。
    /// 同一路径/机器/编号已经有预留时直接返回冲突，不提供幂等的二次租约：两个
    /// `PortLease` 共享同一组占位时，丢掉任意一个都会释放另一个仍在使用的端口。
    #[allow(clippy::too_many_arguments)]
    pub fn reserve_as(
        self: &Arc<Self>,
        role: ReservationRole,
        machine_id: Uuid,
        generation: u64,
        plan: &NetworkPlan,
        phase: LaunchPhase,
        probe: &dyn LoopbackPortProbe,
    ) -> Result<PortLease> {
        let owner = ReservationOwner {
            machine_id,
            role,
            generation,
        };
        if !NetworkPlan::forwards_in_phase(phase) {
            return Ok(PortLease {
                owner,
                ports: Vec::new(),
                ledger: Arc::clone(self),
            });
        }
        let ports: Vec<u16> = plan
            .forwards()
            .iter()
            .map(|forward| forward.host_port())
            .collect();
        // 第一步：锁内整体检查 + 占位。两步分开会留下窗口。
        {
            let mut guard = self.lock();
            // 先拒绝重入：同一路径/机器/代次已经有一个租约时，再造第二个就会让
            // 两个 `PortLease` 共享同一组占位；丢掉任意一个都会释放另一个仍在使用
            // 的端口。这里宁可报错，也不把“幂等”建立在调用方不及时丢弃之上。
            if guard.values().any(|existing| *existing == owner) {
                return Err(Error::new(
                    ErrorCode::PortUnavailable,
                    format!(
                        "本次启动（编号 {generation}）已经持有端口预留；同一启动只允许一个租约"
                    ),
                )
                .with_remediation("不要重复调用端口预留；上一次启动失败后先丢弃它的租约，再重试"));
            }
            for forward in plan.forwards() {
                if guard.contains_key(&forward.host_port()) {
                    return Err(port_conflict(
                        forward.host_port(),
                        forward,
                        "已被本进程的另一台虚拟机预留",
                    ));
                }
            }
            for port in &ports {
                guard.insert(*port, owner);
            }
        }
        // 第二步：锁外真实探测。失败时回滚本次全部占位（不只是失败的那个）。
        for forward in plan.forwards() {
            let port = forward.host_port();
            let failure = match probe.probe(port) {
                PortAvailability::Free => None,
                PortAvailability::InUse { detail } => Some(port_conflict(port, forward, &detail)),
                PortAvailability::Undetermined { detail } => Some(
                    Error::new(
                        ErrorCode::PortUnavailable,
                        format!("无法确认宿主回环端口 {port} 是否被占用：{detail}"),
                    )
                    .with_remediation(
                        "确认系统允许绑定回环端口后重试；不会在端口状态未知时启动虚拟机",
                    ),
                ),
            };
            if let Some(error) = failure {
                self.release(owner, &ports);
                return Err(error);
            }
        }
        Ok(PortLease {
            owner,
            ports,
            ledger: Arc::clone(self),
        })
    }

    /// 释放一个会话的端口；只删除仍属于该会话的登记项。
    fn release(&self, owner: ReservationOwner, ports: &[u16]) {
        let mut guard = self.lock();
        for port in ports {
            if guard.get(port) == Some(&owner) {
                guard.remove(port);
            }
        }
    }

    /// 当前被预留的端口（诊断与证据用）。
    pub fn reserved_ports(&self) -> Vec<u16> {
        self.lock().keys().copied().collect()
    }

    /// 账本锁；中毒时取回内部值，避免一次 panic 让整个端口检查永久失效。
    fn lock(&self) -> std::sync::MutexGuard<'_, BTreeMap<u16, ReservationOwner>> {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

/// 一次启动持有的端口预留。丢弃即释放；会话结束时必须丢弃。
#[derive(Debug)]
pub struct PortLease {
    owner: ReservationOwner,
    ports: Vec<u16>,
    ledger: Arc<PortReservations>,
}

impl PortLease {
    /// 实际被预留的端口（按计划顺序）。
    pub fn ports(&self) -> &[u16] {
        &self.ports
    }

    /// 归属的启动代次，供证据输出。
    pub fn generation(&self) -> u64 {
        self.owner.generation
    }
}

impl Drop for PortLease {
    /// 释放本会话的预留；只清理仍属于本会话的项。
    fn drop(&mut self) {
        self.ledger.release(self.owner, &self.ports);
    }
}

/// 统一的端口冲突错误：写明端口、来宾端口与补救方向。
fn port_conflict(port: u16, forward: &LoopbackForward, detail: &str) -> Error {
    Error::new(
        ErrorCode::PortUnavailable,
        format!("宿主回环端口 {port} 不可用：{detail}"),
    )
    .with_remediation(format!(
        "关闭占用该端口的程序，或在机器配置里为来宾端口 {} 换一个宿主端口",
        forward.guest_port()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use taovm_restore::network::Attachment;

    /// 假探测不绑定任何套接字，只按预设回答。
    #[derive(Debug)]
    struct Fixed(Option<PortAvailability>);

    impl LoopbackPortProbe for Fixed {
        /// 固定回答预设状态；测试环境不接触网络栈。
        fn probe(&self, _host_port: u16) -> PortAvailability {
            self.0.clone().unwrap_or(PortAvailability::Free)
        }
    }

    /// 冲突时必须给出端口号与补救方向；空闲时返回被检查的端口。
    #[test]
    fn conflicts_are_explicit_and_unchecked_phases_do_not_probe() {
        let plan = NetworkPlan::new(
            Attachment::Nat,
            vec![LoopbackForward::new(2_200, 22).expect("forward")],
        )
        .expect("plan");

        let free = ensure_forward_ports_with(&plan, LaunchPhase::FirstBoot, &Fixed(None))
            .expect("free ports");
        assert_eq!(free, vec![2_200]);

        let busy = ensure_forward_ports_with(
            &plan,
            LaunchPhase::SetupAssistant,
            &Fixed(Some(PortAvailability::InUse {
                detail: "AddrInUse".to_owned(),
            })),
        )
        .expect_err("busy port must block");
        assert_eq!(busy.code(), ErrorCode::PortUnavailable);
        assert!(busy.diagnostic.message.contains("2200"));
        assert!(busy.diagnostic.remediation.is_some());

        let unknown = ensure_forward_ports_with(
            &plan,
            LaunchPhase::FirstBoot,
            &Fixed(Some(PortAvailability::Undetermined {
                detail: "access denied".to_owned(),
            })),
        )
        .expect_err("unknown must block");
        assert_eq!(unknown.code(), ErrorCode::PortUnavailable);

        assert!(
            ensure_forward_ports_with(&plan, LaunchPhase::Restore, &Fixed(None))
                .expect("restore does not forward")
                .is_empty()
        );
    }

    /// 同一端口不能在两个会话里同时预留；同会话重复预留会被拒绝；
    /// 丢弃租约后端口重新可用。
    #[test]
    fn reservations_are_per_session_and_released_on_drop() {
        let ledger = Arc::new(PortReservations::new());
        let plan = NetworkPlan::new(
            Attachment::Nat,
            vec![LoopbackForward::new(2_200, 22).expect("forward")],
        )
        .expect("plan");
        let first = ledger
            .reserve(
                Uuid::new_v4(),
                1,
                &plan,
                LaunchPhase::SetupAssistant,
                &Fixed(None),
            )
            .expect("first reservation");
        assert_eq!(first.ports(), &[2_200]);
        assert_eq!(ledger.reserved_ports(), vec![2_200]);

        let other = ledger
            .reserve(
                Uuid::new_v4(),
                1,
                &plan,
                LaunchPhase::SetupAssistant,
                &Fixed(None),
            )
            .expect_err("another machine must not share the port");
        assert_eq!(other.code(), ErrorCode::PortUnavailable);
        assert!(other.diagnostic.message.contains("2200"));

        drop(first);
        assert!(ledger.reserved_ports().is_empty());
        let again = ledger
            .reserve(
                Uuid::new_v4(),
                2,
                &plan,
                LaunchPhase::SetupAssistant,
                &Fixed(None),
            )
            .expect("port is free again");
        assert_eq!(again.ports(), &[2_200]);
    }

    /// 预留必须是“原子占位 → 探测 → 回滚”：探测被阻塞期间，第二个会话
    /// 同一端口必须立刻拿到冲突，而不是也探测到空闲。
    ///
    /// 这个用例用同步栅栏模拟“探测很慢”：A 线程在探测里阻塞，B 线程随后抢占；
    /// 旧实现（先探测、最后登记）在这里会让两者都成功。
    #[test]
    fn reservation_placeholders_close_the_probe_window() {
        #[derive(Debug)]
        struct BlockingProbe {
            entered: std::sync::mpsc::Sender<()>,
            release: Mutex<std::sync::mpsc::Receiver<()>>,
        }

        impl LoopbackPortProbe for BlockingProbe {
            fn probe(&self, _host_port: u16) -> PortAvailability {
                let _ = self.entered.send(());
                let _ = self
                    .release
                    .lock()
                    .expect("release lock")
                    .recv_timeout(std::time::Duration::from_secs(10));
                PortAvailability::Free
            }
        }

        let ledger = Arc::new(PortReservations::new());
        let plan = NetworkPlan::new(
            Attachment::Nat,
            vec![LoopbackForward::new(2_201, 22).expect("forward")],
        )
        .expect("plan");
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let probe = Arc::new(BlockingProbe {
            entered: entered_tx,
            release: Mutex::new(release_rx),
        });

        let first_ledger = ledger.clone();
        let first_probe = probe.clone();
        let thread_plan = plan.clone();
        let first = std::thread::spawn(move || {
            first_ledger.reserve(
                Uuid::new_v4(),
                1,
                &thread_plan,
                LaunchPhase::SetupAssistant,
                first_probe.as_ref(),
            )
        });
        // 等到 A 真正进入探测阶段：此时占位必须已经写入账本。
        entered_rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("probe entered");
        assert_eq!(ledger.reserved_ports(), vec![2_201]);

        let second = ledger.reserve(
            Uuid::new_v4(),
            1,
            &plan,
            LaunchPhase::SetupAssistant,
            &Fixed(None),
        );
        let second = second.expect_err("the placeholder must block a second session");
        assert_eq!(second.code(), ErrorCode::PortUnavailable);

        release_tx.send(()).expect("release probe");
        let first = first.join().expect("thread").expect("first reservation");
        assert_eq!(first.ports(), &[2_201]);
        drop(first);
        assert!(ledger.reserved_ports().is_empty());
    }

    /// 探测失败必须回滚**全部**占位：否则一次失败的启动会永久占住端口。
    #[test]
    fn a_failed_probe_rolls_back_every_placeholder() {
        let ledger = Arc::new(PortReservations::new());
        let plan = NetworkPlan::new(
            Attachment::Nat,
            vec![
                LoopbackForward::new(2_202, 22).expect("forward"),
                LoopbackForward::new(2_203, 5_900).expect("forward"),
            ],
        )
        .expect("plan");
        #[derive(Debug)]
        struct SecondBusy;
        impl LoopbackPortProbe for SecondBusy {
            fn probe(&self, host_port: u16) -> PortAvailability {
                if host_port == 2_203 {
                    PortAvailability::InUse {
                        detail: "synthetic".to_owned(),
                    }
                } else {
                    PortAvailability::Free
                }
            }
        }
        let error = ledger
            .reserve(
                Uuid::new_v4(),
                1,
                &plan,
                LaunchPhase::SetupAssistant,
                &SecondBusy,
            )
            .expect_err("second port is busy");
        assert_eq!(error.code(), ErrorCode::PortUnavailable);
        assert!(
            ledger.reserved_ports().is_empty(),
            "a failed reservation must not leave placeholders behind"
        );
    }

    /// 安装路径与正常运行路径必须看到同一个账本；单例是跨路径互斥的前提。
    #[test]
    fn the_shared_ledger_is_one_instance() {
        assert!(Arc::ptr_eq(
            &PortReservations::shared(),
            &PortReservations::shared()
        ));
    }

    /// 安装器阶段不预留、不探测：端口冲突不应该阻断一个不会建立转发的阶段。
    #[test]
    fn installer_phase_reserves_nothing() {
        let ledger = Arc::new(PortReservations::new());
        let plan = NetworkPlan::new(
            Attachment::Nat,
            vec![LoopbackForward::new(2_200, 22).expect("forward")],
        )
        .expect("plan");
        let lease = ledger
            .reserve(
                Uuid::new_v4(),
                1,
                &plan,
                LaunchPhase::Restore,
                &Fixed(Some(PortAvailability::InUse {
                    detail: "ignored".to_owned(),
                })),
            )
            .expect("restore does not forward");
        assert!(lease.ports().is_empty());
        assert!(ledger.reserved_ports().is_empty());
    }

    /// 同一启动的第二个租约必须被拒绝，且拒绝不能影响第一个租约的占位。
    ///
    /// 回归的是旧实现：重复预留按“幂等”直接写入，两个 `PortLease` 共享同一组
    /// 占位；丢掉任意一个都会释放另一个仍在使用的端口。
    #[test]
    fn a_second_lease_for_the_same_session_is_refused() {
        let ledger = Arc::new(PortReservations::new());
        let machine = Uuid::new_v4();
        let plan = NetworkPlan::new(
            Attachment::Nat,
            vec![LoopbackForward::new(2_210, 22).expect("forward")],
        )
        .expect("plan");
        let first = ledger
            .reserve(machine, 7, &plan, LaunchPhase::SetupAssistant, &Fixed(None))
            .expect("first reservation");
        let duplicate = ledger
            .reserve(machine, 7, &plan, LaunchPhase::SetupAssistant, &Fixed(None))
            .expect_err("a second lease for the same session must be refused");
        assert_eq!(duplicate.code(), ErrorCode::PortUnavailable);
        assert!(
            duplicate.diagnostic.message.contains("只允许一个租约"),
            "message: {}",
            duplicate.diagnostic.message
        );
        // 拒绝重复不能回滚第一个租约：端口仍属于它。
        assert_eq!(ledger.reserved_ports(), vec![2_210]);
        drop(first);
        assert!(ledger.reserved_ports().is_empty());
        // 释放后同一代次可以重新预留。
        let retry = ledger
            .reserve(machine, 7, &plan, LaunchPhase::SetupAssistant, &Fixed(None))
            .expect("after release the same generation may reserve again");
        drop(retry);
    }

    /// 重入检查按持有者而不是端口集合：同一启动换一套端口也不能再拿一个租约。
    #[test]
    fn a_duplicate_lease_is_refused_for_a_different_port_set() {
        let ledger = Arc::new(PortReservations::new());
        let machine = Uuid::new_v4();
        let first_plan = NetworkPlan::new(
            Attachment::Nat,
            vec![LoopbackForward::new(2_211, 22).expect("forward")],
        )
        .expect("plan");
        let second_plan = NetworkPlan::new(
            Attachment::Nat,
            vec![LoopbackForward::new(2_212, 22).expect("forward")],
        )
        .expect("plan");
        let first = ledger
            .reserve(
                machine,
                8,
                &first_plan,
                LaunchPhase::SetupAssistant,
                &Fixed(None),
            )
            .expect("first reservation");
        let duplicate = ledger
            .reserve(
                machine,
                8,
                &second_plan,
                LaunchPhase::SetupAssistant,
                &Fixed(None),
            )
            .expect_err("same session must not hold two leases");
        assert_eq!(duplicate.code(), ErrorCode::PortUnavailable);
        assert_eq!(
            ledger.reserved_ports(),
            vec![2_211],
            "the rejected lease must not leave its own placeholder behind"
        );
        drop(first);
        assert!(ledger.reserved_ports().is_empty());
    }

    /// 一个租约失效只能释放它自己的端口，不能顺手清掉其它会话的占位。
    #[test]
    fn dropping_a_lease_never_releases_another_sessions_ports() {
        let ledger = Arc::new(PortReservations::new());
        let plan_a = NetworkPlan::new(
            Attachment::Nat,
            vec![LoopbackForward::new(2_213, 22).expect("forward")],
        )
        .expect("plan");
        let plan_b = NetworkPlan::new(
            Attachment::Nat,
            vec![LoopbackForward::new(2_214, 22).expect("forward")],
        )
        .expect("plan");
        let a = ledger
            .reserve(
                Uuid::new_v4(),
                1,
                &plan_a,
                LaunchPhase::SetupAssistant,
                &Fixed(None),
            )
            .expect("a");
        let b = ledger
            .reserve(
                Uuid::new_v4(),
                1,
                &plan_b,
                LaunchPhase::SetupAssistant,
                &Fixed(None),
            )
            .expect("b");
        drop(a);
        assert_eq!(
            ledger.reserved_ports(),
            vec![2_214],
            "dropping A must not release B's port"
        );
        // A 的端口已经释放，可以由第三台机器重新预留；B 的仍被占者。
        let c = ledger
            .reserve(
                Uuid::new_v4(),
                1,
                &plan_a,
                LaunchPhase::SetupAssistant,
                &Fixed(None),
            )
            .expect("A's port is free again");
        assert!(ledger.reserved_ports().contains(&2_214));
        drop(c);
        drop(b);
        assert!(ledger.reserved_ports().is_empty());
    }

    /// 探测失败只回滚本次占位，不影响另一会话已经持有的端口。
    #[test]
    fn a_failed_probe_only_rolls_back_its_own_placeholders() {
        let ledger = Arc::new(PortReservations::new());
        let other_plan = NetworkPlan::new(
            Attachment::Nat,
            vec![LoopbackForward::new(2_215, 22).expect("forward")],
        )
        .expect("plan");
        let other = ledger
            .reserve(
                Uuid::new_v4(),
                1,
                &other_plan,
                LaunchPhase::SetupAssistant,
                &Fixed(None),
            )
            .expect("other session");
        #[derive(Debug)]
        struct SecondBusy;
        impl LoopbackPortProbe for SecondBusy {
            fn probe(&self, host_port: u16) -> PortAvailability {
                if host_port == 2_217 {
                    PortAvailability::InUse {
                        detail: "synthetic".to_owned(),
                    }
                } else {
                    PortAvailability::Free
                }
            }
        }
        let failing_plan = NetworkPlan::new(
            Attachment::Nat,
            vec![
                LoopbackForward::new(2_216, 22).expect("forward"),
                LoopbackForward::new(2_217, 5_900).expect("forward"),
            ],
        )
        .expect("plan");
        let error = ledger
            .reserve(
                Uuid::new_v4(),
                1,
                &failing_plan,
                LaunchPhase::SetupAssistant,
                &SecondBusy,
            )
            .expect_err("second port is busy");
        assert_eq!(error.code(), ErrorCode::PortUnavailable);
        assert_eq!(
            ledger.reserved_ports(),
            vec![2_215],
            "rollback must leave the other session's reservation untouched"
        );
        drop(other);
    }
}
