// @author kongweiguang

//! P14b 连接区域适配器：每机 SSH 记录文件与单点、有界、无认证的服务检测。
//!
//! 设计原因与约束：
//! - 记录只存已校验的地址、用户、私钥路径与指纹，不存密码、会话、检测结果
//!   或登录确认；文件位于数据根内，读取不创建文件，写入使用同目录临时文件加
//!   重命名，并拒绝链接/重解析点。
//! - 检测只连接调用方给出的一个端点；连接与读取共用一个截止时间，读取阶段
//!   每 200 ms 检查取消；只读取对端首行，不发送任何字节，因此不可能触发
//!   认证或密码尝试。
//! - 网络失败是「结果」而不是应用错误：界面据此显示原因与重新检测，不能把端口
//!   关闭说成已就绪，也不能把非 SSH 应答说成可用。

use crate::ManagerBackend;
use std::{
    fs,
    io::{self, Read},
    net::{SocketAddr, TcpStream},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};
use taovm_application::{
    CancelToken, ServiceError, SshConfirmation, SshConnectionContext, SshConnectionView,
    SshEndpoint, SshProbeOutcome, SshRecord, SshRecordStore, SshServiceProbe, StoreError,
    StoreErrorCode, sanitize_peer_text,
};
use taovm_domain::MachineId;
use taovm_infrastructure::atomic::{is_link_like, read_regular_file, write_atomic};

/// 连接记录文件上限。正常内容只有几百字节；异常文件必须报告而不是继续读取。
const MAX_RECORD_BYTES: u64 = 16 * 1024;
/// 默认检测预算。连接与读取共用一个截止时间：连接最多等这么久，连接成功后
/// 只剩剩余时间用于读取，单次检测总时长不超过该预算。DNS 不参与（只允许
/// IPv4 字面量），因此固定预算足够区分「端口关闭」「超时」与「有应答」。
const DEFAULT_PROBE_BUDGET: Duration = Duration::from_millis(1500);
/// 读取阶段检查取消的粒度。太大会让取消迟到，太小会让轮询本身影响时序。
const READ_SLICE: Duration = Duration::from_millis(200);
/// 对端标识读取上限。SSH 标识行远小于该值，超过即按非 SSH 处理。
const BANNER_LIMIT: usize = 160;

/// 每台机器一份 `<data-root>/ssh-connections/<uuid>.json`。
#[derive(Debug, Clone)]
pub struct SshRecordFile {
    root: PathBuf,
}

impl SshRecordFile {
    /// 绑定数据根。构造不创建目录，只读路径不会产生副作用。
    pub fn in_root(root: &Path) -> Self {
        Self {
            root: root.to_path_buf(),
        }
    }

    /// 记录目录。与 `machines/`、`runtimes/` 并列，不写进机器目录，
    /// 避免连接设置影响机器投影与恢复。
    fn directory(&self) -> PathBuf {
        self.root.join("ssh-connections")
    }

    /// 单台机器的记录路径；父目录必须就是记录目录，防止 UUID 拼接越界。
    fn path(&self, machine: MachineId) -> Result<PathBuf, StoreError> {
        let directory = self.directory();
        let path = directory.join(format!("{}.json", machine.canonical()));
        if path.parent() != Some(directory.as_path()) {
            return Err(StoreError::new(
                StoreErrorCode::UnsafePath,
                "连接记录路径不在数据根内，已拒绝",
            ));
        }
        Ok(path)
    }

    /// 写入前创建目录；已存在但不是普通目录（链接/文件）时拒绝，避免写到别处。
    fn ensure_directory(&self) -> Result<PathBuf, StoreError> {
        let directory = self.directory();
        match fs::symlink_metadata(&directory) {
            Ok(metadata) => {
                if is_link_like(&metadata) || !metadata.is_dir() {
                    return Err(StoreError::new(
                        StoreErrorCode::UnsafePath,
                        format!("连接记录目录 `{}` 是链接或不是目录", directory.display()),
                    )
                    .with_hint("移除该链接或文件后重试；TaoVM 不会跟随或覆盖它"));
                }
                Ok(directory)
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                fs::create_dir_all(&directory)
                    .map_err(|error| io_error("创建连接记录目录", &directory, error))?;
                Ok(directory)
            }
            Err(error) => Err(io_error("读取连接记录目录", &directory, error)),
        }
    }
}

impl SshRecordStore for SshRecordFile {
    /// 读取一台机器的记录。缺失返回 `None`；损坏、版本不符或非法路径都上报，
    /// 由界面显示原因，绝不静默重置成默认值。
    fn load(&self, machine: MachineId) -> Result<Option<SshRecord>, StoreError> {
        let path = self.path(machine)?;
        // 先看元数据再读内容：异常的大文件不进入内存，缺失仍是正常首用。
        match fs::metadata(&path) {
            Ok(metadata) if metadata.len() > MAX_RECORD_BYTES => {
                return Err(StoreError::new(
                    StoreErrorCode::Corrupt,
                    "连接记录超过 16 KiB，拒绝读取",
                )
                .with_hint("删除该记录文件后重新填写连接信息"));
            }
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(io_error("读取连接记录", &path, error)),
        }
        let bytes =
            read_regular_file(&path).map_err(|error| io_error("读取连接记录", &path, error))?;
        let Some(bytes) = bytes else {
            return Ok(None);
        };
        let record: SshRecord = serde_json::from_slice(&bytes).map_err(|error| {
            StoreError::new(
                StoreErrorCode::Corrupt,
                format!("连接记录无法解析：{error}"),
            )
            .with_hint("删除该记录文件后重新填写连接信息")
        })?;
        if !record.schema_supported() {
            return Err(StoreError::new(
                StoreErrorCode::IncompatibleFormat,
                "连接记录版本高于当前产品，已拒绝读取",
            )
            .with_hint("升级 TaoVM 或删除该记录后重新填写"));
        }
        Ok(Some(record))
    }

    /// 原子替换记录。目录不存在时才创建；序列化失败不产生半份文件。
    fn save(&self, machine: MachineId, record: &SshRecord) -> Result<(), StoreError> {
        if !record.schema_supported() {
            return Err(StoreError::new(
                StoreErrorCode::InvalidValue,
                "连接记录版本不匹配，拒绝写入",
            ));
        }
        let directory = self.ensure_directory()?;
        let path = self.path(machine)?;
        debug_assert_eq!(path.parent(), Some(directory.as_path()));
        let bytes = serde_json::to_vec_pretty(record).map_err(|error| {
            StoreError::new(
                StoreErrorCode::Internal,
                format!("连接记录序列化失败：{error}"),
            )
        })?;
        if bytes.len() as u64 > MAX_RECORD_BYTES {
            return Err(StoreError::new(
                StoreErrorCode::Internal,
                "连接记录超过大小上限，拒绝写入",
            ));
        }
        write_atomic(&path, &bytes).map_err(|error| io_error("写入连接记录", &path, error))?;
        Ok(())
    }
}

/// 单点 SSH 服务检测。预算可注入，测试用更短预算避免拖慢用例。
#[derive(Debug, Clone)]
pub struct TcpSshProbe {
    budget: Duration,
}

impl Default for TcpSshProbe {
    /// 生产预算 1.5 s：连接与读取共用一个截止时间，不会叠加成 3 s。
    fn default() -> Self {
        Self {
            budget: DEFAULT_PROBE_BUDGET,
        }
    }
}

impl TcpSshProbe {
    /// 仅供测试选择更短预算；生产路径只用 [`TcpSshProbe::default`]。
    #[cfg(test)]
    pub fn with_budget(budget: Duration) -> Self {
        Self {
            budget: budget.max(Duration::from_millis(50)),
        }
    }
}

impl SshServiceProbe for TcpSshProbe {
    /// 检测固定端点。连接阶段不可取消（受预算限制），读取阶段按 `READ_SLICE`
    /// 检查取消；全程不写入任何字节。
    fn probe(&self, endpoint: &SshEndpoint, cancel: &CancelToken) -> SshProbeOutcome {
        if cancel.is_cancelled() {
            return SshProbeOutcome::Cancelled;
        }
        let address: SocketAddr = match endpoint.socket().parse() {
            Ok(address) => address,
            Err(_) => {
                return SshProbeOutcome::Unreachable {
                    detail: "地址不是合法的 IPv4 端点".to_owned(),
                };
            }
        };
        let deadline = Instant::now() + self.budget;
        let mut stream = match TcpStream::connect_timeout(&address, self.budget) {
            Ok(stream) => stream,
            Err(error) => return connect_failure(&error),
        };
        read_banner(&mut stream, deadline, cancel)
    }
}

/// 把连接错误映射成稳定的结果分类。这里不放系统错误全文，避免把与本产品无关
/// 的本地化文本带进界面；需要区分时保留原始错误码。
fn connect_failure(error: &io::Error) -> SshProbeOutcome {
    match error.kind() {
        io::ErrorKind::ConnectionRefused => SshProbeOutcome::Refused,
        io::ErrorKind::TimedOut => SshProbeOutcome::TimedOut,
        io::ErrorKind::PermissionDenied => SshProbeOutcome::Unreachable {
            detail: "系统策略拒绝了到该地址的连接".to_owned(),
        },
        _ => SshProbeOutcome::Unreachable {
            detail: format!(
                "连接失败（系统错误码 {}）",
                error.raw_os_error().unwrap_or_default()
            ),
        },
    }
}

/// 读取对端首行并判定是否 SSH 标识。只读取、不发送；超时与空应答分开报告，
/// 因为「端口通但沉默」与「端口关闭」需要不同的处理建议。
fn read_banner(stream: &mut TcpStream, deadline: Instant, cancel: &CancelToken) -> SshProbeOutcome {
    let mut buffer = Vec::with_capacity(BANNER_LIMIT);
    loop {
        if cancel.is_cancelled() {
            return SshProbeOutcome::Cancelled;
        }
        let now = Instant::now();
        if now >= deadline {
            return SshProbeOutcome::TimedOut;
        }
        let slice = READ_SLICE.min(deadline - now);
        if stream.set_read_timeout(Some(slice)).is_err() {
            return SshProbeOutcome::Unreachable {
                detail: "无法设置读取超时".to_owned(),
            };
        }
        let mut chunk = [0u8; 64];
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(read) => {
                buffer.extend_from_slice(&chunk[..read]);
                if buffer.contains(&b'\n') || buffer.len() >= BANNER_LIMIT {
                    break;
                }
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                // 继续等待，直到预算耗尽或收到取消。
            }
            Err(error) => {
                return SshProbeOutcome::Unreachable {
                    detail: format!(
                        "读取对端标识失败（系统错误码 {}）",
                        error.raw_os_error().unwrap_or_default()
                    ),
                };
            }
        }
    }
    classify_banner(&buffer)
}

/// 首行分类。只有 `SSH-2.0-`/`SSH-1.99-` 算服务应答；空应答与其它协议都
/// 保持非就绪，避免把「端口有人听」误当成 SSH 可用。
fn classify_banner(buffer: &[u8]) -> SshProbeOutcome {
    let text = String::from_utf8_lossy(buffer);
    let first_line = text.lines().next().unwrap_or_default();
    let preview = sanitize_peer_text(first_line, 60);
    if preview.starts_with("SSH-2.0-") || preview.starts_with("SSH-1.99-") {
        SshProbeOutcome::SshService {
            banner: sanitize_peer_text(first_line, 96),
        }
    } else if preview.is_empty() {
        SshProbeOutcome::NotSsh {
            preview: "对端未发送任何标识就关闭了连接".to_owned(),
        }
    } else {
        SshProbeOutcome::NotSsh { preview }
    }
}

/// 统一文件错误分类；只保留路径与动作，不把记录内容写进消息。
fn io_error(action: &str, path: &Path, error: io::Error) -> StoreError {
    StoreError::new(
        StoreErrorCode::Io,
        format!("{action} `{}` 失败：{error}", path.display()),
    )
}

impl ManagerBackend {
    /// 读取连接区域快照。只读：不检测、不写记录。
    pub(crate) fn ssh_connection(&self, id: MachineId) -> Result<SshConnectionView, ServiceError> {
        let context = self.ssh_context(id)?;
        self.ssh.load(id, &context)
    }

    /// 保存连接表单。指纹替换的两个确认由应用层裁决，这里不做旁路。
    pub(crate) fn save_ssh_connection(
        &self,
        id: MachineId,
        draft: taovm_application::ConnectionDraft,
    ) -> Result<SshConnectionView, ServiceError> {
        let context = self.ssh_context(id)?;
        self.ssh.save(id, &context, &draft)
    }

    /// 保存并检测。检测在工作线程执行，取消令牌由界面持有。
    pub(crate) fn probe_ssh_connection(
        &self,
        id: MachineId,
        draft: taovm_application::ConnectionDraft,
        cancel: &CancelToken,
    ) -> Result<SshConnectionView, ServiceError> {
        let context = self.ssh_context(id)?;
        self.ssh.probe(id, &context, &draft, cancel)
    }

    /// 保存并记录一次用户确认（地址、指纹匹配、登录或清除登录）。
    pub(crate) fn confirm_ssh_connection(
        &self,
        id: MachineId,
        draft: taovm_application::ConnectionDraft,
        confirmation: SshConfirmation,
    ) -> Result<SshConnectionView, ServiceError> {
        let context = self.ssh_context(id)?;
        self.ssh.confirm(id, &context, &draft, confirmation)
    }

    /// 用户显式点击「使用 Kerminal 打开」时的适配：从当前机器上下文重新读取
    /// 已保存连接，由应用用例生成并严格校验公开链接，再交给注入的平台端口。
    /// 这里不拼接 URL/命令、不检查或启动 Kerminal，也不写记录或改变验证事实；
    /// 平台成功只代表系统受理打开请求，不代表远端已连接或已登录。
    pub(crate) fn open_kerminal_connection(
        &self,
        id: MachineId,
        opener: &dyn taovm_application::KerminalLinkOpener,
    ) -> Result<(), ServiceError> {
        let context = self.ssh_context(id)?;
        self.ssh.open_in_kerminal(id, &context, opener)
    }

    /// 从机器记录取得来宾系统、网络模式、当前已验证的启动代次，以及引擎**受控会话
    /// 确认**的回环转发。
    ///
    /// 为什么必须问引擎而不是看配置：配置只说明“要求了哪些转发”。只有报告状态为
    /// `Confirmed`（本进程持有该会话的 QMP 通道 + 端口被占用 + QEMU 自报该规则）
    /// 才能进入上下文；失去控制通道后的 `Observed` **不得**当成确认——它只在转发
    /// 区块里展示事实与缺失条件，连接状态继续停在「来源未确认」并说明原因。
    pub(crate) fn ssh_context(&self, id: MachineId) -> Result<SshConnectionContext, ServiceError> {
        let machine = self.service.get_machine(id)?;
        let spec = machine.spec();
        // 只有领域已确认的运行会话代次才能作为转发归属；未验证/无会话时为 None。
        let launch_generation = machine
            .session()
            .filter(|session| session.is_verified())
            .map(|session| session.generation());
        let mut reported = Vec::new();
        if let Some(generation) = launch_generation
            && let Ok(report) = self
                .runtime_engine
                .runtime()
                .forward_report(id.as_uuid(), generation)
            && report.is_confirmed()
        {
            for rule in &report.rules {
                if let Some(forward) =
                    taovm_application::SshReportedForward::loopback(id, generation, rule.host_port)
                {
                    reported.push(forward);
                }
            }
        }
        Ok(
            SshConnectionContext::new(spec.guest.family, spec.network.clone())
                .with_launch_generation(launch_generation)
                .with_reported_forwards(reported),
        )
    }

    /// 把引擎的转发报告翻译成前端可见的只读值。
    ///
    /// 失败不伪装成“没有转发”：读不到引擎或读不到机器时返回错误，界面显示原因。
    pub(crate) fn port_forward_report(
        &self,
        id: MachineId,
    ) -> Result<taovm_application::PortForwardReportView, ServiceError> {
        let machine = self.service.get_machine(id)?;
        // 未验证代次时用 0 询问：引擎会返回“代次不符/无会话”，不会把上次启动的
        // 结论借给本次。界面需要的是“能不能现在确认”，不是历史。
        let generation = machine
            .session()
            .filter(|session| session.is_verified())
            .map_or(0, |session| session.generation());
        match self
            .runtime_engine
            .runtime()
            .forward_report(id.as_uuid(), generation)
        {
            Ok(report) => Ok(taovm_application::PortForwardReportView {
                machine_id: id,
                generation: report.generation,
                source: report.source.as_ref().map(|source| source.label()),
                pid: report.pid,
                process_start_time: report.process_start_time,
                rules: report
                    .rules
                    .iter()
                    .map(|rule| taovm_application::PortForwardRuleView {
                        host_port: rule.host_port,
                        guest_port: rule.guest_port,
                        listener_present: rule.listener_present,
                        qemu_reported: rule.qemu_reported,
                    })
                    .collect(),
                facts: report.facts.clone(),
                missing: report.missing.clone(),
                state: match report.state {
                    taovm_install::ForwardReportState::NotRequested => {
                        taovm_application::PortForwardStateView::NotRequested
                    }
                    taovm_install::ForwardReportState::Confirmed => {
                        taovm_application::PortForwardStateView::Confirmed
                    }
                    taovm_install::ForwardReportState::Observed => {
                        taovm_application::PortForwardStateView::Observed
                    }
                    taovm_install::ForwardReportState::Unconfirmed => {
                        taovm_application::PortForwardStateView::Unconfirmed
                    }
                    taovm_install::ForwardReportState::Invalidated => {
                        taovm_application::PortForwardStateView::Invalidated
                    }
                },
                detail: report.detail,
                checked_at: taovm_domain::Timestamp::from_millis(report.checked_at.unix_ms()),
            }),
            Err(error) => Err(crate::engine::map_run_error(error)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{io::Write, net::TcpListener, thread, time::SystemTime};
    use taovm_application::{
        SSH_RECORD_SCHEMA, SshAddressSource, SshHostKey, SshServicePersistence,
    };
    use taovm_domain::Timestamp;

    const FINGERPRINT: &str = "SHA256:0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefg";

    /// 每个用例独立的数据根；只删除本用例创建的目录。
    struct TempDir(PathBuf);

    impl TempDir {
        fn new(label: &str) -> Self {
            let stamp = SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let path = std::env::temp_dir().join(format!(
                "taovm-manager-ssh-{label}-{}-{stamp}",
                std::process::id()
            ));
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// 一份完整记录；检测结果与登录确认由单独的用例添加。
    fn record() -> SshRecord {
        SshRecord {
            schema: SSH_RECORD_SCHEMA,
            enabled: true,
            endpoint: Some(SshEndpoint {
                source: SshAddressSource::NatLoopbackForward,
                host: "127.0.0.1".to_owned(),
                port: 2222,
            }),
            username: "developer".to_owned(),
            identity_file: None,
            host_key: Some(SshHostKey {
                fingerprint: FINGERPRINT.to_owned(),
                confirmed_at: Timestamp::from_millis(10),
            }),
            persistence: SshServicePersistence::Persistent,
        }
    }

    /// 回环端点；只由测试提供端口。
    fn endpoint(port: u16) -> SshEndpoint {
        SshEndpoint {
            source: SshAddressSource::NatLoopbackForward,
            host: "127.0.0.1".to_owned(),
            port,
        }
    }

    /// 在 127.0.0.1 上起一个只在本进程内的一次性夹具；返回端口与线程句柄。
    fn serve_once(banner: &'static [u8], hold: Duration) -> (u16, thread::JoinHandle<()>) {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                if !banner.is_empty() {
                    let _ = stream.write_all(banner);
                    let _ = stream.flush();
                }
                thread::sleep(hold);
            }
        });
        (port, handle)
    }

    #[test]
    /// 首次读取不得创建目录或文件；连接区域不因为打开页面而产生副作用。
    fn missing_record_returns_none_without_creating_directories() {
        let temp = TempDir::new("missing");
        let store = SshRecordFile::in_root(&temp.0);
        let machine = MachineId::new_v4();
        assert_eq!(store.load(machine).unwrap(), None);
        assert!(!temp.0.join("ssh-connections").exists());
    }

    #[test]
    /// 保存后可回读，第二次保存原子替换旧内容，目录里不留下临时文件。
    fn save_and_load_round_trip_replaces_atomically() {
        let temp = TempDir::new("roundtrip");
        let store = SshRecordFile::in_root(&temp.0);
        let machine = MachineId::new_v4();
        store.save(machine, &record()).unwrap();
        assert_eq!(store.load(machine).unwrap(), Some(record()));

        let mut updated = record();
        updated.username = "builder".to_owned();
        updated.endpoint = Some(endpoint(2200));
        store.save(machine, &updated).unwrap();
        assert_eq!(store.load(machine).unwrap(), Some(updated));

        let entries: Vec<_> = fs::read_dir(temp.0.join("ssh-connections"))
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(entries, vec![format!("{}.json", machine.canonical())]);
    }

    #[test]
    /// 损坏记录必须被报告并保留原文件，不能被静默覆盖成默认值。
    fn corrupt_record_is_reported_and_preserved() {
        let temp = TempDir::new("corrupt");
        let store = SshRecordFile::in_root(&temp.0);
        let machine = MachineId::new_v4();
        let directory = temp.0.join("ssh-connections");
        fs::create_dir_all(&directory).unwrap();
        let path = directory.join(format!("{}.json", machine.canonical()));
        fs::write(&path, b"{ not json").unwrap();
        let error = store.load(machine).unwrap_err();
        assert_eq!(error.code(), StoreErrorCode::Corrupt);
        assert_eq!(fs::read(&path).unwrap(), b"{ not json");
    }

    #[test]
    /// 更高版本由产品拒绝，不按旧结构猜测字段。
    fn future_schema_is_rejected() {
        let temp = TempDir::new("schema");
        let store = SshRecordFile::in_root(&temp.0);
        let machine = MachineId::new_v4();
        let directory = temp.0.join("ssh-connections");
        fs::create_dir_all(&directory).unwrap();
        let path = directory.join(format!("{}.json", machine.canonical()));
        let mut future = record();
        future.schema = SSH_RECORD_SCHEMA + 1;
        fs::write(&path, serde_json::to_vec(&future).unwrap()).unwrap();
        let error = store.load(machine).unwrap_err();
        assert_eq!(error.code(), StoreErrorCode::IncompatibleFormat);
    }

    #[test]
    /// 旧格式（只缺会话字段）仍可读取；检测结果与登录确认不进入记录。
    fn legacy_schema_without_session_fields_is_readable() {
        let temp = TempDir::new("legacy");
        let store = SshRecordFile::in_root(&temp.0);
        let machine = MachineId::new_v4();
        let directory = temp.0.join("ssh-connections");
        fs::create_dir_all(&directory).unwrap();
        let path = directory.join(format!("{}.json", machine.canonical()));
        let legacy = serde_json::json!({
            "schema": 1,
            "enabled": true,
            "endpoint": {"source": "nat_loopback_forward", "host": "127.0.0.1", "port": 2222},
            "username": "developer",
            "host_key": {"fingerprint": FINGERPRINT, "confirmed_at": 10},
            "persistence": "persistent",
            "last_probe": {"at": 1, "elapsed_ms": 9, "outcome": {"kind": "ssh_service", "banner": "SSH-2.0-Legacy"}},
            "login_confirmed_at": 2
        });
        fs::write(&path, serde_json::to_vec(&legacy).unwrap()).unwrap();
        let loaded = store.load(machine).unwrap().unwrap();
        assert!(loaded.schema_supported());
        assert_eq!(loaded.endpoint.as_ref().unwrap().port, 2222);
        assert!(loaded.host_key.is_some());
    }

    #[test]
    /// 超大文件在读取内容前就被拒绝，避免异常文件进入内存。
    fn oversized_record_is_rejected_before_reading() {
        let temp = TempDir::new("oversize");
        let store = SshRecordFile::in_root(&temp.0);
        let machine = MachineId::new_v4();
        let directory = temp.0.join("ssh-connections");
        fs::create_dir_all(&directory).unwrap();
        let path = directory.join(format!("{}.json", machine.canonical()));
        fs::write(&path, vec![b'x'; (MAX_RECORD_BYTES + 1) as usize]).unwrap();
        let error = store.load(machine).unwrap_err();
        assert_eq!(error.code(), StoreErrorCode::Corrupt);
        assert!(error.message().contains("超过 16 KiB"));
    }

    #[test]
    /// 目标是目录或链接时既不写入也不删除用户内容。
    fn non_file_target_is_refused() {
        let temp = TempDir::new("directory");
        let store = SshRecordFile::in_root(&temp.0);
        let machine = MachineId::new_v4();
        let directory = temp.0.join("ssh-connections");
        fs::create_dir_all(&directory).unwrap();
        let path = directory.join(format!("{}.json", machine.canonical()));
        fs::create_dir(&path).unwrap();
        assert!(store.load(machine).is_err());
        assert!(store.save(machine, &record()).is_err());
        assert!(path.is_dir());
    }

    #[test]
    /// 只对声明端点做一次检测；SSH 标识被识别为服务应答。
    fn ssh_banner_is_recognised() {
        let (port, handle) = serve_once(b"SSH-2.0-TaoVM-Fixture\r\n", Duration::from_millis(20));
        let outcome = TcpSshProbe::with_budget(Duration::from_millis(400))
            .probe(&endpoint(port), &CancelToken::new());
        handle.join().unwrap();
        match outcome {
            SshProbeOutcome::SshService { banner } => {
                assert_eq!(banner, "SSH-2.0-TaoVM-Fixture");
            }
            other => panic!("expected an SSH banner, got {other:?}"),
        }
    }

    #[test]
    /// 端口有应答但不是 SSH 协议时保持非就绪，不能算作可用连接。
    fn non_ssh_banner_is_not_accepted() {
        let (port, handle) = serve_once(b"HTTP/1.1 200 OK\r\n", Duration::from_millis(20));
        let outcome = TcpSshProbe::with_budget(Duration::from_millis(400))
            .probe(&endpoint(port), &CancelToken::new());
        handle.join().unwrap();
        match outcome {
            SshProbeOutcome::NotSsh { preview } => assert!(preview.starts_with("HTTP/1.1")),
            other => panic!("expected NotSsh, got {other:?}"),
        }
    }

    #[test]
    /// 对端保持连接但不发送标识时必须报告超时，而不是空成功。
    fn silent_server_times_out() {
        let (port, handle) = serve_once(b"", Duration::from_millis(300));
        let outcome = TcpSshProbe::with_budget(Duration::from_millis(150))
            .probe(&endpoint(port), &CancelToken::new());
        handle.join().unwrap();
        assert_eq!(outcome, SshProbeOutcome::TimedOut);
    }

    #[test]
    /// 端口关闭属于未连通；结果分类必须明确，且绝不等于 SSH 应答。
    fn closed_port_is_not_ssh() {
        let port = {
            let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
            listener.local_addr().unwrap().port()
        };
        let outcome = TcpSshProbe::with_budget(Duration::from_millis(300))
            .probe(&endpoint(port), &CancelToken::new());
        assert!(!outcome.is_ssh_service());
        assert!(!matches!(outcome, SshProbeOutcome::NotSsh { .. }));
    }

    #[test]
    /// 已取消时立即返回取消结果，不建立连接。
    fn cancelled_token_short_circuits() {
        let cancel = CancelToken::new();
        cancel.cancel();
        let outcome =
            TcpSshProbe::with_budget(Duration::from_millis(300)).probe(&endpoint(9), &cancel);
        assert_eq!(outcome, SshProbeOutcome::Cancelled);
    }

    #[test]
    /// 对端首行是外来输入：控制字符被移除后再进入界面或日志。
    fn banner_control_characters_are_stripped() {
        let (port, handle) = serve_once(b"SSH-2.0-Evil\x1b[31m\r\n", Duration::from_millis(20));
        let outcome = TcpSshProbe::with_budget(Duration::from_millis(400))
            .probe(&endpoint(port), &CancelToken::new());
        handle.join().unwrap();
        match outcome {
            SshProbeOutcome::SshService { banner } => {
                assert!(!banner.contains('\u{1b}'));
                assert!(banner.starts_with("SSH-2.0-Evil"));
            }
            other => panic!("expected an SSH banner, got {other:?}"),
        }
    }

    #[test]
    /// 检测线程只被当前用例使用；夹具退出后不再有监听端口。
    fn probe_never_scans_other_ports() {
        // 该用例用「只接受一次连接」的夹具，第二个探测必须得到未连通结果。
        let (port, handle) = serve_once(b"SSH-2.0-One-Shot\r\n", Duration::from_millis(10));
        let probe = TcpSshProbe::with_budget(Duration::from_millis(200));
        let first = probe.probe(&endpoint(port), &CancelToken::new());
        handle.join().unwrap();
        assert!(first.is_ssh_service());
        let second = probe.probe(&endpoint(port), &CancelToken::new());
        assert!(!second.is_ssh_service());
    }

    /// 记录写入必须完成目录创建与文件落盘，而不是只返回成功。
    #[test]
    fn save_creates_the_record_directory_once() {
        let temp = TempDir::new("create");
        let store = SshRecordFile::in_root(&temp.0);
        let machine = MachineId::new_v4();
        store.save(machine, &record()).unwrap();
        assert!(temp.0.join("ssh-connections").is_dir());
        assert!(store.load(machine).unwrap().is_some());
    }
}
