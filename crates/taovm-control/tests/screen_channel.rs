// @author kongweiguang

//! P16b 屏幕与键鼠写入权的端到端验证。
//!
//! 这里跑的是真实的一段链路：真实管理器（独占数据根 + SQLite）、真实命名管道、
//! 真实握手与配对、真实 `taovm-control` 分发。**唯一**的替身是控制台端口：
//! 它用内存里的合成画面代替 QMP，因此不需要虚拟机、QEMU、来宾或真实桌面。
//!
//! 为什么这仍然是端到端而不是单测：被验证的是接入方真正走的路径——帧上限、
//! 写入权令牌、连接断开释放、用户接管后的读写差别，全部经由管道上的 JSON 帧。
//! 真实 QMP 一侧（PPM 解析、输入闸门、按键账本）由 `taovm-console` 自己的测试
//! 覆盖，本文件不重复也不假装覆盖。
//!
//! 所有目录都在本次 `%TEMP%` 子目录内创建，`Drop` 只删除自己建的那个子目录；
//! 不读取默认数据根、真实机器、真实授权或任何宿主设置。

use std::{
    sync::{Arc, Mutex},
    time::Duration,
};
use taovm_application::{
    CancelToken, ConsoleAiInput, ConsoleControl, ConsoleControlResult, ConsoleFrame,
    ConsoleFrameInfo, ConsoleSessionStatus, ServiceError,
};
use taovm_control::{
    ClientIdentity, ControlClient, ControlError, ControlOp, HostConsole, HostOptions,
    IdentityOptions, ManagerHost, ScreenCoordinator, ScreenPort, codes, identity,
};
use taovm_domain::MachineId;
use taovm_manager::Manager;

mod support {
    /// 一个隔离的临时根：数据根、客户端身份目录和可回收的子目录。
    pub struct TempRoot {
        pub root: std::path::PathBuf,
    }

    impl TempRoot {
        /// 每个用例一个唯一目录，互不影响，也不与上一次运行共享状态。
        pub fn new(label: &str) -> Self {
            let unique = uuid::Uuid::new_v4();
            let root = std::env::temp_dir().join(format!("taovm-p16b-{label}-{unique}"));
            std::fs::create_dir_all(&root).expect("create temp root");
            Self { root }
        }

        /// 数据根（管理器独占）。
        pub fn data(&self) -> std::path::PathBuf {
            self.root.join("data")
        }

        /// 某个客户端名称的身份目录。
        pub fn home(&self, name: &str) -> std::path::PathBuf {
            self.root.join("home").join(name)
        }
    }

    impl Drop for TempRoot {
        /// 只删除本用例创建的子目录；失败不影响测试结论。
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }
}

use support::TempRoot;

/// 合成控制台：一块固定尺寸的屏幕、一个会话代次，以及会真实记录命令的端口。
///
/// 它刻意不实现 P10 的输入闸门：闸门属于 `taovm-console`，在那里有专门测试。
/// 这里只需要“端口接受命令”和“端口拒绝命令”两种结果，用来观察控制面自己的
/// 释放与拒绝行为。
struct SyntheticConsole {
    session: u64,
    generation: u64,
    width: u32,
    height: u32,
    /// 为 true 时画面像素接近随机，用来验证“截图应答可以超过协议帧上限”。
    noisy: bool,
    /// 最近一次交付的帧序号。真实门面在取帧后把最新帧存进门面状态，
    /// 状态读取看到的就是这一帧；合成控制台必须做同样的事，否则“截图后取权”
    /// 会永远拿到一个不存在的帧。
    seq: Mutex<u64>,
    /// 控制台是否持有焦点。真实门面在 `FocusGained`/`FocusLost` 后改这个值，
    /// 控制面的输入前置校验会读它；合成实现必须同样生效。
    focus: Mutex<bool>,
    /// AI 是否持写入权。控制面用 `ai_write_allowed` 判定能不能写，
    /// 所以合成控制台必须真的记住 `AiClaim`/`AiRelease`。
    ai_authority: Mutex<bool>,
    /// 当前授权世代；`AiRelease` 只有匹配才能清。
    ai_grant: Mutex<u64>,
    /// 用户是否已接管（真实控制台会在本地输入时置位）。
    taken_over: Mutex<bool>,
    /// 当前画面的像素校验和。取帧与状态读取必须给同一个值，否则控制面
    /// 无法判定“还是不是那张画面”，会把每次输入都当成画面已变。
    checksum: Mutex<u64>,
    /// 收到的命令名，用来断言释放路径真的走到了端口。
    events: Mutex<Vec<String>>,
}

impl SyntheticConsole {
    fn new(width: u32, height: u32, noisy: bool) -> Arc<Self> {
        Arc::new(Self {
            session: 11,
            generation: 4,
            width,
            height,
            noisy,
            seq: Mutex::new(0),
            focus: Mutex::new(false),
            ai_authority: Mutex::new(false),
            ai_grant: Mutex::new(0),
            taken_over: Mutex::new(false),
            checksum: Mutex::new(7),
            events: Mutex::new(Vec::new()),
        })
    }

    fn seq(&self) -> u64 {
        self.seq.lock().map(|seq| *seq).unwrap_or_default()
    }

    fn checksum(&self) -> u64 {
        self.checksum.lock().map(|value| *value).unwrap_or_default()
    }

    /// 让合成控制台进入“用户已接管”状态，模拟用户在窗口里动手。
    fn user_takes_over(&self) {
        if let Ok(mut authority) = self.ai_authority.lock() {
            *authority = false;
        }
        if let Ok(mut taken) = self.taken_over.lock() {
            *taken = true;
        }
    }

    /// 模拟“屏幕内容变了”：像素校验和随之变化，但会话与尺寸不变。
    /// 这正是控制面必须拒绝旧坐标的情形——同一代次里画面已经不同。
    fn change_pixels(&self) {
        if let Ok(mut checksum) = self.checksum.lock() {
            *checksum += 1;
        }
    }

    fn events(&self) -> Vec<String> {
        self.events
            .lock()
            .map(|events| events.clone())
            .unwrap_or_default()
    }
}

impl ScreenPort for SyntheticConsole {
    /// 目标机器不需要真实存在：控制台端口是唯一的目标事实来源。
    fn target(&self, _machine: MachineId) -> Result<taovm_control::MachineTarget, ServiceError> {
        Ok(taovm_control::MachineTarget {
            name: "合成控制台".to_owned(),
            state: "running".to_owned(),
            state_label: "运行中".to_owned(),
            generation: self.generation,
        })
    }

    fn status(&self, machine: MachineId) -> Result<ConsoleSessionStatus, ServiceError> {
        let mut status = ConsoleSessionStatus::absent(machine, "合成控制台");
        status.session = self.session;
        status.attached = true;
        // `absent()` 把原因写在 `ended` 里；合成控制台是“活”的，必须清掉，
        // 否则控制面会把它当成已结束的会话（那正是生产代码要拒绝的情形）。
        status.ended = None;
        status.phase = "合成阶段".to_owned();
        status.absolute_pointer = true;
        status.watching = true;
        status.local_window = true;
        status.focus_owned = self.focus.lock().map(|focus| *focus).unwrap_or(false);
        status.ai_authority = self
            .ai_authority
            .lock()
            .map(|authority| *authority)
            .unwrap_or(false);
        status.ai_grant = self.ai_grant.lock().map(|grant| *grant).unwrap_or(0);
        status.taken_over = self.taken_over.lock().map(|taken| *taken).unwrap_or(false);
        status.ai_write_allowed = status.ai_authority && !status.taken_over;
        if self.seq() > 0 {
            status.frame = Some(ConsoleFrameInfo {
                schema: 1,
                session: self.session,
                seq: self.seq(),
                width: self.width,
                height: self.height,
                bytes: u64::from(self.width) * u64::from(self.height) * 3,
                checksum: self.checksum(),
                captured_unix_ms: now_ms(),
            });
        }
        Ok(status)
    }

    /// 每次取帧都推进序号，模拟“按需采集新帧”。
    fn capture(
        &self,
        _machine: MachineId,
        session: u64,
        after_seq: u64,
        _timeout_ms: u64,
    ) -> Result<Option<ConsoleFrame>, ServiceError> {
        if session != self.session {
            return Ok(None);
        }
        let seq = after_seq + 1;
        if let Ok(mut current) = self.seq.lock() {
            *current = seq;
        }
        let mut pixels = vec![0u8; (self.width as usize) * (self.height as usize) * 3];
        if self.noisy {
            // 线性同余序列：确定、无依赖、不可压缩，保证 PNG 一定很大。
            let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
            for byte in pixels.iter_mut() {
                state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
                *byte = (state >> 33) as u8;
            }
        }
        Ok(Some(ConsoleFrame {
            info: ConsoleFrameInfo {
                schema: 1,
                session: self.session,
                seq,
                width: self.width,
                height: self.height,
                bytes: pixels.len() as u64,
                checksum: self.checksum(),
                captured_unix_ms: now_ms(),
            },
            pixels: pixels.into(),
        }))
    }

    /// 记录命令；所有命令都成功，因此释放回执应当被确认。
    fn control(
        &self,
        _machine: MachineId,
        _session: u64,
        control: ConsoleControl,
    ) -> Result<ConsoleControlResult, ServiceError> {
        let name = match &control {
            ConsoleControl::SetViewport { .. } => "viewport",
            ConsoleControl::SetAiViewport { .. } => "ai_viewport",
            ConsoleControl::FocusGained => "focus_gained",
            ConsoleControl::FocusLost => "focus_lost",
            ConsoleControl::AiClaim => "ai_claim",
            ConsoleControl::AiRelease { .. } => "ai_release",
            ConsoleControl::PointerMove { .. } => "pointer_move",
            ConsoleControl::PointerPress { .. } => "pointer_press",
            ConsoleControl::PointerRelease { .. } => "pointer_release",
            ConsoleControl::Wheel { .. } => "wheel",
            ConsoleControl::NamedKey { .. } => "named_key",
            ConsoleControl::Combo { .. } => "combo",
            ConsoleControl::Text { .. } => "text",
            ConsoleControl::ReleaseAll => "release_all",
            ConsoleControl::Ai(inner) => match &inner {
                ConsoleAiInput::PointerMove { .. } => "pointer_move",
                ConsoleAiInput::PointerPress { .. } => "pointer_press",
                ConsoleAiInput::PointerRelease { .. } => "pointer_release",
                ConsoleAiInput::Wheel { .. } => "wheel",
                ConsoleAiInput::Text { .. } => "text",
                ConsoleAiInput::NamedKey { .. } => "named_key",
                ConsoleAiInput::Combo { .. } => "combo",
            },
            _ => "other",
        };
        if let Ok(mut events) = self.events.lock() {
            events.push(name.to_owned());
        }
        match &control {
            ConsoleControl::AiClaim => {
                if let Ok(mut authority) = self.ai_authority.lock() {
                    *authority = true;
                }
                if let Ok(mut grant) = self.ai_grant.lock() {
                    *grant = grant.saturating_add(1).max(1);
                }
            }
            ConsoleControl::AiRelease { grant } => {
                // 过期世代不生效：模拟真实控制台的世代判定。
                let current = self.ai_grant.lock().map(|value| *value).unwrap_or(0);
                if *grant != 0 && *grant == current {
                    if let Ok(mut authority) = self.ai_authority.lock() {
                        *authority = false;
                    }
                    if let Ok(mut grant) = self.ai_grant.lock() {
                        *grant = 0;
                    }
                }
            }
            ConsoleControl::FocusGained => {
                if let Ok(mut focus) = self.focus.lock() {
                    *focus = true;
                }
            }
            ConsoleControl::FocusLost => {
                if let Ok(mut focus) = self.focus.lock() {
                    *focus = false;
                }
            }
            _ => {}
        }
        Ok(ConsoleControlResult {
            status: ConsoleSessionStatus::absent(MachineId::new_v4(), "合成"),
            ai_grant: self.ai_grant.lock().map(|grant| *grant).unwrap_or(0),
            pointer_guest: Some((10, 20)),
            typed_strokes: None,
            screenshot: None,
        })
    }
}

/// 墙钟毫秒。测试只用它构造“刚刚采到的帧”，不做时限断言。
fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis() as u64)
        .unwrap_or_default()
}

/// 启动一个真实管理器与真实管道，只把控制台端口换成合成实现。
struct Hosted {
    console: HostConsole,
    task: tokio::task::JoinHandle<Result<(), ControlError>>,
    port: Arc<SyntheticConsole>,
    root: TempRoot,
}

async fn start_host(root: TempRoot, port: Arc<SyntheticConsole>) -> Hosted {
    let manager = Manager::open(root.data()).expect("open manager");
    let options = HostOptions {
        data_root: root.data(),
        notices: manager.startup_notices(),
        output: Arc::new(|_line: &str| {}),
    };
    let coordinator = Arc::new(ScreenCoordinator::new(port.clone()));
    let host =
        ManagerHost::open_with_screen(options, manager.backend(), coordinator).expect("open host");
    let console = host.console();
    let task = tokio::spawn(host.run());
    // 管理器先 claim 管道再开始 accept；用一个请求把等待变成可观察的事实。
    let probe = client_for(&root, "ready-probe");
    for _ in 0..200 {
        match probe
            .call(
                ControlOp::VmList,
                serde_json::Value::Null,
                CancelToken::new(),
            )
            .await
        {
            Ok(_) => break,
            Err(error)
                if matches!(
                    error.code(),
                    codes::PAIRING_REQUIRED | codes::AI_CONTROL_STOPPED
                ) =>
            {
                break;
            }
            Err(_) => tokio::time::sleep(Duration::from_millis(25)).await,
        }
    }
    console.enable();
    Hosted {
        console,
        task,
        port,
        root,
    }
}

/// 加载或创建一份客户端身份（不打开连接）。
fn identity_for(root: &TempRoot, name: &str) -> ClientIdentity {
    ClientIdentity::load_or_create(&IdentityOptions::new(
        root.home(name),
        identity::KIND_MCP,
        name,
    ))
    .expect("identity")
}

fn client_for(root: &TempRoot, name: &str) -> ControlClient {
    ControlClient::new(
        &root.data(),
        identity_for(root, name),
        Duration::from_secs(20),
    )
    .expect("client")
}

/// 通过用户通道完成一次配对。配对必须由本机用户批准，客户端不能自批。
async fn pair(root: &TempRoot, console: &HostConsole, name: &str) -> ControlClient {
    let pairing = client_for(root, name);
    let (code_tx, mut code_rx) = tokio::sync::mpsc::unbounded_channel::<String>();
    let task = tokio::spawn(async move {
        pairing
            .pair(|code| {
                let _ = code_tx.send(code.to_owned());
            })
            .await
    });
    let code = tokio::time::timeout(Duration::from_secs(10), code_rx.recv())
        .await
        .expect("pairing code arrives")
        .expect("pairing code");
    let report = console.approve(&code);
    assert!(report.contains("已批准"), "approval report: {report}");
    tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .expect("pair future finishes")
        .expect("pair task")
        .expect("pairing succeeded");
    client_for(root, name)
}

/// 停掉宿主并等待关闭完成，确认没有残留的 accept 任务。
async fn stop_host(host: Hosted) {
    let Hosted {
        console,
        task,
        port,
        root,
    } = host;
    console.request_shutdown();
    let _ = tokio::time::timeout(Duration::from_secs(10), task).await;
    drop(port);
    drop(root);
}

/// 取一帧并返回 (会话, 帧序号)。所有写入路径都从这张图开始。
async fn capture(client: &ControlClient, vm: &str) -> (u64, u64) {
    let data = client
        .call(
            ControlOp::ScreenCapture,
            serde_json::json!({"vm_id": vm, "timeout_ms": 200}),
            CancelToken::new(),
        )
        .await
        .expect("capture");
    let frame = data.get("frame").expect("frame");
    (
        frame["session"].as_u64().expect("session"),
        frame["seq"].as_u64().expect("seq"),
    )
}

/// 取权并保留取权连接。返回 (令牌, 租约标识, 持有句柄)。
///
/// 持有句柄必须活到用例结束：丢掉它就关闭连接，管理器会立即交回写入权。
async fn claim(
    client: &ControlClient,
    vm: &str,
    session: u64,
    frame_seq: u64,
) -> (String, String, taovm_control::LeaseHold) {
    let (data, hold) = client
        .claim_and_hold(
            serde_json::json!({
                "vm_id": vm,
                "frame_seq": frame_seq,
                "expect_session": session,
            }),
            CancelToken::new(),
        )
        .await
        .expect("claim");
    (
        data["lease_token"].as_str().expect("token").to_owned(),
        data["lease"]["lease_id"]
            .as_str()
            .expect("lease id")
            .to_owned(),
        hold,
    )
}

fn vm_id() -> String {
    MachineId::new_v4().canonical()
}

/// 观察与截图走真实管道；截图应答可以超过 128 KiB 的协议帧上限，而
/// `screen_state` 仍然必须落在普通上限内（它不含像素）。
#[tokio::test]
async fn capture_carries_a_large_png_while_state_stays_small() {
    let root = TempRoot::new("capture");
    // 800x600 的不可压缩画面约 1.4 MB PNG、base64 近 1.9 MB：远超 128 KiB，
    // 只在 `screen_capture` 的一次性上限之内。
    let port = SyntheticConsole::new(800, 600, true);
    let host = start_host(root, port).await;
    let client = pair(&host.root, &host.console, "codex").await;
    let vm = vm_id();

    let state = client
        .call(
            ControlOp::ScreenState,
            serde_json::json!({"vm_id": vm}),
            CancelToken::new(),
        )
        .await
        .expect("state");
    assert_eq!(state["session"].as_u64(), Some(11));
    assert_eq!(state["absolute_pointer"].as_bool(), Some(true));
    assert_eq!(state["pixel_source"].as_str(), Some("qmp_screendump_ppm"));
    assert_eq!(state["verified_guest_pixels"].as_bool(), Some(false));
    assert!(state.get("writer").is_none(), "no lease is held yet");

    let data = client
        .call(
            ControlOp::ScreenCapture,
            serde_json::json!({"vm_id": vm, "timeout_ms": 200}),
            CancelToken::new(),
        )
        .await
        .expect("capture");
    assert_eq!(data["frame"]["width"].as_u64(), Some(800));
    assert_eq!(data["frame"]["height"].as_u64(), Some(600));
    assert_eq!(data["image"]["mime"].as_str(), Some("image/png"));
    let bytes = data["image"]["bytes"].as_u64().expect("bytes");
    assert!(
        bytes > 128 * 1024,
        "the fixture must exceed the protocol frame bound, got {bytes}"
    );
    let encoded = data["image"]["base64"].as_str().expect("base64");
    assert!(
        encoded.len() > taovm_control::MAX_FRAME_BYTES,
        "encoded length {} must exceed the protocol frame bound",
        encoded.len()
    );
    stop_host(host).await;
}

/// 局部截图经过真实管道：只返回区域尺寸的 PNG，帧标记仍是原图（可用于取权），
/// 越界与坐标溢出明确拒绝，且用户接管期间仍可用（与 screen_capture 同为只读）。
#[tokio::test]
async fn region_capture_returns_only_the_region_and_keeps_original_frame_identity() {
    use base64::Engine as _;

    let root = TempRoot::new("region");
    let port = SyntheticConsole::new(64, 48, false);
    let host = start_host(root, port).await;
    let client = pair(&host.root, &host.console, "codex").await;
    let vm = vm_id();

    let data = client
        .call(
            ControlOp::ScreenRegion,
            serde_json::json!({
                "vm_id": vm,
                "x": 10,
                "y": 5,
                "width": 20,
                "height": 15,
                "timeout_ms": 200,
            }),
            CancelToken::new(),
        )
        .await
        .expect("region capture");
    // 原图标记仍是完整画面：会话/序号/尺寸/校验和与 screen_capture 同义。
    assert_eq!(data["frame"]["session"].as_u64(), Some(11));
    assert_eq!(data["frame"]["width"].as_u64(), Some(64));
    assert_eq!(data["frame"]["height"].as_u64(), Some(48));
    assert_eq!(data["frame"]["screen"].as_u64(), Some(0));
    assert!(data["frame"]["seq"].as_u64().unwrap_or(0) > 0);
    // 区域矩形与输出 PNG 尺寸一致，PNG 只含该区域。
    assert_eq!(data["region"]["x"].as_u64(), Some(10));
    assert_eq!(data["region"]["y"].as_u64(), Some(5));
    assert_eq!(data["region"]["width"].as_u64(), Some(20));
    assert_eq!(data["region"]["height"].as_u64(), Some(15));
    assert_eq!(data["image"]["mime"].as_str(), Some("image/png"));
    let png = base64::engine::general_purpose::STANDARD
        .decode(data["image"]["base64"].as_str().expect("base64"))
        .expect("valid base64");
    assert_eq!(data["image"]["bytes"].as_u64(), Some(png.len() as u64));
    let width = u32::from_be_bytes([png[16], png[17], png[18], png[19]]);
    let height = u32::from_be_bytes([png[20], png[21], png[22], png[23]]);
    assert_eq!((width, height), (20, 15));

    // 越界与 u32 相加溢出：明确 INVALID_REQUEST，不夹取、不缩放。
    let out_of_bounds = client
        .call(
            ControlOp::ScreenRegion,
            serde_json::json!({
                "vm_id": vm,
                "x": 60,
                "y": 0,
                "width": 5,
                "height": 1,
            }),
            CancelToken::new(),
        )
        .await
        .expect_err("out of bounds must be refused");
    assert_eq!(out_of_bounds.code(), codes::INVALID_REQUEST);
    assert!(out_of_bounds.message().contains("越界"), "{out_of_bounds}");
    let overflow = client
        .call(
            ControlOp::ScreenRegion,
            serde_json::json!({
                "vm_id": vm,
                "x": u32::MAX,
                "y": 0,
                "width": 1,
                "height": 1,
            }),
            CancelToken::new(),
        )
        .await
        .expect_err("overflow must be refused");
    assert_eq!(overflow.code(), codes::INVALID_REQUEST);
    assert!(overflow.message().contains("溢出"), "{overflow}");

    // 用户接管期间截图类只读操作仍可用，区域截图同样不被停掉。
    host.console.takeover();
    client
        .call(
            ControlOp::ScreenRegion,
            serde_json::json!({
                "vm_id": vm,
                "x": 0,
                "y": 0,
                "width": 8,
                "height": 8,
                "timeout_ms": 200,
            }),
            CancelToken::new(),
        )
        .await
        .expect("region capture while paused");
    stop_host(host).await;
}

/// 唯一写入权：第二个客户端只能观察；持有连接断开后写入权立即释放。
#[tokio::test]
async fn only_one_client_writes_and_disconnecting_releases_the_lease() {
    let root = TempRoot::new("writer");
    let port = SyntheticConsole::new(64, 48, false);
    let host = start_host(root, port).await;
    let first = pair(&host.root, &host.console, "codex").await;
    let second = pair(&host.root, &host.console, "claude").await;
    let vm = vm_id();

    let (session, frame_seq) = capture(&first, &vm).await;
    let (token, lease_id, hold) = claim(&first, &vm, session, frame_seq).await;

    // 第二个客户端可以观察，但不能取权。
    let state = second
        .call(
            ControlOp::ScreenState,
            serde_json::json!({"vm_id": vm}),
            CancelToken::new(),
        )
        .await
        .expect("observe");
    assert_eq!(
        state["writer"]["lease_id"].as_str(),
        Some(lease_id.as_str())
    );
    assert_eq!(state["writer"]["held_by_caller"].as_bool(), Some(false));
    let error = second
        .call(
            ControlOp::InputClaim,
            serde_json::json!({
                "vm_id": vm,
                "frame_seq": frame_seq,
                "expect_session": session,
                "hold": true,
            }),
            CancelToken::new(),
        )
        .await
        .expect_err("second client must be refused");
    assert_eq!(error.code(), codes::WRITER_LEASE_HELD);

    // 持有者可以写入。
    first
        .call(
            ControlOp::MouseClick,
            serde_json::json!({
                "vm_id": vm,
                "lease_token": token,
                "session": session,
                "frame_seq": frame_seq,
                "x": 10,
                "y": 20,
            }),
            CancelToken::new(),
        )
        .await
        .expect("click");
    assert!(
        host.port
            .events()
            .iter()
            .any(|event| event == "pointer_press")
    );

    // 断开持有连接：管理器在连接结束时交回写入权，不需要等空闲超时。
    drop(hold);
    let mut released = false;
    for _ in 0..100 {
        let state = second
            .call(
                ControlOp::ScreenState,
                serde_json::json!({"vm_id": vm}),
                CancelToken::new(),
            )
            .await
            .expect("observe");
        if state.get("writer").is_none() {
            released = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        released,
        "the lease must be released when the holder disconnects"
    );
    assert!(host.port.events().iter().any(|event| event == "ai_release"));
    stop_host(host).await;
}

/// 用户接管：写入被拒绝，观察与截图仍可用，交回写入权仍然被允许。
#[tokio::test]
async fn takeover_blocks_writes_but_keeps_observation_and_release() {
    let root = TempRoot::new("takeover");
    let port = SyntheticConsole::new(64, 48, false);
    let host = start_host(root, port).await;
    let client = pair(&host.root, &host.console, "codex").await;
    let vm = vm_id();

    let (session, frame_seq) = capture(&client, &vm).await;
    let (token, _lease_id, _hold) = claim(&client, &vm, session, frame_seq).await;
    host.console.takeover();

    // 写入被拒绝。
    let error = client
        .call(
            ControlOp::KeyPress,
            serde_json::json!({
                "vm_id": vm,
                "lease_token": token,
                "session": session,
                "frame_seq": frame_seq,
                "key": "return",
            }),
            CancelToken::new(),
        )
        .await
        .expect_err("write must be refused after takeover");
    assert_eq!(error.code(), codes::AI_CONTROL_STOPPED);

    // 观察仍然可用。
    let state = client
        .call(
            ControlOp::ScreenState,
            serde_json::json!({"vm_id": vm}),
            CancelToken::new(),
        )
        .await
        .expect("observe while paused");
    assert_eq!(state["session"].as_u64(), Some(11));
    client
        .call(
            ControlOp::ScreenCapture,
            serde_json::json!({"vm_id": vm, "timeout_ms": 200}),
            CancelToken::new(),
        )
        .await
        .expect("capture while paused");

    // 交回写入权在接管期间仍然允许：否则用户只能等超时。
    client
        .call(
            ControlOp::InputRelease,
            serde_json::json!({"vm_id": vm}),
            CancelToken::new(),
        )
        .await
        .expect("release while paused");

    // 恢复后写入能力仍然要求在“当前帧”上重新取权，旧租约已经不存在。
    host.console.resume_control();
    let error = client
        .call(
            ControlOp::KeyPress,
            serde_json::json!({
                "vm_id": vm,
                "lease_token": token,
                "session": session,
                "frame_seq": frame_seq,
                "key": "return",
            }),
            CancelToken::new(),
        )
        .await
        .expect_err("the old token is gone");
    assert_eq!(error.code(), codes::WRITER_LEASE_REQUIRED);
    stop_host(host).await;
}

/// 同一代次里画面变了的旧坐标必须被拒绝，并撤销写入权。
#[tokio::test]
async fn a_changed_screen_refuses_the_old_coordinates() {
    let root = TempRoot::new("changed");
    let port = SyntheticConsole::new(64, 48, false);
    let host = start_host(root, port).await;
    let client = pair(&host.root, &host.console, "codex").await;
    let vm = vm_id();

    let (session, frame_seq) = capture(&client, &vm).await;
    let (token, _lease_id, _hold) = claim(&client, &vm, session, frame_seq).await;
    // 画面变了（像素校验和变化），会话与尺寸不变。
    host.port.change_pixels();

    let error = client
        .call(
            ControlOp::MouseClick,
            serde_json::json!({
                "vm_id": vm,
                "lease_token": token,
                "session": session,
                "frame_seq": frame_seq,
                "x": 10,
                "y": 20,
            }),
            CancelToken::new(),
        )
        .await
        .expect_err("changed screen must refuse input");
    assert_eq!(error.code(), codes::SCREEN_STALE);
    assert!(
        !host
            .port
            .events()
            .iter()
            .any(|event| event == "pointer_press"),
        "no click may reach the port for a changed screen"
    );
    // 写入权被撤销：重新截图取权才能继续。
    let state = client
        .call(
            ControlOp::ScreenState,
            serde_json::json!({"vm_id": vm}),
            CancelToken::new(),
        )
        .await
        .expect("observe");
    assert!(state.get("writer").is_none());
    let (session, frame_seq) = capture(&client, &vm).await;
    let (_token, _lease_id, _hold) = claim(&client, &vm, session, frame_seq).await;
    client
        .call(
            ControlOp::MouseClick,
            serde_json::json!({
                "vm_id": vm,
                "lease_token": _token,
                "session": session,
                "frame_seq": frame_seq,
                "x": 10,
                "y": 20,
            }),
            CancelToken::new(),
        )
        .await
        .expect("a fresh capture may click");
    stop_host(host).await;
}

/// 本机用户操作立即打断 AI：接管后 AI 写入被拒，租约被撤销，状态可读。
///
/// 真实链路里“用户操作”发生在控制台内部（`ConsoleCore::begin_local_input` 置位
/// `taken_over` 并收回 AI 写入权）；控制台已由 `taovm-console` 的用例覆盖。
/// 这条端到端只验证控制面那一半：它看到 `taken_over` 后必须立刻停手并交回租约。
#[tokio::test]
async fn local_user_takeover_interrupts_ai_input_and_drops_the_lease() {
    let root = TempRoot::new("priority");
    let port = SyntheticConsole::new(64, 48, false);
    let host = start_host(root, port).await;
    let client = pair(&host.root, &host.console, "codex").await;
    let vm = vm_id();

    let (session, frame_seq) = capture(&client, &vm).await;
    let (token, _lease_id, _hold) = claim(&client, &vm, session, frame_seq).await;
    client
        .call(
            ControlOp::MouseClick,
            serde_json::json!({
                "vm_id": vm,
                "lease_token": token,
                "session": session,
                "frame_seq": frame_seq,
                "x": 10,
                "y": 20,
            }),
            CancelToken::new(),
        )
        .await
        .expect("ai click before the user intervenes");

    // 用户在控制台窗口里按了一下：真实实现由控制台自己置位。
    host.port.user_takes_over();

    let error = client
        .call(
            ControlOp::MouseClick,
            serde_json::json!({
                "vm_id": vm,
                "lease_token": token,
                "session": session,
                "frame_seq": frame_seq,
                "x": 30,
                "y": 30,
            }),
            CancelToken::new(),
        )
        .await
        .expect_err("AI must stop as soon as the user acts");
    assert_eq!(error.code(), codes::AI_CONTROL_STOPPED);

    // 观察仍可用，而且能看出“用户接管 + AI 不能写”。
    let state = client
        .call(
            ControlOp::ScreenState,
            serde_json::json!({"vm_id": vm}),
            CancelToken::new(),
        )
        .await
        .expect("observe");
    assert_eq!(state["taken_over"].as_bool(), Some(true));
    assert_eq!(state["can_send_input"].as_bool(), Some(false));
    assert!(state.get("writer").is_none(), "the lease must be gone");
    assert!(
        host.port.events().iter().any(|event| event == "ai_release"),
        "the control plane must hand the authority back"
    );
    stop_host(host).await;
}

/// 撤销授权会同时交回写入权：不能出现“已撤销但仍有人在按键”。
#[tokio::test]
async fn revoking_a_client_also_releases_its_writer_lease() {
    let root = TempRoot::new("revoke");
    let port = SyntheticConsole::new(64, 48, false);
    let host = start_host(root, port).await;
    let held = pair(&host.root, &host.console, "codex").await;
    let observer = pair(&host.root, &host.console, "claude").await;
    let vm = vm_id();

    let (session, frame_seq) = capture(&held, &vm).await;
    let (_token, lease_id, _hold) = claim(&held, &vm, session, frame_seq).await;
    let report = host.console.revoke("all");
    assert!(report.contains("已撤销"), "revoke report: {report}");
    assert!(
        host.port.events().iter().any(|event| event == "ai_release"),
        "revocation must release pressed keys"
    );

    // 被撤销的客户端下一次调用就失败。
    let error = held
        .call(
            ControlOp::ScreenState,
            serde_json::json!({"vm_id": vm}),
            CancelToken::new(),
        )
        .await
        .expect_err("revoked");
    assert_eq!(error.code(), codes::AUTHORIZATION_REVOKED);

    // 租约已经不在了（撤销全部时观察者也被撤销，所以这里只检查状态文本）。
    assert!(!lease_id.is_empty());
    assert!(host.console.status_text().contains("键鼠写入权：无人持有"));
    let _ = observer;
    stop_host(host).await;
}
