// @author kongweiguang

//! Unit tests for the control plane's building blocks.
//!
//! End-to-end behaviour (real pipe, real manager, pairing approval, revocation)
//! lives in `tests/control_channel.rs`; these tests stay small and deterministic
//! so a failure points at one rule.

use super::*;

#[test]
fn auth_proof_binds_both_nonces_and_client() {
    let secret = secret::from_hex(&"11".repeat(32)).unwrap();
    let proof = wire::auth_proof(&secret, "client-a", "n1", "n2").unwrap();
    assert_eq!(proof.len(), 64);
    assert!(wire::proof_matches(&proof, &proof));
    // A different nonce, client or secret must not verify.
    assert!(!wire::proof_matches(
        &proof,
        &wire::auth_proof(&secret, "client-b", "n1", "n2").unwrap()
    ));
    assert!(!wire::proof_matches(
        &proof,
        &wire::auth_proof(&secret, "client-a", "n1", "n3").unwrap()
    ));
    let other = secret::from_hex(&"22".repeat(32)).unwrap();
    assert!(!wire::proof_matches(
        &proof,
        &wire::auth_proof(&other, "client-a", "n1", "n2").unwrap()
    ));
}

#[test]
fn pairing_codes_are_typed_friendly_and_single_shape() {
    let code = secret::new_pairing_code().unwrap();
    assert_eq!(code.len(), 9);
    assert_eq!(code.chars().nth(4), Some('-'));
    assert!(
        code.chars()
            .all(|character| { character == '-' || matches!(character, 'A'..='Z' | '2'..='9') })
    );
    // Ambiguous glyphs are excluded so a code cannot be misread.
    for forbidden in ['I', 'O', '0', '1'] {
        assert!(!code.contains(forbidden));
    }
    assert!(secret::codes_match(
        &code,
        &code.to_lowercase().replace('-', " ")
    ));
    assert!(!secret::codes_match(&code, "AAAA-AAAA"));
}

#[test]
fn hex_round_trips_and_rejects_odd_input() {
    let bytes = [0u8, 1, 0xfe, 0xff];
    let text = secret::to_hex(&bytes);
    assert_eq!(text, "0001feff");
    assert_eq!(secret::from_hex(&text).unwrap().as_slice(), &bytes);
    assert!(secret::from_hex("abc").is_none());
    assert!(secret::from_hex("gg").is_none());
    assert!(secret::from_hex("").is_none());
}

#[test]
fn labels_are_bounded_and_control_characters_removed() {
    let label = wire::normalize_label("  TaoVM\u{0}\n  MCP   服务  ");
    assert_eq!(label, "TaoVM MCP 服务");
    let long = "名".repeat(200);
    assert_eq!(
        wire::normalize_label(&long).chars().count(),
        wire::MAX_LABEL_CHARS
    );
    assert_eq!(wire::normalize_label("\u{7}"), "未命名客户端");
}

#[test]
fn operation_catalogue_is_exact_and_has_no_destructive_entry() {
    // 58 = P15b 的 16 项 + P16b 的 11 项屏幕/输入（含 screen_region）+ P21 的 4 项快照/克隆
    // + P19d 的 5 项应用/窗口 + P11 的 1 项资源查询 + P16 的 5 项来宾命令/终端 + 6 项来宾文件
    // + P15/P16 补全：vm_restart、runtime_list、network_get、tools_status、vm_logs、vm_diagnose
    // + §5.6 远程登录结构化操作 4 项。
    // 清单长度是刻意断言的：新增一个操作必须同时改文档、CLI、MCP 目录与测试，不能
    // 让“顺手多暴露一个”静默通过。
    assert_eq!(ControlOp::ALL.len(), 58);
    for op in ControlOp::ALL {
        assert_eq!(ControlOp::parse(op.wire()), Some(op));
        // Exposed operations are never destructive: those actions stay absent.
        assert!(!op.needs_user_confirmation());
    }
    for withheld in [
        "vm_delete",
        "install_start",
        "install_retry",
        "install_cancel",
        "task_retry",
        "share_mount",
        "share_unmount",
        "host_command",
        // P16b 同样不提供“停止控制台”与文本逃逸口（局部截图已由受控的 screen_region 提供）。
        "console_stop",
        "text_type",
        // P21c：快照只开放列举/受理/取消；恢复、删除与迁移永远需要用户单独确认。
        "snapshot_restore",
        "snapshot_delete",
        "vm_migrate",
        // P19d 不把应用控制扩成关窗、窗口截取或远程改尺寸。
        "app_close",
        "window_capture",
        "window_resize",
    ] {
        assert!(
            ControlOp::parse(withheld).is_none(),
            "{withheld} must not be reachable"
        );
    }
    assert_eq!(ControlOp::parse("VM_LIST"), None);
    // P16：命令与终端属于受控操作，不再是 withheld；它们仍然只在已配对客户端、
    // 已启用入口与未接管时可用。
    for exposed in [
        "screen_region",
        "guest_exec",
        "terminal_create",
        "terminal_write",
        "terminal_read",
        "terminal_close",
        "file_list",
        "file_read",
        "file_write",
        "file_upload",
        "file_download",
        "file_move",
        // P15/P16 矩阵补齐：重启与只读诊断。
        "vm_restart",
        "runtime_list",
        "network_get",
        "tools_status",
        "vm_logs",
        "vm_diagnose",
        "remote_login_status",
        "remote_login_enable",
        "remote_login_verify",
        "remote_login_disable",
    ] {
        assert!(
            ControlOp::parse(exposed).is_some(),
            "{exposed} must be reachable"
        );
    }
    assert!(
        ControlOp::parse("host_command").is_none(),
        "宿主命令永不暴露"
    );
    assert!(
        ControlOp::parse("guest_exec_shell").is_none(),
        "没有整行/shell 逃逸口"
    );
    // 每个 withheld 名字只在发现清单里出现一次：文档与实现用同一份规则。
    for (name, reason) in wire::WITHHELD_OPS {
        assert!(!reason.is_empty(), "{name} must explain why it is withheld");
        assert!(!reason.contains('\n'), "{name} reason must be one line");
        assert!(
            ControlOp::parse(name).is_none(),
            "{name} 不能同时在可调用目录"
        );
    }
    for (name, reason) in wire::UNIMPLEMENTED_OPS {
        assert!(!reason.is_empty(), "{name} must explain the stable gap");
        assert!(!reason.contains('\n'), "{name} reason must be one line");
        assert!(
            ControlOp::parse(name).is_none(),
            "{name} 未实现时不能可调用"
        );
        assert!(
            !wire::WITHHELD_OPS
                .iter()
                .any(|(withheld, _)| *withheld == name),
            "{name} 不能同时归类为 withheld 与 unimplemented"
        );
    }
}

/// 应用工具的参数形状里没有路径/命令，未知字段（包括拼错的 `path`）一律拒绝。
///
/// 这条回归直接锁住“拒绝外来路径”：不是靠提示文本禁止，而是结构上不存在可发送的
/// 路径字段；手工构造一个 `path` 也只能得到 `INVALID_REQUEST`。
#[test]
fn app_arguments_have_no_path_or_command_field() {
    let with_path = serde_json::json!({
        "vm_id": "0f0e4a7e-4f4e-4a5e-9a4d-3c2b1a0f9e8d",
        "bundle": "com.apple.Safari",
        "path": "C:\\Windows\\notepad.exe",
    });
    let error = args::decode::<args::AppLaunchArgs>(with_path).unwrap_err();
    assert_eq!(error.code(), codes::INVALID_REQUEST);
    assert!(
        error.message().contains("path"),
        "the refusal must name the unknown field: {error}"
    );

    let minimal = args::decode::<args::AppLaunchArgs>(serde_json::json!({
        "vm_id": "0f0e4a7e-4f4e-4a5e-9a4d-3c2b1a0f9e8d",
        "bundle": "com.apple.Safari",
    }))
    .unwrap();
    assert_eq!(minimal.mode, None);
    assert_eq!(minimal.wait_ms, None);
    // 附着/聚焦命令也只能携带标识与等待设置。
    assert!(
        args::decode::<args::AppAttachArgs>(serde_json::json!({
            "vm_id": "0f0e4a7e-4f4e-4a5e-9a4d-3c2b1a0f9e8d",
            "bundle": "com.apple.Safari",
            "command": "calc.exe",
        }))
        .is_err()
    );
}

#[test]
fn read_only_set_matches_the_takeover_rule() {
    let mut read_only = 0;
    for op in ControlOp::ALL {
        if op.is_read_only() {
            read_only += 1;
            assert!(
                matches!(
                    op,
                    ControlOp::HostInfo
                        | ControlOp::HostCapabilities
                        | ControlOp::ControlStatus
                        | ControlOp::VmList
                        | ControlOp::VmGet
                        | ControlOp::VmMetrics
                        | ControlOp::TaskList
                        | ControlOp::TaskGet
                        | ControlOp::ImageList
                        | ControlOp::InstallStatus
                        | ControlOp::RuntimeList
                        | ControlOp::NetworkGet
                        | ControlOp::ToolsStatus
                        | ControlOp::VmLogs
                        | ControlOp::VmDiagnose
                        | ControlOp::ScreenState
                        | ControlOp::ScreenCapture
                        | ControlOp::ScreenRegion
                        | ControlOp::SnapshotList
                        // 应用目录与窗口列表只读（用户接管期间仍可观察）。
                        | ControlOp::AppList
                        | ControlOp::WindowList
                        // P16：终端状态与输出只读；提交/写入/关闭是写类动作。
                        | ControlOp::TerminalRead
                        // P16：来宾目录列举与分块读取只读；写入/上传/移动是写类动作。
                        | ControlOp::FileList
                        | ControlOp::FileRead
                        | ControlOp::FileDownload
                        // §5.6：远程登录状态查询与目标 VM 连接验证只读。
                        | ControlOp::RemoteLoginStatus
                        | ControlOp::RemoteLoginVerify
                ),
                "{op:?} unexpectedly read-only"
            );
        }
        // 快照受理与取消是写操作：用户接管后必须停下，不能拿“只是备份”当例外。
        if matches!(op, ControlOp::SnapshotCreate | ControlOp::SnapshotCancel) {
            assert!(!op.is_read_only(), "{op:?} 不能是只读操作");
        }
    }
    // 27 = P15b 的 9 项 + P16b 的 3 项屏幕观察（状态/整帧/局部）+ P21c 的快照列举 +
    // P19d 的应用目录与窗口列表 + P11 的资源查询 + P16 的终端只读 + 3 项文件只读
    // + P15/P16 的 5 项只读诊断 + §5.6 的远程登录状态与验证 2 项。
    assert_eq!(read_only, 27);
    // 接管期间允许的写类操作只有两类“减少控制面自己造成的影响”的动作：交回写入权与
    // 停止自己受理的快照；不能让接管把释放/停止路径也锁死。
    for op in ControlOp::ALL {
        if op.allowed_while_paused() && !op.is_read_only() {
            assert!(
                matches!(op, ControlOp::InputRelease | ControlOp::SnapshotCancel),
                "{op:?} unexpectedly allowed while paused"
            );
        }
    }
    assert!(!ControlOp::MouseClick.allowed_while_paused());
    assert!(ControlOp::InputRelease.allowed_while_paused());
    assert!(ControlOp::SnapshotCancel.allowed_while_paused());
    // 只有截图类操作（整帧与局部）允许超出协议帧上限：其余应答一律受 128 KiB 约束。
    for op in ControlOp::ALL {
        let limit = op.response_limit();
        if matches!(op, ControlOp::ScreenCapture | ControlOp::ScreenRegion) {
            assert_eq!(limit, wire::MAX_CAPTURE_FRAME_BYTES);
        } else {
            assert_eq!(limit, wire::MAX_FRAME_BYTES, "{} limit", op.wire());
        }
    }
}

#[test]
fn only_the_stop_action_survives_a_takeover() {
    // 接管期间写操作一律拒绝，但“停止 AI 自己造成的影响”必须仍然可用；它是写操作
    // （要改运行中的取消令牌），因此不能靠“只读豁免”蒙混过关。
    let mut stop_actions = 0;
    for op in ControlOp::ALL {
        if op.is_stop_action() {
            stop_actions += 1;
            assert_eq!(op, ControlOp::SnapshotCancel);
            assert!(!op.is_read_only(), "停止不是只读操作");
            assert!(!op.needs_user_confirmation());
        }
    }
    assert_eq!(stop_actions, 1);
    // 停止不是“受理更多工作”：创建在接管期间仍必须被拒。
    assert!(!ControlOp::SnapshotCreate.allowed_while_paused());
}

#[test]
fn identity_round_trips_through_dpapi_and_stays_bounded() {
    let root = std::env::temp_dir().join(format!(
        "taovm-p15-identity-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    let created = identity::ClientIdentity::load_or_create(&IdentityOptions::new(
        root.clone(),
        identity::KIND_CLI,
        identity::LABEL_CLI,
    ))
    .expect("create identity");
    assert_eq!(created.kind(), "cli");
    assert_eq!(created.secret_hex().len(), 64);

    let loaded = identity::ClientIdentity::load(&root)
        .expect("load identity")
        .expect("exists");
    assert_eq!(loaded.client_id(), created.client_id());
    assert_eq!(loaded.secret_hex(), created.secret_hex());

    // The file is protected: it must not contain the secret in plaintext.
    let raw = std::fs::read(root.join(identity::IDENTITY_FILE)).unwrap();
    let text = String::from_utf8_lossy(&raw);
    assert!(!text.contains(created.secret_hex()));
    assert!(!text.contains(created.client_id()));

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn registry_insert_revoke_and_capacity() {
    let root = std::env::temp_dir().join(format!(
        "taovm-p15-registry-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    let mut registry = ClientRegistry::open(&root).expect("open registry");
    assert!(registry.is_empty());

    let client_id = uuid::Uuid::new_v4().hyphenated().to_string();
    let secret_hex = "ab".repeat(32);
    let record =
        registry::ClientRecord::new(&client_id, "MCP 测试", "mcp", &secret_hex, 1).expect("record");
    registry.insert(record).expect("insert");
    assert_eq!(registry.len(), 1);
    assert!(registry.get(&client_id).is_some());

    // Duplicate approval is refused instead of silently replacing the secret.
    let duplicate =
        registry::ClientRecord::new(&client_id, "MCP 测试", "mcp", &secret_hex, 2).expect("record");
    assert_eq!(
        registry.insert(duplicate).unwrap_err().code(),
        codes::PAIRING_BUSY
    );

    assert!(registry.revoke(&client_id).unwrap());
    assert!(registry.is_revoked(&client_id));
    assert!(registry.get(&client_id).is_none());
    assert!(!registry.revoke(&client_id).unwrap());
    drop(registry);

    // The revocation marker must survive a restart so the client learns why it
    // was refused instead of looking unpaired.
    let reopened = ClientRegistry::open(&root).expect("reopen");
    assert!(reopened.is_revoked(&client_id));
    assert!(reopened.is_empty());

    // A re-approved client clears the marker.
    let mut reopened = reopened;
    reopened
        .insert(
            registry::ClientRecord::new(&client_id, "MCP 测试", "mcp", &secret_hex, 3)
                .expect("record"),
        )
        .expect("re-insert");
    assert!(!reopened.is_revoked(&client_id));

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn registry_file_is_not_plaintext_and_refuses_links() {
    let root = std::env::temp_dir().join(format!(
        "taovm-p15-registry-protect-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    let mut registry = ClientRegistry::open(&root).expect("open registry");
    let secret_hex = "cd".repeat(32);
    registry
        .insert(
            registry::ClientRecord::new(
                &uuid::Uuid::new_v4().hyphenated().to_string(),
                "CLI",
                "cli",
                &secret_hex,
                1,
            )
            .expect("record"),
        )
        .expect("insert");
    let bytes = std::fs::read(root.join(registry::CLIENTS_FILE)).unwrap();
    assert!(
        !String::from_utf8_lossy(&bytes).contains(&secret_hex),
        "the secret must be inside the DPAPI blob"
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn console_parser_rejects_unknown_words_and_accepts_codes() {
    assert_eq!(console::parse("  ").unwrap(), None);
    assert_eq!(
        console::parse("status").unwrap(),
        Some(ConsoleCommand::Status)
    );
    assert_eq!(
        console::parse("enable").unwrap(),
        Some(ConsoleCommand::Enable)
    );
    assert_eq!(
        console::parse("disable").unwrap(),
        Some(ConsoleCommand::Disable)
    );
    assert_eq!(
        console::parse("revoke all").unwrap(),
        Some(ConsoleCommand::Revoke("all".to_owned()))
    );
    assert_eq!(
        console::parse("ABCD-EFGH").unwrap(),
        Some(ConsoleCommand::Approve("ABCD-EFGH".to_owned()))
    );
    assert!(console::parse("revoke").is_err());
    assert!(console::parse("please-pair").is_err());
    assert!(console::parse("ABCD-EFGH extra").is_err());
}

/// The MCP entry must not reuse the CLI identity: one pairing would otherwise
/// authorize both surfaces and one revocation would disable both.
#[test]
fn identity_home_is_bound_to_one_client_kind() {
    let root = std::env::temp_dir().join(format!(
        "taovm-p15-identity-kind-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    let cli = ClientIdentity::load_or_create(&IdentityOptions::new(
        root.clone(),
        identity::KIND_CLI,
        identity::LABEL_CLI,
    ))
    .expect("create cli identity");
    let error = ClientIdentity::load_or_create(&IdentityOptions::new(
        root.clone(),
        identity::KIND_MCP,
        identity::LABEL_MCP,
    ))
    .expect_err("an MCP client must not adopt a CLI identity");
    assert_eq!(error.code(), codes::INVALID_REQUEST);
    assert!(error.message().contains("cli"), "{error}");

    // Reopening with the same kind keeps the same identity.
    let again = ClientIdentity::load_or_create(&IdentityOptions::new(
        root.clone(),
        identity::KIND_CLI,
        identity::LABEL_CLI,
    ))
    .expect("reopen cli identity");
    assert_eq!(again.client_id(), cli.client_id());

    let _ = std::fs::remove_dir_all(&root);
}

/// A failed authorization write must not change memory or disk.
///
/// The destination is made read-only so the atomic replace fails. Insert must
/// leave no record behind (otherwise the secret could authenticate while the
/// console said "approval failed"), and revoke must leave the grant in place
/// (otherwise the console would claim a revocation that a restart undoes).
#[cfg(windows)]
#[test]
// On Windows this clears the read-only *attribute* (the fault we injected). The
// lint exists because on Unix the same call would make the file world-writable;
// this test is compiled for Windows only, where the semantics differ.
#[allow(clippy::permissions_set_readonly_false)]
fn failed_registry_write_keeps_memory_and_disk_in_agreement() {
    let root = std::env::temp_dir().join(format!(
        "taovm-p15-registry-fault-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    let mut registry = ClientRegistry::open(&root).expect("open registry");
    let first_id = uuid::Uuid::new_v4().hyphenated().to_string();
    let secret_hex = "ef".repeat(32);
    registry
        .insert(
            registry::ClientRecord::new(&first_id, "已配对", "cli", &secret_hex, 1)
                .expect("record"),
        )
        .expect("first insert");

    let path = root.join(registry::CLIENTS_FILE);
    let writable = std::fs::metadata(&path).expect("metadata").permissions();
    let mut read_only = writable.clone();
    read_only.set_readonly(true);
    std::fs::set_permissions(&path, read_only).expect("make read-only");

    let second_id = uuid::Uuid::new_v4().hyphenated().to_string();
    let insert_error = registry
        .insert(
            registry::ClientRecord::new(&second_id, "未保存", "mcp", &secret_hex, 2)
                .expect("record"),
        )
        .expect_err("the write must fail while the file is read-only");
    assert_eq!(insert_error.code(), codes::INTERNAL);
    assert!(
        registry.get(&second_id).is_none(),
        "a failed write must not publish the grant in memory"
    );

    let revoke_error = registry
        .revoke(&first_id)
        .expect_err("revoking must fail while the file is read-only");
    assert_eq!(revoke_error.code(), codes::INTERNAL);
    assert!(
        registry.get(&first_id).is_some(),
        "a failed revoke must keep the grant in memory"
    );

    // The file still matches the last successful write, not the failed attempts.
    let reopened = ClientRegistry::open(&root).expect("reopen registry");
    assert!(reopened.get(&first_id).is_some());
    assert!(reopened.get(&second_id).is_none());
    assert!(!reopened.is_revoked(&first_id));

    let mut restore = std::fs::metadata(&path).expect("metadata").permissions();
    restore.set_readonly(false);
    std::fs::set_permissions(&path, restore).expect("restore writable");
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn error_codes_classify_authorization_failures() {
    for code in [
        codes::PAIRING_REQUIRED,
        codes::AUTHORIZATION_REVOKED,
        codes::AI_CONTROL_STOPPED,
        codes::PAIRING_DENIED,
        codes::PAIRING_EXPIRED,
        codes::PAIRING_BUSY,
        codes::PAIRING_FAILED,
    ] {
        assert!(
            ControlError::new(code, "x").is_authorization(),
            "{code} must map to the authorization exit code"
        );
    }
    assert!(!ControlError::new(codes::INVALID_REQUEST, "x").is_authorization());
    assert!(!ControlError::new("TAOVM_APP_ENGINE_UNAVAILABLE", "x").is_authorization());
}

/// The catalog response must never carry a host path. The id, display facts and
/// trust state are what a caller needs to choose a medium; the absolute path is
/// user host context and stays in the workbench.
#[test]
fn image_list_redacts_the_host_path() {
    use serde_json::json;
    use taovm_application::{
        ImageLibraryView, ImageMachineUsage, ImagePresence, ImageRecord, ImageUsage,
    };
    use taovm_domain::{ImageArch, ImageTrust};

    let path = "D:\\Users\\someone\\Images\\mac.ipsw";
    let library = ImageLibraryView {
        images: vec![ImageRecord {
            reference_id: 7,
            content_sha256: "a".repeat(64),
            path: path.to_owned(),
            display_name: "mac.ipsw".to_owned(),
            container: taovm_application::ImageContainer::Ipsw,
            format_label: "IPSW".to_owned(),
            origin_label: "本地文件".to_owned(),
            platform: "macOS".to_owned(),
            product_version: "27.2.1".to_owned(),
            product_build: "26B131".to_owned(),
            architectures: vec![ImageArch::Arm64],
            size_bytes: 1024,
            trust: ImageTrust::Unverified,
            boot: None,
            rootfs_verified: false,
            rootfs_manifest_checked: false,
            windows_media: None,
            efi_boot_file: None,
            bind_note: None,
            verified_at: None,
            source_reference: None,
            builtin_reference_known: false,
            last_seen_at: 1,
            presence: ImagePresence::Present,
            binding: None,
        }],
        issues: Vec::new(),
    };
    let machine_id = taovm_domain::MachineId::new_v4();
    let usage = vec![ImageUsage {
        reference_id: 7,
        machines: vec![ImageMachineUsage {
            machine_id,
            name: "开发机".to_owned(),
        }],
    }];

    let value = crate::dispatch::image_list_json(&library, &usage);
    let text = value.to_string();
    assert!(!text.contains(path), "host path leaked: {text}");
    assert!(!text.contains("Users"), "host path fragment leaked: {text}");
    assert_eq!(value["images"][0]["host_path_hidden"], json!(true));
    assert_eq!(value["images"][0]["in_use"], json!(true));
    assert_eq!(
        value["images"][0]["used_by"][0]["vm_id"],
        json!(machine_id.canonical())
    );
    assert_eq!(value["count"], json!(1));
}

/// A bound install medium is visible as display facts, never as a path or a raw
/// spec serialization.
#[test]
fn machine_view_hides_the_image_path() {
    use serde_json::json;
    use taovm_domain::{
        GuestArch, GuestFamily, GuestProfile, HostPlatform, ImageArch, ImageBinding, ImageTrust,
        Machine, MachineId, MachineName, MachineSpec, Timestamp,
    };

    let path = "D:\\Users\\someone\\Images\\mac.ipsw";
    let binding = ImageBinding {
        reference_id: 7,
        content_sha256: "b".repeat(64),
        path: path.to_owned(),
        display_name: "mac.ipsw".to_owned(),
        family: GuestFamily::Macos,
        platform: "macOS".to_owned(),
        product_version: "27.2.1".to_owned(),
        product_build: "26B131".to_owned(),
        architectures: vec![ImageArch::Arm64],
        size_bytes: 1024,
        trust: ImageTrust::Unverified,
    };
    let spec = MachineSpec::new(
        MachineName::parse("镜像测试").expect("name"),
        GuestProfile::new(GuestFamily::Macos, GuestArch::Aarch64),
    )
    .with_memory_mib(12_288)
    .with_image(binding);
    let machine = Machine::create(
        MachineId::new_v4(),
        spec,
        HostPlatform::WindowsX64,
        Timestamp::from_millis(1),
    )
    .expect("create");

    let value = crate::dispatch::machine_view(&machine);
    let text = value.to_string();
    assert!(!text.contains(path), "image path leaked: {text}");
    assert_eq!(value["spec"]["image"]["host_path_hidden"], json!(true));
    assert_eq!(value["spec"]["image"]["display_name"], json!("mac.ipsw"));
    assert_eq!(value["spec"]["image"]["trust"], json!("unverified"));
}

/// The settings page builds its MCP snippet from the running binary's directory.
/// A present sibling must produce a launchable command; a missing one must say so
/// instead of inventing a path that cannot work. The snippet must also carry the
/// per-client label: without it every MCP host would share one identity.
#[test]
fn client_config_prefers_the_sibling_executable_and_marks_absence() {
    let root = std::env::temp_dir().join(format!(
        "taovm-p15-client-config-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    std::fs::create_dir_all(&root).expect("temp dir");
    let desktop = root.join("taovm-desktop.exe");
    std::fs::write(&desktop, b"").expect("write placeholder");
    let sibling = root.join("taovm-mcp.exe");
    std::fs::write(&sibling, b"").expect("write placeholder");

    let found = crate::server::client_config_for_executable(Some(desktop.clone()), &root, None);
    let command = found.command.expect("sibling is present");
    assert!(command.ends_with("taovm-mcp.exe"), "{command}");
    let json: serde_json::Value = serde_json::from_str(&found.json).expect("valid json");
    // No name yet: the placeholder is visible and the MCP server refuses it, so an
    // unedited copy cannot silently become a second host of the same identity.
    assert_eq!(
        json["mcpServers"]["taovm-<客户端名称>"]["args"],
        serde_json::json!([
            "--stdio",
            "--data-root",
            found.data_root,
            "--client-label",
            "<客户端名称>"
        ])
    );
    assert_eq!(
        json["mcpServers"]["taovm-<客户端名称>"]["command"],
        serde_json::json!(command)
    );

    // A named client gets its own server key and label; two names cannot overwrite
    // each other in one configuration file.
    let named =
        crate::server::client_config_for_executable(Some(desktop.clone()), &root, Some("codex"));
    let named_json: serde_json::Value = serde_json::from_str(&named.json).expect("valid json");
    assert_eq!(
        named_json["mcpServers"]["taovm-codex"]["args"],
        serde_json::json!([
            "--stdio",
            "--data-root",
            named.data_root,
            "--client-label",
            "codex"
        ])
    );

    std::fs::remove_file(&sibling).expect("remove sibling");
    let missing = crate::server::client_config_for_executable(Some(desktop), &root, Some("codex"));
    assert!(missing.command.is_none());
    assert!(missing.json.contains("TaoVM 安装目录"), "{}", missing.json);
    // The root is present even when the executable is missing: a user can fix the
    // path but must never silently point at another manager.
    assert!(missing.json.contains("--data-root"), "{}", missing.json);

    let _ = std::fs::remove_dir_all(&root);
}

/// A channel that never started must refuse actions with the recorded reason and
/// still offer the client snippet; the settings page has no other object to call.
#[test]
fn unavailable_control_host_refuses_actions_with_the_reason() {
    use taovm_application::LocalControlHost as _;
    let host = crate::service::UnavailableControlHost::new(
        "通道被占用",
        "关闭占用同名通道的程序后重新打开工作台",
        &std::env::temp_dir(),
    );
    let snapshot = host.snapshot();
    assert!(!snapshot.is_running());
    assert_eq!(snapshot.status_label(), "控制通道未启动");
    let feedback = host.enable();
    assert!(!feedback.ok);
    assert!(
        feedback.message.contains("通道被占用"),
        "{}",
        feedback.message
    );
    assert!(!host.approve_pairing("ABCD-EFGH").ok);
    assert!(!host.revoke_all().ok);
    assert!(!host.takeover().ok);
    assert!(!host.client_config(None).json.is_empty());
}

/// The channel token is DPAPI-protected, stable across reads and required to
/// derive the pipe name. A missing token is "start the manager first"; a token
/// that cannot be decrypted (another Windows account) is a refusal, not a default.
#[test]
fn channel_token_is_user_protected_and_required() {
    let root = std::env::temp_dir().join(format!(
        "taovm-p15-channel-token-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    std::fs::create_dir_all(&root).expect("temp root");
    let control = crate::pipe::control_dir(&root);

    let first = crate::pipe::ensure_channel_token(&control).expect("create token");
    let second = crate::pipe::ensure_channel_token(&control).expect("reuse token");
    assert_eq!(first.as_slice(), second.as_slice());
    assert_eq!(first.len(), crate::pipe::CHANNEL_TOKEN_BYTES);

    // The raw file is a DPAPI blob: the token bytes must not appear in it.
    let path = crate::pipe::channel_token_path(&control);
    let raw = std::fs::read(&path).expect("token file");
    assert!(raw.len() > first.len());
    assert!(
        !raw.windows(first.len())
            .any(|window| window == first.as_slice()),
        "token must not be stored in plaintext"
    );

    // Same token => same name; different token => different name.
    let name = crate::pipe::pipe_name(&root, &first).expect("name");
    assert_eq!(
        name,
        crate::pipe::pipe_name(&root, &second).expect("name again")
    );
    assert_ne!(
        name,
        crate::pipe::pipe_name(&root, &[9u8; crate::pipe::CHANNEL_TOKEN_BYTES]).expect("rotated")
    );

    let _ = std::fs::remove_dir_all(&root);
}

/// A client that starts before the manager has no token to derive a name from.
/// It must say "start the manager", not guess the default root's name.
#[test]
fn client_without_a_channel_token_reports_manager_unavailable() {
    let root = std::env::temp_dir().join(format!(
        "taovm-p15-channel-missing-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    std::fs::create_dir_all(&root).expect("temp root");
    let error = crate::pipe::read_channel_token(&crate::pipe::control_dir(&root))
        .expect_err("missing token");
    assert_eq!(error.code(), codes::MANAGER_UNAVAILABLE);
    assert!(
        error
            .hint()
            .is_some_and(|hint| hint.contains("先启动管理器"))
    );
    let _ = std::fs::remove_dir_all(&root);
}

/// A blob protected for another purpose (or a truncated token) is refused instead
/// of being re-derived or silently rotated.
#[test]
fn malformed_channel_token_is_refused() {
    let root = std::env::temp_dir().join(format!(
        "taovm-p15-channel-malformed-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    let control = crate::pipe::control_dir(&root);
    crate::secret::ensure_real_dir(&control).expect("control dir");
    // Written with the same entropy so only the length check can reject it.
    crate::secret::write_protected(
        &crate::pipe::channel_token_path(&control),
        b"short",
        b"taovm.control.channel.v1",
    )
    .expect("write malformed token");
    let error = crate::pipe::read_channel_token(&control).expect_err("short token");
    assert_eq!(error.code(), codes::INVALID_REQUEST);
    let _ = std::fs::remove_dir_all(&root);
}

/// The channel refuses names outside this product's local pipe namespace, so a
/// misconfigured or hostile caller cannot redirect the client at a remote pipe.
#[cfg(windows)]
#[test]
fn non_local_channel_names_are_refused() {
    let error = crate::pipe::bind_server_pipe(r"\\server\pipe\taovm-control-x")
        .expect_err("remote names must be refused");
    assert_eq!(error.code(), codes::INVALID_REQUEST);
    assert!(error.message().contains("本机"));
}

/// Concurrent first use must create exactly one identity. Two MCP `tools/call`
/// tasks can load the identity at the same time; without the process lock each
/// could save a different client id and one approval would appear to vanish.
#[test]
fn concurrent_first_use_creates_one_identity() {
    let root = std::env::temp_dir().join(format!(
        "taovm-p15-identity-race-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    std::fs::create_dir_all(&root).expect("temp root");
    let ids = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..8)
            .map(|_index| {
                let home = root.clone();
                scope.spawn(move || {
                    let identity = ClientIdentity::load_or_create(&IdentityOptions::new(
                        home,
                        identity::KIND_MCP,
                        "并发客户端",
                    ))
                    .expect("load or create");
                    identity.client_id().to_owned()
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|handle| handle.join().expect("thread"))
            .collect::<Vec<_>>()
    });
    assert_eq!(ids.len(), 8);
    for id in &ids {
        assert_eq!(id, &ids[0], "concurrent first use produced different ids");
    }

    // A later load returns the same identity, and no temporary sibling was left.
    let loaded = ClientIdentity::load(&root)
        .expect("load")
        .expect("identity exists");
    assert_eq!(loaded.client_id(), ids[0]);
    let leftovers: Vec<String> = std::fs::read_dir(&root)
        .expect("read dir")
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| name.contains(".tmp"))
        .collect();
    assert!(leftovers.is_empty(), "temporary files left: {leftovers:?}");

    let _ = std::fs::remove_dir_all(&root);
}

/// The channel proof is bound to the token, the client id and the fresh nonce, so
/// a recorded proof cannot be reused for another connection or another identity.
#[test]
fn channel_proof_binds_token_client_and_nonce() {
    let token = [3u8; crate::pipe::CHANNEL_TOKEN_BYTES];
    let proof = crate::pipe::channel_proof(&token, "client-a", "n1").expect("proof");
    assert_eq!(
        proof,
        crate::pipe::channel_proof(&token, "client-a", "n1").expect("proof")
    );
    assert_ne!(
        proof,
        crate::pipe::channel_proof(&token, "client-b", "n1").expect("proof")
    );
    assert_ne!(
        proof,
        crate::pipe::channel_proof(&token, "client-a", "n2").expect("proof")
    );
    assert_ne!(
        proof,
        crate::pipe::channel_proof(&[4u8; crate::pipe::CHANNEL_TOKEN_BYTES], "client-a", "n1")
            .expect("proof")
    );
    assert!(crate::wire::proof_matches(&proof, &proof));
    assert!(!crate::wire::proof_matches(&proof, &"00".repeat(32)));
}

/// Concurrent protected writes must each use a distinct temporary sibling. With a
/// pid-only temporary name, two writers in one process truncate the same file and
/// one rename can fail (or publish a half-written payload). The destination may
/// legitimately be replaced several times; what must hold is that every writer
/// succeeds, the final file decrypts to one complete payload, and no temporary
/// file is left behind.
#[test]
fn concurrent_protected_writes_use_distinct_temporary_files() {
    let root = std::env::temp_dir().join(format!(
        "taovm-p15-secret-race-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    std::fs::create_dir_all(&root).expect("temp root");
    let path = root.join("clients.bin");

    std::thread::scope(|scope| {
        for index in 0..8u8 {
            let path = path.clone();
            scope.spawn(move || {
                let payload = [index; 32];
                crate::secret::write_protected(&path, &payload, b"taovm.test.secret.v1")
                    .expect("concurrent write");
            });
        }
    });

    let payload = crate::secret::read_protected(&path, b"taovm.test.secret.v1")
        .expect("read")
        .expect("file exists");
    assert_eq!(payload.len(), 32);
    let leftovers: Vec<String> = std::fs::read_dir(&root)
        .expect("read dir")
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| name.contains(".tmp"))
        .collect();
    assert!(leftovers.is_empty(), "temporary files left: {leftovers:?}");
    let _ = std::fs::remove_dir_all(&root);
}

/// Command hints quote a root only when it needs quoting (spaces, Chinese, a
/// literal quote); a plain path stays readable and avoids the trailing-backslash
/// quoting edge case. The same helper is used for MCP args and pairing hints.
#[test]
fn command_hints_quote_spaces_and_chinese() {
    let path = std::path::Path::new(r"C:\Users\测试 用户\TaoVM 数据");
    let quoted = crate::pipe::quoted_data_root(path);
    assert_eq!(quoted, format!("\"{}\"", path.display()));
    let hint = crate::pipe::cli_pair_hint(path);
    assert!(hint.starts_with("taovm-cli pair --data-root "));
    assert!(hint.contains(&quoted), "{hint}");

    let plain = std::path::Path::new(r"C:\TaoVM\data");
    assert_eq!(crate::pipe::quoted_data_root(plain), r"C:\TaoVM\data");
}

/// A machine record can still carry a bridged adapter and a host share path (a
/// record written by an older build, another host, or before the engine narrowed
/// the supported network scope). The control channel must never echo those host
/// strings, so this is asserted on the view itself rather than through a create
/// call that may now refuse the network mode.
#[test]
fn machine_view_hides_a_bridged_adapter_and_share_paths() {
    use serde_json::json;
    use taovm_domain::{
        GuestArch, GuestFamily, GuestProfile, HostPlatform, Machine, MachineId, MachineName,
        MachineSpec, NetworkMode, SharedFolder, Timestamp,
    };

    let adapter = r"\Device\NPF_{SENSITIVE-GUID}";
    let share = r"C:\Users\secret\dropbox";
    let spec = MachineSpec::new(
        MachineName::parse("共享与桥接").expect("name"),
        GuestProfile::new(GuestFamily::Windows, GuestArch::X86_64),
    )
    .with_network(NetworkMode::bridged(adapter).expect("bridge"))
    .with_shares(vec![
        SharedFolder::new("docs", share, false).expect("share"),
    ]);
    let machine = Machine::create(
        MachineId::new_v4(),
        spec,
        HostPlatform::WindowsX64,
        Timestamp::from_millis(1),
    )
    .expect("create");

    let value = crate::dispatch::machine_view(&machine);
    let text = value.to_string();
    assert!(!text.contains("SENSITIVE-GUID"), "adapter leaked: {text}");
    assert!(!text.contains("secret"), "share path leaked: {text}");
    assert_eq!(value["spec"]["network"]["mode"], json!("bridged"));
    assert_eq!(value["spec"]["network"]["interface_hidden"], json!(true));
    assert_eq!(value["spec"]["shares"][0]["guest_name"], json!("docs"));
    assert_eq!(value["spec"]["shares"][0]["host_path_hidden"], json!(true));
    assert_eq!(
        value["spec"]["shares"][0]["host_path"],
        serde_json::Value::Null
    );
}

/// Two MCP client names must never resolve to one identity directory, and one
/// name must always resolve to the same directory.
///
/// Why this is the regression for per-client isolation: the default MCP identity
/// used to be one directory for every host, so one approval authorized Codex,
/// Claude Desktop and Cursor at once and one revocation disabled them all. The
/// home is derived from the name, so the table itself is the isolation rule.
#[test]
fn mcp_client_names_map_to_distinct_stable_homes() {
    let base = std::path::Path::new("C:\\TaoVM\\control\\mcp");
    let codex = identity::client_home_for_label(base, "codex");
    let claude = identity::client_home_for_label(base, "claude-desktop");
    assert_ne!(codex, claude, "two clients must not share one home");
    assert_eq!(
        codex,
        identity::client_home_for_label(base, "codex"),
        "one client must keep its home across restarts"
    );
    // The directory is a digest: the name is not used as a path component, so a
    // Chinese name or a name with spaces still gets a safe directory.
    assert!(!codex.to_string_lossy().contains("codex"), "{codex:?}");
    let chinese = identity::client_home_for_label(base, "我的客户端");
    assert_ne!(chinese, codex);
    assert!(chinese.starts_with(base));
}

/// MCP refuses to pick a default identity, and the settings template placeholder is
/// not accepted as a real name.
///
/// Why no default: a shared default is exactly how one approval came to authorize
/// every MCP host. An explicit home stays supported for isolated verification runs.
#[test]
fn mcp_identity_requires_an_explicit_name_or_home() {
    let error = identity::resolve_identity_home(identity::KIND_MCP, None, None)
        .expect_err("a default MCP identity must not exist");
    assert_eq!(error.code(), codes::INVALID_REQUEST);
    assert!(error.hint().is_some(), "{error}");

    let placeholder =
        identity::resolve_identity_home(identity::KIND_MCP, None, Some("<客户端名称>"))
            .expect_err("the template placeholder must be refused");
    assert!(placeholder.message().contains('<'), "{placeholder}");

    // An explicit home wins, which is what isolated runs and the tests rely on.
    let explicit = std::path::PathBuf::from("C:\\taovm-isolated\\mcp-home");
    let (home, label) =
        identity::resolve_identity_home(identity::KIND_MCP, Some(explicit.clone()), Some("codex"))
            .expect("explicit home");
    assert_eq!(home, explicit);
    assert_eq!(label, "codex");
}

/// Known absolute paths must not survive into a tool result.
///
/// The MCP adapter redacts the exact strings it knowingly produced; this asserts
/// the replacement keeps the message readable while removing the path and that
/// codes, hints and retryability survive so automation still branches correctly.
#[test]
fn known_host_paths_are_redacted_from_error_text() {
    let error = crate::wire::ControlError::new("INTERNAL", "无法打开 D:\\临时\\数据 目录")
        .with_hint("运行 taovm-cli host --data-root D:\\临时\\数据")
        .retryable(true);
    let redacted = error.with_paths_redacted(&[("D:\\临时\\数据".to_owned(), "<数据目录>")]);
    assert_eq!(redacted.code(), "INTERNAL");
    assert_eq!(redacted.message(), "无法打开 <数据目录> 目录");
    assert_eq!(
        redacted.hint(),
        Some("运行 taovm-cli host --data-root <数据目录>")
    );
    assert!(redacted.is_retryable());
}

/// First-use identity creation is serialized by an OS lock, not only by the
/// process-local mutex.
///
/// Why: the default MCP home used to be shared, and the process-local mutex could
/// not stop the MCP server and the pairing CLI from creating two ids in the same
/// home. This test holds the lock file the way another process would; the creator
/// must wait and then create exactly one identity.
#[test]
fn first_use_identity_creation_waits_for_the_os_identity_lock() {
    let home = std::env::temp_dir().join(format!(
        "taovm-p15-identity-lock-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    std::fs::create_dir_all(&home).expect("temp home");
    let lock_path = home.join(identity::IDENTITY_LOCK_FILE);
    let held = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(&lock_path)
        .expect("open lock file");
    // Windows byte-range locks need a non-empty range; mirror the product helper.
    std::fs::write(&lock_path, b"1").expect("seed lock file");
    held.lock().expect("take the identity lock");

    let thread_home = home.clone();
    let creator = std::thread::spawn(move || {
        ClientIdentity::load_or_create(&identity::IdentityOptions::new(
            thread_home,
            identity::KIND_MCP,
            "codex",
        ))
    });
    // The creator is blocked on the OS lock, so no identity file may appear. The
    // wait is bounded and one-directional: a slower machine only makes the
    // assertion safer, and the release below is what lets the thread finish.
    std::thread::sleep(std::time::Duration::from_millis(150));
    assert!(
        !home.join(identity::IDENTITY_FILE).exists(),
        "identity creation must wait for the OS lock"
    );
    held.unlock().expect("release the identity lock");
    drop(held);

    let created = creator
        .join()
        .expect("creator thread")
        .expect("identity created");
    assert_eq!(created.kind(), identity::KIND_MCP);
    assert_eq!(created.label(), "codex");
    assert!(home.join(identity::IDENTITY_FILE).exists());
    let _ = std::fs::remove_dir_all(&home);
}

/// One live MCP process per identity home.
///
/// Why: a copied MCP configuration (same name, same derived home) must not let one
/// approval cover two running hosts. The second process is refused before it can
/// serve, with a hint naming the per-client selector.
#[test]
fn one_live_instance_per_identity_home() {
    let home = std::env::temp_dir().join(format!(
        "taovm-p15-instance-lock-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    let first = identity::InstanceLock::acquire(&home).expect("first instance");
    let error = identity::InstanceLock::acquire(&home)
        .expect_err("a second live instance of one identity must be refused");
    assert_eq!(error.code(), codes::LIMIT_REACHED);
    assert!(
        error
            .hint()
            .is_some_and(|hint| hint.contains("--client-label")),
        "{error}"
    );
    drop(first);
    identity::InstanceLock::acquire(&home).expect("the process lock is released on drop");
    let _ = std::fs::remove_dir_all(&home);
}

/// A cancelled frame read must keep the bytes it already consumed.
///
/// Why: the request loop races a frame read with the running request. Tokio drops
/// the losing future; `read_until` leaves the bytes it read in the buffer it was
/// given, so a local buffer loses half a frame and the next parse fails. The
/// caller-owned buffer is what makes the next read continue instead.
#[tokio::test]
async fn a_cancelled_read_keeps_partial_bytes_in_the_caller_buffer() {
    use tokio::io::AsyncWriteExt as _;

    let (mut peer, stream) = tokio::io::duplex(256);
    let mut reader = tokio::io::BufReader::new(stream);
    let mut buffer = Vec::new();
    let frame = br#"{"t":"cancel","n":1}"#;
    let split = 8;
    peer.write_all(&frame[..split])
        .await
        .expect("partial write");
    peer.flush().await.expect("flush");

    // No newline yet, so the read cannot finish and the timeout drops it after it
    // has copied the partial bytes into `buffer`.
    let timed_out = tokio::time::timeout(
        std::time::Duration::from_millis(50),
        crate::wire::read_frame_into::<crate::wire::ClientFrame, _>(&mut reader, &mut buffer),
    )
    .await;
    assert!(timed_out.is_err(), "the frame is incomplete");
    assert_eq!(
        buffer,
        &frame[..split],
        "a dropped read must leave the bytes in the caller buffer"
    );

    peer.write_all(&frame[split..]).await.expect("rest");
    peer.write_all(b"\n").await.expect("newline");
    peer.flush().await.expect("flush");
    let parsed =
        crate::wire::read_frame_into::<crate::wire::ClientFrame, _>(&mut reader, &mut buffer)
            .await
            .expect("frame parses")
            .expect("frame");
    assert_eq!(parsed, crate::wire::ClientFrame::Cancel { n: 1 });
    assert!(buffer.is_empty(), "a parsed frame leaves no residue");
}

/// 统一脱敏不得改写截图载荷：base64 里的 `/` 不是路径。
///
/// 这是 P21c 合入时的真实回归点：P16b 的 `screen_capture` 把整张 PNG 编成 base64，
/// 路径规则会把其中形如 `/xxxx` 的片段整段替换成 `<路径>`，图像在传输中静默损坏。
/// 用例同时断言其余字段仍被脱敏，避免“跳过二进制”扩散成“整份响应都跳过”。
#[test]
fn redaction_skips_the_frame_payload_but_not_the_metadata() {
    let payload = "iVBORw0KGgo=/var/fake/path+//server/share==";
    // region2 的受控局部截图走同一出口，整帧与区域图的 base64 都必须逐字节保持。
    for op in [ControlOp::ScreenCapture, ControlOp::ScreenRegion] {
        let mut data = serde_json::json!({
            "frame": {"width": 800, "height": 600},
            "image": {"mime": "image/png", "bytes": 4096, "base64": payload},
            "issue": "读不到 C:\\data\\x.json",
        });
        if op == ControlOp::ScreenRegion {
            data["region"] = serde_json::json!({"x": 0, "y": 0, "width": 2, "height": 2});
        }
        crate::server::redact_response(Some(op), &mut data);
        assert_eq!(
            data["image"]["base64"].as_str(),
            Some(payload),
            "binary payload must be byte-identical for {op:?}"
        );
        assert_eq!(data["image"]["mime"].as_str(), Some("image/png"));
        assert!(!data["issue"].as_str().unwrap_or("").contains("C:\\data"));
    }
}

/// 截图应答按最终 JSON 帧计量：恰好在边界可成功，超出 1 字节返回结构化错误且
/// 同一连接还能继续下一次请求；整帧与区域截图走同一规则。
#[tokio::test]
async fn screenshot_final_json_limit_returns_error_and_keeps_connection() {
    use crate::wire::ServerFrame;

    let limit = 4096usize;
    let data_for = |op: ControlOp, payload: &str| -> serde_json::Value {
        let mut data = serde_json::json!({
            "frame": {
                "schema": 1,
                "session": 1,
                "seq": 2,
                "screen": 0,
                "width": 800,
                "height": 600,
                "bytes": 1_440_000,
                "checksum": 7,
                "captured_unix_ms": 1,
                "age_ms": 1
            },
            "image": {"mime": "image/png", "bytes": 1234, "base64": payload},
        });
        if op == ControlOp::ScreenRegion {
            data["region"] = serde_json::json!({"x": 0, "y": 0, "width": 2, "height": 2});
        }
        data
    };
    for op in [ControlOp::ScreenCapture, ControlOp::ScreenRegion] {
        // 以空 base64 的序列化长度为基准，base64 字符不触发 JSON 转义，
        // 因此补足到 limit-1 字节（加换行后正好等于 limit）可精确压线。
        let empty = crate::server::response_frame(1, Some(op), Ok(data_for(op, "")));
        let empty_len = serde_json::to_vec(&empty).expect("empty frame json").len();
        let payload_len = limit - 1 - empty_len;
        let exact_payload = "A".repeat(payload_len);
        let exact = crate::server::response_frame(1, Some(op), Ok(data_for(op, &exact_payload)));
        assert_eq!(
            serde_json::to_vec(&exact).expect("exact json").len() + 1,
            limit,
            "{op:?} exact boundary"
        );
        let (mut writer, stream) = tokio::io::duplex(64 * 1024);
        let mut reader = tokio::io::BufReader::new(stream);
        let mut read_buffer = Vec::new();
        crate::server::write_response_with_limit(&mut writer, op, 1, exact, limit)
            .await
            .expect("exact boundary fits");
        let parsed: ServerFrame = crate::wire::read_frame_into(&mut reader, &mut read_buffer)
            .await
            .expect("read exact")
            .expect("frame");
        match parsed {
            ServerFrame::Response { n, ok, data, error } => {
                assert_eq!((n, ok, error), (1, true, None));
                assert_eq!(
                    data["image"]["base64"].as_str().map(str::len),
                    Some(payload_len)
                );
            }
            other => panic!("unexpected frame: {other:?}"),
        }

        // 再多 1 字节 base64 使最终 JSON 帧超限：必须得到结构化错误而不是断线。
        let over_payload = "A".repeat(payload_len + 1);
        let over = crate::server::response_frame(2, Some(op), Ok(data_for(op, &over_payload)));
        assert_eq!(
            serde_json::to_vec(&over).expect("over json").len() + 1,
            limit + 1,
            "{op:?} one byte over"
        );
        crate::server::write_response_with_limit(&mut writer, op, 2, over, limit)
            .await
            .expect("oversize becomes a structured error frame");
        let parsed: ServerFrame = crate::wire::read_frame_into(&mut reader, &mut read_buffer)
            .await
            .expect("read error")
            .expect("frame");
        match parsed {
            ServerFrame::Response { n, ok, error, .. } => {
                assert_eq!((n, ok), (2, false));
                let error = error.expect("structured error");
                assert_eq!(error.code(), codes::SCREEN_CAPTURE_TOO_LARGE);
                assert!(
                    error.message().contains("最终 JSON 帧上限"),
                    "{}",
                    error.message()
                );
                let hint = error.hint().unwrap_or_default();
                if op == ControlOp::ScreenRegion {
                    assert!(hint.contains("screen_region"), "{hint}");
                } else {
                    assert!(hint.contains("分辨率"), "{hint}");
                }
            }
            other => panic!("unexpected frame: {other:?}"),
        }

        // 出错之后同一连接的下一次请求仍走正常应答（连接没有被关闭）。
        let next =
            crate::server::response_frame(3, Some(op), Ok(serde_json::json!({"next": true})));
        crate::server::write_response_with_limit(&mut writer, op, 3, next, limit)
            .await
            .expect("next call after error");
        let parsed: ServerFrame = crate::wire::read_frame_into(&mut reader, &mut read_buffer)
            .await
            .expect("read next")
            .expect("frame");
        match parsed {
            ServerFrame::Response { n, ok, data, error } => {
                assert_eq!((n, ok, error), (3, true, None));
                assert_eq!(data["next"], serde_json::json!(true));
            }
            other => panic!("unexpected frame: {other:?}"),
        }
    }

    // 非截图操作仍保持原有帧上限错误，不把结构化截图回退扩散到普通响应。
    let (mut writer, _stream) = tokio::io::duplex(16 * 1024);
    let big = crate::server::response_frame(
        1,
        Some(ControlOp::VmList),
        Ok(serde_json::json!({"text": "A".repeat(limit)})),
    );
    let error =
        crate::server::write_response_with_limit(&mut writer, ControlOp::VmList, 1, big, limit)
            .await
            .expect_err("non-screenshot stays FRAME_TOO_LARGE");
    assert_eq!(error.code(), codes::FRAME_TOO_LARGE);
}

/// 文件分块内容也必须跳过脱敏：`/w==`、`/9j/...` 不能被当作 Unix 路径改写；
/// 但只对声明的 file_read/file_download 顶层合法有界 base64 生效，其余字段与
/// 其他操作仍统一脱敏，避免任意字段借 base64 之名绕过。
#[test]
fn redaction_preserves_only_file_content_base64_for_file_operations() {
    for (op, payload) in [
        (ControlOp::FileRead, "/w=="),
        (ControlOp::FileDownload, "/9j/4AAQSkZJRg=="),
    ] {
        let mut data = serde_json::json!({
            "root": "work",
            "path": "a.bin",
            "data_base64": payload,
            "issue": "读不到 /etc/passwd 与 C:\\data\\x.json",
        });
        crate::server::redact_response(Some(op), &mut data);
        assert_eq!(
            data["data_base64"].as_str(),
            Some(payload),
            "content chunk must be byte-identical for {op:?}"
        );
        let issue = data["issue"].as_str().unwrap_or_default();
        assert!(!issue.contains("/etc/passwd"), "{issue}");
        assert!(!issue.contains("C:\\data"), "{issue}");
    }
    // 其他操作即便带有 data_base64 字段也不能绕过脱敏。
    let mut other = serde_json::json!({"data_base64": "/w=="});
    crate::server::redact_response(Some(ControlOp::VmGet), &mut other);
    assert_ne!(other["data_base64"].as_str(), Some("/w=="));
    // 非合法 base64 / 超限内容在 file_read 里仍被当成文本脱敏。
    let mut invalid = serde_json::json!({"data_base64": "/etc/passwd"});
    crate::server::redact_response(Some(ControlOp::FileRead), &mut invalid);
    assert_ne!(invalid["data_base64"].as_str(), Some("/etc/passwd"));
    assert!(
        invalid["data_base64"]
            .as_str()
            .unwrap_or_default()
            .contains("<路径>")
    );
}

/// 资源查询的应答形状：没有会话时字段缺席，而不是 0；真实采样保留新鲜度与历史。
///
/// 这条回归直接锁住“无有效会话不造值”：调用方（AI）只能通过 `available` 与
/// `reason_code` 判断，不能从数值字段推断引擎状态。
#[test]
fn metrics_view_does_not_turn_missing_sessions_into_zero() {
    use taovm_application::{MachineMetrics, MetricsReading, MetricsUnavailable};
    use taovm_domain::{
        GuestArch, GuestFamily, GuestProfile, HostPlatform, Machine, MachineId, MachineName,
        MachineSpec, Timestamp,
    };

    fn machine(family: GuestFamily) -> Machine {
        let mut spec = MachineSpec::new(
            MachineName::parse("资源").unwrap(),
            GuestProfile::new(
                family,
                match family {
                    GuestFamily::Macos => GuestArch::Aarch64,
                    _ => GuestArch::X86_64,
                },
            ),
        );
        if family == GuestFamily::Macos {
            spec = spec.with_memory_mib(16_384);
        }
        Machine::create(
            MachineId::new_v4(),
            spec,
            HostPlatform::WindowsX64,
            Timestamp::from_millis(1),
        )
        .unwrap()
    }

    let mac = machine(GuestFamily::Macos);
    let stopped = dispatch::metrics_view(&mac, None, 5_000);
    assert_eq!(stopped["available"], false);
    assert_eq!(stopped["reason_code"], "not_running");
    assert!(
        stopped["metrics"].is_null(),
        "no value object without a session"
    );

    let dead = MachineMetrics {
        machine_id: mac.id(),
        generation: 3,
        pid: 4321,
        paused: false,
        sampled_at: Timestamp::from_millis(4_000),
        reading: MetricsReading::Unavailable {
            reason: MetricsUnavailable::NotRunning,
        },
    };
    let dead_view = dispatch::metrics_view(&mac, Some(&dead), 5_000);
    assert_eq!(dead_view["available"], false);
    assert_eq!(dead_view["reason_code"], "engine_not_running");
    assert_eq!(dead_view["metrics"]["pid"], 4321);
    assert_eq!(dead_view["metrics"]["age_ms"], 1_000);
    assert!(
        dead_view["metrics"].get("cpu_percent").is_none(),
        "a dead process must not report 0%: {dead_view}"
    );
    assert!(dead_view["metrics"].get("memory_bytes").is_none());

    let live = MachineMetrics {
        machine_id: mac.id(),
        generation: 3,
        pid: 4321,
        paused: false,
        sampled_at: Timestamp::from_millis(4_500),
        reading: MetricsReading::Usage {
            cpu_percent: Some(12.345),
            memory_bytes: Some(3 * 1024 * 1024 * 1024),
            disk_read_bytes: Some(4096),
            disk_written_bytes: Some(8192),
            cpu_history: vec![1.0, 12.345],
        },
    };
    let live_view = dispatch::metrics_view(&mac, Some(&live), 5_000);
    assert_eq!(live_view["available"], true);
    assert_eq!(live_view["reason"], serde_json::Value::Null);
    assert_eq!(live_view["metrics"]["paused"], false);
    // 浮点只保留两位，避免把 f32 的尾数带进 AI 记录。
    assert_eq!(live_view["metrics"]["cpu_percent"], 12.35);
    assert_eq!(live_view["metrics"]["cpu_history_percent"][1], 12.35);
    assert_eq!(live_view["metrics"]["memory_bytes"], 3_221_225_472u64);
    assert_eq!(live_view["metrics"]["age_ms"], 500);
    assert_eq!(live_view["sampling"]["source"], "workbench_sampler");
    assert!(
        live_view["metrics"].get("counter_note").is_none(),
        "all counters readable: no note"
    );

    // 读不到的内存/磁盘计数是 null，不是 0 B；暂停状态随样本一起返回。
    let unknown_counters = MachineMetrics {
        paused: true,
        reading: MetricsReading::Usage {
            cpu_percent: Some(0.0),
            memory_bytes: None,
            disk_read_bytes: None,
            disk_written_bytes: None,
            cpu_history: vec![0.0],
        },
        ..live.clone()
    };
    let unknown_view = dispatch::metrics_view(&mac, Some(&unknown_counters), 5_000);
    assert_eq!(unknown_view["available"], true);
    assert_eq!(unknown_view["metrics"]["paused"], true);
    assert!(unknown_view["metrics"]["memory_bytes"].is_null());
    assert!(unknown_view["metrics"]["disk_read_bytes"].is_null());
    assert!(unknown_view["metrics"]["disk_written_bytes"].is_null());
    assert!(
        unknown_view["metrics"]["counter_note"]
            .as_str()
            .is_some_and(|note| note.contains("null")),
        "unreadable counters must be explained: {unknown_view}"
    );
    // 真实的 0% CPU（第二个采样点）是有效值，不能与“首个点未知”混淆。
    assert_eq!(unknown_view["metrics"]["cpu_percent"], 0.0);

    // Ubuntu 不写领域生命周期：有采样时状态仍是已关机，必须给出说明。
    let linux = machine(GuestFamily::Linux);
    let linux_live = MachineMetrics {
        machine_id: linux.id(),
        ..live
    };
    let linux_running = dispatch::metrics_view(&linux, Some(&linux_live), 5_000);
    assert_eq!(linux_running["available"], true);
    assert!(
        linux_running["state_note"]
            .as_str()
            .is_some_and(|note| note.contains("Ubuntu")),
        "the domain state and the engine permit must be reconciled in text: {linux_running}"
    );

    let linux_view = dispatch::metrics_view(&linux, None, 5_000);
    assert_eq!(linux_view["available"], false);
    assert_eq!(linux_view["reason_code"], "no_sample");
    assert!(linux_view["state_note"].is_null());
}

/// 局部截图参数必须带完整几何字段；未知字段与缺字段都拒绝，坐标使用 u32。
#[test]
fn screen_region_args_require_geometry_and_reject_unknown_fields() {
    let decoded = args::decode::<args::ScreenRegionArgs>(serde_json::json!({
        "vm_id": "0f0e4a7e-4f4e-4a5e-9a4d-3c2b1a0f9e8d",
        "x": 1,
        "y": 2,
        "width": 3,
        "height": 4,
        "after_frame": 5,
        "timeout_ms": 50,
    }))
    .expect("valid region");
    assert_eq!(
        (decoded.x, decoded.y, decoded.width, decoded.height),
        (1, 2, 3, 4)
    );
    for missing in ["x", "y", "width", "height"] {
        let mut value = serde_json::json!({
            "vm_id": "0f0e4a7e-4f4e-4a5e-9a4d-3c2b1a0f9e8d",
            "x": 1,
            "y": 2,
            "width": 3,
            "height": 4,
        });
        value.as_object_mut().expect("object").remove(missing);
        let error = args::decode::<args::ScreenRegionArgs>(value).expect_err(missing);
        assert_eq!(error.code(), codes::INVALID_REQUEST, "{missing}");
    }
    let error = args::decode::<args::ScreenRegionArgs>(serde_json::json!({
        "vm_id": "0f0e4a7e-4f4e-4a5e-9a4d-3c2b1a0f9e8d",
        "x": 1,
        "y": 2,
        "width": 3,
        "height": 4,
        "scale": 2,
    }))
    .expect_err("unknown field");
    assert_eq!(error.code(), codes::INVALID_REQUEST);
}

/// 资源查询是只读操作，参数只有机器标识；未知字段被拒绝。
#[test]
fn vm_metrics_is_read_only_and_takes_only_a_machine_id() {
    assert!(ControlOp::VmMetrics.is_read_only());
    assert_eq!(ControlOp::VmMetrics.wire(), "vm_metrics");
    let request = args::decode::<args::VmRefArgs>(serde_json::json!({
        "vm_id": "0f0e4a7e-4f4e-4a5e-9a4d-3c2b1a0f9e8d",
    }))
    .unwrap();
    assert_eq!(request.vm_id, "0f0e4a7e-4f4e-4a5e-9a4d-3c2b1a0f9e8d");
    let error = args::decode::<args::VmRefArgs>(serde_json::json!({
        "vm_id": "0f0e4a7e-4f4e-4a5e-9a4d-3c2b1a0f9e8d",
        "interval_ms": 1,
    }))
    .unwrap_err();
    assert_eq!(error.code(), codes::INVALID_REQUEST);
}
