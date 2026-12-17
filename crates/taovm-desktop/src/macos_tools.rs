// @author kongweiguang

//! The desktop's one-shot Tools request is separate from persisted preferences.

use std::path::PathBuf;
use std::process::ExitCode;
use taovm_application::{MachineId, MacosToolsInput, ServiceError, StartResult};
use taovm_manager::ManagerBackend;
use taovm_manager::macos_tools_bootstrap::{BootstrapInput, BootstrapServer};

const DOWNLOAD_FLAG: &str = "--experimental-macos-tools-bootstrap";

const FLAGS: [&str; 5] = [
    "--experimental-macos-tools-vm",
    "--tools-archive",
    "--tools-archive-sha256",
    "--tools-installer",
    "--tools-installer-sha256",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct MacosToolsMediaRequest {
    machine: MachineId,
    input: MacosToolsInput,
}

impl MacosToolsMediaRequest {
    /// Consume the request through the same backend that serves the window and
    /// control pipe. The manager verifies the endpoint and handles cleanup.
    pub(super) fn start_on(self, backend: &ManagerBackend) -> Result<StartResult, ServiceError> {
        backend
            .start_macos_tools_from_desktop(self.machine, self.input)
            .inspect_err(|error| eprintln!("macOS Tools 介质启动未确认：{error}"))
    }
}

pub(super) enum MacosToolsRequest {
    Media(MacosToolsMediaRequest),
    Download(BootstrapInput),
}

#[derive(Default)]
pub(super) struct MacosToolsArgs {
    values: [Option<String>; FLAGS.len()],
    download: bool,
}

impl MacosToolsArgs {
    /// Accept the separate and joined value forms. A missing or repeated value
    /// is an error, so it cannot authorize media by borrowing another argument.
    pub(super) fn read_arg(
        &mut self,
        argument: &str,
        rest: &mut impl Iterator<Item = String>,
    ) -> Result<bool, String> {
        let (flag, joined) = match argument.split_once('=') {
            Some((flag, value)) => (flag, Some(value)),
            None => (argument, None),
        };
        if flag == DOWNLOAD_FLAG {
            if joined.is_some() || self.download {
                return Err(format!("{flag} 只能提供一次且不接受选项值"));
            }
            self.download = true;
            return Ok(true);
        }
        let Some(index) = FLAGS.iter().position(|&option| option == flag) else {
            return Ok(false);
        };
        if self.values[index].is_some() {
            return Err(format!("{flag} 只能提供一次"));
        }
        let value = match joined {
            Some("") => return Err(format!("{flag} 需要一个非空参数值")),
            Some(value) => value.to_owned(),
            None => super::take_value(flag, rest)?,
        };
        self.values[index] = Some(value);
        Ok(true)
    }

    /// Reject an incomplete or ambiguous request before using a data root or a
    /// socket. The selected delivery adapter verifies both files before use.
    pub(super) fn finish(self, can_start: bool) -> Result<Option<MacosToolsRequest>, String> {
        if !self.download && self.values.iter().all(Option::is_none) {
            return Ok(None);
        }
        if !can_start {
            return Err("macOS Tools 参数不能与 --check 或 --help 一起使用".to_owned());
        }
        let [vm, archive, archive_sha256, installer, installer_sha256] = self.values;
        let [
            vm_flag,
            archive_flag,
            archive_digest_flag,
            installer_flag,
            installer_digest_flag,
        ] = FLAGS;
        let require = |flag, value: Option<String>| {
            value.ok_or_else(|| format!("macOS Tools 缺少参数 {flag}"))
        };
        let machine = match vm {
            Some(_) if self.download => return Err(format!("{DOWNLOAD_FLAG} 与 {vm_flag} 互斥")),
            Some(vm) => Some(MachineId::parse(&vm).map_err(|error| format!("{vm_flag}：{error}"))?),
            None if self.download => None,
            None => return Err(format!("macOS Tools 需要 {vm_flag} 或 {DOWNLOAD_FLAG}")),
        };
        let archive = absolute_path(archive_flag, require(archive_flag, archive)?)?;
        let archive_sha256 = sha256(
            archive_digest_flag,
            require(archive_digest_flag, archive_sha256)?,
        )?;
        let installer = absolute_path(installer_flag, require(installer_flag, installer)?)?;
        let installer_sha256 = sha256(
            installer_digest_flag,
            require(installer_digest_flag, installer_sha256)?,
        )?;
        Ok(Some(match machine {
            Some(machine) => MacosToolsRequest::Media(MacosToolsMediaRequest {
                machine,
                input: MacosToolsInput {
                    archive,
                    archive_sha256,
                    installer,
                    installer_sha256,
                    host_fingerprint: String::new(),
                    tools_port: 0,
                },
            }),
            None => MacosToolsRequest::Download(BootstrapInput {
                archive,
                archive_sha256,
                installer,
                installer_sha256,
            }),
        }))
    }
}

/// Match the engine's absolute-path requirement without touching the source.
fn absolute_path(flag: &str, value: String) -> Result<PathBuf, String> {
    let path = PathBuf::from(value);
    if !path.is_absolute() {
        return Err(format!("{flag} 需要绝对路径"));
    }
    Ok(path)
}

/// Match the engine's full ASCII hexadecimal digest syntax, including uppercase.
fn sha256(flag: &str, value: String) -> Result<String, String> {
    if value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(format!("{flag} 需要 64 位十六进制 SHA-256"));
    }
    Ok(value)
}

/// Run the terminal download mode alongside a workbench that already owns the VM.
pub(super) fn run_bootstrap(input: BootstrapInput) -> ExitCode {
    let result = BootstrapServer::open_interactive(&input).and_then(|server| {
        eprintln!("按 Ctrl+C 可提前关闭下载窗口。");
        server.wait()
    });
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse_args;

    const VM: &str = "ef596355-d058-4d88-8d18-a075a729548e";

    /// Use syntactically valid input without opening either source file.
    fn media_args() -> Vec<String> {
        let (archive, installer) = if cfg!(windows) {
            (
                r"C:\Tools package\tools.tar.gz",
                r"C:\Tools package\Install.command",
            )
        } else {
            (
                "/Tools package/tools.tar.gz",
                "/Tools package/Install.command",
            )
        };
        FLAGS
            .into_iter()
            .zip([
                VM.to_owned(),
                archive.to_owned(),
                "ab".repeat(32),
                installer.to_owned(),
                "CD".repeat(32),
            ])
            .flat_map(|(flag, value)| [flag.to_owned(), value])
            .collect()
    }

    /// Both spellings preserve the explicit source paths and trusted digests.
    #[test]
    fn macos_tools_parses_complete_bundle() {
        let separate = media_args();
        let joined = separate
            .chunks_exact(2)
            .map(|pair| format!("{}={}", pair[0], pair[1]))
            .collect();
        let command = parse_args(separate.clone()).unwrap();
        assert_eq!(command.mode, crate::Mode::Run);
        assert_eq!(command, parse_args(joined).unwrap());
        let request = command.macos_tools.unwrap();
        assert_eq!(request.machine.canonical(), VM);
        assert_eq!(request.input.archive, PathBuf::from(&separate[3]));
        assert_eq!(request.input.archive_sha256, separate[5]);
        assert_eq!(request.input.installer, PathBuf::from(&separate[7]));
        assert_eq!(request.input.installer_sha256, separate[9]);
        assert!(request.input.host_fingerprint.is_empty());
        assert_eq!(request.input.tools_port, 0);
    }

    /// Every missing field or value fails before a normal launch can take over.
    #[test]
    fn macos_tools_rejects_partial_or_repeated_flags() {
        for (index, flag) in FLAGS.into_iter().enumerate() {
            let mut args = media_args();
            args.drain(index * 2..index * 2 + 2);
            assert!(parse_args(args).unwrap_err().contains(flag));

            let mut args = media_args();
            args.remove(index * 2 + 1);
            assert!(parse_args(args).unwrap_err().contains(flag));
        }
        let mut repeated = media_args();
        repeated.push(format!("{}={VM}", FLAGS[0]));
        assert!(parse_args(repeated).unwrap_err().contains(FLAGS[0]));
        for flag in ["--data-dir", "--open-shortcut"] {
            assert!(parse_args(vec![flag.to_owned(), FLAGS[1].to_owned()]).is_err());
        }
    }

    /// Reject noncanonical UUIDs, relative sources, and short or non-hex digests.
    #[test]
    fn macos_tools_rejects_invalid_inputs() {
        for (index, bad) in [
            (0, "not-a-uuid".to_owned()),
            (0, VM.to_ascii_uppercase()),
            (1, "relative.tar.gz".to_owned()),
            (2, "a".repeat(63)),
            (2, "g".repeat(64)),
            (3, "Install.command".to_owned()),
            (4, "a".repeat(65)),
            (4, "界".repeat(64)),
        ] {
            let mut args = media_args();
            args[index * 2 + 1] = bad;
            assert!(parse_args(args).unwrap_err().contains(FLAGS[index]));
        }
    }

    /// A headless invocation cannot silently drop even part of a media request.
    #[test]
    fn macos_tools_conflicts_with_headless_modes() {
        for flag in ["--check", "--help", "-h"] {
            for mut args in [media_args(), media_args()[..2].to_vec()] {
                args.push(flag.to_owned());
                assert!(parse_args(args).unwrap_err().contains("不能与 --check"));
            }
        }
    }

    /// The standalone mode can run while the workbench holds its usual data root.
    #[test]
    fn macos_tools_bootstrap_selects_only_terminal_mode() {
        let mut args = media_args();
        args.splice(..2, [DOWNLOAD_FLAG.to_owned()]);
        let command = parse_args(args.clone()).unwrap();
        let crate::Mode::MacosToolsBootstrap(input) = command.mode else {
            panic!("expected terminal download mode");
        };
        assert_eq!(input.archive_sha256, "ab".repeat(32));
        assert_eq!(input.installer_sha256, "CD".repeat(32));
        assert!(command.macos_tools.is_none());
        for extra in [
            vec!["--check"],
            vec![FLAGS[0], VM],
            vec!["--data-dir", "unused"],
        ] {
            let mixed = args
                .iter()
                .cloned()
                .chain(extra.into_iter().map(str::to_owned))
                .collect();
            assert!(parse_args(mixed).is_err());
        }
        args.pop();
        assert!(parse_args(args).is_err());
    }

    /// Exercise the desktop dispatch against an owned manager on an empty test
    /// root. There is no target to boot and the request reports that refusal.
    #[test]
    fn macos_tools_dispatches_to_the_owning_manager() {
        use taovm_application::ServiceErrorCode;
        use taovm_manager::Manager;

        struct TestRoot(PathBuf);
        impl Drop for TestRoot {
            /// Remove only this test's isolated data root after the manager drops.
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let root = TestRoot(
            std::env::temp_dir().join(format!("taovm-desktop-media-{}", MachineId::new_v4())),
        );
        let manager = Manager::open(root.0.clone()).unwrap();
        let request = parse_args(media_args()).unwrap().macos_tools.unwrap();
        let error = request.start_on(&manager.backend_handle()).unwrap_err();
        assert_eq!(error.code(), ServiceErrorCode::NotFound);
        assert!(error.message().contains(VM));
    }
}
