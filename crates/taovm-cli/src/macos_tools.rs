// @author kongweiguang

use taovm_application::ServiceError;
use taovm_manager::macos_tools_bootstrap::{BootstrapInput, BootstrapServer};

/// Either delivery mode requires a fresh, explicit set of trusted inputs.
#[derive(Debug, clap::Args)]
#[command(group(clap::ArgGroup::new("macos_tools_transport").args([
    "experimental_macos_tools_vm", "experimental_macos_tools_bootstrap"
])))]
pub(super) struct MacosToolsArgs {
    /// 实验性单次启动：目标 macOS ARM64 机器 UUID；来宾可见性尚未实机验证
    #[arg(long, requires_all = ["tools_archive", "tools_archive_sha256", "tools_installer", "tools_installer_sha256"])]
    experimental_macos_tools_vm: Option<String>,
    /// 实验性回环下载。须在交互终端启动，令牌有效 300 秒
    #[arg(long, conflicts_with = "json", requires_all = ["tools_archive", "tools_archive_sha256", "tools_installer", "tools_installer_sha256"])]
    experimental_macos_tools_bootstrap: bool,
    /// 可信来源的 Tools tar.gz（绝对路径）
    #[arg(long, requires = "macos_tools_transport")]
    tools_archive: Option<std::path::PathBuf>,
    /// 上述 tar.gz 的可信 SHA-256
    #[arg(long, requires = "macos_tools_transport")]
    tools_archive_sha256: Option<String>,
    /// 可信来源的 Install.command（绝对路径）
    #[arg(long, requires = "macos_tools_transport")]
    tools_installer: Option<std::path::PathBuf>,
    /// 上述 Install.command 的可信 SHA-256
    #[arg(long, requires = "macos_tools_transport")]
    tools_installer_sha256: Option<String>,
}

impl MacosToolsArgs {
    /// Clap requires all fields together; retaining Option makes the default
    /// host invocation explicitly free of any media request.
    pub(super) fn request(&self) -> Option<(String, taovm_application::MacosToolsInput)> {
        Some((
            self.experimental_macos_tools_vm.clone()?,
            taovm_application::MacosToolsInput {
                archive: self.tools_archive.clone()?,
                archive_sha256: self.tools_archive_sha256.clone()?,
                installer: self.tools_installer.clone()?,
                installer_sha256: self.tools_installer_sha256.clone()?,
                host_fingerprint: String::new(),
                tools_port: 0,
            },
        ))
    }

    /// Build a download request only for the local host's explicit opt-in.
    fn bootstrap_request(&self) -> Option<BootstrapInput> {
        if !self.experimental_macos_tools_bootstrap {
            return None;
        }
        Some(BootstrapInput {
            archive: self.tools_archive.clone()?,
            archive_sha256: self.tools_archive_sha256.clone()?,
            installer: self.tools_installer.clone()?,
            installer_sha256: self.tools_installer_sha256.clone()?,
        })
    }

    /// Open an opted-in download window. The host retains the handle until it quits.
    pub(super) fn open_bootstrap(&self) -> Result<Option<BootstrapServer>, ServiceError> {
        self.bootstrap_request()
            .as_ref()
            .map(BootstrapServer::open_interactive)
            .transpose()
    }
}

#[cfg(test)]
mod tests {
    use super::super::{Cli, Command};
    use clap::Parser as _;

    /// A local media boot needs all four trusted inputs and is absent from
    /// ordinary host runs; partial flags must never silently become None.
    #[test]
    fn macos_tools_host_requires_every_explicit_input() {
        let default = Cli::try_parse_from(["taovm", "host"]).unwrap();
        match default.command {
            Command::Host { macos_tools, .. } => assert!(macos_tools.request().is_none()),
            other => panic!("unexpected command: {other:?}"),
        }
        assert!(
            Cli::try_parse_from(["taovm", "host", "--experimental-macos-tools-vm", "123"]).is_err()
        );
        assert!(
            Cli::try_parse_from(["taovm", "host", "--tools-archive", "C:\\fixture.tgz"]).is_err()
        );
        let full = Cli::try_parse_from([
            "taovm",
            "host",
            "--experimental-macos-tools-vm",
            "123",
            "--tools-archive",
            "C:\\fixture.tgz",
            "--tools-archive-sha256",
            "archive-hash",
            "--tools-installer",
            "C:\\fixture.command",
            "--tools-installer-sha256",
            "installer-hash",
        ])
        .unwrap();
        match full.command {
            Command::Host { macos_tools, .. } => assert!(macos_tools.request().is_some()),
            other => panic!("unexpected command: {other:?}"),
        }
    }

    /// The download flags only exist on the local host and never select ISO boot.
    #[test]
    fn macos_tools_bootstrap_host_is_complete_and_exclusive() {
        const BOOTSTRAP: &str = "--experimental-macos-tools-bootstrap";
        let args = [
            "taovm",
            "host",
            BOOTSTRAP,
            "--tools-archive",
            "archive.tgz",
            "--tools-archive-sha256",
            "archive-digest",
            "--tools-installer",
            "installer.command",
            "--tools-installer-sha256",
            "installer-digest",
        ];
        let parsed = Cli::try_parse_from(args).unwrap();
        let Command::Host { macos_tools, .. } = parsed.command else {
            panic!("expected local host");
        };
        assert!(macos_tools.request().is_none());
        let input = macos_tools.bootstrap_request().unwrap();
        assert_eq!(input.archive_sha256, "archive-digest");
        assert_eq!(input.installer_sha256, "installer-digest");
        assert!(Cli::try_parse_from(&args[..9]).is_err());
        assert!(
            Cli::try_parse_from(
                args.into_iter()
                    .chain(["--experimental-macos-tools-vm", "123"])
            )
            .is_err()
        );
        assert!(Cli::try_parse_from(args.into_iter().chain(["--json"])).is_err());
        assert!(Cli::try_parse_from(["taovm", "status", BOOTSTRAP]).is_err());
    }
}
