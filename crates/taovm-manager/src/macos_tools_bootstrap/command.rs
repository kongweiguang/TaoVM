// @author kongweiguang

use super::{ARCHIVE, INSTALLER};

/// The port and the previously validated hex digests are the only substitutions.
/// Read the bearer from the guest TTY and pass the URL via curl's stdin. This
/// keeps the secret out of both the pasted line and the curl process arguments.
pub(super) fn guest_line(port: u16, installer_sha256: &str, archive_sha256: &str) -> String {
    format!(
        concat!(
            r#"BASH_ENV= LC_ALL=C /bin/bash -c 'set +x; set -euo pipefail; umask 077; unset token; "#,
            r#"IFS= read -rs -p "TaoVM download token: " token </dev/tty; printf "\n" >/dev/tty; "#,
            r#"[[ "$token" =~ ^[0-9a-f]{{64}}$ ]] || {{ printf "%s\n" "Invalid TaoVM download token" >&2; exit 1; }}; "#,
            r#"dir=$(/usr/bin/mktemp -d /tmp/taovm-tools.XXXXXXXX); "#,
            r#"cleanup() {{ /bin/rm -f "$dir/{installer}" "$dir/{archive}"; /bin/rmdir "$dir"; }}; "#,
            r#"trap cleanup EXIT; trap "exit 130" INT; trap "exit 143" TERM; cd "$dir"; "#,
            r#"for name in {installer} {archive}; do "#,
            r#"printf "url = \"http://10.0.2.2:{port}/%s/%s\"\n" "$token" "$name" | "#,
            r#"/usr/bin/curl -q -fsSL --noproxy "*" --proto "=http" --max-redirs 0 --max-time 300 --output "$name" --config -; done; "#,
            r#"unset token; printf "%s\n" "{installer_sha256}  {installer}" "{archive_sha256}  {archive}" | /usr/bin/shasum -a 256 -c; "#,
            r#"/bin/bash {installer}'"#,
        ),
        installer = INSTALLER,
        archive = ARCHIVE,
        port = port,
        installer_sha256 = installer_sha256.to_ascii_lowercase(),
        archive_sha256 = archive_sha256.to_ascii_lowercase(),
    )
}
