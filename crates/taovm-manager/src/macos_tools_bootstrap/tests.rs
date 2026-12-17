// @author kongweiguang

use super::*;
use std::fs;

const SCRIPT_BYTES: &[u8] = b"#!/bin/bash\n# synthetic fixture\n";
const ARCHIVE_BYTES: &[u8] = b"\x1f\x8b\x00synthetic fixture\0";

/// Produce trusted digests for two distinct fixtures without using a real package.
fn fixture() -> (tempfile::TempDir, BootstrapInput) {
    let root = tempfile::tempdir().expect("isolated inputs");
    let input = BootstrapInput {
        installer: root.path().join("source.command"),
        installer_sha256: hash_bytes(SCRIPT_BYTES),
        archive: root.path().join("source.tar.gz"),
        archive_sha256: hash_bytes(ARCHIVE_BYTES).to_ascii_uppercase(),
    };
    fs::write(&input.installer, SCRIPT_BYTES).unwrap();
    fs::write(&input.archive, ARCHIVE_BYTES).unwrap();
    (root, input)
}

/// Talk to the real loopback worker without logging the bearer in test failures.
fn request(address: SocketAddr, method: &str, target: &str) -> (u16, Vec<u8>) {
    let mut stream = TcpStream::connect_timeout(&address, Duration::from_secs(2)).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    write!(
        stream,
        "{method} {target} HTTP/1.1\r\nHost: {address}\r\n\r\n"
    )
    .expect("send request");
    let mut reply = Vec::new();
    stream.read_to_end(&mut reply).expect("complete response");
    let end = reply
        .windows(4)
        .position(|bytes| bytes == b"\r\n\r\n")
        .expect("response headers");
    let header = std::str::from_utf8(&reply[..end]).expect("ASCII response headers");
    let status = header.split(' ').nth(1).unwrap().parse().unwrap();
    assert!(header.contains("\r\nCache-Control: no-store\r\n"));
    (status, reply.split_off(end + 4))
}

/// Require an actual refused connection. Windows can retry a closed loopback
/// port for about two seconds before reporting refusal to the caller.
fn expect_closed(address: SocketAddr) {
    let deadline = Instant::now() + Duration::from_secs(6);
    while Instant::now() < deadline {
        match TcpStream::connect_timeout(&address, Duration::from_secs(4)) {
            Err(error) if error.kind() == io::ErrorKind::ConnectionRefused => return,
            Err(error) => panic!("expected loopback refusal: {error:?}"),
            Ok(_) => thread::sleep(Duration::from_millis(10)),
        }
    }
    panic!("loopback listener stayed open");
}

/// Only the two exact tokenized routes can claim a file. Invalid requests must
/// preserve both claims, and even path replacement cannot change verified bytes.
#[test]
fn serves_fixed_verified_bytes_once_and_releases_the_port() {
    let (_root, input) = fixture();
    let (server, offer) = BootstrapServer::start(&input, Duration::from_secs(15)).unwrap();
    assert_eq!(offer.address.ip(), Ipv4Addr::LOCALHOST);
    assert_ne!(offer.address.port(), 0);
    assert_eq!(offer.token.len(), 64);
    assert!(offer.token.bytes().all(|byte| byte.is_ascii_hexdigit()));
    let installer = format!("/{}/{INSTALLER}", offer.token);
    let archive = format!("/{}/{ARCHIVE}", offer.token);
    for (method, target) in [
        ("GET", format!("/{INSTALLER}")),
        ("GET", format!("/{}/{INSTALLER}", "0".repeat(64))),
        ("GET", format!("/{}/unknown", offer.token)),
        ("GET", format!("/{}/../{INSTALLER}", offer.token)),
        ("GET", format!("/{}/%2e%2e/{INSTALLER}", offer.token)),
        ("GET", format!("{installer}?x=1")),
        ("GET", format!("http://{}{installer}", offer.address)),
        ("POST", installer.clone()),
        ("HEAD", archive.clone()),
    ] {
        assert_eq!(request(offer.address, method, &target), (404, Vec::new()));
    }
    fs::write(&input.installer, b"changed after verification").unwrap();
    fs::remove_file(&input.archive).unwrap();
    assert_eq!(
        request(offer.address, "GET", &installer),
        (200, SCRIPT_BYTES.to_vec())
    );
    assert_eq!(request(offer.address, "GET", &installer), (404, Vec::new()));
    assert_eq!(
        request(offer.address, "GET", &archive),
        (200, ARCHIVE_BYTES.to_vec())
    );
    expect_closed(offer.address);
    server.wait().unwrap();
}

/// A mismatch in either trusted input refuses startup, as do invalid digest syntax
/// and non-file inputs. No caller receives an offer in any of those cases.
#[test]
fn rejects_unverified_inputs_before_opening_a_window() {
    let (root, input) = fixture();
    for broken in [
        BootstrapInput {
            installer_sha256: "a".repeat(64),
            ..input.clone()
        },
        BootstrapInput {
            archive_sha256: "b".repeat(64),
            ..input.clone()
        },
        BootstrapInput {
            archive_sha256: "not a SHA-256".to_owned(),
            ..input.clone()
        },
        BootstrapInput {
            installer: root.path().to_owned(),
            ..input.clone()
        },
        BootstrapInput {
            archive: PathBuf::from("relative.tar.gz"),
            ..input.clone()
        },
    ] {
        let error = BootstrapServer::start(&broken, TTL)
            .err()
            .expect("must refuse");
        assert_eq!(error.code(), ServiceErrorCode::InvalidRequest);
    }
}

/// TTL also governs partial requests when no claim has been used.
#[test]
fn expiry_stops_an_incomplete_request_and_closes_the_listener() {
    let (_root, input) = fixture();
    let (server, offer) = BootstrapServer::start(&input, Duration::from_millis(400)).unwrap();
    let mut incoming = TcpStream::connect(offer.address).expect("active window");
    incoming.write_all(b"GET /").expect("partial request");
    expect_closed(offer.address);
    server.wait().unwrap();
}

/// Dropping the owner revokes even an already connected request, independently
/// of the deadline or which files remain.
#[test]
fn manual_close_releases_the_port() {
    let (_root, input) = fixture();
    let (server, offer) = BootstrapServer::start(&input, TTL).unwrap();
    let mut incoming = TcpStream::connect(offer.address).expect("active window");
    incoming.write_all(b"GET /").expect("partial request");
    drop(server);
    expect_closed(offer.address);
}

/// The copyable line is public. Only the TTY receives the per-window credential,
/// and both trusted digests have to match before invoking the installer.
#[test]
fn guest_command_keeps_bearer_out_of_shell_history_and_checks_both_files() {
    let (_root, input) = fixture();
    let (_server, offer) = BootstrapServer::start(&input, TTL).unwrap();
    let line = &offer.command;
    assert_eq!(line.lines().count(), 1);
    assert!(!line.contains(&offer.token));
    assert!(!line.contains("PAIRING_CODE") && !line.contains("--password"));
    assert!(line.contains(&format!("10.0.2.2:{}/%s/%s", offer.address.port())));
    assert!(line.contains("umask 077") && line.contains("mktemp -d"));
    assert!(line.contains("read -rs") && line.contains("</dev/tty"));
    assert!(line.contains("curl -q -fsSL") && line.contains("--config -"));
    assert!(line.contains(&format!("{}  {INSTALLER}", input.installer_sha256)));
    assert!(line.contains(&format!(
        "{}  {ARCHIVE}",
        input.archive_sha256.to_ascii_lowercase()
    )));
    let check = line.find("shasum -a 256 -c").expect("sha256 checks");
    let run = line
        .find("/bin/bash Install.command")
        .expect("installer invocation");
    assert!(line.contains("set -euo pipefail") && check < run);
}
