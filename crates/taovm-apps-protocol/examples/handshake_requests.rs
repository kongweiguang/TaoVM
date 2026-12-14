// @author kongweiguang

//! Emit the fixed P17a handshake sequence on stdout.
//!
//! This example exists so a macOS acceptance run needs no bespoke client and no
//! arbitrary command execution: the helper reads the framed requests from stdin
//! and prints its responses on stdout. The example accepts no arguments and can
//! only produce the five requests below, so it cannot be used as a general
//! launcher.
//!
//! Run on macOS (not on Windows; the helper is macOS-only):
//!
//! ```text
//! cargo run -q -p taovm-apps-protocol --example handshake_requests \
//!   | swift/.build/release/taovm-apps-helper
//! ```

use std::io::Write;
use taovm_apps_protocol::{HelperRequest, PROTOCOL_VERSION, RequestId, encode_request};

/// Fixed sequence ids; never taken from user input.
fn request_id(value: u64) -> RequestId {
    RequestId::new(value).expect("fixed ids are non-zero")
}

/// Emit the fixed handshake sequence and exit.
///
/// The design reason is documented at module level: the example is not a
/// configurable client, so it refuses extra arguments and cannot be repurposed.
fn main() {
    // Arguments are refused rather than ignored, so nobody can mistake this for
    // a configurable client or pass a path into the acceptance path.
    if std::env::args().count() > 1 {
        eprintln!("handshake_requests accepts no arguments");
        std::process::exit(2);
    }

    let requests = vec![
        HelperRequest::Hello {
            protocol_version: PROTOCOL_VERSION,
            request_id: request_id(1),
        },
        HelperRequest::ListApps {
            request_id: request_id(2),
            limit: 8,
        },
        HelperRequest::Permissions {
            request_id: request_id(3),
        },
        HelperRequest::Ping {
            request_id: request_id(4),
        },
        HelperRequest::Shutdown {
            request_id: request_id(5),
        },
    ];

    let mut stdout = std::io::stdout().lock();
    for request in requests {
        let encoded = encode_request(&request).expect("fixed request encodes");
        stdout
            .write_all(&encoded)
            .expect("stdout accepts the request");
    }
    stdout.flush().expect("stdout flushes");

    eprintln!(
        "sent hello, list_apps(8), permissions, ping, shutdown; \
         read the helper's framed responses on stdout"
    );
}
