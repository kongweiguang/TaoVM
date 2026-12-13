// @author kongweiguang
//!
//! HTTP client construction.
//!
//! Three decisions are visible here and each is load-bearing:
//!
//! - **Automatic redirects are off.** reqwest's redirect policy cannot re-run
//!   the credential, scheme and address checks per hop, and it cannot see that a
//!   hop lands on a private address. Following redirects by hand in `transfer`
//!   keeps one policy for every hop.
//! - **Compression features stay disabled and `Accept-Encoding: identity` is
//!   sent.** A decompressed body would break `Content-Length`, `Content-Range`
//!   and byte-accurate resume; a server that encodes anyway is rejected.
//! - **Name resolution is filtered.** A public host name that resolves only to
//!   private or loopback addresses is refused at connect time. Literal IP
//!   addresses never reach the resolver (hyper connects to them directly), so a
//!   user who typed a LAN address still gets it, while a remote page cannot use
//!   a name it controls to reach into the local network.
//!
//! TLS verification is never touched: there is no call to
//! `danger_accept_invalid_certs`, `danger_accept_invalid_hostnames` or a custom
//! certificate store anywhere in this crate.

use std::error::Error as StdError;
use std::net::SocketAddr;
use std::sync::Arc;

use reqwest::dns::{Addrs, Name, Resolve, Resolving};

use crate::error::{DownloadError, Result};
use crate::policy::{DownloadPolicy, Transport};
use crate::source::is_non_public_ip;

/// User agent sent with every request. It identifies the product without
/// disclosing anything about the machine or the user.
const USER_AGENT: &str = "TaoVM-Download/0.1";

/// Builds the client for one download.
///
/// `timeout` is intentionally not called: a total request deadline would abort
/// a legitimate multi-hour image transfer. Stalls are caught by the connect and
/// per-read deadlines instead.
pub(crate) fn build(policy: &DownloadPolicy) -> Result<reqwest::Client> {
    let builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(policy.connect_timeout)
        .read_timeout(policy.read_timeout)
        .user_agent(USER_AGENT)
        .dns_resolver(Arc::new(PublicOnlyResolver))
        .https_only(matches!(policy.transport, Transport::HttpsOnly));
    builder.build().map_err(|_| DownloadError::Internal {
        reason: "the HTTP client could not be created",
    })
}

/// Resolver that refuses names which only exist inside a private network.
struct PublicOnlyResolver;

impl Resolve for PublicOnlyResolver {
    /// Resolves a name and drops every non-public address.
    ///
    /// The error text is a fixed phrase rather than the resolver's own message,
    /// so a failed lookup cannot echo host text into a user-visible error.
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_owned();
        Box::pin(async move {
            let resolved = tokio::net::lookup_host((host.as_str(), 0)).await.map_err(
                |_| -> Box<dyn StdError + Send + Sync> { "name resolution failed".into() },
            )?;
            let public: Vec<SocketAddr> = resolved
                .filter(|address| !is_non_public_ip(address.ip()))
                .collect();
            if public.is_empty() {
                return Err("the host resolves only to non-public addresses".into());
            }
            let addrs: Addrs = Box::new(public.into_iter());
            Ok(addrs)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The client must build under both transports and must never be created
    /// with certificate validation disabled. The compile-time absence of those
    /// calls is the real guarantee; the test pins that both configurations are
    /// constructible, so a future policy change cannot break the loopback path
    /// silently.
    #[test]
    fn client_builds_for_both_transports() {
        let mut production = DownloadPolicy::new();
        production.validate().expect("valid policy");
        assert!(build(&production).is_ok());

        let mut testing = DownloadPolicy::for_loopback_tests();
        testing.validate().expect("valid policy");
        assert!(build(&testing).is_ok());
    }
}
