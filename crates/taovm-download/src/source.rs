// @author kongweiguang
//!
//! Source URL policy and address classification.
//!
//! Two different questions are answered here and they must not be merged:
//!
//! - **May the user's chosen URL be used at all?** The user explicitly picked an
//!   HTTPS source, so a private or loopback host is their decision. What is
//!   never acceptable is a URL carrying credentials or a non-HTTPS scheme.
//! - **May a redirect hop be dialled?** No, if it points back into the machine,
//!   the local network or a name that only exists internally. A public page can
//!   otherwise be used to make TaoVM fetch from `127.0.0.1` or `10.0.0.0/8`.
//!
//! No function in this module returns URL text to a caller that could put it in
//! a message. The sanitized form exists only to derive an opaque source
//! identifier for the resume state.

use std::net::IpAddr;

use reqwest::Url;

use crate::digest::sha256_hex;
use crate::error::{DownloadError, Result};
use crate::policy::Transport;

/// A source URL that passed the transport and credential policy.
pub(crate) struct CheckedSource {
    /// Parsed URL ready to request.
    pub(crate) url: Url,
    /// Opaque identifier persisted in the resume metadata.
    ///
    /// It is the SHA-256 of the full source identity (scheme, host, port, path
    /// and query; no fragment or user information), which deliberately keeps the
    /// query in the one-way input: signed image links carry a short-lived
    /// permission there, and two `?v=` values must not be treated as the same
    /// partial file. The identifier is still enough to notice that a partial file
    /// belongs to a different request, and the raw URL is never stored.
    pub(crate) id: String,
    /// Lower-case host the user selected.
    ///
    /// Redirect handling needs it to distinguish "the origin the user chose"
    /// from "a new address a response tries to reach".
    pub(crate) host: String,
}

/// Validates the user-supplied source URL.
pub(crate) fn check_source(raw: &str, transport: Transport) -> Result<CheckedSource> {
    let url = Url::parse(raw).map_err(|_| DownloadError::InvalidSource {
        reason: "the URL could not be parsed",
    })?;
    check_url(&url, transport)?;
    let id = sha256_hex(source_fingerprint_input(&url).as_bytes());
    let host = url.host_str().unwrap_or_default().to_ascii_lowercase();
    Ok(CheckedSource { url, id, host })
}

/// Validates one redirect hop against the resolved current URL.
///
/// Every hop is re-checked with the same rules and additionally must not enter
/// non-public address space, because that is the only part a remote page can
/// steer. A hop that stays on the host the user selected is exempt: the user
/// already chose that address, so following it is not an escalation. The
/// exemption is exact host equality, never a suffix or a sibling address.
pub(crate) fn check_redirect(
    base: &Url,
    location: &str,
    transport: Transport,
    entry_host: &str,
) -> Result<Url> {
    let next = base
        .join(location)
        .map_err(|_| DownloadError::ForbiddenTarget {
            reason: "the redirect target could not be parsed",
        })?;
    check_url(&next, transport)?;
    let host = next.host_str().unwrap_or_default();
    if host.eq_ignore_ascii_case(entry_host) {
        return Ok(next);
    }
    if let Some(address) = parse_host_ip(host) {
        if is_non_public_ip(address) {
            return Err(DownloadError::ForbiddenTarget {
                reason: "the redirect points at a loopback, private or link-local address",
            });
        }
        return Ok(next);
    }
    if host_looks_internal(host) {
        return Err(DownloadError::ForbiddenTarget {
            reason: "the redirect points at an internal-only host name",
        });
    }
    Ok(next)
}

/// Applies the rules that hold for the entry URL and for every redirect hop:
/// a host must be present, no credential may travel in the URL, and the scheme
/// must be allowed by the transport.
///
/// The address-space rule is not applied here because it differs between the two
/// cases: the user's own choice may point at a LAN mirror, while a hop may not.
/// `check_redirect` applies that part with the entry host in hand.
fn check_url(url: &Url, transport: Transport) -> Result<()> {
    if !url.has_host() {
        return Err(DownloadError::InvalidSource {
            reason: "the URL has no host",
        });
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(DownloadError::InvalidSource {
            reason: "credentials in the URL are not accepted",
        });
    }
    let host = url.host_str().unwrap_or_default();
    match url.scheme() {
        "https" => {}
        "http" if transport.allows_plain_http() && host_is_loopback_literal(host) => {}
        "http" => {
            return Err(DownloadError::InvalidSource {
                reason: "plain HTTP is only allowed for a loopback test server",
            });
        }
        _ => {
            return Err(DownloadError::InvalidSource {
                reason: "only HTTPS sources are accepted",
            });
        }
    }
    Ok(())
}

/// Renders the full source identity used for the resume fingerprint.
///
/// The query is deliberately included: a signed link's `?v=` is part of which
/// resource the user asked to download, and two different query values must not
/// be able to continue or delete each other's partial bytes. The fragment is not
/// sent over HTTP and is excluded. User information is already rejected. The
/// result is only hashed and never stored, logged or echoed as text.
fn source_fingerprint_input(url: &Url) -> String {
    // `host_str` already carries the brackets of an IPv6 literal, so the value is
    // used as-is instead of being wrapped again.
    let host = url.host_str().unwrap_or_default();
    let port = url
        .port()
        .map(|port| format!(":{port}"))
        .unwrap_or_default();
    let query = url
        .query()
        .map(|query| format!("?{query}"))
        .unwrap_or_default();
    format!("{}://{host}{port}{}{query}", url.scheme(), url.path())
}

/// Parses a host as an IP address, accepting the bracketed IPv6 form that the
/// URL serialization uses.
fn parse_host_ip(host: &str) -> Option<IpAddr> {
    let trimmed = host.trim_start_matches('[').trim_end_matches(']');
    trimmed.parse::<IpAddr>().ok()
}

/// Reports whether the host is a loopback IP literal.
///
/// Only literals count: `localhost` is resolved like any other name, and the
/// test transport must not depend on the resolver to decide what is local.
pub(crate) fn host_is_loopback_literal(host: &str) -> bool {
    parse_host_ip(host).is_some_and(|address| match address {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
    })
}

/// Reports whether a host name can only exist inside a private network.
///
/// Single-label names, `localhost`, and the reserved local suffixes are treated
/// as internal. A public name that *resolves* to a private address is handled by
/// the resolver guard in `client.rs`, not here.
pub(crate) fn host_looks_internal(host: &str) -> bool {
    let name = host.trim_end_matches('.').to_ascii_lowercase();
    if name.is_empty() || !name.contains('.') {
        return true;
    }
    const SUFFIXES: [&str; 6] = [
        "localhost",
        "local",
        "internal",
        "localdomain",
        "home.arpa",
        "lan",
    ];
    if name == "localhost" {
        return true;
    }
    SUFFIXES
        .iter()
        .any(|suffix| name == *suffix || name.ends_with(&format!(".{suffix}")))
}

/// Reports whether the address is outside the globally routable space.
///
/// The list is explicit rather than "not global", because a forward-compatible
/// `is_global` would silently start allowing newly assigned ranges through the
/// redirect guard. Ranges that only exist for documentation, benchmarking or
/// carrier-grade NAT are included: no official image host lives there, and a
/// redirect into them is more likely a mistake or an attack.
pub(crate) fn is_non_public_ip(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            v4.is_unspecified()
                || v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4.is_documentation()
                || octets[0] == 0
                || (octets[0] == 100 && (octets[1] & 0xc0) == 64)
                || (octets[0] == 192 && octets[1] == 0 && octets[2] == 0)
                || (octets[0] == 198 && (octets[1] & 0xfe) == 18)
                || octets[0] >= 240
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_non_public_ip(IpAddr::V4(mapped));
            }
            let segments = v6.segments();
            v6.is_unspecified()
                || v6.is_loopback()
                || v6.is_multicast()
                || (segments[0] & 0xfe00) == 0xfc00
                || (segments[0] & 0xffc0) == 0xfe80
                || (segments[0] & 0xffc0) == 0xfec0
                || (segments[0] == 0x2001 && segments[1] == 0x0db8)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::Transport;

    /// Proves production refuses plain HTTP and any URL that carries
    /// credentials, before any socket is opened.
    #[test]
    fn production_policy_rejects_http_and_credentials() {
        assert!(matches!(
            check_source("http://example.com/image.iso", Transport::HttpsOnly),
            Err(DownloadError::InvalidSource { .. })
        ));
        assert!(matches!(
            check_source(
                "https://user:secret@example.com/image.iso",
                Transport::HttpsOnly
            ),
            Err(DownloadError::InvalidSource { .. })
        ));
        assert!(matches!(
            check_source("ftp://example.com/image.iso", Transport::HttpsOnly),
            Err(DownloadError::InvalidSource { .. })
        ));
    }

    /// The test transport exists only for loopback literals; a routable host
    /// over plain HTTP must stay refused even in tests.
    #[test]
    fn test_transport_allows_only_loopback_literals_over_http() {
        assert!(
            check_source(
                "http://127.0.0.1:8080/image.iso",
                Transport::LoopbackHttpForTesting
            )
            .is_ok()
        );
        assert!(
            check_source(
                "http://[::1]:8080/image.iso",
                Transport::LoopbackHttpForTesting
            )
            .is_ok()
        );
        assert!(matches!(
            check_source(
                "http://10.0.0.5/image.iso",
                Transport::LoopbackHttpForTesting
            ),
            Err(DownloadError::InvalidSource { .. })
        ));
        assert!(matches!(
            check_source(
                "http://example.com/image.iso",
                Transport::LoopbackHttpForTesting
            ),
            Err(DownloadError::InvalidSource { .. })
        ));
    }

    /// Confirms a redirect into the machine or the local network is refused
    /// while a normal CDN hop is still accepted. The entry host is an external
    /// one, so nothing local may be reached.
    #[test]
    fn redirects_into_private_space_are_refused() {
        let base = Url::parse("https://downloads.example.com/a.iso").expect("base url");
        let entry = "downloads.example.com";
        for location in [
            "https://127.0.0.1/a.iso",
            "https://10.1.2.3/a.iso",
            "https://169.254.169.254/latest/meta-data",
            "https://[::1]/a.iso",
            "https://[fd00::1]/a.iso",
            "https://localhost/a.iso",
            "https://intranet/a.iso",
            "https://nas.local/a.iso",
        ] {
            assert!(
                matches!(
                    check_redirect(&base, location, Transport::HttpsOnly, entry),
                    Err(DownloadError::ForbiddenTarget { .. })
                ),
                "expected refusal for {location}"
            );
        }
        assert!(
            check_redirect(
                &base,
                "https://cdn.example.net/file.iso",
                Transport::HttpsOnly,
                entry
            )
            .is_ok()
        );
    }

    /// A hop that keeps the host the user selected is not an escalation, while a
    /// sibling address on the same loopback network still is. This is what lets a
    /// mirror send a relative redirect without opening the door to `127.0.0.2`.
    #[test]
    fn only_the_exact_entry_host_is_exempt_from_the_address_rule() {
        let base = Url::parse("http://127.0.0.1:8080/a.iso").expect("base url");
        assert!(
            check_redirect(
                &base,
                "/b.iso",
                Transport::LoopbackHttpForTesting,
                "127.0.0.1"
            )
            .is_ok()
        );
        assert!(matches!(
            check_redirect(
                &base,
                "http://127.0.0.2:8080/b.iso",
                Transport::LoopbackHttpForTesting,
                "127.0.0.1"
            ),
            Err(DownloadError::ForbiddenTarget { .. })
        ));
    }

    /// The source identifier must bind the full query (so `?v=1` and `?v=2` are
    /// different downloads) while excluding a fragment (never sent) and never
    /// containing the URL or its token text.
    #[test]
    fn source_identifier_binds_query_but_not_fragment() {
        let first = check_source(
            "https://example.com/a.iso?token=one#frag",
            Transport::HttpsOnly,
        )
        .expect("first url");
        let second = check_source("https://example.com/a.iso?token=two", Transport::HttpsOnly)
            .expect("second url");
        let same_fragment = check_source(
            "https://example.com/a.iso?token=one#different",
            Transport::HttpsOnly,
        )
        .expect("third url");
        let other =
            check_source("https://example.com/b.iso", Transport::HttpsOnly).expect("other url");
        assert_ne!(first.id, second.id, "query is part of the source identity");
        assert_eq!(first.id, same_fragment.id, "fragment is not sent");
        assert_ne!(first.id, other.id);
        assert_eq!(first.id.len(), 64);
        assert!(!first.id.contains("token"));
    }
}
