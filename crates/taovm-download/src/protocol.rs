// @author kongweiguang
//!
//! Response classification: the protocol rules, separated from I/O.
//!
//! Everything here is a pure function over the status line, a few response
//! headers and the current length of the partial file. Keeping it pure is what
//! makes the dangerous part testable: "may these bytes be appended to that
//! file?" is decided in one place and can be exercised without a server.
//!
//! The rules follow RFC 9110:
//!
//! - A `206` is only usable when `Content-Range` names exactly the byte range
//!   that starts at the current file length and ends at the representation's
//!   last byte. A tail that stops early would leave a hole in the file.
//! - `Content-Length` on a `206` is the length of the range, so it must equal
//!   `total - start`. Mismatched framing is refused, never interpreted.
//! - `416` means the partial file is not something the server can continue
//!   (typically it is longer than the current representation). The caller
//!   restarts from zero instead of guessing.
//! - `200` in reply to a ranged request means the server ignored `Range` or
//!   `If-Range` did not match. The body is the whole representation, so the file
//!   is truncated and rebuilt from offset zero. This is the rule that prevents
//!   content that changed remotely from being spliced onto old bytes.

use crate::error::{DownloadError, HttpStage, Result};
use crate::meta::Validators;

/// Header view needed to classify a response.
///
/// A borrowed struct instead of the `reqwest::Response` keeps the rules free of
/// a transport dependency and easy to test.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ResponseView<'a> {
    /// HTTP status code.
    pub(crate) status: u16,
    /// Declared body length, when it parses as a number.
    pub(crate) content_length: Option<u64>,
    /// `Content-Range` value.
    pub(crate) content_range: Option<&'a str>,
    /// `ETag` value.
    pub(crate) etag: Option<&'a str>,
    /// `Last-Modified` value.
    pub(crate) last_modified: Option<&'a str>,
    /// `Content-Encoding` value.
    pub(crate) content_encoding: Option<&'a str>,
}

/// What to do with the response that was just received.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Plan {
    /// Write the body at `offset` of the file and continue from there.
    ///
    /// `offset` is part of the decision and not of the caller's state: a `200`
    /// answer to a ranged request places its body at zero, and a caller that kept
    /// its old offset would append a whole representation onto a prefix.
    Body {
        /// File position where this body starts.
        offset: u64,
        /// Complete length when the server declared one.
        total: Option<u64>,
        /// Validators to persist for a later resume.
        validators: Validators,
    },
    /// Drop the partial file and request the representation again from zero.
    Restart,
}

/// A parsed `Content-Range` header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ContentRange {
    /// First byte position of the body.
    pub(crate) start: u64,
    /// Last byte position of the body.
    pub(crate) end: u64,
    /// Complete representation length, when the server declared it.
    pub(crate) total: Option<u64>,
}

/// Decides how a response may be used for a partial file of `offset` bytes.
pub(crate) fn plan_response(
    view: &ResponseView<'_>,
    offset: u64,
    stored: Option<&Validators>,
    max_bytes: u64,
) -> Result<Plan> {
    if let Some(encoding) = view.content_encoding
        && !encoding.eq_ignore_ascii_case("identity")
    {
        return Err(DownloadError::Http {
            stage: HttpStage::Headers,
            status: Some(view.status),
            detail: "the response body was encoded, so its byte count cannot be trusted",
        });
    }

    match view.status {
        200 => {
            if let Some(total) = view.content_length {
                ensure_within_limit(total, max_bytes)?;
            }
            Ok(Plan::Body {
                // A full response always starts the representation at zero,
                // whatever range the request asked for.
                offset: 0,
                total: view.content_length,
                validators: Validators::from_headers(view.etag, view.last_modified),
            })
        }
        206 => plan_partial(view, offset, stored, max_bytes),
        416 => Ok(Plan::Restart),
        200..=299 if !matches!(view.status, 200 | 206) => Err(DownloadError::Http {
            stage: HttpStage::Headers,
            status: Some(view.status),
            detail: "the server returned a success status this downloader cannot use",
        }),
        _ => Err(DownloadError::Http {
            stage: HttpStage::Headers,
            status: Some(view.status),
            detail: "the server rejected the request",
        }),
    }
}

/// Validates a `206` against the partial file it is supposed to continue.
fn plan_partial(
    view: &ResponseView<'_>,
    offset: u64,
    stored: Option<&Validators>,
    max_bytes: u64,
) -> Result<Plan> {
    if offset == 0 {
        return Err(DownloadError::RangeMismatch {
            reason: "a partial response arrived for a request that asked for the whole file",
        });
    }
    let raw = view.content_range.ok_or(DownloadError::RangeMismatch {
        reason: "a partial response has no Content-Range header",
    })?;
    let range = parse_content_range(raw)?;
    let total = range.total.ok_or(DownloadError::RangeMismatch {
        reason: "a partial response does not declare the complete length",
    })?;

    // A different start is not corruption: the server may have chosen another
    // range. It cannot be appended, so the transfer restarts from zero.
    if range.start != offset {
        return Ok(Plan::Restart);
    }
    if range.end.checked_add(1) != Some(total) {
        return Err(DownloadError::RangeMismatch {
            reason: "the partial range does not end at the complete length",
        });
    }
    if let Some(length) = view.content_length
        && Some(length) != total.checked_sub(offset)
    {
        return Err(DownloadError::RangeMismatch {
            reason: "Content-Length does not match the declared partial range",
        });
    }
    ensure_within_limit(total, max_bytes)?;

    // The server has to prove continuity with the same validator. A missing or
    // different one means the representation may have changed underneath, and
    // appending would silently create a mixed file.
    let Some(stored) = stored else {
        return Ok(Plan::Restart);
    };
    if !stored.continues(view.etag, view.last_modified) {
        return Ok(Plan::Restart);
    }
    Ok(Plan::Body {
        offset,
        total: Some(total),
        validators: Validators::from_headers(view.etag, view.last_modified),
    })
}

/// Rejects a declared length above the policy limit before any body byte is
/// written, so the user learns about the limit without filling the volume.
fn ensure_within_limit(total: u64, max_bytes: u64) -> Result<()> {
    if total > max_bytes {
        return Err(DownloadError::TooLarge {
            limit: max_bytes,
            observed: Some(total),
        });
    }
    Ok(())
}

/// Parses `bytes <start>-<end>/<total>`.
///
/// `*` as the complete length is accepted by the grammar but refused for a
/// download, because a resume needs a known end to compare the file with. The
/// caller turns `total: None` into a specific error.
pub(crate) fn parse_content_range(value: &str) -> Result<ContentRange> {
    let invalid = |reason: &'static str| DownloadError::RangeMismatch { reason };
    let (unit, rest) = value
        .trim()
        .split_once(' ')
        .ok_or_else(|| invalid("Content-Range has no unit"))?;
    if !unit.eq_ignore_ascii_case("bytes") {
        return Err(invalid("Content-Range uses an unknown unit"));
    }
    let (range, total) = rest
        .trim()
        .split_once('/')
        .ok_or_else(|| invalid("Content-Range has no complete length"))?;
    let (start, end) = range
        .trim()
        .split_once('-')
        .ok_or_else(|| invalid("Content-Range has no byte range"))?;
    let start: u64 = start
        .trim()
        .parse()
        .map_err(|_| invalid("Content-Range start is not a number"))?;
    let end: u64 = end
        .trim()
        .parse()
        .map_err(|_| invalid("Content-Range end is not a number"))?;
    if end < start {
        return Err(invalid("Content-Range ends before it starts"));
    }
    let total = match total.trim() {
        "*" => None,
        text => Some(
            text.parse::<u64>()
                .map_err(|_| invalid("Content-Range complete length is not a number"))?,
        ),
    };
    if let Some(total) = total
        && end >= total
    {
        return Err(invalid("Content-Range ends past the complete length"));
    }
    Ok(ContentRange { start, end, total })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Builds a view with only the fields a test cares about.
    fn view(status: u16) -> ResponseView<'static> {
        ResponseView {
            status,
            content_length: None,
            content_range: None,
            etag: None,
            last_modified: None,
            content_encoding: None,
        }
    }

    /// Unwraps a plan so the assertions compare the decision itself. The error
    /// type carries an `io::Error`, so `Result` cannot be compared directly and a
    /// panic with the cause is more useful than an opaque mismatch.
    fn plan_or_panic(result: Result<Plan>) -> Plan {
        result.unwrap_or_else(|error| panic!("unexpected error: {error}"))
    }

    /// Proves the three shapes that matter for a resumed file: a matching tail
    /// continues, a different start restarts, and a tail that stops early is
    /// refused instead of leaving a hole.
    #[test]
    fn partial_responses_are_checked_byte_for_byte() {
        let stored = Validators::from_headers(Some("\"v1\""), None);
        let mut matching = view(206);
        matching.content_range = Some("bytes 4-9/10");
        matching.content_length = Some(6);
        matching.etag = Some("\"v1\"");
        assert!(matches!(
            plan_response(&matching, 4, Some(&stored), 1024),
            Ok(Plan::Body {
                offset: 4,
                total: Some(10),
                ..
            })
        ));

        let mut shifted = matching;
        shifted.content_range = Some("bytes 0-9/10");
        assert_eq!(
            plan_or_panic(plan_response(&shifted, 4, Some(&stored), 1024)),
            Plan::Restart
        );

        let mut early_end = matching;
        early_end.content_range = Some("bytes 4-7/10");
        assert!(matches!(
            plan_response(&early_end, 4, Some(&stored), 1024),
            Err(DownloadError::RangeMismatch { .. })
        ));

        let mut wrong_length = matching;
        wrong_length.content_length = Some(5);
        assert!(matches!(
            plan_response(&wrong_length, 4, Some(&stored), 1024),
            Err(DownloadError::RangeMismatch { .. })
        ));
    }

    /// A representation that changed under a partial file must restart, and a
    /// `206` without any validator must not be appended either.
    #[test]
    fn changed_or_missing_validator_restarts() {
        let stored = Validators::from_headers(Some("\"v1\""), None);
        let mut changed = view(206);
        changed.content_range = Some("bytes 4-9/10");
        changed.content_length = Some(6);
        changed.etag = Some("\"v2\"");
        assert_eq!(
            plan_or_panic(plan_response(&changed, 4, Some(&stored), 1024)),
            Plan::Restart
        );

        let mut anonymous = view(206);
        anonymous.content_range = Some("bytes 4-9/10");
        assert_eq!(
            plan_or_panic(plan_response(&anonymous, 4, Some(&stored), 1024)),
            Plan::Restart
        );
        assert_eq!(
            plan_or_panic(plan_response(&anonymous, 4, None, 1024)),
            Plan::Restart
        );
    }

    /// A full response to a ranged request is the restart path: the caller
    /// truncates and writes from zero, which is what makes a remote change
    /// unable to produce a spliced file.
    #[test]
    fn full_response_restarts_at_zero() {
        let mut full = view(200);
        full.content_length = Some(10);
        full.etag = Some("\"v2\"");
        assert_eq!(
            plan_or_panic(plan_response(&full, 4, None, 1024)),
            Plan::Body {
                offset: 0,
                total: Some(10),
                validators: Validators::from_headers(Some("\"v2\""), None),
            }
        );
    }

    /// The limit and the encoding rules must be enforced before the body is
    /// accepted, otherwise a huge or re-encoded body would already be flowing.
    #[test]
    fn limits_and_encodings_are_enforced_up_front() {
        let mut oversized = view(200);
        oversized.content_length = Some(2048);
        assert!(matches!(
            plan_response(&oversized, 0, None, 1024),
            Err(DownloadError::TooLarge { .. })
        ));

        let mut encoded = view(200);
        encoded.content_encoding = Some("gzip");
        assert!(matches!(
            plan_response(&encoded, 0, None, 1024),
            Err(DownloadError::Http { .. })
        ));

        let mut unsupported = view(203);
        unsupported.content_length = Some(1);
        assert!(matches!(
            plan_response(&unsupported, 0, None, 1024),
            Err(DownloadError::Http { .. })
        ));
    }

    /// Malformed `Content-Range` values must be refused rather than coerced
    /// into a plausible range, because a coercion would decide the append offset.
    #[test]
    fn content_range_parser_rejects_malformed_values() {
        assert_eq!(
            parse_content_range("bytes 0-9/10").expect("valid range"),
            ContentRange {
                start: 0,
                end: 9,
                total: Some(10)
            }
        );
        assert_eq!(
            parse_content_range("BYTES 5-5/*").expect("valid range"),
            ContentRange {
                start: 5,
                end: 5,
                total: None
            }
        );
        for value in [
            "",
            "bytes",
            "bytes 0-9",
            "items 0-9/10",
            "bytes 9-0/10",
            "bytes 0-9/9",
            "bytes 0-9/1x",
            "bytes x-9/10",
            "bytes 0-9/",
        ] {
            assert!(
                matches!(
                    parse_content_range(value),
                    Err(DownloadError::RangeMismatch { .. })
                ),
                "expected rejection for {value:?}"
            );
        }
    }
}
