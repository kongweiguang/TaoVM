// @author kongweiguang

//! Minimal, strict base64 used for icon bytes.
//!
//! The crate intentionally avoids a general-purpose encoding dependency: the
//! only binary blob on the control channel is an app icon, and its size is
//! capped. A strict decoder (canonical padding, no whitespace, no URL alphabet)
//! keeps a malformed icon from being interpreted loosely.

use crate::error::{ProtocolErrorCode, ProtocolResult, invalid};

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Encode bytes with the standard alphabet and mandatory padding.
pub fn encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let first = chunk[0];
        let second = chunk.get(1).copied().unwrap_or(0);
        let third = chunk.get(2).copied().unwrap_or(0);
        let triple = (u32::from(first) << 16) | (u32::from(second) << 8) | u32::from(third);
        out.push(ALPHABET[(triple >> 18) as usize & 63] as char);
        out.push(ALPHABET[(triple >> 12) as usize & 63] as char);
        if chunk.len() > 1 {
            out.push(ALPHABET[(triple >> 6) as usize & 63] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(ALPHABET[triple as usize & 63] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// Decode standard base64 with a caller-supplied output ceiling.
///
/// The ceiling is checked from the encoded length before allocating, so a
/// hostile "small" string cannot force a large allocation; the exact check
/// after decoding rejects non-canonical padding.
pub fn decode(input: &str, max_bytes: usize) -> ProtocolResult<Vec<u8>> {
    if !input.len().is_multiple_of(4) {
        return Err(invalid(
            ProtocolErrorCode::InvalidIcon,
            "base64 长度必须是 4 的倍数",
        ));
    }
    let estimated = input.len() / 4 * 3;
    if estimated > max_bytes.saturating_add(2) {
        return Err(invalid(
            ProtocolErrorCode::InvalidIcon,
            "base64 解码后超过上限",
        ));
    }
    let padding = input.bytes().rev().take_while(|byte| *byte == b'=').count();
    if padding > 2 {
        return Err(invalid(ProtocolErrorCode::InvalidIcon, "base64 填充符过多"));
    }
    let mut out = Vec::with_capacity(estimated.saturating_sub(padding));
    let bytes = input.as_bytes();
    for (index, chunk) in bytes.chunks(4).enumerate() {
        let last = index + 1 == bytes.len() / 4;
        let mut values = [0_u8; 4];
        for (offset, byte) in chunk.iter().enumerate() {
            values[offset] = match byte {
                b'A'..=b'Z' => byte - b'A',
                b'a'..=b'z' => byte - b'a' + 26,
                b'0'..=b'9' => byte - b'0' + 52,
                b'+' => 62,
                b'/' => 63,
                b'=' if last && offset >= 2 => 0,
                _ => {
                    return Err(invalid(ProtocolErrorCode::InvalidIcon, "base64 含非法字符"));
                }
            };
        }
        let triple = (u32::from(values[0]) << 18)
            | (u32::from(values[1]) << 12)
            | (u32::from(values[2]) << 6)
            | u32::from(values[3]);
        // Padding is only legal as a trailing pair: "Zg=A" would otherwise
        // decode three bytes with a hole in the middle.
        if chunk[2] == b'=' && chunk[3] != b'=' {
            return Err(invalid(
                ProtocolErrorCode::InvalidIcon,
                "base64 填充必须连续出现在末尾",
            ));
        }
        out.push((triple >> 16) as u8);
        if chunk[2] != b'=' {
            out.push((triple >> 8) as u8);
        }
        if chunk[3] != b'=' {
            out.push(triple as u8);
        }
    }
    if out.len() > max_bytes {
        return Err(invalid(
            ProtocolErrorCode::InvalidIcon,
            "解码后的图标超过上限",
        ));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Standard vectors catch alphabet and padding mistakes that would make a
    /// Swift `base64EncodedString()` payload undecodable.
    #[test]
    fn matches_standard_vectors() {
        for (raw, encoded) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(encode(raw.as_bytes()), encoded);
            assert_eq!(decode(encoded, 16).unwrap(), raw.as_bytes());
        }
    }

    /// Non-canonical or whitespace-containing input must be rejected instead of
    /// being leniently repaired; the icon bytes are rendered directly.
    #[test]
    fn rejects_non_canonical_input() {
        assert!(decode("Zg=", 16).is_err());
        assert!(decode("Z g==", 16).is_err());
        assert!(decode("Zg===", 16).is_err());
        assert!(decode("!!!!", 16).is_err());
        assert!(decode("-_-_", 16).is_err());
    }

    /// The decoded length ceiling is enforced before the result is returned, so
    /// a caller can size a buffer from the returned vector safely.
    #[test]
    fn enforces_decoded_ceiling() {
        assert!(decode("Zm9vYmFy", 5).is_err());
        assert!(decode("Zm9vYmFy", 6).is_ok());
    }
}
