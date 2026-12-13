// @author kongweiguang
//!
//! SHA-256 helpers shared by the transfer, the resume state and the report.
//!
//! The downloader never stores a hasher state on disk. `sha2` cannot serialize
//! its midstate, and inventing a private serialization would mean trusting a
//! file that an attacker can edit. Instead a resumed transfer re-reads the
//! partial file and rebuilds the hasher from bytes that are actually on disk.

use std::fmt;

use sha2::{Digest, Sha256};

use crate::error::{DownloadError, Result};

/// A SHA-256 digest stored as 32 bytes and displayed as lower-case hex.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct Sha256Digest([u8; 32]);

impl Sha256Digest {
    /// Wraps raw digest bytes. Used for the streaming hasher result, so the
    /// transfer does not have to re-hash the file to format it.
    pub(crate) const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Parses exactly 64 hexadecimal characters, case-insensitively.
    ///
    /// The fixed length is enforced so a truncated digest copied from a vendor
    /// page cannot be accepted as a prefix match, which would silently weaken
    /// the optional trust check to "some bytes agree".
    pub(crate) fn parse_hex(value: &str) -> Result<Self> {
        let bytes = value.as_bytes();
        if bytes.len() != 64 {
            return Err(DownloadError::DigestInvalid);
        }
        let mut digest = [0_u8; 32];
        for (index, pair) in bytes.chunks_exact(2).enumerate() {
            let high = hex_nibble(pair[0]).ok_or(DownloadError::DigestInvalid)?;
            let low = hex_nibble(pair[1]).ok_or(DownloadError::DigestInvalid)?;
            digest[index] = (high << 4) | low;
        }
        Ok(Self(digest))
    }

    /// Returns lower-case hexadecimal form, the shape the image library stores.
    pub(crate) fn to_hex(self) -> String {
        let mut text = String::with_capacity(64);
        for byte in self.0 {
            text.push(char::from(HEX[(byte >> 4) as usize]));
            text.push(char::from(HEX[(byte & 0x0f) as usize]));
        }
        text
    }
}

impl fmt::Debug for Sha256Digest {
    /// Prints the hex form rather than raw bytes so a failure message and a test
    /// assertion show the same value the image library stores.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Sha256Digest(")?;
        formatter.write_str(&self.to_hex())?;
        formatter.write_str(")")
    }
}

const HEX: &[u8; 16] = b"0123456789abcdef";

/// Maps one ASCII hex digit to its nibble. Non-hex input is rejected rather
/// than coerced, so a typo cannot be interpreted as a different digest.
fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Hashes a byte slice into hex. Used for the source identifier that is stored
/// in the resume metadata, so no URL text has to be persisted.
pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut array = [0_u8; 32];
    array.copy_from_slice(&digest);
    Sha256Digest(array).to_hex()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Proves the hex round-trip and the fixed-width rule that protects the
    /// optional trusted-digest check from prefix acceptance.
    #[test]
    fn digest_parses_and_rejects_wrong_width() {
        let value = "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD";
        let digest = Sha256Digest::parse_hex(value).expect("valid digest");
        assert_eq!(
            digest.to_hex(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert!(matches!(
            Sha256Digest::parse_hex("ba7816bf"),
            Err(DownloadError::DigestInvalid)
        ));
        assert!(matches!(
            Sha256Digest::parse_hex(&"z".repeat(64)),
            Err(DownloadError::DigestInvalid)
        ));
    }

    /// Confirms the streaming hash helper matches the SHA-256 of "abc", so a
    /// resumed file digest cannot silently differ from a fresh one.
    #[test]
    fn streaming_hash_matches_known_vector() {
        let mut hasher = Sha256::new();
        hasher.update(b"a");
        hasher.update(b"bc");
        let digest: [u8; 32] = hasher.finalize().into();
        assert_eq!(
            Sha256Digest(digest).to_hex(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
