// @author kongweiguang

//! Secret handling for the local control channel.
//!
//! Two rules drive this module:
//!
//! * A pairing secret is only ever written to disk protected by the operating
//!   system's user-scoped protection (DPAPI on Windows). It must not appear in a
//!   command line, a log line, a plain JSON file or an error message.
//! * The secret lives in memory as [`Zeroizing`] bytes so dropping the last copy
//!   wipes it; comparisons go through constant-time equality.
//!
//! Windows is the only platform with a channel in this stage. Other platforms get
//! a refusal instead of a weaker file-permission fallback, because silently
//! downgrading secret protection is not acceptable.

use crate::{codes, wire::ControlError};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// Length of a pairing secret in bytes (256-bit shared secret).
pub const SECRET_BYTES: usize = 32;

/// Additional entropy bound to the purpose and format version. It prevents a
/// blob written for one purpose (or an older layout) from being accepted as
/// another.
pub const IDENTITY_ENTROPY: &[u8] = b"taovm.control.identity.v1";
pub const CLIENTS_ENTROPY: &[u8] = b"taovm.control.clients.v1";

/// OS CSPRNG bytes. `getrandom` is the same source the domain already uses for
/// UUIDs, so no new RNG dependency or seeding state is introduced.
pub fn random_bytes<const N: usize>() -> Result<[u8; N], ControlError> {
    let mut buffer = [0u8; N];
    getrandom::fill(&mut buffer).map_err(|error| {
        ControlError::new(codes::INTERNAL, format!("无法获取系统安全随机数：{error}"))
    })?;
    Ok(buffer)
}

/// Lowercase hex, used for nonces, proofs and secrets inside protected payloads.
pub fn to_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    out
}

/// Strict hex decode: exact length, no whitespace, no uppercase acceptance
/// differences beyond the hex alphabet. Returns `None` for anything else so a
/// malformed secret is rejected rather than coerced.
pub fn from_hex(text: &str) -> Option<Zeroizing<Vec<u8>>> {
    if !text.len().is_multiple_of(2)
        || text.is_empty()
        || !text.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return None;
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(text.len() / 2));
    let raw = text.as_bytes();
    for pair in raw.chunks_exact(2) {
        let high = (pair[0] as char).to_digit(16)?;
        let low = (pair[1] as char).to_digit(16)?;
        bytes.push(((high << 4) | low) as u8);
    }
    Some(bytes)
}

/// Thirty-two random bytes rendered as a secret string.
pub fn new_secret() -> Result<Zeroizing<String>, ControlError> {
    let bytes = random_bytes::<SECRET_BYTES>()?;
    Ok(Zeroizing::new(to_hex(&bytes[..])))
}

/// Alphabet for the one-time pairing code. `I`, `O`, `0` and `1` are excluded so
/// a code typed by the user is unambiguous.
const CODE_ALPHABET: &[u8; 32] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

/// Generate a human-transferable one-time code in `XXXX-XXXX` form (40 bits).
///
/// The code is *not* a long-term credential: it only bridges the client window
/// (where it is displayed) and the manager console (where the user types it). Its
/// security comes from the single-use lifetime and the attempt limit, not from
/// length, which is why 40 bits with 3 attempts and a 2-minute window is enough
/// for a channel only the same OS user can open.
pub fn new_pairing_code() -> Result<Zeroizing<String>, ControlError> {
    let bytes = random_bytes::<8>()?;
    let mut out = Zeroizing::new(String::with_capacity(9));
    for (index, byte) in bytes.iter().enumerate() {
        if index == 4 {
            out.push('-');
        }
        out.push(CODE_ALPHABET[(byte & 0x1f) as usize] as char);
    }
    Ok(out)
}

/// Canonical form used for comparison: uppercase with separators removed, so the
/// user may type `abcd efgh` or `ABCD-EFGH` and still approve the same request.
pub fn normalize_code(raw: &str) -> String {
    raw.chars()
        .filter(|character| !character.is_whitespace() && *character != '-')
        .flat_map(char::to_uppercase)
        .collect()
}

/// Constant-time comparison for user-entered codes.
pub fn codes_match(expected: &str, entered: &str) -> bool {
    let expected = normalize_code(expected);
    let entered = normalize_code(entered);
    expected.len() == entered.len() && bool::from(expected.as_bytes().ct_eq(entered.as_bytes()))
}

/// Create a directory and refuse a link/reparse point at that path.
///
/// The control directory and client home hold authorization state; following a
/// link would let another location be written through this process.
pub fn ensure_real_dir(path: &Path) -> Result<(), ControlError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() {
                return Err(ControlError::new(
                    codes::INVALID_REQUEST,
                    format!("`{}` 是链接或重解析点，拒绝写入授权数据", path.display()),
                ));
            }
            if !metadata.is_dir() {
                return Err(ControlError::new(
                    codes::INVALID_REQUEST,
                    format!("`{}` 已存在但不是目录", path.display()),
                ));
            }
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => fs::create_dir_all(path)
            .map_err(|error| {
                ControlError::new(
                    codes::INTERNAL,
                    format!("无法创建目录 `{}`：{error}", path.display()),
                )
            }),
        Err(error) => Err(ControlError::new(
            codes::INTERNAL,
            format!("无法检查目录 `{}`：{error}", path.display()),
        )),
    }
}

/// Protect a payload for the current OS user and write it atomically.
///
/// Atomic replacement matters: a half-written authorization file would either
/// lose every pairing or, worse, be parsed as a different set of grants. The
/// temporary file is created next to the destination so the rename stays on one
/// volume, and the destination itself is never a link.
pub fn write_protected(path: &Path, plaintext: &[u8], entropy: &[u8]) -> Result<(), ControlError> {
    if let Ok(metadata) = fs::symlink_metadata(path)
        && (metadata.file_type().is_symlink() || !metadata.is_file())
    {
        return Err(ControlError::new(
            codes::INVALID_REQUEST,
            format!("`{}` 不是普通文件，拒绝覆盖授权数据", path.display()),
        ));
    }
    let protected = protect(plaintext, entropy)?;
    let temporary = temporary_path(path);
    {
        let mut file = fs::File::create(&temporary).map_err(|error| {
            ControlError::new(
                codes::INTERNAL,
                format!("无法写入 `{}`：{error}", temporary.display()),
            )
        })?;
        file.write_all(&protected).map_err(|error| {
            ControlError::new(
                codes::INTERNAL,
                format!("无法写入 `{}`：{error}", temporary.display()),
            )
        })?;
        file.sync_all().map_err(|error| {
            ControlError::new(
                codes::INTERNAL,
                format!("无法刷新 `{}`：{error}", temporary.display()),
            )
        })?;
    }
    fs::rename(&temporary, path).map_err(|error| {
        let _ = fs::remove_file(&temporary);
        ControlError::new(
            codes::INTERNAL,
            format!("无法替换 `{}`：{error}", path.display()),
        )
    })
}

/// Read and unprotect a payload. A missing file is `Ok(None)`; a corrupt or
/// foreign-user file is an error, because treating it as "no clients paired"
/// would silently drop an authorization decision the user made.
pub fn read_protected(
    path: &Path,
    entropy: &[u8],
) -> Result<Option<Zeroizing<Vec<u8>>>, ControlError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.is_file() {
                return Err(ControlError::new(
                    codes::INVALID_REQUEST,
                    format!("`{}` 不是普通文件，拒绝读取授权数据", path.display()),
                ));
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(ControlError::new(
                codes::INTERNAL,
                format!("无法检查 `{}`：{error}", path.display()),
            ));
        }
    }
    let bytes = fs::read(path).map_err(|error| {
        ControlError::new(
            codes::INTERNAL,
            format!("无法读取 `{}`：{error}", path.display()),
        )
    })?;
    unprotect(&bytes, entropy).map(Some).map_err(|error| {
        ControlError::new(
            codes::INVALID_REQUEST,
            format!("授权数据无法解密：{}", error.message()),
        )
        .with_hint("只有创建它的 Windows 用户能在本机解开；损坏时需要重新配对")
    })
}

/// Distinguishes temporary files written by concurrent callers in one process.
///
/// A pid-only name is unique across processes but not across threads: two MCP
/// `tools/call` tasks doing a first-use identity load in the same process wrote
/// the same `.identity.bin.<pid>.tmp`, so one rename could find the file already
/// moved and another could observe a half-written payload. The counter makes
/// every write's temporary sibling distinct without introducing a dependency or
/// extending the secret's lifetime.
static NEXT_TEMPORARY: AtomicU64 = AtomicU64::new(1);

/// Temporary sibling path used by [`write_protected`].
fn temporary_path(path: &Path) -> PathBuf {
    let name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "control".to_owned());
    let sequence = NEXT_TEMPORARY.fetch_add(1, Ordering::Relaxed);
    path.with_file_name(format!(".{name}.{}.{sequence}.tmp", std::process::id()))
}

/// DPAPI protect (current user, the given entropy).
#[cfg(windows)]
fn protect(plaintext: &[u8], entropy: &[u8]) -> Result<Vec<u8>, ControlError> {
    windows_dpapi::encrypt_data(plaintext, windows_dpapi::Scope::User, Some(entropy)).map_err(
        |error| ControlError::new(codes::INTERNAL, format!("DPAPI 加密授权数据失败：{error}")),
    )
}

/// DPAPI unprotect. A failure means a different user, a different machine, or a
/// corrupted blob; all three must stop the operation instead of yielding empty
/// data.
#[cfg(windows)]
fn unprotect(protected: &[u8], entropy: &[u8]) -> Result<Zeroizing<Vec<u8>>, ControlError> {
    windows_dpapi::decrypt_data(protected, windows_dpapi::Scope::User, Some(entropy))
        .map(Zeroizing::new)
        .map_err(|error| {
            ControlError::new(codes::INTERNAL, format!("DPAPI 解密授权数据失败：{error}"))
        })
}

#[cfg(not(windows))]
fn protect(_plaintext: &[u8], _entropy: &[u8]) -> Result<Vec<u8>, ControlError> {
    Err(ControlError::new(
        codes::MANAGER_UNAVAILABLE,
        "当前版本只在 Windows 上提供受系统保护的本地控制通道",
    )
    .with_hint("其他平台需要接入 Keychain 与 Unix 域套接字后才能配对；不会退回明文存储"))
}

#[cfg(not(windows))]
fn unprotect(_protected: &[u8], _entropy: &[u8]) -> Result<Zeroizing<Vec<u8>>, ControlError> {
    Err(ControlError::new(
        codes::MANAGER_UNAVAILABLE,
        "当前版本只在 Windows 上提供受系统保护的本地控制通道",
    ))
}
