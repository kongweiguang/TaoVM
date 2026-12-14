// @author kongweiguang

//! Host shortcut descriptor for a pinned guest application.
//!
//! P19 needs a host entry that can be exported explicitly and later activated
//! without turning the shortcut into a command. The document therefore carries
//! only three routing facts — the stable machine id, the bundle id and the open
//! mode — plus a display label. It deliberately has no executable path, no
//! arguments, no URL and no shell fragment: the manager's strict document parser
//! rejects unknown fields, so a hand-edited file cannot smuggle a command into an
//! activation request.
//!
//! The id is derived deterministically from `(machine, bundle, mode)`. A repeat
//! export can then find the same file and report "already exists" instead of
//! creating a second entry; a differing file at that name is never overwritten.
//! This module owns the routing identity only; JSON belongs to the manager, which
//! is the only layer allowed to touch the data root.

use crate::{ServiceError, ServiceErrorCode};
use taovm_apps_protocol::{BundleId, OpenMode};
use taovm_domain::MachineId;

/// Fixed schema marker. A file without it is not a TaoVM shortcut.
pub const HOST_SHORTCUT_SCHEMA: &str = "taovm.host-shortcut";
/// Current document version. A newer version is refused instead of guessed.
pub const HOST_SHORTCUT_VERSION: u32 = 1;
/// File size ceiling. A shortcut is a few hundred bytes; the limit keeps a
/// malformed or hostile file from making the desktop allocate before validating.
pub const MAX_HOST_SHORTCUT_BYTES: u64 = 16 * 1024;
/// Display labels are short enough for a card title and never contain control
/// characters, so they cannot forge a second line in a log or a dialog.
pub const MAX_HOST_SHORTCUT_LABEL_CHARS: usize = 96;

/// Whether a shortcut request may be dispatched now.
///
/// A cold start always produces [`Self::PendingUserConfirmation`]. Only the
/// workbench's explicit confirmation (or a future authenticated warm-instance
/// handoff) may produce [`Self::Confirmed`]; the backend refuses the pending
/// value, so an accidental automatic call cannot skip the user's decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShortcutDispatch {
    /// A cold start received the request; show it and wait for the user.
    PendingUserConfirmation,
    /// The user explicitly confirmed this request in the workbench.
    Confirmed,
}

impl ShortcutDispatch {
    /// The only dispatch a cold start is allowed to construct. Pinning it in one
    /// function keeps future startup code from passing `Confirmed` by habit.
    pub const fn cold_start() -> Self {
        Self::PendingUserConfirmation
    }
}

/// One validated host shortcut.
///
/// The fields are private so a value can only come from [`Self::new`], which
/// enforces the routing and label rules; the manager's strict document parser
/// rebuilds the route through the same constructor instead of deserializing it
/// around these checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostShortcut {
    id: String,
    machine: MachineId,
    bundle: BundleId,
    mode: OpenMode,
    label: String,
}

impl HostShortcut {
    /// Build a shortcut for one pinned app.
    ///
    /// The label is display-only, but it is normalized here so every consumer
    /// (file name, UI, diagnostics) sees the same bounded text.
    pub fn new(
        machine: MachineId,
        bundle: BundleId,
        mode: OpenMode,
        label: impl AsRef<str>,
    ) -> Result<Self, ServiceError> {
        let label = normalize_label(label.as_ref())?;
        let id = stable_id(machine, &bundle, mode);
        Ok(Self {
            id,
            machine,
            bundle,
            mode,
            label,
        })
    }

    /// Stable machine identity: the product machine UUID, never a path.
    pub const fn machine(&self) -> MachineId {
        self.machine
    }

    /// Stable application identity: the macOS bundle id.
    pub const fn bundle(&self) -> &BundleId {
        &self.bundle
    }

    /// The mode the shortcut was exported for. It also selects the launcher
    /// group that must still contain the app when the shortcut is activated.
    pub const fn mode(&self) -> OpenMode {
        self.mode
    }

    /// Display label captured at export time. It is not used for routing.
    pub fn label(&self) -> &str {
        &self.label
    }

    /// Deterministic id, also present in the file name.
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Product-owned file name. The label contributes a bounded ASCII slug plus
    /// a short label fingerprint; the route id stays fixed. A changed display
    /// label therefore produces a new file instead of overwriting or rejecting
    /// the old one, while repeated exports of the same label are idempotent.
    pub fn file_name(&self) -> String {
        format!("{}.taovm-shortcut.json", self.file_stem())
    }

    /// File stem shared by the JSON descriptor and the Windows `.lnk` name.
    pub fn file_stem(&self) -> String {
        format!(
            "{}-{}-{}",
            label_slug(&self.label),
            label_fingerprint(&self.label),
            self.id
        )
    }
}

/// Result of one Windows shortcut export. The platform implementation chooses
/// the directory after an explicit user confirmation; callers cannot pass one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostShortcutLinkOutcome {
    /// A new `.lnk` was created. An existing file is never overwritten.
    Created { path: String },
    /// The user closed the directory picker; nothing was written.
    Canceled,
    /// The host platform has no Shell Link implementation.
    Unsupported { reason: String },
}

/// Callback used by the non-blocking platform export path. The platform thread
/// invokes it once; the view forwards the result through an async channel.
pub type HostShortcutLinkCallback =
    Box<dyn FnOnce(Result<HostShortcutLinkOutcome, ServiceError>) + Send + 'static>;

/// Platform port for creating a Windows Shell Link.
///
/// The desktop entry implements this with the constrained Windows Shell Link
/// API. The trait deliberately takes no directory: the implementation must ask
/// the user for a destination, reject a desktop target and never overwrite an
/// existing file. The descriptor path is an absolute, already validated file and
/// `data_root` is the profile it was exported from; the link points at the
/// product executable with `--data-dir <root> --open-shortcut <descriptor>`, so a
/// double-click can only reach that one data root.
pub trait HostShortcutLinkExporter: Send + Sync {
    /// Synchronous form used by tests and non-UI callers. It may block on the
    /// folder dialog, so UI code must use [`Self::export_link_async`].
    fn export_link(
        &self,
        shortcut: &HostShortcut,
        data_root: &str,
        descriptor_path: &str,
    ) -> Result<HostShortcutLinkOutcome, ServiceError>;

    /// Start the modal platform work on a dedicated worker and notify the caller
    /// exactly once through `callback`.
    ///
    /// This method must return without waiting for the user to close the folder
    /// dialog. The worker is responsible for STA ownership and for keeping the
    /// dialog modal to the owner window.
    fn export_link_async(
        &self,
        shortcut: &HostShortcut,
        data_root: &str,
        descriptor_path: &str,
        callback: HostShortcutLinkCallback,
    ) -> Result<(), ServiceError>;
}

/// Result of an explicit export.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostShortcutExport {
    pub shortcut: HostShortcut,
    /// Display form of the manager-owned file path. The UI shows it so the user
    /// can find the file without the app opening a file manager.
    pub path: String,
    /// Data root the descriptor belongs to.
    ///
    /// Why the export carries it: a `.lnk` that starts the product without a root
    /// would open the default profile and then fail to find this machine. The link
    /// must be pinned to the root the user exported from, so a shortcut can only
    /// ever reach that one root; the platform exporter writes it as `--data-dir`.
    pub data_root: String,
    /// `false` when an identical file already existed and was left untouched.
    pub created: bool,
}

/// One invalid shortcut with a stable code and a next step.
fn invalid_shortcut(message: impl Into<String>) -> ServiceError {
    ServiceError::new(ServiceErrorCode::InvalidRequest, message)
        .with_hint("重新从“管理应用”显式导出快捷方式，不要手工改写")
}

/// Trim and bound the display label. Control characters are rejected rather than
/// stripped: silently changing text would make the file and the UI disagree.
fn normalize_label(value: &str) -> Result<String, ServiceError> {
    let trimmed = value.trim();
    let count = trimmed.chars().count();
    if count == 0 || count > MAX_HOST_SHORTCUT_LABEL_CHARS {
        return Err(invalid_shortcut(format!(
            "快捷方式名称必须为 1–{MAX_HOST_SHORTCUT_LABEL_CHARS} 个字符"
        )));
    }
    if trimmed.chars().any(is_forbidden_label_char) {
        return Err(invalid_shortcut(
            "快捷方式名称不能包含控制、换行、双向覆盖或不可见格式字符",
        ));
    }
    Ok(trimmed.to_owned())
}

/// Reject characters that can forge a line or change visual order.
///
/// `char::is_control` only covers category Cc. U+2028/U+2029 are line/paragraph
/// separators, and bidi overrides and zero-width format characters are category
/// Cf; both can make a banner or log read as a second system message. Rejecting
/// all non-space whitespace and the known Cf blocks keeps the label one harmless
/// line without adding a Unicode database dependency.
fn is_forbidden_label_char(character: char) -> bool {
    if character.is_control() || (character.is_whitespace() && character != ' ') {
        return true;
    }
    matches!(
        character as u32,
        0x00AD
            | 0x0600..=0x0605
            | 0x061C
            | 0x06DD
            | 0x070F
            | 0x0890..=0x0891
            | 0x08E2
            | 0x115F..=0x1160
            | 0x17B4..=0x17B5
            | 0x180B..=0x180F
            | 0x200B..=0x200F
            | 0x202A..=0x202E
            | 0x2060..=0x206F
            | 0x2800
            | 0x3164
            | 0xFEFF
            | 0xFFA0
            | 0xFFF9..=0xFFFB
            | 0x110BD
            | 0x110CD
            | 0x13430..=0x1343F
            | 0x1BCA0..=0x1BCA3
            | 0x1D173..=0x1D17A
            | 0xE0001
            | 0xE0020..=0xE007F
    )
}

/// Short label fingerprint used in the file name. It is not a security hash; it
/// only lets a changed label produce a new file without overwriting the old one.
fn label_fingerprint(label: &str) -> String {
    let mut hash: u32 = 0x811c_9dc5;
    for byte in label.as_bytes() {
        hash ^= u32::from(*byte);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    format!("{hash:08x}")
}

/// Stable FNV-1a over the canonical routing tuple.
///
/// A cryptographic digest is unnecessary: the id only names a file and detects a
/// mismatched document. FNV is implemented here instead of using a randomized
/// hasher so the same export always produces the same name across processes and
/// Rust versions. A collision cannot overwrite anything: an existing file with
/// different content is refused.
fn stable_id(machine: MachineId, bundle: &BundleId, mode: OpenMode) -> String {
    const OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
    const PRIME: u64 = 0x0000_0100_0000_01b3;
    let mut hash = OFFSET;
    let canonical = format!(
        "{}\u{0}{}\u{0}{}",
        machine.canonical(),
        bundle.as_str().to_ascii_lowercase(),
        mode_key(mode)
    );
    for byte in canonical.bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(PRIME);
    }
    format!("{hash:016x}")
}

/// Numeric mode key used only inside the deterministic id. Keeping it separate
/// from the wire names means renaming a serialized label cannot change existing
/// files.
const fn mode_key(mode: OpenMode) -> u8 {
    match mode {
        OpenMode::QuickLaunch => 1,
        OpenMode::DetachedWindow => 2,
    }
}

/// ASCII file-name slug. Non-ASCII labels become `app`; the deterministic id
/// keeps the file unique. The result cannot contain a separator, `..`, a drive
/// prefix or a trailing dot.
fn label_slug(label: &str) -> String {
    let mut slug = String::new();
    let mut last_dash = false;
    for character in label.chars() {
        if character.is_ascii_alphanumeric() {
            slug.push(character.to_ascii_lowercase());
            last_dash = false;
        } else if !last_dash {
            slug.push('-');
            last_dash = true;
        }
        if slug.len() >= 32 {
            break;
        }
    }
    let trimmed = slug.trim_matches('-');
    if trimmed.is_empty() {
        "app".to_owned()
    } else {
        trimmed.to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A machine id that is stable inside one test.
    fn machine() -> MachineId {
        MachineId::new_v4()
    }

    /// Every route is persisted; the id is stable and cannot drift on re-export.
    #[test]
    fn shortcut_id_is_stable_for_the_same_route() {
        let machine = machine();
        let bundle = BundleId::parse("com.apple.Safari").unwrap();
        let shortcut =
            HostShortcut::new(machine, bundle.clone(), OpenMode::DetachedWindow, "Safari").unwrap();
        let again = HostShortcut::new(machine, bundle, OpenMode::DetachedWindow, "Safari").unwrap();
        assert_eq!(shortcut.id(), again.id());
        assert_eq!(shortcut.file_name(), again.file_name());
        assert_eq!(shortcut.machine(), machine);
        assert_eq!(shortcut.bundle().as_str(), "com.apple.Safari");
        assert_eq!(shortcut.mode(), OpenMode::DetachedWindow);
    }

    /// A different mode or machine is a different shortcut even for the same app.
    #[test]
    fn id_changes_with_route_but_not_with_label() {
        let machine = machine();
        let bundle = BundleId::parse("com.apple.Safari").unwrap();
        let quick = HostShortcut::new(machine, bundle.clone(), OpenMode::QuickLaunch, "A").unwrap();
        let detached =
            HostShortcut::new(machine, bundle.clone(), OpenMode::DetachedWindow, "A").unwrap();
        let renamed =
            HostShortcut::new(machine, bundle, OpenMode::QuickLaunch, "另一个名字").unwrap();
        assert_ne!(quick.id(), detached.id());
        assert_eq!(quick.id(), renamed.id());
    }

    /// Labels are display-only but still bounded: a control character could
    /// forge a second line in a log or dialog, and an unbounded label would make
    /// the file size depend on user input.
    #[test]
    fn unsafe_labels_are_rejected() {
        let bundle = BundleId::parse("com.apple.Safari").unwrap();
        for label in [
            "",
            "   ",
            "bad\nlabel",
            "bad\tlabel",
            "Safari\u{2028}已获授权",
            "Safari\u{2029}已获授权",
            "Safari\u{202e}evil",
            "Safari\u{200b}hidden",
            "Safari\u{feff}",
            "soft\u{00ad}hyphen",
            "Safari\u{0600}mark",
            "\u{3164}",
        ] {
            assert!(
                HostShortcut::new(machine(), bundle.clone(), OpenMode::QuickLaunch, label).is_err()
            );
        }
        let too_long = "a".repeat(MAX_HOST_SHORTCUT_LABEL_CHARS + 1);
        assert!(
            HostShortcut::new(machine(), bundle.clone(), OpenMode::QuickLaunch, too_long).is_err()
        );
        let allowed = "a".repeat(MAX_HOST_SHORTCUT_LABEL_CHARS);
        assert!(HostShortcut::new(machine(), bundle, OpenMode::QuickLaunch, allowed).is_ok());
    }

    /// Changing only the display label creates a new file name; the old file is
    /// left intact, so a catalog rename can be exported without overwriting.
    #[test]
    fn label_change_produces_a_new_file_name() {
        let machine = machine();
        let bundle = BundleId::parse("com.apple.Safari").unwrap();
        let first =
            HostShortcut::new(machine, bundle.clone(), OpenMode::QuickLaunch, "Safari").unwrap();
        let renamed =
            HostShortcut::new(machine, bundle, OpenMode::QuickLaunch, "Safari Beta!").unwrap();
        assert_eq!(first.id(), renamed.id());
        assert_ne!(first.file_name(), renamed.file_name());
        assert!(first.file_stem().contains(&label_fingerprint("Safari")));
    }

    /// File names are bounded ASCII and never contain a separator, even when the
    /// label is Chinese or includes path-like punctuation.
    #[test]
    fn file_name_is_a_safe_ascii_slug() {
        let shortcut = HostShortcut::new(
            machine(),
            BundleId::parse("com.apple.TextEdit").unwrap(),
            OpenMode::QuickLaunch,
            "../文本 编辑 / C:\\Temp",
        )
        .unwrap();
        let name = shortcut.file_name();
        assert!(name.is_ascii());
        assert!(!name.contains('/') && !name.contains('\\') && !name.contains(".."));
        assert!(name.ends_with(".taovm-shortcut.json"));
        // Non-ASCII labels reduce to the fixed prefix, never to an empty name.
        let chinese = HostShortcut::new(
            machine(),
            BundleId::parse("com.apple.Terminal").unwrap(),
            OpenMode::QuickLaunch,
            "终端",
        )
        .unwrap();
        assert!(chinese.file_name().starts_with("app-"));
    }

    /// A cold start only ever produces the pending value; confirmation is a
    /// separate, explicit state.
    #[test]
    fn cold_start_never_yields_confirmed_dispatch() {
        assert_eq!(
            ShortcutDispatch::cold_start(),
            ShortcutDispatch::PendingUserConfirmation
        );
        assert_ne!(ShortcutDispatch::cold_start(), ShortcutDispatch::Confirmed);
    }
}
