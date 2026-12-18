// @author kongweiguang

//! Host-side input translation for one proxy window.
//!
//! Why this module exists as pure logic: the review found that a proxy window
//! forwarded only a bare key name, so `shift+a` and `cmd+s` reached the guest as
//! `a`/`s`, and no composed text could be sent at all. Both defects come from the
//! same place — the view did the translation inline and nothing could be tested
//! without a native window. The rules that matter are therefore stated here, with
//! no GPUI type in the signatures:
//!
//! * a key event always carries the modifiers that were down;
//! * an IME composition owns its keystrokes, so the guest must not receive the raw
//!   keys *and* the committed text (that duplicate is what a user notices first);
//! * a commit is forwarded exactly once per composition, and a repeated callback
//!   for the same composition is dropped instead of typing the text twice;
//! * leaving the window (blur, close, reconnect) drops an uncommitted composition.
//!
//! The capability gate is *not* here: `taovm-application::AppsService` re-checks
//! `input_injection` (declared by the helper and granted by the host) for every
//! event, including `Text`. A view that never constructs an event cannot bypass
//! it, and one that does still gets a refusal when the helper has not declared the
//! capability.

use std::{collections::HashSet, hash::Hash};
use taovm_application::{AppsInputEvent, AppsKeyModifiers};

/// Host-side set of buttons whose press was actually accepted for dispatch.
///
/// The generic parameter keeps this translation module independent of GPUI while
/// letting each view use its platform button enum. A release is emitted only when
/// `release` removes an existing entry; rejected presses therefore cannot produce
/// spurious guest releases, and `take_all` provides one balanced blur cleanup.
#[derive(Debug, Default)]
pub(super) struct PressedButtons<B> {
    buttons: HashSet<B>,
}

impl<B: Eq + Hash + Copy> PressedButtons<B> {
    /// Record a press only after the view accepted it for guest dispatch.
    pub(super) fn press(&mut self, button: B, accepted: bool) -> bool {
        if accepted {
            self.buttons.insert(button);
        }
        accepted
    }

    /// Take one balanced release, returning false for an untracked/spurious up.
    pub(super) fn release(&mut self, button: B) -> bool {
        self.buttons.remove(&button)
    }

    /// Drain all held buttons for focus loss or session cleanup.
    pub(super) fn take_all(&mut self) -> Vec<B> {
        std::mem::take(&mut self.buttons).into_iter().collect()
    }

    /// Whether no accepted guest button remains held.
    pub(super) fn is_empty(&self) -> bool {
        self.buttons.is_empty()
    }
}

/// Which modifier keys were down for one keystroke.
///
/// GPUI reports the five flags separately; keeping them as booleans here means the
/// mapping can be unit tested and the platform's `cmd`/`win` key stays one value
/// instead of being folded into control (which would turn a guest `cmd+s` into
/// `ctrl+s`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct HeldModifiers {
    pub control: bool,
    pub alt: bool,
    pub shift: bool,
    pub platform: bool,
    pub function: bool,
}

impl HeldModifiers {
    /// Convert to the wire value the application layer hands to the adapter.
    pub(super) fn to_apps(self) -> AppsKeyModifiers {
        AppsKeyModifiers {
            control: self.control,
            alt: self.alt,
            shift: self.shift,
            platform: self.platform,
            function: self.function,
        }
    }
}

/// State of one host IME composition for one proxy window.
///
/// `preedit` is what the host IME is currently composing (candidate panel opens,
/// text not yet committed). It is never sent to the guest: the guest cannot render
/// our composition, and sending partial candidates would type text the user may
/// still replace. Only [`Self::commit`] produces an event.
#[derive(Debug, Default)]
pub(super) struct ImeComposition {
    preedit: String,
    /// Text of the last commit that was already forwarded. Used only to recognise
    /// a repeated callback for the same composition.
    last_commit: Option<String>,
    /// Whether any key event arrived since the last commit. A real second
    /// composition always starts with a keystroke, so this is what distinguishes
    /// "user typed the same word twice" from "the platform called us twice".
    key_activity: bool,
    /// Key names whose press was swallowed by the composition. Their release must
    /// be swallowed too: a lone key-up for a key the guest never saw pressed would
    /// be a stray event, and the release of a key pressed *before* the composition
    /// (a modifier) must still pass through.
    suppressed: Vec<String>,
}

/// How many swallowed key names are remembered.
///
/// A composition is a handful of keys; the bound only exists so a platform that
/// never sends key-ups cannot grow this vector for the life of the window.
const MAX_SUPPRESSED_KEYS: usize = 8;

impl ImeComposition {
    /// Whether an IME composition is currently open.
    pub(super) fn composing(&self) -> bool {
        !self.preedit.is_empty()
    }

    /// Current preedit text, for the in-window composition hint.
    pub(super) fn preedit(&self) -> &str {
        &self.preedit
    }

    /// Replace the preedit with what the platform reported. Produces no event:
    /// an in-progress composition is host-local until it is committed.
    ///
    /// `key_activity` is deliberately left alone: it records whether a keystroke
    /// started this composition, which is what allows a second, intentional commit
    /// of the same text. Clearing it here made "type the same word twice" produce a
    /// single event.
    pub(super) fn update_preedit(&mut self, text: &str) {
        self.preedit.clear();
        self.preedit.push_str(text);
    }

    /// Record that a keystroke arrived while composing.
    ///
    /// The keystroke itself is *not* forwarded: the IME already consumed it, and
    /// forwarding it would make the guest type the letter before the composed text
    /// arrives. It still counts as activity, which is what allows a second,
    /// intentional commit of the same text later. The key name is remembered so its
    /// release can be swallowed as well.
    pub(super) fn note_key(&mut self, key: &str) {
        self.key_activity = true;
        if self.suppressed.iter().any(|held| held == key) {
            return;
        }
        if self.suppressed.len() >= MAX_SUPPRESSED_KEYS {
            self.suppressed.remove(0);
        }
        self.suppressed.push(key.to_owned());
    }

    /// Whether the release of `key` must be swallowed too.
    ///
    /// True only for a key whose press the composition already consumed; a
    /// modifier pressed before the composition is not in the list and still gets
    /// its release, so blur cannot leave the guest with a stuck key.
    pub(super) fn take_suppressed_release(&mut self, key: &str) -> bool {
        if let Some(index) = self.suppressed.iter().position(|held| held == key) {
            self.suppressed.remove(index);
            return true;
        }
        false
    }

    /// Whether a key event must be forwarded to the guest right now.
    pub(super) fn forwards_keys(&self) -> bool {
        !self.composing()
    }

    /// Finish the composition and produce at most one text event.
    ///
    /// Returns `None` when the commit is empty (nothing to type), when it equals
    /// the commit that was just forwarded with no keystroke in between (a repeated
    /// platform callback), or when the platform reports a commit while no
    /// composition was open and it repeats the previous one.
    pub(super) fn commit(&mut self, text: &str) -> Option<AppsInputEvent> {
        let trimmed = text.trim_end_matches('\u{0}');
        if trimmed.is_empty() {
            self.cancel();
            return None;
        }
        let repeated = self
            .last_commit
            .as_deref()
            .is_some_and(|previous| previous == trimmed)
            && !self.key_activity;
        self.preedit.clear();
        self.key_activity = false;
        if repeated {
            return None;
        }
        self.last_commit = Some(trimmed.to_owned());
        Some(AppsInputEvent::Text {
            text: trimmed.to_owned(),
        })
    }

    /// Drop an uncommitted composition (blur, close, reconnect, cancel).
    ///
    /// The text is discarded on purpose: the user has not confirmed a candidate,
    /// so sending it would type something they cancelled. Swallowed key names are
    /// forgotten too: after this point a release of such a key is a real event that
    /// the guest may be waiting for (the press was never sent, so it is harmless).
    pub(super) fn cancel(&mut self) {
        self.preedit.clear();
        self.key_activity = false;
        self.suppressed.clear();
    }
}

/// UTF-16 length of a string, as GPUI's input ranges are expressed.
pub(super) fn utf16_len(text: &str) -> usize {
    text.encode_utf16().count()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A chord keeps every modifier; folding `platform` into `control` would turn
    /// a guest ⌘S into Ctrl+S.
    #[test]
    fn modifiers_keep_platform_separate_from_control() {
        let mapped = HeldModifiers {
            shift: true,
            platform: true,
            ..HeldModifiers::default()
        }
        .to_apps();
        assert!(mapped.shift);
        assert!(mapped.platform);
        assert!(!mapped.control);
        assert_eq!(mapped.label(), "shift+platform");
        assert!(AppsKeyModifiers::none().is_none());
    }

    /// An in-progress composition suppresses keys and never emits text.
    #[test]
    fn preedit_is_host_local_and_owns_its_keystrokes() {
        let mut ime = ImeComposition::default();
        ime.update_preedit("zhong");
        assert!(ime.composing());
        assert!(!ime.forwards_keys(), "the IME owns the keystroke");
        assert_eq!(ime.preedit(), "zhong");
        ime.note_key("z");
        ime.update_preedit("zhongwen");
        assert!(ime.composing());
        // No event was produced by any of the above.
        assert!(ime.commit("").is_none());
        assert!(!ime.composing());
        assert!(ime.forwards_keys());
    }

    /// One composition produces exactly one text event.
    #[test]
    fn a_commit_is_forwarded_once() {
        let mut ime = ImeComposition::default();
        ime.note_key("z");
        ime.update_preedit("中文");
        let event = ime.commit("中文").expect("one commit");
        assert_eq!(
            event,
            AppsInputEvent::Text {
                text: "中文".to_owned()
            }
        );
        assert!(!ime.composing());
        // The platform calls back again for the same composition: nothing is typed
        // a second time.
        assert!(ime.commit("中文").is_none());
        assert!(ime.commit("中文").is_none());
    }

    /// Typing the same word twice is legitimate: a new keystroke opens a new
    /// composition, so the guard must not swallow it.
    #[test]
    fn a_second_identical_commit_after_a_key_is_forwarded() {
        let mut ime = ImeComposition::default();
        ime.note_key("a");
        ime.update_preedit("a");
        assert!(ime.commit("a").is_some());
        // Second composition: the platform delivers the keystroke first.
        ime.note_key("a");
        ime.update_preedit("a");
        assert!(ime.commit("a").is_some(), "user typed `a` twice");
    }

    /// A swallowed press also swallows its release, while a modifier pressed before
    /// the composition still releases (blur must not leave a stuck key).
    #[test]
    fn swallowed_presses_swallow_their_release_only() {
        let mut ime = ImeComposition::default();
        // `shift` was pressed *before* the composition started, so the view never
        // records it: its release must still reach the guest.
        ime.update_preedit("ni");
        ime.note_key("n");
        assert!(ime.take_suppressed_release("n"), "the composed key");
        assert!(
            !ime.take_suppressed_release("shift"),
            "a modifier pressed before the composition must still release"
        );
        assert!(!ime.take_suppressed_release("n"), "taken exactly once");
        // Cancelling forgets the swallowed names: nothing is withheld later.
        ime.note_key("x");
        ime.cancel();
        assert!(!ime.take_suppressed_release("x"));
    }

    /// Blur/close/reconnect drops what was still composing instead of typing a
    /// candidate the user cancelled.
    #[test]
    fn cancel_discards_the_preedit_without_an_event() {
        let mut ime = ImeComposition::default();
        ime.update_preedit("候选");
        ime.cancel();
        assert!(!ime.composing());
        assert_eq!(ime.preedit(), "");
        assert!(ime.forwards_keys());
        // A later commit of that text is not suppressed: it was never sent.
        ime.note_key("c");
        assert!(ime.commit("候选").is_some());
    }

    /// Empty commits (Escape in the IME, delete-selection) send nothing at all.
    #[test]
    fn empty_or_nul_commits_send_nothing() {
        let mut ime = ImeComposition::default();
        assert!(ime.commit("").is_none());
        assert!(ime.commit("\u{0}").is_none());
        assert!(ime.commit("\u{0}\u{0}").is_none());
    }

    /// A long commit is bounded by the application layer, not silently truncated
    /// here; the length helper only reports what GPUI will ask for.
    #[test]
    fn utf16_length_matches_the_platform_range() {
        assert_eq!(utf16_len("ab"), 2);
        assert_eq!(utf16_len("中文"), 2);
        assert_eq!(utf16_len("🙂"), 2);
    }
}
