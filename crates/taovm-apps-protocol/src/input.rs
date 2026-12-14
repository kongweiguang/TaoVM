// @author kongweiguang

//! Input events for a bound app window.
//!
//! Why these values live in the protocol crate instead of the application or
//! the view: the helper is the only component that may turn a host gesture into
//! a macOS event, and it must validate exactly the same bounds the host already
//! enforced. Duplicating the shape in the view would let the two gates drift.
//!
//! The set is deliberately small and platform-neutral:
//!
//! * pointer positions are normalized to the target window (`0.0..=1.0`), so the
//!   guest maps them with its own frame and DPI; a host pixel coordinate would be
//!   wrong after the window moves or the display scale changes;
//! * keys carry the modifier state of that event, never a global "currently
//!   held" snapshot, because a synthetic release on blur must describe the same
//!   chord as the press;
//! * text is an already-composed string (host IME commit), not a key sequence.
//!
//! No event carries a path, a window title or a free-form command. Unknown keys
//! are rejected by the helper; it never guesses a keycode.

use serde::{Deserialize, Serialize};
use std::fmt;

use crate::error::{ProtocolErrorCode, ProtocolResult, invalid};

/// Pointer button understood by both sides. Platform button numbers stay in the
/// helper's adapter; they never travel on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InputButton {
    Left,
    Right,
    Middle,
}

impl InputButton {
    /// Stable diagnostic name shared with the host view.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Left => "left",
            Self::Right => "right",
            Self::Middle => "middle",
        }
    }
}

/// Modifier state attached to one key event.
///
/// `platform` is Command on macOS and the Windows/Super key on Windows. It is
/// intentionally not folded into `control`: `cmd+s` and `ctrl+s` are different
/// commands in the guest, and merging them changes what the user asked for.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct InputModifiers {
    pub control: bool,
    pub alt: bool,
    pub shift: bool,
    pub platform: bool,
    pub function: bool,
}

impl InputModifiers {
    /// No modifier is held.
    pub const fn none() -> Self {
        Self {
            control: false,
            alt: false,
            shift: false,
            platform: false,
            function: false,
        }
    }

    /// Whether no modifier is held.
    pub const fn is_none(self) -> bool {
        !(self.control || self.alt || self.shift || self.platform || self.function)
    }

    /// Stable diagnostic form; never parsed back.
    pub fn label(self) -> String {
        let mut parts = Vec::new();
        if self.control {
            parts.push("control");
        }
        if self.alt {
            parts.push("alt");
        }
        if self.shift {
            parts.push("shift");
        }
        if self.platform {
            parts.push("platform");
        }
        if self.function {
            parts.push("function");
        }
        if parts.is_empty() {
            "none".to_owned()
        } else {
            parts.join("+")
        }
    }
}

impl fmt::Display for InputModifiers {
    /// Short form used next to the key name in diagnostics.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.label())
    }
}

/// One bounded input event.
///
/// Serde uses an internal tag (`type`) so the helper can decode one shape and
/// then validate the variant. The helper does not normalize or repair values:
/// a bad coordinate, an over-long key name or a control character is rejected
/// rather than truncated, because a repaired event is a different user action.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum InputEvent {
    PointerMove {
        x: f64,
        y: f64,
    },
    PointerButton {
        button: InputButton,
        pressed: bool,
    },
    Wheel {
        delta_x: f64,
        delta_y: f64,
    },
    Key {
        key: String,
        modifiers: InputModifiers,
        pressed: bool,
    },
    Text {
        text: String,
    },
}

/// Largest text commit accepted from the host IME.
pub const MAX_INPUT_TEXT_CHARS: usize = 1024;
/// Largest normalized key name; longer names cannot be a real key.
pub const MAX_INPUT_KEY_CHARS: usize = 32;
/// Largest absolute wheel delta; anything bigger is a paste-like gesture that
/// must be expressed as repeated events, not one unbounded scroll.
pub const MAX_WHEEL_DELTA: f64 = 100.0;

impl InputEvent {
    /// Stable name used in diagnostics and tests.
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::PointerMove { .. } => "pointer_move",
            Self::PointerButton { .. } => "pointer_button",
            Self::Wheel { .. } => "wheel",
            Self::Key { .. } => "key",
            Self::Text { .. } => "text",
        }
    }

    /// Validate every peer-controlled field before it reaches the guest.
    ///
    /// The host checks the same ranges before sending; this second check exists
    /// because the helper is the security boundary that will post OS events. A
    /// NaN coordinate or an oversized text cannot be "handled leniently" here:
    /// it must fail the request, or a scripting bug becomes a guest-side action.
    pub fn validate(&self) -> ProtocolResult<()> {
        match self {
            Self::PointerMove { x, y } => {
                if !x.is_finite()
                    || !y.is_finite()
                    || !(0.0..=1.0).contains(x)
                    || !(0.0..=1.0).contains(y)
                {
                    return Err(invalid(
                        ProtocolErrorCode::InvalidInputEvent,
                        "指针坐标必须是窗口内的归一化有限值",
                    ));
                }
            }
            Self::PointerButton { .. } => {}
            Self::Wheel { delta_x, delta_y } => {
                if !delta_x.is_finite()
                    || !delta_y.is_finite()
                    || delta_x.abs() > MAX_WHEEL_DELTA
                    || delta_y.abs() > MAX_WHEEL_DELTA
                {
                    return Err(invalid(
                        ProtocolErrorCode::InvalidInputEvent,
                        "滚轮增量超出允许范围",
                    ));
                }
            }
            Self::Key { key, .. } => {
                let count = key.chars().count();
                if count == 0
                    || count > MAX_INPUT_KEY_CHARS
                    || !key
                        .chars()
                        .all(|value| value.is_ascii_graphic() || value == ' ')
                {
                    return Err(invalid(ProtocolErrorCode::InvalidInputEvent, "按键名无效"));
                }
            }
            Self::Text { text } => {
                let count = text.chars().count();
                if count == 0 || count > MAX_INPUT_TEXT_CHARS || text.chars().any(char::is_control)
                {
                    return Err(invalid(
                        ProtocolErrorCode::InvalidInputEvent,
                        "输入文本为空、超长或包含控制字符",
                    ));
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Wire names are the contract with the Swift decoder. A rename without a
    /// protocol bump would silently turn a click into an unknown event.
    #[test]
    fn wire_shapes_are_stable() {
        let event = InputEvent::PointerButton {
            button: InputButton::Left,
            pressed: true,
        };
        let json = serde_json::to_value(&event).unwrap();
        assert_eq!(json["type"], "pointer_button");
        assert_eq!(json["button"], "left");
        assert_eq!(json["pressed"], true);

        let event = InputEvent::Key {
            key: "s".to_owned(),
            modifiers: InputModifiers {
                platform: true,
                ..InputModifiers::none()
            },
            pressed: true,
        };
        let json = serde_json::to_value(&event).unwrap();
        assert_eq!(json["type"], "key");
        assert_eq!(json["key"], "s");
        assert_eq!(json["modifiers"]["platform"], true);
        assert_eq!(json["modifiers"]["control"], false);
    }

    /// Platform is a distinct modifier; merging it into control would turn
    /// Command+S into Control+S in the guest.
    #[test]
    fn platform_is_not_control() {
        let modifiers = InputModifiers {
            platform: true,
            ..InputModifiers::none()
        };
        assert_eq!(modifiers.label(), "platform");
        assert!(!modifiers.control);
    }

    /// Every peer-controlled range is checked on receipt; a bad event must fail
    /// instead of being clamped into a different gesture.
    #[test]
    fn invalid_events_are_rejected() {
        for event in [
            InputEvent::PointerMove {
                x: f64::NAN,
                y: 0.5,
            },
            InputEvent::PointerMove { x: 1.5, y: 0.5 },
            InputEvent::Wheel {
                delta_x: 0.0,
                delta_y: 101.0,
            },
            InputEvent::Key {
                key: String::new(),
                modifiers: InputModifiers::none(),
                pressed: true,
            },
            InputEvent::Key {
                key: "a".repeat(MAX_INPUT_KEY_CHARS + 1),
                modifiers: InputModifiers::none(),
                pressed: true,
            },
            InputEvent::Text {
                text: "a\nb".to_owned(),
            },
            InputEvent::Text {
                text: "a".repeat(MAX_INPUT_TEXT_CHARS + 1),
            },
        ] {
            assert!(event.validate().is_err(), "{event:?}");
        }
        assert!(
            InputEvent::Text {
                text: "中文".to_owned()
            }
            .validate()
            .is_ok()
        );
    }

    /// Modifier labels are bounded and contain no separator that could forge a
    /// log line.
    #[test]
    fn modifier_labels_are_safe() {
        let modifiers = InputModifiers {
            control: true,
            alt: true,
            shift: true,
            platform: true,
            function: true,
        };
        assert_eq!(modifiers.label(), "control+alt+shift+platform+function");
        assert!(!modifiers.is_none());
    }
}
