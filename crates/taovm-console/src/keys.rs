// @author kongweiguang
//! US 布局键位表与"模拟键入"计划：只接受可确定映射的字符，整段拒绝而不发半个命令。
//!
//! 为什么只做 US 布局：QMP 的 `qcode` 是物理键位，不是字符。非 US 布局下同一个键位对应
//! 不同字符，主机并不知道来宾此刻选的是哪种布局。参考实现同样只支持 US 布局并要求
//! 任一字符不可输入就整段拒绝（`UntypeableError`），本实现沿用该结论：
//! **宁可拒绝，也不把半条命令打进终端**。
//!
//! 另一条硬约束：模拟键入**永不追加回车**。回车可能让一条"只是填进去看看"的命令
//! 直接执行，属于不可逆副作用，必须由用户单独确认后另发（`NamedKey::Return` 只在这个
//! 明确场景出现）。

use crate::error::{ConsoleError, InputFail, Result};

/// 单次模拟键入的字符上限。与参考实现一致（4000），避免一条请求变成键盘洪水。
pub const MAX_TYPED_RUNES: usize = 4000;

/// 修饰键。`Meta` 映射到左侧 Command/Windows 键（`meta_l`），与参考实现的粘贴组合键一致。
///
/// 变体名即键位语义，逐项 qcode 由 `qcode()` 给出；逐变体再写一遍只是重复。
#[allow(missing_docs)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Modifier {
    Ctrl,
    Alt,
    Shift,
    Meta,
}

impl Modifier {
    /// 物理键位名。`ctrl`/`alt`/`shift` 是左右通用的 QEMU 名称，`meta_l` 明确指左侧。
    pub fn qcode(self) -> &'static str {
        match self {
            Modifier::Ctrl => "ctrl",
            Modifier::Alt => "alt",
            Modifier::Shift => "shift",
            Modifier::Meta => "meta_l",
        }
    }
}

/// 允许显式按下的具名键。范围刻意很窄：只覆盖控制台真正需要的导航与确认键。
///
/// 变体名即键位名（例如 `Return` → `ret`），不做"别名映射"以免出现两套叫法。
#[allow(missing_docs)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NamedKey {
    Return,
    Escape,
    Tab,
    Backspace,
    ArrowUp,
    ArrowDown,
    ArrowLeft,
    ArrowRight,
}

impl NamedKey {
    /// 具名键的物理键位名。
    pub fn qcode(self) -> &'static str {
        match self {
            NamedKey::Return => "ret",
            NamedKey::Escape => "esc",
            NamedKey::Tab => "tab",
            NamedKey::Backspace => "backspace",
            NamedKey::ArrowUp => "up",
            NamedKey::ArrowDown => "down",
            NamedKey::ArrowLeft => "left",
            NamedKey::ArrowRight => "right",
        }
    }
}

/// 一个待发送的按键：物理键位 + 是否需要按住 Shift。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct KeyStroke {
    /// QEMU 物理键位名（例如 `a`、`minus`、`ret`）。
    pub qcode: &'static str,
    /// 是否需要同时按住 Shift（大写字母与符号需要）。
    pub shift: bool,
}

/// 组合键/单键的目标。字符走 US 布局表，具名键走固定键位。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StrokeKey {
    /// 可打印 ASCII 字符（走 US 布局表）。
    Char(char),
    /// 具名键（回车、方向、Tab 等），只用于用户明确确认的动作。
    Named(NamedKey),
}

impl StrokeKey {
    /// 解析成物理键位。字符无法映射时返回 `None`，由调用方决定拒绝措辞。
    pub fn resolve(self) -> Option<KeyStroke> {
        match self {
            StrokeKey::Char(ch) => char_stroke(ch),
            StrokeKey::Named(key) => {
                // 具名键不带 Shift：例如 Shift+Tab 由调用方在修饰键里显式给出。
                Some(KeyStroke {
                    qcode: key.qcode(),
                    shift: false,
                })
            }
        }
    }
}

/// 一次模拟键入的执行计划。只保存键位，不保存原文，减少日志/诊断泄漏原文的机会。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TypingPlan {
    strokes: Vec<KeyStroke>,
}

impl TypingPlan {
    /// 字符数（等于将要敲击的键数）。
    pub fn len(&self) -> usize {
        self.strokes.len()
    }

    /// 是否为空计划。`plan_text` 不会产出空计划，保留它只为让 `len` 成对。
    pub fn is_empty(&self) -> bool {
        self.strokes.is_empty()
    }

    /// 键位序列。只含键位不含原文，便于在不泄露内容的前提下记录证据。
    pub fn strokes(&self) -> &[KeyStroke] {
        &self.strokes
    }

    /// 计划里是否包含回车。正常情况下恒为 `false`；测试用它守住"默认不回车"。
    pub fn contains_return(&self) -> bool {
        self.strokes.iter().any(|stroke| stroke.qcode == "ret")
    }
}

/// ASCII 可打印字符 → 物理键位。
///
/// 为什么把整张表写死而不是按字符区间算：QEMU 的 qcode 名称不规则（`minus`、`dot`、
/// `bracket_left`、`grave_accent`），写死才能在评审时逐行核对，也不会因为区间设想错
/// 而把 '~' 发成别的键。
pub fn char_stroke(ch: char) -> Option<KeyStroke> {
    let (qcode, shift) = match ch {
        'a'..='z' => (letter_qcode(ch), false),
        'A'..='Z' => (letter_qcode(ch.to_ascii_lowercase()), true),
        '0' => ("0", false),
        '1' => ("1", false),
        '2' => ("2", false),
        '3' => ("3", false),
        '4' => ("4", false),
        '5' => ("5", false),
        '6' => ("6", false),
        '7' => ("7", false),
        '8' => ("8", false),
        '9' => ("9", false),
        ' ' => ("spc", false),
        '!' => ("1", true),
        '@' => ("2", true),
        '#' => ("3", true),
        '$' => ("4", true),
        '%' => ("5", true),
        '^' => ("6", true),
        '&' => ("7", true),
        '*' => ("8", true),
        '(' => ("9", true),
        ')' => ("0", true),
        '-' => ("minus", false),
        '_' => ("minus", true),
        '=' => ("equal", false),
        '+' => ("equal", true),
        '[' => ("bracket_left", false),
        '{' => ("bracket_left", true),
        ']' => ("bracket_right", false),
        '}' => ("bracket_right", true),
        '\\' => ("backslash", false),
        '|' => ("backslash", true),
        ';' => ("semicolon", false),
        ':' => ("semicolon", true),
        '\'' => ("apostrophe", false),
        '"' => ("apostrophe", true),
        '`' => ("grave_accent", false),
        '~' => ("grave_accent", true),
        ',' => ("comma", false),
        '<' => ("comma", true),
        '.' => ("dot", false),
        '>' => ("dot", true),
        '/' => ("slash", false),
        '?' => ("slash", true),
        _ => return None,
    };
    Some(KeyStroke { qcode, shift })
}

fn letter_qcode(ch: char) -> &'static str {
    // 字母 qcode 与字符本身同名；用 26 个固定字符串避免把 `char` 引用成 `'static`。
    const LETTERS: [&str; 26] = [
        "a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l", "m", "n", "o", "p", "q", "r",
        "s", "t", "u", "v", "w", "x", "y", "z",
    ];
    let index = (ch as u8 - b'a') as usize;
    LETTERS[index.min(25)]
}

/// 把整段文本编成键入计划。
///
/// 为什么先整体校验再发送：如果边发边判定，遇到中文会在已经敲了半条命令之后失败，
/// 来宾终端里留下半截命令——用户很可能顺手回车，后果不可逆。因此任何字符不可输入
/// 都整段拒绝，且错误里只给位置与码位，不回显原文（原文可能含口令）。
pub fn plan_text(text: &str) -> Result<TypingPlan> {
    if text.is_empty() {
        return Err(ConsoleError::input(
            InputFail::EmptyText,
            false,
            "nothing to type",
        ));
    }
    let mut strokes = Vec::new();
    for (index, ch) in text.chars().enumerate() {
        if index >= MAX_TYPED_RUNES {
            return Err(ConsoleError::input(
                InputFail::TooLarge,
                false,
                format!("text exceeds {MAX_TYPED_RUNES} characters"),
            ));
        }
        match char_stroke(ch) {
            Some(stroke) => strokes.push(stroke),
            None => {
                return Err(ConsoleError::input(
                    InputFail::Unsupported,
                    false,
                    format!(
                        "character at index {index} (U+{:04X}) cannot be typed with the US layout",
                        u32::from(ch)
                    ),
                ));
            }
        }
    }
    Ok(TypingPlan { strokes })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 全部 ASCII 可打印字符都要有确定键位：这是"模拟键入"的能力边界，必须在测试里锁死。
    #[test]
    fn every_printable_ascii_has_a_stroke() {
        for code in 0x20u8..=0x7e {
            let ch = char::from(code);
            let stroke =
                char_stroke(ch).unwrap_or_else(|| panic!("missing stroke for U+{code:04X}"));
            assert!(!stroke.qcode.is_empty());
        }
    }

    /// 控制字符与非 ASCII 必须拒绝：它们要么会执行命令，要么当前布局无法输入。
    #[test]
    fn rejects_control_and_non_ascii_characters() {
        for ch in ['\n', '\r', '\t', '\u{0}', '中', 'é', '🙂'] {
            assert!(char_stroke(ch).is_none(), "unexpected stroke for {ch:?}");
        }
    }

    /// Shift 组合必须针对同一物理键位：'!' 与 '1' 共键，'A' 与 'a' 共键。
    #[test]
    fn shifted_symbols_share_the_base_key() {
        assert_eq!(
            char_stroke('!'),
            Some(KeyStroke {
                qcode: "1",
                shift: true
            })
        );
        assert_eq!(
            char_stroke('1'),
            Some(KeyStroke {
                qcode: "1",
                shift: false
            })
        );
        assert_eq!(
            char_stroke('A'),
            Some(KeyStroke {
                qcode: "a",
                shift: true
            })
        );
        assert_eq!(
            char_stroke('|'),
            Some(KeyStroke {
                qcode: "backslash",
                shift: true
            })
        );
    }

    /// 默认不发送回车：这是"不擅自执行命令"的实现级保证。
    #[test]
    fn typed_text_never_contains_return() {
        let plan = plan_text("echo tao").expect("plan");
        assert_eq!(plan.len(), 8);
        assert!(!plan.contains_return());
        assert!(plan.strokes().iter().all(|stroke| stroke.qcode != "ret"));
    }

    /// 含中文的整段文本必须被整体拒绝，且错误里不回显原文。
    #[test]
    fn rejects_untypeable_text_as_a_whole() {
        let err = plan_text("rm -rf 重要").expect_err("must fail");
        assert_eq!(err.code(), "input_unsupported");
        assert!(err.to_string().contains("index 7"));
        assert!(err.to_string().contains("U+91CD"));
        assert!(
            !err.to_string().contains("重要"),
            "error text must not echo user content: {err}"
        );
    }

    /// 空文本与超长文本都要明确拒绝，不能静默成功。
    #[test]
    fn rejects_empty_and_oversized_text() {
        assert_eq!(plan_text("").expect_err("empty").code(), "input_empty_text");
        let long = "a".repeat(MAX_TYPED_RUNES + 1);
        assert_eq!(
            plan_text(&long).expect_err("too long").code(),
            "input_too_large"
        );
        let exact = "a".repeat(MAX_TYPED_RUNES);
        assert_eq!(plan_text(&exact).expect("at limit").len(), MAX_TYPED_RUNES);
    }

    /// 具名键与修饰键的键位名是接入方依赖的常量，改名即协议变更。
    #[test]
    fn named_keys_and_modifiers_use_stable_qcodes() {
        assert_eq!(NamedKey::Return.qcode(), "ret");
        assert_eq!(NamedKey::Escape.qcode(), "esc");
        assert_eq!(NamedKey::ArrowLeft.qcode(), "left");
        assert_eq!(Modifier::Ctrl.qcode(), "ctrl");
        assert_eq!(Modifier::Meta.qcode(), "meta_l");
        assert_eq!(
            StrokeKey::Named(NamedKey::Tab).resolve(),
            Some(KeyStroke {
                qcode: "tab",
                shift: false
            })
        );
    }
}
