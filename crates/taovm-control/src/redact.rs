// @author kongweiguang

//! 控制通道的**统一脱敏层**：任何外发文本里的宿主绝对路径都换成占位符。
//!
//! 为什么需要一层集中的规则，而不是逐个字段处理：
//!
//! 1. **路径来源无法穷举**。`blockers[].message`、`evidence[]`、`entries[].issue`
//!    的文本可能来自应用层策略、来自 P09 严格读取器的错误（它们会拼 `path.display()`）、
//!    也可能来自磁盘上**不可信**的进度记录（本机用户可手改 `attempts/*.json`）。
//!    只要漏掉一条链路，宿主目录结构就会跟着 AI 对话离开这台机器。
//! 2. **逐处脱敏会漂移**。上一个版本只在清单读取处脱敏（`read_manifest`），
//!    `snapshot_list` 的阻断项与证据仍会带出 `restore-state.json` 的绝对路径。
//!    统一在**响应出口**做一次，新增字段不会重新发明一条规则。
//!
//! 边界与取舍：
//! - 只替换**绝对路径形态**的片段：Windows 盘符、UNC 前缀、以及位于文本边界上的
//!   `/…`。相对路径（`recovery/restore-state.json`）、URL、`安装/恢复` 这类文本
//!   不受影响。
//! - 这是显示层规则，不改变字段语义：被替换的字符串仍然是“可读说明”，只是不再
//!   含主机目录。真正需要路径的调用方在宿主侧（工作台）读取，不走这条通道。
//! - 宁可多替一次，也不漏：一个被人为命名成 `D:\备份` 的快照名称会显示为
//!   `<路径>`，这是可接受的代价（名称只用于展示）。
//! - 不解析、不归一化、不访问文件系统：纯文本改写，单次 O(长度)，远小于帧上限。

use serde_json::Value;
use std::borrow::Cow;

/// 绝对路径被替换成什么。与宿主探测报告里的既有占位符保持一致。
pub const PATH_PLACEHOLDER: &str = "<路径>";

/// 路径片段终止符：这些字符之后不可能还是同一个路径。
///
/// 为什么包含全角标点：文案是中文，路径后面常常直接跟 `）`、`，`、`。` 而没有空格。
const TERMINATORS: [char; 24] = [
    ' ', '\t', '\n', '\r', '"', '\'', ')', ']', '}', '>', '<', ',', ';', '|', '，', '。', '；',
    '：', '、', '）', '】', '」', '“', '”',
];

/// 是否是“词内”的 ASCII 字符。
///
/// 为什么不用 `char::is_alphanumeric`：它对汉字也返回真，会把“复制C:\…”里的 `C`
/// 误判成词内字符，于是整条路径被放过。这里只把 ASCII 字母数字与 `_ . :` 当作词。
fn is_ascii_word(character: char) -> bool {
    character.is_ascii_alphanumeric() || matches!(character, '_' | '.' | ':')
}

/// 是否是汉字/假名/谚文这类没有空格分词的字符。
///
/// 用来区分“安装/恢复”（斜杠两侧都是汉字 → 不是路径）与“读不到/home/x”
/// （汉字紧贴一个 ASCII 开头的路径 → 是路径）。
fn is_ideographic(character: char) -> bool {
    matches!(character,
        '\u{3040}'..='\u{30ff}'   // 平假名/片假名
        | '\u{3400}'..='\u{4dbf}' // 扩展 A
        | '\u{4e00}'..='\u{9fff}' // 基本区
        | '\u{ac00}'..='\u{d7af}' // 谚文音节
        | '\u{f900}'..='\u{faff}' // 兼容区
        | '\u{20000}'..='\u{2fa1f}' // 扩展 B 及以后
    )
}

/// 把一段外发文本里的宿主绝对路径替换成 [`PATH_PLACEHOLDER`]。
///
/// 没有命中时返回借用，避免为绝大多数干净文本分配内存。
pub fn redact_host_paths(text: &str) -> Cow<'_, str> {
    let mut out: Option<String> = None;
    let mut copied = 0usize;
    let mut index = 0usize;
    while index < text.len() {
        match path_end(text, index) {
            Some(end) => {
                let buffer = out.get_or_insert_with(String::new);
                buffer.push_str(&text[copied..index]);
                buffer.push_str(PATH_PLACEHOLDER);
                copied = end;
                index = end;
            }
            None => index += char_len(text, index),
        }
    }
    match out {
        Some(mut buffer) => {
            buffer.push_str(&text[copied..]);
            Cow::Owned(buffer)
        }
        None => Cow::Borrowed(text),
    }
}

/// 递归脱敏 JSON 里的所有字符串值（键是我们的字段名，不改）。
///
/// 为什么在整棵响应上做：字段是后来加的、值是别人写的，出口只有一个。
pub fn redact_value(value: &mut Value) {
    match value {
        Value::String(text) => {
            if let Cow::Owned(replaced) = redact_host_paths(text) {
                *text = replaced;
            }
        }
        Value::Array(items) => {
            for item in items {
                redact_value(item);
            }
        }
        Value::Object(map) => {
            for item in map.values_mut() {
                redact_value(item);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

/// 若 `index` 处开始一个绝对路径，返回该路径结束后的字节下标。
fn path_end(text: &str, index: usize) -> Option<usize> {
    let rest = &text[index..];
    let first = rest.chars().next()?;
    let second = rest.chars().nth(1);
    let third = rest.chars().nth(2);
    let previous = index
        .checked_sub(1)
        .and_then(|at| text[..=at].chars().next_back());
    let is_path = match first {
        // Windows 盘符：`C:\…` / `C:/…`。
        //
        // 为什么不再要求“词边界”：中文文案里路径会直接紧贴汉字（“复制C:\…”）。
        // 这里只排除“前面还是 ASCII 词字符”的情形——那正是 `https://` 里的 `s://`。
        letter if letter.is_ascii_alphabetic() => {
            second == Some(':')
                && matches!(third, Some('\\' | '/'))
                && !previous.is_some_and(is_ascii_word)
        }
        // UNC：`\\server\share`。同样允许前面紧贴汉字。
        '\\' => {
            second == Some('\\')
                && third.is_some_and(|next| !next.is_whitespace())
                && !previous.is_some_and(is_ascii_word)
        }
        // Unix 绝对路径：`/var/…`，以及用正斜杠写的 UNC（`//server/share`）。
        //
        // 约束都用得上：
        // - 前面是 `:` 一律不当起点（排除 `https://`）；
        // - 单个斜杠时前面不能是 ASCII 词字符（排除 `TCP/IP`）与 `/`；
        // - 两侧都是东亚文字时不当作路径（排除 `安装/恢复`），
        //   但“读不到/home/x”这种一侧是 ASCII 的仍然替换；
        // - `//` 在文本边界上更像 UNC 而不是 URL，所以允许。
        '/' => {
            let not_scheme = !previous.is_some_and(|c| matches!(c, ':'));
            if second == Some('/') {
                not_scheme && !previous.is_some_and(is_ascii_word)
            } else {
                not_scheme
                    && !previous.is_some_and(|c| is_ascii_word(c) || matches!(c, '/'))
                    && second.is_some_and(|next| !next.is_whitespace() && next != '\\')
                    && !(previous.is_some_and(is_ideographic) && second.is_some_and(is_ideographic))
            }
        }
        _ => false,
    };
    if !is_path {
        return None;
    }

    let mut space_start: Option<usize> = None;
    let mut chars = rest.char_indices().peekable();
    while let Some((offset, character)) = chars.next() {
        if offset == 0 {
            continue;
        }
        if character == ' ' {
            // 空格可能是路径的一部分（`C:\\My VMs\\a.json`），也可能只是句子的
            // 分隔。先记下它，等看到下一个词再决定是否把它算进路径。
            space_start.get_or_insert(offset);
            continue;
        }
        if TERMINATORS.contains(&character) {
            return Some(index + space_start.unwrap_or(offset));
        }
        if let Some(start) = space_start.take() {
            let token_start = offset;
            let mut token_end = rest.len();
            for (next_offset, next) in chars.clone() {
                if next == ' ' || TERMINATORS.contains(&next) {
                    token_end = next_offset;
                    break;
                }
            }
            let token = &rest[token_start..token_end];
            // 前一段是否像一个已经带扩展名的文件名：`a.json 之后` 的空格是句子
            // 分隔，而 `My VMs` 更像目录名里的空格。
            let previous_has_dot = rest[..start]
                .rsplit(['\\', '/'])
                .next()
                .is_some_and(|segment| segment.contains('.'));
            if !is_path_continuation(token, previous_has_dot) {
                return Some(index + start);
            }
        }
    }
    // 路径尾部的空格不属于路径。
    Some(space_start.map_or(text.len(), |start| index + start))
}

/// 空格后的一个词是否仍是路径片段。
///
/// 宁可漏掉一段可疑的中文散文，也不要把路径后的普通文案一起替换掉：
/// - 带分隔符（`VMs\\a.json`、`目录/文件`）——目录/文件延续；
/// - 纯数字——版本号/年份；
/// - 带点的 ASCII 文件名——`report.docx`；
/// - 不带点且前一段不像文件名——目录名里的普通单词（`My Documents`）。
///
/// 中文路径里的空格只有在后一个词带分隔符时才继续（`C:\\数据 目录\\a.json`），
/// 否则“之后”“失败”这类紧跟路径的散文会被误替换。
fn is_path_continuation(token: &str, previous_has_dot: bool) -> bool {
    if token.is_empty() {
        return false;
    }
    if token.contains('\\') || token.contains('/') {
        return true;
    }
    if token.chars().all(|ch| ch.is_ascii_digit()) {
        return true;
    }
    let ascii_path_token = token.chars().all(|ch| {
        ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '~' | '@' | '$' | '+' | '#')
    });
    if token.contains('.') {
        return ascii_path_token
            && token
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-' | '~'));
    }
    !previous_has_dot && ascii_path_token
}

/// 一个 UTF-8 字符的字节长度。
fn char_len(text: &str, index: usize) -> usize {
    text[index..]
        .chars()
        .next()
        .map(char::len_utf8)
        .unwrap_or(1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// 中文紧贴盘符/UNC 也必须替换：这是审查复现的形态（“复制C:\\data\\x\\a.json 失败”）。
    #[test]
    fn paths_glued_to_chinese_are_replaced() {
        for (text, leaked) in [
            ("复制C:\\data\\x\\a.json 失败", "a.json"),
            ("读不到D:/data/b.json", "b.json"),
            (r"目录\\server\share\x.json 不可写", "x.json"),
            ("读不到/home/dev/state-file.json", "state-file.json"),
            ("副本在C:\\lab\\b.dat，已保留现场", "b.dat"),
        ] {
            let redacted = redact_host_paths(text);
            assert!(!redacted.contains(leaked), "{text} => {redacted}");
            assert!(redacted.contains(PATH_PLACEHOLDER), "{text} => {redacted}");
        }
    }

    /// 混合斜杠（`C:/a\\b`、`C:\\a/b`）要整段替换，不能只吃掉前半截。
    #[test]
    fn mixed_separators_are_consumed_whole() {
        for text in [
            "见 C:/data\\x/a.json 之后",
            "见 C:\\data/x\\a.json 之后",
            r"见 //server/share/x.json 之后",
            r"见 \\server/share\x.json 之后",
        ] {
            let redacted = redact_host_paths(text);
            assert!(!redacted.contains("a.json"), "{text} => {redacted}");
            assert!(!redacted.contains("x.json"), "{text} => {redacted}");
            assert!(redacted.contains("之后"), "{text} => {redacted}");
        }
    }

    /// 中文之间的斜杠不是路径：这是脱敏最容易过度替换的地方。
    #[test]
    fn slashes_between_ideographs_are_not_paths() {
        for text in ["安装/恢复阶段", "读取/写入均失败", "清单/进度记录均为空"]
        {
            assert_eq!(redact_host_paths(text), text, "{text}");
        }
    }

    /// Windows 盘符路径必须整段替换，且保留前后文。
    #[test]
    fn windows_drive_paths_are_replaced() {
        let text = "安装记录无法核对（restore state missing: C:\\data\\dev\\machines\\x\\restore-state.json），不能证明系统盘来源";
        let redacted = redact_host_paths(text);
        assert!(!redacted.contains("C:\\data"), "{redacted}");
        assert!(redacted.contains(PATH_PLACEHOLDER));
        assert!(redacted.contains("不能证明系统盘来源"), "前后文必须保留");
        assert!(redacted.starts_with("安装记录无法核对"), "{redacted}");
    }

    /// 括号、全角标点、引号都能正确截断路径，不会把后面的话一起吃掉。
    #[test]
    fn delimiters_end_the_path() {
        for (text, tail) in [
            ("见 (D:\\tmp\\a.json) 之后", "之后"),
            ("见 D:\\tmp\\a.json，然后", "然后"),
            ("见 \"D:\\tmp\\a.json\" 之后", "之后"),
            ("见 D:\\tmp\\a.json。完成", "完成"),
            ("见 <D:/tmp/a.json> 之后", "之后"),
        ] {
            let redacted = redact_host_paths(text);
            assert!(!redacted.contains("tmp"), "{text} => {redacted}");
            assert!(redacted.contains(tail), "{text} => {redacted}");
        }
    }

    /// Unix 绝对路径与 UNC 也要替换。
    #[test]
    fn unix_and_unc_paths_are_replaced() {
        let unix = redact_host_paths("failed at /home/dev/machines/x/state.json while reading");
        assert!(!unix.contains("/home/dev"), "{unix}");
        let unc = redact_host_paths("see \\\\server\\share\\x.json now");
        assert!(!unc.contains("server"), "{unc}");
    }

    /// 正常文本、相对路径与 URL 不受影响：脱敏不能把接口说明变成占位符。
    #[test]
    fn ordinary_text_is_untouched() {
        for text in [
            "安装/恢复阶段已就绪",
            "recovery/restore-state.json 缺失",
            "见 https://example.com/a/b 说明",
            "磁盘 A: 已挂载",
            "1.5 GiB / 8 GiB",
            "TCP/IP 与 A/B 测试",
        ] {
            assert_eq!(redact_host_paths(text), text, "{text}");
        }
    }

    /// 已经是占位符或空文本时保持幂等。
    #[test]
    fn redaction_is_idempotent() {
        let once = redact_host_paths("C:\\data\\dev\\a.json").into_owned();
        assert_eq!(once, PATH_PLACEHOLDER);
        assert_eq!(redact_host_paths(&once), once);
        assert_eq!(redact_host_paths(""), "");
    }

    /// JSON 遍历覆盖对象、数组与嵌套值，键名保持原样。
    #[test]
    fn json_walk_redacts_every_string_value() {
        let mut value = json!({
            "vm_id": "11111111-1111-4111-8111-111111111111",
            "blockers": [{"code": "X", "message": "读不到 C:\\a\\b.json", "hint": "先修复"}],
            "entries": [{"label": "基线", "issue": "E:\\x\\y 不可读"}],
            "running": null,
            "count": 2,
            "ok": true
        });
        redact_value(&mut value);
        let text = value.to_string();
        assert!(!text.contains("C:\\\\a"), "{text}");
        assert!(!text.contains("E:\\\\x"), "{text}");
        assert!(text.contains("blockers"), "键名不得改动");
        assert!(text.contains("vm_id"));
        assert_eq!(value["count"], json!(2));
        assert_eq!(value["ok"], json!(true));
        assert_eq!(value["running"], Value::Null);
    }

    /// 中文文本里夹带的路径不会把后面的中文一起替换掉。
    #[test]
    fn chinese_sentence_keeps_its_text() {
        let redacted =
            redact_host_paths("快照目录 C:\\data\\machines\\m1\\snapshots 不可写，请检查权限");
        assert!(!redacted.contains("C:\\data"), "{redacted}");
        assert!(redacted.contains("不可写，请检查权限"), "{redacted}");
    }

    /// 含空格的宿主路径必须整段替换，但路径后的普通文案不得被吞掉。
    ///
    /// 审查复现：旧规则把空格一律当终止符，`C:\My VMs\a.json` 只替换了
    /// `C:\My`，目录与文件名继续外发。空白是路径的一部分（Windows 常见），
    /// 所以空格后必须看下一个词是否仍是路径片段。
    #[test]
    fn paths_with_spaces_are_redacted_without_eating_prose() {
        for (text, leaked) in [
            ("读不到C:\\My VMs\\a.json 之后重试", "a.json"),
            (
                "安装目录 D:\\Program Files\\Common Files\\x.dll 不可写",
                "x.dll",
            ),
            (
                "数据在C:\\Users\\John Doe\\AppData\\Local\\TaoVM\\state.json，请检查",
                "state.json",
            ),
            ("中文路径C:\\数据 目录\\文件.txt 失败", "文件.txt"),
        ] {
            let redacted = redact_host_paths(text);
            assert!(!redacted.contains(leaked), "{text} => {redacted}");
            assert!(redacted.contains(PATH_PLACEHOLDER), "{text} => {redacted}");
        }
        // 路径后的中文散文属于消息，不是路径：必须保留。
        let redacted = redact_host_paths("读不到C:\\My VMs\\a.json 之后重试");
        assert!(redacted.contains("之后重试"), "{redacted}");
        let redacted = redact_host_paths("见 C:\\data\\a.json 请检查权限");
        assert!(redacted.contains("请检查权限"), "{redacted}");
        // 普通文本（不含绝对路径）一字不改。
        for text in [
            "安装/恢复阶段已就绪",
            "见 https://example.com/a/b 说明",
            "TCP/IP 与 A/B 测试",
            "版本 2024.1 已发布",
            "1.5 GiB / 8 GiB",
        ] {
            assert_eq!(redact_host_paths(text), text, "{text}");
        }
    }
}
