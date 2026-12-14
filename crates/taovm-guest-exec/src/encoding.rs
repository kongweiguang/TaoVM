// @author kongweiguang
//! 输出编码：把任意字节流还原成 UTF-8 文本，并跨分块保留半个字符。
//!
//! 为什么需要专门的实现：管道的读取边界和字符边界无关，一次 `read` 可能正好
//! 把一个三字节的汉字切成两半。逐块 `String::from_utf8` 会把这两半都判为非法，
//! 于是正常的中文输出在 UI 上变成一串 `�`。这里保留最多 3 个未完成的字节，
//! 等下一块补齐再解码。
//!
//! 非法字节不致命：替换为 U+FFFD 并计数，终端视图用 `encoding_recovered` 标记。
//! 命令输出里出现二进制是常态（`grep` 命中二进制文件、构建日志带 ANSI 控制码），
//! 因此“编码坏了就失败”会让大量正常命令报错。真正需要拒绝二进制的地方由输出
//! 上限与显式约定处理，而不是在解码层。

/// 一次解码结果。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Decoded {
    /// 已确定的文本。
    pub text: String,
    /// 被替换为 U+FFFD 的原始字节数；用于标记 `encoding_recovered`。
    pub replaced_bytes: usize,
    /// 末尾是否还有未完成的字符（等待下一块）。
    pub incomplete: bool,
}

/// 跨分块的 UTF-8 解码器。
#[derive(Debug, Clone, Default)]
pub struct Utf8Carry {
    /// 末尾未完成的字节；长度恒 ≤ 3（完整字符最多 4 字节）。
    pending: Vec<u8>,
}

impl Utf8Carry {
    /// 新建解码器。
    pub fn new() -> Self {
        Self::default()
    }

    /// 是否还有未完成的字节（尚未产出文本）。
    pub fn has_pending(&self) -> bool {
        !self.pending.is_empty()
    }

    /// 追加一块字节并返回当前可确定的文本。
    pub fn push(&mut self, bytes: &[u8]) -> Decoded {
        if bytes.is_empty() && self.pending.is_empty() {
            return Decoded::default();
        }
        let mut buffer = std::mem::take(&mut self.pending);
        buffer.extend_from_slice(bytes);
        let mut decoded = Decoded::default();
        let mut offset = 0usize;
        while offset < buffer.len() {
            match std::str::from_utf8(&buffer[offset..]) {
                Ok(text) => {
                    decoded.text.push_str(text);
                    offset = buffer.len();
                }
                Err(error) => {
                    let valid = error.valid_up_to();
                    if valid > 0 {
                        // `valid_up_to` 之前的字节一定是完整字符，转换不会失败。
                        if let Ok(text) = std::str::from_utf8(&buffer[offset..offset + valid]) {
                            decoded.text.push_str(text);
                        }
                        offset += valid;
                    }
                    match error.error_len() {
                        Some(length) => {
                            decoded.text.push('\u{FFFD}');
                            decoded.replaced_bytes += length;
                            offset += length;
                        }
                        None => {
                            // 末尾是不完整的字符：整体保留，等下一块。
                            let tail = &buffer[offset..];
                            if tail.len() > 3 {
                                // 防御：UTF-8 的未完成尾巴最多 3 字节。超过说明
                                // 输入不是合法前缀，继续等待只会让内存无界增长。
                                decoded.text.push('\u{FFFD}');
                                decoded.replaced_bytes += tail.len();
                                offset = buffer.len();
                            } else {
                                decoded.incomplete = true;
                                self.pending = tail.to_vec();
                                offset = buffer.len();
                            }
                        }
                    }
                }
            }
        }
        decoded
    }

    /// 流结束：未完成的字节按一个替换字符收尾。
    ///
    /// 不静默丢弃：末尾半个字符说明输出确实被截断或写入方写出了坏字节，计数
    /// 让上层能把 `encoding_recovered` 标出来，而不是给出一个“看起来正常”的尾部。
    pub fn finish(&mut self) -> Decoded {
        if self.pending.is_empty() {
            return Decoded::default();
        }
        let replaced = self.pending.len();
        self.pending.clear();
        Decoded {
            text: "\u{FFFD}".to_owned(),
            replaced_bytes: replaced,
            incomplete: true,
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// 纯 ASCII 原样通过，不产生替换。
    #[test]
    fn ascii_passes_through() {
        let mut carry = Utf8Carry::new();
        let decoded = carry.push(b"hello\n");
        assert_eq!(decoded.text, "hello\n");
        assert_eq!(decoded.replaced_bytes, 0);
        assert!(!decoded.incomplete);
    }

    /// 多字节字符被读取边界切开时，必须拼回来而不是变成两个替换字符。
    #[test]
    fn multibyte_characters_survive_chunk_boundaries() {
        let mut carry = Utf8Carry::new();
        let bytes = "中文👋".as_bytes();
        let mut text = String::new();
        for byte in bytes {
            let decoded = carry.push(&[*byte]);
            text.push_str(&decoded.text);
            assert_eq!(decoded.replaced_bytes, 0, "no replacement for valid input");
        }
        assert_eq!(text, "中文👋");
        assert!(!carry.has_pending());
    }

    /// 非法字节替换并计数，后面的正常文本继续输出。
    #[test]
    fn invalid_bytes_become_replacements_and_are_counted() {
        let mut carry = Utf8Carry::new();
        let decoded = carry.push(&[0xff, 0xfe, b'o', b'k']);
        assert_eq!(decoded.text, "\u{FFFD}\u{FFFD}ok");
        assert_eq!(decoded.replaced_bytes, 2);
        assert!(!decoded.incomplete);
    }

    /// 流结束时残留半个字符要显式收尾，不能悄悄丢掉。
    #[test]
    fn unfinished_tail_is_reported_at_eof() {
        let mut carry = Utf8Carry::new();
        let decoded = carry.push(&[0xe4, 0xbd]);
        assert_eq!(decoded.text, "");
        assert!(decoded.incomplete);
        let tail = carry.finish();
        assert_eq!(tail.text, "\u{FFFD}");
        assert_eq!(tail.replaced_bytes, 2);
        assert!(!carry.has_pending());
    }

    /// 非法续字节逐个替换，不留在 pending 里：缓冲不能被坏输入撑大。
    #[test]
    fn invalid_continuation_bytes_never_grow_the_carry() {
        let mut carry = Utf8Carry::new();
        // 0xF0 需要 0x90..=0xBF 的续字节；0x80 非法，整段都不是合法前缀。
        let decoded = carry.push(&[0xf0, 0x80, 0x80, 0x80, 0x80]);
        assert_eq!(decoded.replaced_bytes, 5);
        assert!(!carry.has_pending());
    }

    /// 控制字符属于数据，不在编码层过滤（由展示层决定如何渲染）。
    #[test]
    fn control_characters_are_preserved() {
        let mut carry = Utf8Carry::new();
        assert_eq!(carry.push(b"a\tb\n").text, "a\tb\n");
    }
}
