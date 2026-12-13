// @author kongweiguang
//! 有界 JSON 读写（serde_json 之上的薄封装）。
//!
//! 为什么还需要这一层：manifest、runtime.lock、批准清单与 QMP 帧都来自不受信任输入，
//! 需要三条显式策略，而 serde_json 的默认行为只覆盖其中一条：
//! - 字节上限：先于解析检查，避免把异常大文件读进内存（`MAX_JSON_BYTES`）；
//! - 嵌套深度上限：serde_json 自带 128 层保护，这里再收紧到 `MAX_JSON_DEPTH`；
//! - **重复字段拒绝**：serde_json 默认"后者覆盖"，被追加的同名字段能静默改写语义，
//!   例如给 `sha256` 映射重复一个 `bin/stambha-engine.exe` 就能替换哈希。
//!   实现方式是用只做校验的 `Visitor` 解析成 `Value`，遇到重复键直接报错。

use crate::error::{Error, Result};
use serde::Deserialize;
use serde::de::{self, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};
use std::fmt;

/// 单个 JSON 文档的字节上限。真实 preview.3 清单约 116 KiB，4 MiB 留足余量。
pub const MAX_JSON_BYTES: usize = 4 * 1024 * 1024;
/// 嵌套深度上限。清单、锁与 QMP 帧都是浅结构。
pub const MAX_JSON_DEPTH: usize = 32;

/// 严格解析：越界、越深、重复字段、尾随数据一律失败。
pub fn parse_strict(bytes: &[u8], context: &str) -> Result<Value> {
    if bytes.len() > MAX_JSON_BYTES {
        return Err(Error::TooLarge {
            path: context.to_owned(),
            limit: MAX_JSON_BYTES as u64,
            actual: Some(bytes.len() as u64),
        });
    }
    let mut deserializer = serde_json::Deserializer::from_slice(bytes);
    let value = StrictValue::deserialize(&mut deserializer)
        .map_err(|err| Error::json(context, err.to_string()))?
        .0;
    // `end()` 才会暴露"合法 JSON 后面还有内容"，避免拼接文档被当成一份。
    deserializer
        .end()
        .map_err(|err| Error::json(context, format!("trailing data: {err}")))?;
    check_depth(&value, context)?;
    Ok(value)
}

/// 紧凑序列化。输出语义由调用方构造的 `Value` 决定，这里只保证可被同一解析器读回。
pub fn to_compact(value: &Value) -> String {
    value.to_string()
}

/// 取字符串字段；类型不符也返回 `None`，由调用方决定是否报错。
pub fn str_field<'a>(value: &'a Value, key: &str) -> Option<&'a str> {
    value.get(key).and_then(Value::as_str)
}

/// 取字符串数组字段，逐项过滤非字符串值以容忍旧清单。
pub fn str_list(value: &Value, key: &str) -> Vec<String> {
    value
        .get(key)
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

/// 迭代式深度检查。用显式栈而不是递归，避免"校验本身"被深层输入打出栈溢出。
fn check_depth(value: &Value, context: &str) -> Result<()> {
    let mut stack = vec![(value, 1usize)];
    while let Some((node, depth)) = stack.pop() {
        if depth > MAX_JSON_DEPTH {
            return Err(Error::json(
                context,
                format!("nesting depth exceeds {MAX_JSON_DEPTH}"),
            ));
        }
        match node {
            Value::Array(items) => stack.extend(items.iter().map(|item| (item, depth + 1))),
            Value::Object(map) => stack.extend(map.values().map(|item| (item, depth + 1))),
            _ => {}
        }
    }
    Ok(())
}

/// 只做校验的包装类型：把一个普通 `Value` 解析成"拒绝重复键 + 拒绝非有限数"的值。
struct StrictValue(Value);

impl<'de> Deserialize<'de> for StrictValue {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        deserializer.deserialize_any(StrictVisitor)
    }
}

struct StrictVisitor;

impl<'de> Visitor<'de> for StrictVisitor {
    type Value = StrictValue;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON value without duplicate object keys")
    }

    fn visit_bool<E: de::Error>(self, value: bool) -> std::result::Result<Self::Value, E> {
        Ok(StrictValue(Value::Bool(value)))
    }

    fn visit_i64<E: de::Error>(self, value: i64) -> std::result::Result<Self::Value, E> {
        Ok(StrictValue(Value::from(value)))
    }

    fn visit_u64<E: de::Error>(self, value: u64) -> std::result::Result<Self::Value, E> {
        Ok(StrictValue(Value::from(value)))
    }

    fn visit_f64<E: de::Error>(self, value: f64) -> std::result::Result<Self::Value, E> {
        // JSON 没有 NaN/Infinity，serde_json 会在 Number 构造前就拒绝；这里兜住 f64 入口。
        serde_json::Number::from_f64(value)
            .map(|number| StrictValue(Value::Number(number)))
            .ok_or_else(|| de::Error::custom("non-finite JSON number"))
    }

    fn visit_str<E: de::Error>(self, value: &str) -> std::result::Result<Self::Value, E> {
        Ok(StrictValue(Value::String(value.to_owned())))
    }

    fn visit_string<E: de::Error>(self, value: String) -> std::result::Result<Self::Value, E> {
        Ok(StrictValue(Value::String(value)))
    }

    fn visit_unit<E: de::Error>(self) -> std::result::Result<Self::Value, E> {
        Ok(StrictValue(Value::Null))
    }

    fn visit_none<E: de::Error>(self) -> std::result::Result<Self::Value, E> {
        Ok(StrictValue(Value::Null))
    }

    fn visit_some<D: serde::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> std::result::Result<Self::Value, D::Error> {
        StrictValue::deserialize(deserializer)
    }

    fn visit_seq<A: SeqAccess<'de>>(
        self,
        mut seq: A,
    ) -> std::result::Result<Self::Value, A::Error> {
        let mut items = Vec::new();
        while let Some(StrictValue(item)) = seq.next_element()? {
            items.push(item);
        }
        Ok(StrictValue(Value::Array(items)))
    }

    fn visit_map<A: MapAccess<'de>>(
        self,
        mut map: A,
    ) -> std::result::Result<Self::Value, A::Error> {
        let mut object = Map::new();
        while let Some(key) = map.next_key::<String>()? {
            if object.contains_key(&key) {
                // 这是本模块存在的核心理由：重复键必须暴露成错误而不是静默覆盖。
                return Err(de::Error::custom(format!(
                    "duplicate field {key:?} is not allowed"
                )));
            }
            let StrictValue(value) = map.next_value()?;
            object.insert(key, value);
        }
        Ok(StrictValue(Value::Object(object)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// 正常输入必须原样读回，包括转义、Unicode 与大整数。
    #[test]
    fn parses_nested_values_and_preserves_integers() {
        let value = parse_strict(
            br#"{"a":[1,2.5,-3],"b":"x\"y\\z\u4e2d","c":true,"d":null,"e":18446744073709551615}"#,
            "test",
        )
        .expect("valid json");
        assert_eq!(value["a"].as_array().map(Vec::len), Some(3));
        assert_eq!(value["b"].as_str(), Some("x\"y\\z中"));
        assert_eq!(value["c"].as_bool(), Some(true));
        assert!(value["d"].is_null());
        assert_eq!(value["e"].as_u64(), Some(u64::MAX));
    }

    /// 重复字段必须被拒绝：否则追加一个同名字段就能改写清单语义。
    #[test]
    fn rejects_duplicate_fields_at_any_depth() {
        let top = parse_strict(br#"{"kind":"reims-vgpu","kind":"stambha-hosted"}"#, "test");
        assert!(top.is_err(), "duplicate top-level key must be rejected");
        assert!(top.unwrap_err().to_string().contains("duplicate field"));

        let nested = parse_strict(br#"{"sha256":{"a":"x","a":"y"}}"#, "test");
        assert!(nested.is_err(), "duplicate nested key must be rejected");
    }

    /// 尾随数据、截断、超深嵌套都要报错，而不是"尽量解析"。
    #[test]
    fn rejects_trailing_truncated_and_deep_input() {
        assert!(parse_strict(br#"{"a":1} x"#, "test").is_err());
        assert!(parse_strict(br#"{"a":"#, "test").is_err());
        let deep = format!(
            "{}{}",
            "[".repeat(MAX_JSON_DEPTH + 1),
            "]".repeat(MAX_JSON_DEPTH + 1)
        );
        let err = parse_strict(deep.as_bytes(), "test").expect_err("too deep");
        assert!(err.to_string().contains("depth"), "{err}");
    }

    /// 序列化必须能被同一个解析器读回，且保留中文与反斜杠。
    #[test]
    fn compact_output_round_trips() {
        let original = json!({"路径": "C:\\runtime\\a", "note": "制表\t与\"引号\""});
        let text = to_compact(&original);
        let parsed = parse_strict(text.as_bytes(), "test").expect("round trip");
        assert_eq!(parsed, original);
    }

    /// 字节上限必须早于解析生效，避免无界分配。
    #[test]
    fn rejects_oversized_document() {
        let oversized = vec![b' '; MAX_JSON_BYTES + 1];
        let err = parse_strict(&oversized, "test").expect_err("too large");
        assert_eq!(err.code(), "too_large");
    }
}
