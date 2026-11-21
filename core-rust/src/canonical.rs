//! Canonical JSON encoding (ADR-0002).  Keys are ordered by UTF-16 code units,
//! matching the JavaScript implementation; only safe integers are accepted.

use serde_json::{Map, Value};
use std::fmt;

#[derive(Debug, Clone)]
pub struct CanonicalError(pub String);

impl fmt::Display for CanonicalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "canonical json: {}", self.0)
    }
}
impl std::error::Error for CanonicalError {}

pub fn canonical_json(value: &Value) -> Result<String, CanonicalError> {
    let mut out = String::new();
    encode(value, &mut out, "$")?;
    Ok(out)
}

pub fn canonical_bytes(value: &Value) -> Result<Vec<u8>, CanonicalError> {
    Ok(canonical_json(value)?.into_bytes())
}

fn encode(value: &Value, out: &mut String, path: &str) -> Result<(), CanonicalError> {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(number) => {
            if let Some(int) = number.as_i64() {
                out.push_str(&int.to_string());
            } else if let Some(uint) = number.as_u64() {
                out.push_str(&uint.to_string());
            } else {
                return Err(CanonicalError(format!("{path}: only safe integers are allowed")));
            }
        }
        Value::String(text) => out.push_str(&escape(text)),
        Value::Array(items) => {
            out.push('[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                encode(item, out, &format!("{path}[{index}]"))?;
            }
            out.push(']');
        }
        Value::Object(map) => encode_object(map, out, path)?,
    }
    Ok(())
}

fn encode_object(map: &Map<String, Value>, out: &mut String, path: &str) -> Result<(), CanonicalError> {
    let mut entries: Vec<(&String, &Value)> = map.iter().collect();
    entries.sort_by(|left, right| utf16_key(left.0).cmp(&utf16_key(right.0)));
    out.push('{');
    for (index, (key, item)) in entries.iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        out.push_str(&escape(key));
        out.push(':');
        encode(item, out, &format!("{path}.{key}"))?;
    }
    out.push('}');
    Ok(())
}

fn utf16_key(text: &str) -> Vec<u16> {
    text.encode_utf16().collect()
}

/// Escapes a string exactly like JSON.stringify for well-formed UTF-8 input.
fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for character in text.chars() {
        match character {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Parses a canonical JSON document and verifies that re-encoding is identical.
pub fn parse_canonical(text: &str) -> Result<Value, CanonicalError> {
    let value: Value = serde_json::from_str(text).map_err(|error| CanonicalError(error.to_string()))?;
    if canonical_json(&value)? != text {
        return Err(CanonicalError("input is not in canonical form".to_string()));
    }
    Ok(value)
}
