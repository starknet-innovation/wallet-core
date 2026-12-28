//! A bounded reader for untrusted JSON with `JSON.parse` semantics where the output depends on
//! them: every number keeps its raw text and is converted with `str::parse::<f64>` (correctly
//! rounded, as JavaScript; an overflowing literal becomes ±Infinity instead of failing the whole
//! body), duplicate keys resolve last-wins, and a leading UTF-8 BOM is dropped as `TextDecoder`
//! drops it. serde_json's default float parser is best-effort and may be one ULP off, which can
//! flip a half-cent rounding, so it never reads a number whose value reaches the screen.

/// Nesting deeper than this is refused (JavaScript would recurse further; no real body nests).
const MAX_DEPTH: usize = 128;
/// An object up to this many keys is scanned for a duplicate; only a longer one builds an index.
const MAX_SCANNED_KEYS: usize = 16;

/// A parsed JSON value.
#[derive(Debug, Clone, PartialEq)]
pub enum JsValue {
    Null,
    Bool(bool),
    Number(f64),
    String(String),
    Array(Vec<JsValue>),
    /// Keys in first-insertion order, each holding its last value.
    Object(Vec<(String, JsValue)>),
}

impl JsValue {
    /// A property of an object (`undefined` → `None`, also for non-objects).
    pub fn get(&self, key: &str) -> Option<&JsValue> {
        match self {
            Self::Object(entries) => entries.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(value) => Some(value),
            _ => None,
        }
    }

    pub fn as_f64(&self) -> Option<f64> {
        match self {
            Self::Number(value) => Some(*value),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[JsValue]> {
        match self {
            Self::Array(items) => Some(items),
            _ => None,
        }
    }

    pub fn as_object(&self) -> Option<&[(String, JsValue)]> {
        match self {
            Self::Object(entries) => Some(entries),
            _ => None,
        }
    }

    /// Serialises back to JSON text (numbers in JavaScript's own spelling).
    pub fn to_json(&self) -> String {
        let mut out = String::new();
        self.write_json(&mut out);
        out
    }

    fn write_json(&self, out: &mut String) {
        match self {
            Self::Null => out.push_str("null"),
            Self::Bool(value) => out.push_str(if *value { "true" } else { "false" }),
            Self::Number(value) if value.is_finite() => {
                out.push_str(&super::num::number_to_string(*value));
            }
            Self::Number(_) => out.push_str("null"),
            Self::String(value) => write_string(value, out),
            Self::Array(items) => {
                out.push('[');
                for (index, item) in items.iter().enumerate() {
                    if index > 0 {
                        out.push(',');
                    }
                    item.write_json(out);
                }
                out.push(']');
            }
            Self::Object(entries) => {
                out.push('{');
                for (index, (key, value)) in entries.iter().enumerate() {
                    if index > 0 {
                        out.push(',');
                    }
                    write_string(key, out);
                    out.push(':');
                    value.write_json(out);
                }
                out.push('}');
            }
        }
    }
}

/// A byte JSON escapes inside a string (serde_json's set): a control, `"` or `\`.
fn is_escaped(byte: u8) -> bool {
    byte < 0x20 || byte == b'"' || byte == b'\\'
}

fn write_string(text: &str, out: &mut String) {
    if text.bytes().any(is_escaped) {
        out.push_str(&serde_json::Value::String(text.to_owned()).to_string());
    } else {
        out.push('"');
        out.push_str(text);
        out.push('"');
    }
}

/// Decodes response bytes as `TextDecoder("utf-8")` does: BOM dropped, invalid sequences replaced.
pub fn decode_utf8(bytes: &[u8]) -> String {
    let bytes = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    String::from_utf8_lossy(bytes).into_owned()
}

/// `JSON.parse(text)`; `None` where it would throw (or nests deeper than the bound).
pub fn parse(text: &str) -> Option<JsValue> {
    let mut parser = Parser {
        chars: text.as_bytes(),
        pos: 0,
    };
    parser.skip_ws();
    let value = parser.value(0)?;
    parser.skip_ws();
    (parser.pos == parser.chars.len()).then_some(value)
}

// Works on the UTF-8 bytes: every structural character is ASCII, and string contents are copied
// through byte-for-byte, so a 32 MiB event page costs 32 MiB rather than four times that.
struct Parser<'a> {
    chars: &'a [u8],
    pos: usize,
}

impl Parser<'_> {
    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).map(|b| char::from(*b))
    }

    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(' ' | '\t' | '\n' | '\r')) {
            self.pos += 1;
        }
    }

    fn literal(&mut self, word: &str, value: JsValue) -> Option<JsValue> {
        for expected in word.chars() {
            if self.peek()? != expected {
                return None;
            }
            self.pos += 1;
        }
        Some(value)
    }

    fn value(&mut self, depth: usize) -> Option<JsValue> {
        if depth > MAX_DEPTH {
            return None;
        }
        match self.peek()? {
            '{' => self.object(depth),
            '[' => self.array(depth),
            '"' => self.string().map(JsValue::String),
            't' => self.literal("true", JsValue::Bool(true)),
            'f' => self.literal("false", JsValue::Bool(false)),
            'n' => self.literal("null", JsValue::Null),
            _ => self.number(),
        }
    }

    fn object(&mut self, depth: usize) -> Option<JsValue> {
        self.pos += 1;
        let mut entries: Vec<(String, JsValue)> = Vec::new();
        let mut index: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
        self.skip_ws();
        if self.peek()? == '}' {
            self.pos += 1;
            return Some(JsValue::Object(entries));
        }
        loop {
            self.skip_ws();
            if self.peek()? != '"' {
                return None;
            }
            let key = self.string()?;
            self.skip_ws();
            if self.peek()? != ':' {
                return None;
            }
            self.pos += 1;
            self.skip_ws();
            let value = self.value(depth + 1)?;
            let slot = if entries.len() <= MAX_SCANNED_KEYS {
                entries.iter().position(|(known, _)| *known == key)
            } else {
                if index.is_empty() {
                    let known = entries.iter().enumerate();
                    index.extend(known.map(|(slot, (key, _))| (key.clone(), slot)));
                }
                index.get(&key).copied()
            };
            match slot {
                Some(slot) => entries[slot].1 = value,
                None => {
                    if !index.is_empty() {
                        index.insert(key.clone(), entries.len());
                    }
                    entries.push((key, value));
                }
            }
            self.skip_ws();
            match self.peek()? {
                ',' => self.pos += 1,
                '}' => {
                    self.pos += 1;
                    return Some(JsValue::Object(entries));
                }
                _ => return None,
            }
        }
    }

    fn array(&mut self, depth: usize) -> Option<JsValue> {
        self.pos += 1;
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek()? == ']' {
            self.pos += 1;
            return Some(JsValue::Array(items));
        }
        loop {
            self.skip_ws();
            items.push(self.value(depth + 1)?);
            self.skip_ws();
            match self.peek()? {
                ',' => self.pos += 1,
                ']' => {
                    self.pos += 1;
                    return Some(JsValue::Array(items));
                }
                _ => return None,
            }
        }
    }

    fn hex4(&mut self) -> Option<u32> {
        let mut value = 0;
        for _ in 0..4 {
            value = value * 16 + self.peek()?.to_digit(16)?;
            self.pos += 1;
        }
        Some(value)
    }

    fn string(&mut self) -> Option<String> {
        self.pos += 1;
        let mut out: Vec<u8> = Vec::new();
        let push = |out: &mut Vec<u8>, c: char| {
            let mut buffer = [0u8; 4];
            out.extend_from_slice(c.encode_utf8(&mut buffer).as_bytes());
        };
        loop {
            // Copy up to the next quote, escape or (refused) control at once.
            let rest = self.chars.get(self.pos..)?;
            let run = rest.iter().position(|byte| is_escaped(*byte))?;
            out.extend_from_slice(&rest[..run]);
            self.pos += run + 1;
            match rest[run] {
                b'"' => return String::from_utf8(out).ok(),
                b'\\' => {
                    let escape = self.peek()?;
                    self.pos += 1;
                    let c = match escape {
                        '"' => '"',
                        '\\' => '\\',
                        '/' => '/',
                        'b' => '\u{8}',
                        'f' => '\u{c}',
                        'n' => '\n',
                        'r' => '\r',
                        't' => '\t',
                        'u' => self.unicode_escape()?,
                        _ => return None,
                    };
                    push(&mut out, c);
                }
                _ => return None,
            }
        }
    }

    // A `\uXXXX` escape, joining a surrogate pair. A lone surrogate, which JavaScript keeps as an
    // unpaired code unit, becomes U+FFFD: it has no Rust `String` spelling, and every consumer of
    // these bodies validates against an ASCII grammar that rejects both alike.
    fn unicode_escape(&mut self) -> Option<char> {
        let first = self.hex4()?;
        if (0xD800..0xDC00).contains(&first) {
            let save = self.pos;
            if self.peek() == Some('\\') && self.chars.get(self.pos + 1) == Some(&b'u') {
                self.pos += 2;
                let second = self.hex4()?;
                if (0xDC00..0xE000).contains(&second) {
                    let code = 0x10000 + ((first - 0xD800) << 10) + (second - 0xDC00);
                    return char::from_u32(code);
                }
            }
            self.pos = save;
            return Some('\u{FFFD}');
        }
        Some(char::from_u32(first).unwrap_or('\u{FFFD}'))
    }

    fn number(&mut self) -> Option<JsValue> {
        let start = self.pos;
        if self.peek() == Some('-') {
            self.pos += 1;
        }
        match self.peek()? {
            '0' => self.pos += 1,
            '1'..='9' => {
                while self.peek().is_some_and(|c| c.is_ascii_digit()) {
                    self.pos += 1;
                }
            }
            _ => return None,
        }
        if self.peek() == Some('.') {
            self.pos += 1;
            let digits = self.pos;
            while self.peek().is_some_and(|c| c.is_ascii_digit()) {
                self.pos += 1;
            }
            if self.pos == digits {
                return None;
            }
        }
        if matches!(self.peek(), Some('e' | 'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some('+' | '-')) {
                self.pos += 1;
            }
            let digits = self.pos;
            while self.peek().is_some_and(|c| c.is_ascii_digit()) {
                self.pos += 1;
            }
            if self.pos == digits {
                return None;
            }
        }
        let text = std::str::from_utf8(&self.chars[start..self.pos]).ok()?;
        text.parse::<f64>().ok().map(JsValue::Number)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_numbers_from_raw_text() {
        assert_eq!(parse("1e400"), Some(JsValue::Number(f64::INFINITY)));
        assert_eq!(parse("-0"), Some(JsValue::Number(-0.0)));
        for bad in ["01", "1.", ".5", "+1", "NaN", "0x10", "1e"] {
            assert_eq!(parse(bad), None, "{bad}");
        }
    }

    #[test]
    fn objects_are_last_wins() {
        let value = parse(r#"{"a":1,"b":2,"a":3}"#).unwrap();
        assert_eq!(value.get("a"), Some(&JsValue::Number(3.0)));
        assert_eq!(value.as_object().unwrap()[0].0, "a");
    }

    // The scan and the index a longer object switches to keep the same slot and last value.
    #[test]
    fn long_objects_are_last_wins_across_the_scan_limit() {
        for count in MAX_SCANNED_KEYS - 1..MAX_SCANNED_KEYS + 3 {
            for repeated in [0, count - 1] {
                let keys = (0..count).chain([repeated, count, count]);
                let body: Vec<String> = keys
                    .enumerate()
                    .map(|(at, key)| format!(r#""k{key}":{at}"#))
                    .collect();
                let value = parse(&format!("{{{}}}", body.join(","))).unwrap();
                let entries = value.as_object().unwrap();
                assert_eq!(entries.len(), count + 1, "{count}");
                assert!((0..=count).all(|key| entries[key].0 == format!("k{key}")));
                assert_eq!(entries[repeated].1, JsValue::Number(count as f64));
                assert_eq!(entries[count].1, JsValue::Number((count + 2) as f64));
            }
        }
    }

    #[test]
    fn writes_what_serde_json_writes() {
        let text = r#"{"a\"\\":["é😀\u007f\u0001\n/",null,true,false,{},[]],"":1.5}"#;
        let value = parse(text).unwrap();
        let expected: serde_json::Value = serde_json::from_str(text).unwrap();
        // One key order: `""` sorts first in serde_json's map.
        let JsValue::Object(mut entries) = value else {
            panic!("not an object");
        };
        entries.reverse();
        assert_eq!(JsValue::Object(entries).to_json(), expected.to_string());
    }

    #[test]
    fn strings_and_bounds() {
        assert_eq!(
            parse(r#""é😀\ud800x""#),
            Some(JsValue::String("é😀\u{FFFD}x".into()))
        );
        assert_eq!(parse("\"a\nb\""), None);
        assert_eq!(parse(&"[".repeat(200)), None);
        assert_eq!(decode_utf8(b"\xEF\xBB\xBF{}"), "{}");
        assert_eq!(parse(" { } "), Some(JsValue::Object(Vec::new())));
    }
}
