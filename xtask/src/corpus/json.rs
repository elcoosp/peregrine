//! The corpus snapshot's minimal JSON — the writer and the strict reader
//! the `link-*.json` documents round-trip through (the A1 rig's own
//! interchange: no dependencies, the schema is fully owned).
//!
//! The shape is deliberately tiny: objects, arrays, strings, integers,
//! bools and null — the snapshot schema carries nothing else (the env is
//! an object, the argv an array, the index an integer). A float in any
//! position refuses with the byte named: the corpus documents are
//! machine-written by [`crate::corpus::snapshot`], and a float there
//! would mean a foreign writer, which the reader is built to refuse.
//! The writer is deterministic (fixed key order, compact form) so two
//! captures of the same invocation produce byte-identical documents.

/// One parse or write refusal: the byte the reader died at and what it
/// expected there (the house error convention — the fix rides the
/// message).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("corpus snapshot JSON at byte {at}: {detail}")]
pub struct JsonError {
    /// The byte offset the reader died at.
    pub at: usize,
    /// What the reader expected there.
    pub detail: String,
}

/// One JSON value — the subset the corpus schema uses.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum Json {
    /// JSON `null`.
    #[default]
    Null,
    /// `true` / `false`.
    Bool(bool),
    /// An integer (the only number form the schema carries).
    Int(i64),
    /// A string (the escapes decode on read, encode on write).
    Str(String),
    /// An array.
    Arr(Vec<Json>),
    /// An object (the entries keep document order; the schema's readers
    /// look keys up by name).
    Obj(Vec<(String, Json)>),
}

/// The parser's nesting cap — a hostile document (a thousand nested
/// arrays) refuses instead of blowing the stack (the fuzz-culture
/// convention: reader input is hostile until proven otherwise).
const MAX_DEPTH: usize = 64;

impl Json {
    /// Parses one whole document — trailing garbage refuses with the
    /// byte named.
    ///
    /// # Errors
    /// A [`JsonError`] positioned at the first byte the parser cannot
    /// serve: a malformed escape, a raw control byte in a string, a
    /// float or oversized number, a depth past the cap, a missing
    /// separator, or trailing bytes after the top-level value.
    pub fn parse(text: &str) -> Result<Json, JsonError> {
        let bytes = text.as_bytes();
        let mut p = Parser { bytes, pos: 0 };
        p.skip_ws();
        let value = p.value(0)?;
        p.skip_ws();
        if p.pos != bytes.len() {
            return Err(p.err("trailing bytes after the document"));
        }
        Ok(value)
    }

    /// Writes the compact deterministic form (fixed key order — the
    /// order the value carries — so equal documents write equal bytes).
    #[must_use]
    pub fn write(&self) -> String {
        let mut out = String::new();
        self.write_into(&mut out);
        out
    }

    fn write_into(&self, out: &mut String) {
        match self {
            Json::Null => out.push_str("null"),
            Json::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            Json::Int(i) => out.push_str(&i.to_string()),
            Json::Str(s) => write_json_string(s, out),
            Json::Arr(items) => {
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    item.write_into(out);
                }
                out.push(']');
            }
            Json::Obj(entries) => {
                out.push('{');
                for (i, (key, value)) in entries.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    write_json_string(key, out);
                    out.push(':');
                    value.write_into(out);
                }
                out.push('}');
            }
        }
    }

    /// Looks one key up in an object (first match wins — the writer
    /// never emits duplicate keys).
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Obj(entries) => entries.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    /// The string body, if this value is one.
    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Json::Str(s) => Some(s),
            _ => None,
        }
    }

    /// The integer, if this value is one.
    #[must_use]
    pub fn as_int(&self) -> Option<i64> {
        match self {
            Json::Int(i) => Some(*i),
            _ => None,
        }
    }

    /// The array's items, if this value is one.
    #[must_use]
    pub fn as_arr(&self) -> Option<&[Json]> {
        match self {
            Json::Arr(items) => Some(items),
            _ => None,
        }
    }

    /// The object's entries, if this value is one.
    #[must_use]
    pub fn as_obj(&self) -> Option<&[(String, Json)]> {
        match self {
            Json::Obj(entries) => Some(entries),
            _ => None,
        }
    }
}

/// Writes one JSON string body (the quotes included): the short
/// escapes, and `\u00xx` for the remaining control bytes — non-ASCII
/// rides verbatim (valid UTF-8 is valid JSON).
fn write_json_string(s: &str, out: &mut String) {
    use std::fmt::Write as _;
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl Parser<'_> {
    fn err(&self, detail: &str) -> JsonError {
        JsonError {
            at: self.pos,
            detail: detail.to_string(),
        }
    }

    fn skip_ws(&mut self) {
        while matches!(self.bytes.get(self.pos), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn value(&mut self, depth: usize) -> Result<Json, JsonError> {
        if depth > MAX_DEPTH {
            return Err(self.err("the document nests past the depth cap"));
        }
        match self.peek() {
            None => Err(self.err("a value is missing at the end of the document")),
            Some(b'n') => self.literal("null", Json::Null),
            Some(b't') => self.literal("true", Json::Bool(true)),
            Some(b'f') => self.literal("false", Json::Bool(false)),
            Some(b'"') => self.string().map(Json::Str),
            Some(b'[') => self.array(depth),
            Some(b'{') => self.object(depth),
            Some(c) if c == b'-' || c.is_ascii_digit() => self.integer(),
            Some(_) => Err(self.err("a value cannot start with this byte")),
        }
    }

    fn literal(&mut self, word: &str, value: Json) -> Result<Json, JsonError> {
        if self.bytes[self.pos..].starts_with(word.as_bytes()) {
            self.pos += word.len();
            Ok(value)
        } else {
            Err(self.err(format!("this literal is not `{word}`").as_str()))
        }
    }

    fn integer(&mut self) -> Result<Json, JsonError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        let digits_start = self.pos;
        while self.peek().is_some_and(|b| b.is_ascii_digit()) {
            self.pos += 1;
        }
        if self.pos == digits_start {
            return Err(self.err("a number needs at least one digit"));
        }
        if self.bytes.get(digits_start) == Some(&b'0') && self.pos - digits_start > 1 {
            return Err(self.err("a number does not lead with a padded zero"));
        }
        if matches!(self.peek(), Some(b'.' | b'e' | b'E')) {
            return Err(self
                .err("the corpus schema carries integers only (a float means a foreign writer)"));
        }
        let text = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| self.err("the number is not UTF-8"))?;
        text.parse::<i64>()
            .map(Json::Int)
            .map_err(|_| self.err("the number does not fit an i64"))
    }

    fn string(&mut self) -> Result<String, JsonError> {
        // The opening quote.
        self.pos += 1;
        let mut out = String::new();
        loop {
            let Some(&b) = self.bytes.get(self.pos) else {
                self.pos = self.bytes.len();
                return Err(self.err("the string never closes"));
            };
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => self.escape(&mut out)?,
                0x00..=0x1f => {
                    return Err(self.err("a raw control byte rides no JSON string"));
                }
                _ => {
                    // Copy the UTF-8 sequence whole (the bytes were
                    // validated as UTF-8 by the caller's `&str`).
                    let start = self.pos - 1;
                    let len = utf8_len(b);
                    let end = start + len;
                    let Some(chunk) = self.bytes.get(start..end) else {
                        self.pos = self.bytes.len();
                        return Err(self.err("the UTF-8 sequence truncates"));
                    };
                    self.pos = end;
                    out.push_str(
                        std::str::from_utf8(chunk)
                            .map_err(|_| self.err("the string body is not UTF-8"))?,
                    );
                }
            }
        }
    }

    fn escape(&mut self, out: &mut String) -> Result<(), JsonError> {
        let Some(&esc) = self.bytes.get(self.pos) else {
            self.pos = self.bytes.len();
            return Err(self.err("the escape truncates"));
        };
        self.pos += 1;
        match esc {
            b'"' => out.push('"'),
            b'\\' => out.push('\\'),
            b'/' => out.push('/'),
            b'b' => out.push('\u{8}'),
            b'f' => out.push('\u{c}'),
            b'n' => out.push('\n'),
            b'r' => out.push('\r'),
            b't' => out.push('\t'),
            b'u' => {
                let high = self.hex4()?;
                let ch = if (0xd800..0xdc00).contains(&high) {
                    // A high surrogate: the pair must follow.
                    if self.bytes.get(self.pos) != Some(&b'\\')
                        || self.bytes.get(self.pos + 1) != Some(&b'u')
                    {
                        return Err(self.err("a high surrogate needs its low half"));
                    }
                    self.pos += 2;
                    let low = self.hex4()?;
                    let combined =
                        0x1_0000 + ((i64::from(high) - 0xd800) << 10) + (i64::from(low) - 0xdc00);
                    char::try_from(combined as u32)
                        .map_err(|_| self.err("the surrogate pair names no character"))?
                } else if (0xdc00..0xe000).contains(&high) {
                    return Err(self.err("a lone low surrogate rides no JSON string"));
                } else {
                    char::try_from(high).map_err(|_| self.err("the escape names no character"))?
                };
                out.push(ch);
            }
            _ => return Err(self.err("this is not a JSON escape")),
        }
        Ok(())
    }

    fn hex4(&mut self) -> Result<u32, JsonError> {
        let Some(slice) = self.bytes.get(self.pos..self.pos + 4) else {
            self.pos = self.bytes.len();
            return Err(self.err("the \\u escape truncates"));
        };
        self.pos += 4;
        let text = std::str::from_utf8(slice).map_err(|_| self.err("the \\u escape is not hex"))?;
        u32::from_str_radix(text, 16).map_err(|_| self.err("the \\u escape is not hex"))
    }

    fn array(&mut self, depth: usize) -> Result<Json, JsonError> {
        self.pos += 1;
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(Json::Arr(items));
        }
        loop {
            self.skip_ws();
            items.push(self.value(depth + 1)?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(Json::Arr(items));
                }
                _ => return Err(self.err("`,` or `]` expected")),
            }
        }
    }

    fn object(&mut self, depth: usize) -> Result<Json, JsonError> {
        self.pos += 1;
        let mut entries = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(Json::Obj(entries));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(self.err("an object's keys are strings"));
            }
            let key = self.string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(self.err("`,` or `}` expected"));
            }
            self.pos += 1;
            self.skip_ws();
            let value = self.value(depth + 1)?;
            entries.push((key, value));
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(Json::Obj(entries));
                }
                _ => return Err(self.err("`,` or `}` expected")),
            }
        }
    }
}

/// The UTF-8 sequence length a lead byte carries (the caller's bytes
/// came from a `&str`, so the lead byte is well-formed).
fn utf8_len(lead: u8) -> usize {
    match lead {
        0x00..=0x7f => 1,
        0xc0..=0xdf => 2,
        0xe0..=0xef => 3,
        _ => 4,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strings_round_trip_the_hostile_alphabet() {
        for body in [
            "plain",
            "quote \" and backslash \\",
            "newline\n tab\t carriage\r",
            "control \u{1}\u{1f}",
            "unicode fé嗅🚀",
            "slash / kept",
        ] {
            let mut out = String::new();
            write_json_string(body, &mut out);
            let back = Json::parse(&out).expect("the written string parses");
            assert_eq!(back, Json::Str(body.to_string()), "{out} round-trips");
        }
    }

    #[test]
    fn the_reader_refuses_the_hostile_alphabet() {
        for (doc, needle) in [
            (r#"{"a":1.5}"#, "integers only"),
            (
                // A real raw control byte inside the string body.
                "{\"a\":\"x\u{1}y\"}",
                "control byte",
            ),
            (r#"{"a":01}"#, "padded zero"),
            (r#"{"a"}"#, "expected"),
            (r#"{"a":1} tail"#, "trailing"),
            (r#"["unterminated"#, "never closes"),
            (r#"{"a":"\q"}"#, "not a JSON escape"),
            (r#"{"a":"\ud800"}"#, "surrogate"),
            (r#"["deep", ["deep", ["deep"]]]"#, ""), // this one parses
        ] {
            let parsed = Json::parse(doc);
            if needle.is_empty() {
                assert!(parsed.is_ok(), "{doc} parses");
            } else {
                let err = parsed.expect_err(doc);
                assert!(
                    err.to_string().contains(needle),
                    "{doc} refuses naming {needle}: {err}"
                );
            }
        }
    }

    #[test]
    fn the_writer_is_deterministic() {
        let doc = Json::Obj(vec![
            ("z".to_string(), Json::Int(1)),
            (
                "a".to_string(),
                Json::Arr(vec![Json::Bool(true), Json::Null]),
            ),
        ]);
        assert_eq!(doc.write(), r#"{"z":1,"a":[true,null]}"#);
        assert_eq!(doc.write(), doc.write(), "two writes are byte-equal");
    }
}
