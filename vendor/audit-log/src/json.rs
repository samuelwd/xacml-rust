//! Writes JSON on one line, without characters that a line reader, a terminal, or
//! a syslog receiver could take for the end of a record.

use std::io::Write as _;

use serde_json::Value;

/// Returns whether a character can mislead a reader although JSON allows it
/// unescaped. Some readers take these characters for a line break, and others
/// change how a line looks: DEL and the C1 controls (including NEL), LINE and
/// PARAGRAPH SEPARATOR, zero-width characters, direction marks, and the byte
/// order mark.
pub(crate) fn misleads(c: char) -> bool {
    matches!(c,
        '\u{7f}'..='\u{9f}' | '\u{61c}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
        | '\u{2060}'..='\u{2069}' | '\u{feff}' | '\u{fff9}'..='\u{fffb}')
}

/// How [`write`] treats characters outside ASCII.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Charset {
    /// Written unchanged, except for the characters that [`misleads`] matches.
    Utf8,
    /// Written as `\uXXXX`, or as two of them for a character above U+FFFF.
    Ascii,
}

/// Appends a string in quotes.
pub(crate) fn string(out: &mut Vec<u8>, text: &str, charset: Charset) {
    out.push(b'"');
    let mut written = 0;
    let mut chars = text.char_indices();
    while let Some((at, c)) = chars.next() {
        let short = match c {
            '"' => Some(b'"'),
            '\\' => Some(b'\\'),
            '\n' => Some(b'n'),
            '\r' => Some(b'r'),
            '\t' => Some(b't'),
            ' '..='~' => continue,
            '\0'..='\u{1f}' => None,
            _ if charset == Charset::Ascii || misleads(c) => None,
            _ => continue,
        };
        out.extend_from_slice(&text.as_bytes()[written..at]);
        match short {
            Some(letter) => out.extend_from_slice(&[b'\\', letter]),
            None => {
                for unit in c.encode_utf16(&mut [0; 2]) {
                    let _ = write!(out, "\\u{unit:04x}");
                }
            }
        }
        written = chars.offset();
    }
    out.extend_from_slice(&text.as_bytes()[written..]);
    out.push(b'"');
}

/// Appends a value. The recursion is bounded, because every value in a record has
/// a limited depth.
pub(crate) fn write(out: &mut Vec<u8>, value: &Value, charset: Charset) {
    match value {
        Value::Null => out.extend_from_slice(b"null"),
        Value::Bool(true) => out.extend_from_slice(b"true"),
        Value::Bool(false) => out.extend_from_slice(b"false"),
        Value::Number(number) => {
            let _ = write!(out, "{number}");
        }
        Value::String(text) => string(out, text, charset),
        Value::Array(items) => {
            out.push(b'[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(b',');
                }
                write(out, item, charset);
            }
            out.push(b']');
        }
        Value::Object(members) => object(
            out,
            members.iter().map(|(name, value)| (name.as_str(), value)),
            charset,
        ),
    }
}

/// Appends an object with these members, in the given order.
pub(crate) fn object<'a>(
    out: &mut Vec<u8>,
    members: impl IntoIterator<Item = (&'a str, &'a Value)>,
    charset: Charset,
) {
    out.push(b'{');
    for (index, (name, value)) in members.into_iter().enumerate() {
        if index > 0 {
            out.push(b',');
        }
        string(out, name, charset);
        out.push(b':');
        write(out, value, charset);
    }
    out.push(b'}');
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn text(value: &Value, charset: Charset) -> String {
        let mut out = Vec::new();
        write(&mut out, value, charset);
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn one_line_whatever_is_in_it() {
        let value = json!({"a\n": "x\r\n\u{85}\u{2028}\u{202e}\0\u{7f}\u{1b}[2K", "b": ["\u{feff}", "é", "😀", "\\\""]});
        for charset in [Charset::Utf8, Charset::Ascii] {
            let written = text(&value, charset);
            assert!(
                !written.chars().any(|c| c.is_control() || misleads(c)),
                "{written}"
            );
            assert_eq!(serde_json::from_str::<Value>(&written).unwrap(), value);
            assert_eq!(written.is_ascii(), charset == Charset::Ascii);
        }
    }

    #[test]
    fn every_character_reads_back() {
        for c in (0..=0x1_10ff).filter_map(char::from_u32) {
            let value = Value::String(format!("a{c}b"));
            let written = text(&value, Charset::Utf8);
            assert_eq!(
                serde_json::from_str::<Value>(&written).unwrap(),
                value,
                "{c:?}"
            );
        }
    }

    #[test]
    fn numbers_and_the_rest() {
        let value = json!([null, true, false, 0, -1, u64::MAX, 1.5, 1e300, {}, []]);
        assert_eq!(text(&value, Charset::Utf8), value.to_string());
    }
}
