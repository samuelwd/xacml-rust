//! A strict JSON parser that follows the I-JSON profile ([RFC 7493]), as [section 11.5] of the
//! specification recommends.
//!
//! This crate has its own parser because `serde_json` behaves differently: it keeps the last of two
//! members with the same name, rounds integers outside 64 bits, and gives a special meaning to
//! member names that begin with `$serde_json::private::` if another crate in the program enables
//! one of its features.
//!
//! [RFC 7493]: https://www.rfc-editor.org/rfc/rfc7493
//! [section 11.5]: https://openid.net/specs/authorization-api-1_0.html#section-11.5

use serde_json::{Map, Number, Value};

use crate::{ParseError, ParseErrorCode};

/// The maximum nesting depth that the `from_slice` functions of this crate accept.
pub const DEFAULT_MAX_DEPTH: usize = 64;

/// The maximum number of values that the `from_slice` functions of this crate accept.
pub const DEFAULT_MAX_VALUES: usize = 100_000;

/// The maximum nesting depth that [`parse`] accepts, whatever `max_depth` is.
pub const DEEPEST: usize = 128;

/// The maximum number of significant digits of a number with a fraction or an exponent. 17 digits
/// identify every double, so a number never needs more.
const SIGNIFICANT_DIGITS: usize = 17;

/// 2 to the power of 53. A double can represent every integer up to this magnitude exactly.
const EVERY_INTEGER: f64 = 9_007_199_254_740_992.0;

/// Parses one JSON document.
///
/// Returns an error for:
///
/// - text that isn't UTF-8, and strings with an unpaired surrogate or a
///   noncharacter
/// - an object with two members of the same name, compared after escape
///   sequences are resolved
/// - an integer outside 64 bits, and a number too large for a double or so small that it becomes
///   zero
/// - a number with a fraction or an exponent that has more than 17 significant digits, or that is
///   at least 2^53 in magnitude and differs from the shortest decimal form of its double, such as
///   `9007199254740993.0`
/// - arrays and objects nested deeper than `max_depth`, which is itself
///   limited to [`DEEPEST`]
/// - more than `max_values` values: objects, arrays, strings, numbers, booleans, and `null`, at
///   every level. A value of 5 bytes can take more than 600 bytes of memory
/// - a byte order mark, and anything except white space after the document
///
/// ```
/// use authzen_rust::{ParseErrorCode, json};
///
/// let error = json::parse(br#"{"id": "alice", "\u0069d": "bob"}"#, 64, 1_000).unwrap_err();
/// assert_eq!(error.code(), ParseErrorCode::DuplicateMember);
/// ```
pub fn parse(document: &[u8], max_depth: usize, max_values: usize) -> Result<Value, ParseError> {
    let text = std::str::from_utf8(document)
        .map_err(|e| ParseError::at_offset(ParseErrorCode::InvalidUnicode, e.valid_up_to()))?;
    let mut parser = Parser {
        text,
        bytes: document,
        at: 0,
        values: max_values,
    };
    parser.space();
    let value = parser.value(max_depth.min(DEEPEST))?;
    parser.space();
    if parser.at < document.len() {
        return Err(parser.error(ParseErrorCode::Syntax));
    }
    Ok(value)
}

/// Returns whether a `Content-Type` is `application/json`. JSON has no `charset` parameter, so a
/// `charset` is accepted only if it is UTF-8. Other parameters are ignored.
#[cfg(any(
    feature = "server",
    feature = "server-fips",
    feature = "server-fips-aws-lc",
    feature = "client"
))]
pub(crate) fn is_json(content_type: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(content_type) else {
        return false;
    };
    let mut parts = text.split(';').map(str::trim);
    let json = parts
        .next()
        .is_some_and(|media_type| media_type.eq_ignore_ascii_case("application/json"));
    json && parts
        .filter_map(|part| part.split_once('='))
        .all(|(name, value)| {
            !name.trim().eq_ignore_ascii_case("charset")
                || value.trim().trim_matches('"').eq_ignore_ascii_case("utf-8")
        })
}

struct Parser<'a> {
    text: &'a str,
    bytes: &'a [u8],
    at: usize,
    /// How many more values the document may contain.
    values: usize,
}

impl Parser<'_> {
    fn error(&self, code: ParseErrorCode) -> ParseError {
        ParseError::at_offset(code, self.at)
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.at).copied()
    }

    /// Consumes the next byte if it is `wanted`, and returns whether it was.
    fn eat(&mut self, wanted: u8) -> bool {
        let found = self.peek() == Some(wanted);
        self.at += usize::from(found);
        found
    }

    fn space(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.at += 1;
        }
    }

    /// Parses a value. `levels` is the remaining nesting depth.
    fn value(&mut self, levels: usize) -> Result<Value, ParseError> {
        self.values = self
            .values
            .checked_sub(1)
            .ok_or_else(|| self.error(ParseErrorCode::TooManyValues))?;
        match self.peek() {
            Some(b'{') => self.object(levels),
            Some(b'[') => self.array(levels),
            Some(b'"') => self.string().map(Value::String),
            Some(b'-' | b'0'..=b'9') => self.number().map(Value::Number),
            Some(b't') => self.literal("true", Value::Bool(true)),
            Some(b'f') => self.literal("false", Value::Bool(false)),
            Some(b'n') => self.literal("null", Value::Null),
            _ => Err(self.error(ParseErrorCode::Syntax)),
        }
    }

    fn literal(&mut self, name: &str, value: Value) -> Result<Value, ParseError> {
        if !self.bytes[self.at..].starts_with(name.as_bytes()) {
            return Err(self.error(ParseErrorCode::Syntax));
        }
        self.at += name.len();
        Ok(value)
    }

    fn deeper(&self, levels: usize) -> Result<usize, ParseError> {
        levels
            .checked_sub(1)
            .ok_or_else(|| self.error(ParseErrorCode::TooDeep))
    }

    fn array(&mut self, levels: usize) -> Result<Value, ParseError> {
        let levels = self.deeper(levels)?;
        self.at += 1;
        let mut items = Vec::new();
        self.space();
        if self.eat(b']') {
            return Ok(Value::Array(items));
        }
        loop {
            self.space();
            items.push(self.value(levels)?);
            self.space();
            if self.eat(b']') {
                return Ok(Value::Array(items));
            }
            if !self.eat(b',') {
                return Err(self.error(ParseErrorCode::Syntax));
            }
        }
    }

    fn object(&mut self, levels: usize) -> Result<Value, ParseError> {
        let levels = self.deeper(levels)?;
        self.at += 1;
        let mut members = Map::new();
        self.space();
        if self.eat(b'}') {
            return Ok(Value::Object(members));
        }
        loop {
            self.space();
            let start = self.at;
            if self.peek() != Some(b'"') {
                return Err(self.error(ParseErrorCode::Syntax));
            }
            let name = self.string()?;
            if members.contains_key(&name) {
                return Err(ParseError::at_offset(
                    ParseErrorCode::DuplicateMember,
                    start,
                ));
            }
            self.space();
            if !self.eat(b':') {
                return Err(self.error(ParseErrorCode::Syntax));
            }
            self.space();
            let value = self.value(levels)?;
            members.insert(name, value);
            self.space();
            if self.eat(b'}') {
                return Ok(Value::Object(members));
            }
            if !self.eat(b',') {
                return Err(self.error(ParseErrorCode::Syntax));
            }
        }
    }

    /// Parses a string, starting at its opening quote.
    fn string(&mut self) -> Result<String, ParseError> {
        let start = self.at;
        self.at += 1;
        let mut out = String::new();
        // `run` is the start of the text to copy, which ends at the next quote or backslash. Both
        // are ASCII, so every slice ends between two characters.
        let mut run = self.at;
        loop {
            match self.peek() {
                Some(b'"') => {
                    out.push_str(&self.text[run..self.at]);
                    self.at += 1;
                    break;
                }
                Some(b'\\') => {
                    out.push_str(&self.text[run..self.at]);
                    self.at += 1;
                    out.push(self.escape()?);
                    run = self.at;
                }
                Some(0x20..) => self.at += 1,
                // A control character, or the end of the document.
                _ => return Err(self.error(ParseErrorCode::Syntax)),
            }
        }
        if !out.is_ascii() && out.chars().any(is_noncharacter) {
            return Err(ParseError::at_offset(ParseErrorCode::InvalidUnicode, start));
        }
        Ok(out)
    }

    /// Parses an escape sequence, starting at the byte after the backslash, and returns its
    /// character.
    fn escape(&mut self) -> Result<char, ParseError> {
        let kind = self.peek();
        let character = match kind {
            Some(c @ (b'"' | b'\\' | b'/')) => char::from(c),
            Some(b'b') => '\u{8}',
            Some(b'f') => '\u{c}',
            Some(b'n') => '\n',
            Some(b'r') => '\r',
            Some(b't') => '\t',
            Some(b'u') => {
                let start = self.at - 1;
                self.at += 1;
                return self.unicode(start);
            }
            _ => return Err(self.error(ParseErrorCode::Syntax)),
        };
        self.at += 1;
        Ok(character)
    }

    /// Parses `\uXXXX`, or two of them for a surrogate pair, starting at the first digit.
    fn unicode(&mut self, start: usize) -> Result<char, ParseError> {
        let unpaired = || ParseError::at_offset(ParseErrorCode::InvalidUnicode, start);
        let first = self.hex4()?;
        let code = match first {
            0xD800..=0xDBFF => {
                if !(self.eat(b'\\') && self.eat(b'u')) {
                    return Err(unpaired());
                }
                let second = self.hex4()?;
                if !(0xDC00..=0xDFFF).contains(&second) {
                    return Err(unpaired());
                }
                0x10000 + ((first - 0xD800) << 10) + (second - 0xDC00)
            }
            other => other,
        };
        // `from_u32` returns `None` for a low surrogate without a high one.
        char::from_u32(code).ok_or_else(unpaired)
    }

    fn hex4(&mut self) -> Result<u32, ParseError> {
        let mut code = 0;
        for _ in 0..4 {
            let digit = self.peek().and_then(|b| char::from(b).to_digit(16));
            code = code * 16 + digit.ok_or_else(|| self.error(ParseErrorCode::Syntax))?;
            self.at += 1;
        }
        Ok(code)
    }

    /// Consumes one or more digits.
    fn digits(&mut self) -> Result<(), ParseError> {
        if !matches!(self.peek(), Some(b'0'..=b'9')) {
            return Err(self.error(ParseErrorCode::Syntax));
        }
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.at += 1;
        }
        Ok(())
    }

    fn number(&mut self) -> Result<Number, ParseError> {
        let start = self.at;
        self.eat(b'-');
        // JSON doesn't allow leading zeros, so an integer part that begins with `0` ends there.
        if !self.eat(b'0') {
            self.digits()?;
        }
        let mut integer = true;
        if self.eat(b'.') {
            integer = false;
            self.digits()?;
        }
        let mantissa = start..self.at;
        if self.eat(b'e') || self.eat(b'E') {
            integer = false;
            if !self.eat(b'+') {
                self.eat(b'-');
            }
            self.digits()?;
        }
        let text = &self.text[start..self.at];
        let out_of_range = || ParseError::at_offset(ParseErrorCode::NumberOutOfRange, start);
        if integer {
            // 64-bit integers are exact. A larger integer would be rounded, and two different
            // numbers could become equal.
            let signed = text.parse::<i64>().map(Number::from);
            return signed
                .or_else(|_| text.parse::<u64>().map(Number::from))
                .map_err(|_| out_of_range());
        }
        let digits = self.text[mantissa].bytes().filter(u8::is_ascii_digit);
        let mut significant = digits.skip_while(|d| *d == b'0').peekable();
        let zero = significant.peek().is_none();
        let (mut count, mut trailing_zeros) = (0_usize, 0_usize);
        for digit in significant {
            count += 1;
            trailing_zeros = if digit == b'0' { trailing_zeros + 1 } else { 0 };
        }
        let value: f64 = text.parse().map_err(|_| out_of_range())?;
        if count - trailing_zeros > SIGNIFICANT_DIGITS || (value == 0.0 && !zero) {
            return Err(out_of_range());
        }
        // `from_f64` returns `None` for an infinity.
        let number = Number::from_f64(value).ok_or_else(out_of_range)?;
        // From 2^53 on, a double can stand for several integers. Accepts the number only if it
        // equals the shortest decimal form of its double.
        if value.abs() >= EVERY_INTEGER && decimal(text) != decimal(&format!("{value:e}")) {
            return Err(out_of_range());
        }
        Ok(number)
    }
}

/// Returns the significant digits of a number other than zero, and the exponent of the power of ten
/// by which `0.<digits>` must be multiplied. Leaves out the sign. Two spellings of the same number
/// give the same result. Returns `None` if the exponent doesn't fit in 64 bits.
fn decimal(text: &str) -> Option<(String, i64)> {
    let (mantissa, exponent) = text.split_once(['e', 'E']).unwrap_or((text, "0"));
    let (whole, fraction) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    let whole = whole.trim_start_matches('-');
    let digits = format!("{whole}{fraction}");
    let significant = digits.trim_start_matches('0');
    let leading = i64::try_from(digits.len() - significant.len()).ok()?;
    let before = i64::try_from(whole.len()).ok()? - leading;
    let exponent: i64 = exponent.parse().ok()?;
    let significant = significant.trim_end_matches('0').to_string();
    Some((significant, exponent.checked_add(before)?))
}

/// Returns whether a character is a noncharacter: U+FDD0 to U+FDEF, or one of the last two code
/// points of a plane (RFC 7493, section 2.1).
fn is_noncharacter(c: char) -> bool {
    let code = u32::from(c);
    (0xFDD0..=0xFDEF).contains(&code) || code & 0xFFFE == 0xFFFE
}

#[cfg(test)]
mod tests {
    use super::*;
    use ParseErrorCode::*;

    fn code(document: &str) -> ParseErrorCode {
        parse(document.as_bytes(), 64, DEFAULT_MAX_VALUES)
            .expect_err(document)
            .code()
    }

    #[test]
    fn documents_read_as_serde_json_reads_them() {
        for document in [
            "null",
            " true ",
            "false",
            r#""""#,
            "[]",
            "{}",
            "[ ]",
            "{ }",
            "0",
            "-1",
            "1.5e3",
            "1E-2",
            "0.0",
            "0e5",
            "-0.0",
            "18446744073709551615",
            "-9223372036854775808",
            "1.7976931348623157e308",
            "5e-324",
            r#"{"a": [1, -2, 0.5, null, true, "x"], "b": {"c": []}}"#,
            r#""\"\\\/\b\f\n\r\t\u0041\u00e9\ud83d\ude00 é 😀""#,
            "\t[1 ,\r\n2 ]",
        ] {
            let expected: Value = serde_json::from_str(document).unwrap();
            assert_eq!(
                parse(document.as_bytes(), 64, DEFAULT_MAX_VALUES).unwrap(),
                expected,
                "{document}"
            );
        }
    }

    #[test]
    fn what_isn_t_json_is_a_syntax_error() {
        for document in [
            "",
            " ",
            "{",
            "[",
            "[1,",
            "[1,]",
            "[,1]",
            "[1 2]",
            "{,}",
            r#"{"a"}"#,
            r#"{"a":}"#,
            r#"{"a":1,}"#,
            r#"{"a" 1}"#,
            "{a:1}",
            "{1:1}",
            "{} {}",
            "nul",
            "nulls",
            "True",
            "NaN",
            "Infinity",
            "+1",
            "01",
            "-",
            "-01",
            "1.",
            ".5",
            "1e",
            "1e+",
            "0x10",
            "'a'",
            r#"""#,
            r#""\"#,
            r#""\x41""#,
            r#""\u12""#,
            r#""\u+123""#,
            "\"a\nb\"",
            "\"a\0b\"",
            "\"a\tb\"",
            "\u{c}1",
            "\u{feff}{}",
            "\u{a0}1",
            "/**/1",
            "]",
        ] {
            assert_eq!(code(document), Syntax, "{document:?}");
        }
    }

    #[test]
    fn duplicate_names_are_found_at_every_level_and_through_escapes() {
        assert_eq!(code(r#"{"a":1,"a":1}"#), DuplicateMember);
        assert_eq!(code(r#"[{"x":{"a":1,"b":2,"\u0061":3}}]"#), DuplicateMember);
        assert!(
            parse(
                br#"{"a":{"a":1},"A":2,"b":{"a":1}}"#,
                64,
                DEFAULT_MAX_VALUES
            )
            .is_ok()
        );
    }

    #[test]
    fn unicode_that_can_t_be_exchanged_is_refused() {
        for document in [
            r#""\ud800""#,
            r#""\udc00""#,
            r#""\ud800\u0041""#,
            r#""\ud800\ue000""#,
            r#""\ud800x""#,
            r#""\ud800\n""#,
            r#""\udc00\ud800""#,
            r#""\ufffe""#,
            r#""\ufdd0""#,
            r#""\ud83f\udfff""#,
            r#"{"\ud800":1}"#,
            "\"\u{ffff}\"",
        ] {
            assert_eq!(code(document), InvalidUnicode, "{document}");
        }
        for bytes in [
            &b"\"\xff\""[..],
            b"\"\xed\xa0\x80\"",
            b"\"\xc0\xaf\"",
            b"\xff\xfe{\0}\0",
        ] {
            assert_eq!(
                parse(bytes, 64, DEFAULT_MAX_VALUES).unwrap_err().code(),
                InvalidUnicode,
                "{bytes:?}"
            );
        }
    }

    #[test]
    fn numbers_that_a_double_can_t_hold_are_refused() {
        for document in [
            "18446744073709551616",
            "-9223372036854775809",
            "123456789012345678901234567890",
            "1e400",
            "-1e400",
            "1e-400",
            // The two examples of RFC 7493, section 2.2.
            "1E400",
            "3.141592653589793238462643383279",
            "0.123456789012345678",
            // A double would round these to 9007199254740992, 12345678901234568, and
            // -9007199254740992.
            "9007199254740993.0",
            "9007199254740993e0",
            "-9007199254740.993e3",
            "12345678901234567.0",
            "9007199254740992.5",
        ] {
            assert_eq!(code(document), NumberOutOfRange, "{document}");
        }
        for document in [
            "0.00000000000000000000001",
            "0.12345678901234567",
            "1.50000000000000000000000000",
            "0e-400",
            "100000000000000000000.0",
            "1e20",
            "1e23",
            "0.0000000000000000000001e45",
            "9007199254740991.0",
            "9007199254740992.0",
            "-900719925474099.2E+001",
            "9007199254740994.0",
            "12345678901234568e0",
        ] {
            assert!(
                parse(document.as_bytes(), 64, DEFAULT_MAX_VALUES).is_ok(),
                "{document}"
            );
        }
    }

    #[test]
    fn depth_is_limited_before_the_stack_is() {
        let nested = |levels: usize| format!("{}{}", "[".repeat(levels), "]".repeat(levels));
        assert!(parse(nested(3).as_bytes(), 3, DEFAULT_MAX_VALUES).is_ok());
        assert_eq!(
            parse(nested(4).as_bytes(), 3, DEFAULT_MAX_VALUES)
                .unwrap_err()
                .code(),
            TooDeep
        );
        assert_eq!(
            parse(b"{}", 0, DEFAULT_MAX_VALUES).unwrap_err().code(),
            TooDeep
        );
        assert!(parse(b"1", 0, DEFAULT_MAX_VALUES).is_ok());
        assert!(parse(nested(DEEPEST).as_bytes(), usize::MAX, DEFAULT_MAX_VALUES).is_ok());
        assert_eq!(
            parse(
                nested(DEEPEST + 1).as_bytes(),
                usize::MAX,
                DEFAULT_MAX_VALUES
            )
            .unwrap_err()
            .code(),
            TooDeep
        );
        assert_eq!(
            parse(
                "[".repeat(1_000_000).as_bytes(),
                usize::MAX,
                DEFAULT_MAX_VALUES
            )
            .unwrap_err()
            .code(),
            TooDeep
        );
        assert_eq!(
            parse(
                r#"{"a":"#.repeat(1_000_000).as_bytes(),
                usize::MAX,
                DEFAULT_MAX_VALUES
            )
            .unwrap_err()
            .code(),
            TooDeep
        );
    }

    #[test]
    fn values_are_counted_at_every_level() {
        for (document, values) in [
            ("1", 1),
            ("[]", 1),
            (r#"{"a": [1, null, "x", {}], "b": true}"#, 7),
            (r#"[{"":{"":0}},{"":0}]"#, 6),
        ] {
            assert!(parse(document.as_bytes(), 64, values).is_ok());
            let error = parse(document.as_bytes(), 64, values - 1).unwrap_err();
            assert_eq!(error.code(), TooManyValues, "{document}");
        }
    }

    #[test]
    fn serde_json_s_private_names_have_no_meaning() {
        for name in [
            "$serde_json::private::RawValue",
            "$serde_json::private::Number",
        ] {
            let value = parse(
                format!(r#"{{"{name}": "1"}}"#).as_bytes(),
                64,
                DEFAULT_MAX_VALUES,
            )
            .unwrap();
            assert_eq!(
                value.as_object().unwrap().get(name),
                Some(&Value::from("1"))
            );
        }
    }

    #[test]
    fn errors_say_where_and_quote_nothing() {
        let error = parse(br#"{"secret":1,"secret":2}"#, 64, DEFAULT_MAX_VALUES).unwrap_err();
        assert_eq!(error.offset(), Some(12));
        assert_eq!(error.to_string(), "a duplicate member name at byte 12");
        assert!(!format!("{error:?}").contains("secret"));
    }
}
