//! Reads values of X.500 names that are written as `#` and the hexadecimal
//! bytes of their BER encoding (RFC 2253, 2.4; X.690).
//!
//! An encoded string is the same value as that string in plain text. Any other
//! value is compared by its bytes, so its tags, lengths, and nesting must have
//! the form that DER requires. Otherwise, it is refused. The contents of
//! primitive values and the order of the items in a SET aren't checked.

use std::fmt::Write as _;

/// The maximum nesting depth of a value. Values in real names have one level.
const DEEPEST: usize = 16;

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Encoded {
    /// A string of any string type.
    Text(String),
    /// Any other value: its bytes as lowercase hexadecimal digits.
    Bytes(String),
}

/// Reads hexadecimal digits in uppercase or lowercase. Any other character is
/// refused.
pub(crate) fn read(digits: &str) -> Option<Encoded> {
    if !digits.len().is_multiple_of(2) {
        return None;
    }
    let digit = |byte: u8| char::from(byte).to_digit(16);
    let mut bytes = Vec::with_capacity(digits.len() / 2);
    for pair in digits.as_bytes().as_chunks::<2>().0 {
        bytes.push((digit(pair[0])? * 16 + digit(pair[1])?) as u8);
    }
    let one = element(&bytes)?;
    if !one.rest.is_empty() {
        return None;
    }
    if let Some(text) = string(one.tag, one.contents) {
        return text.map(Encoded::Text);
    }
    if !is_der(&one, DEEPEST) {
        return None;
    }
    let mut lower = String::with_capacity(digits.len());
    for byte in bytes {
        let _ = write!(lower, "{byte:02x}");
    }
    Some(Encoded::Bytes(lower))
}

struct Element<'b> {
    tag: u8,
    contents: &'b [u8],
    /// Whether the length was written with the fewest possible bytes.
    is_shortest: bool,
    rest: &'b [u8],
}

/// Returns the first element of these bytes. Tags of several bytes and
/// indefinite lengths are refused.
fn element(bytes: &[u8]) -> Option<Element<'_>> {
    let (&[tag, first], mut rest) = bytes.split_first_chunk()?;
    if tag & 0x1f == 0x1f {
        return None;
    }
    let (mut length, mut is_shortest) = (usize::from(first), true);
    if first >= 0x80 {
        let (count, after) = rest.split_at_checked(usize::from(first & 0x7f))?;
        // No document is large enough to need a length of more than 4 bytes.
        if !(1..=4).contains(&count.len()) {
            return None;
        }
        length = count.iter().fold(0, |sum, byte| sum * 256 + usize::from(*byte));
        is_shortest = length >= 0x80 && count[0] != 0;
        rest = after;
    }
    let (contents, rest) = rest.split_at_checked(length)?;
    Some(Element { tag, contents, is_shortest, rest })
}

/// Returns the text of a string type. Returns `None` if the tag is of another
/// type, and `Some(None)` if the bytes aren't valid text for this string type.
fn string(tag: u8, bytes: &[u8]) -> Option<Option<String>> {
    let wide = |size: usize| {
        let unit = |unit: &[u8]| unit.iter().fold(0, |sum, byte| sum << 8 | u32::from(*byte));
        let whole = bytes.len().is_multiple_of(size);
        whole.then(|| bytes.chunks_exact(size).map(|one| char::from_u32(unit(one))).collect()).flatten()
    };
    let utf8 = || std::str::from_utf8(bytes).ok().map(str::to_owned);
    Some(match tag {
        // UTF8String.
        0x0c => utf8(),
        // NumericString, PrintableString, TeletexString, IA5String,
        // GraphicString, VisibleString, and GeneralString. Some libraries read
        // bytes outside ASCII as Latin-1 and others don't, so those bytes are
        // refused.
        0x12..=0x14 | 0x16 | 0x19..=0x1b => bytes.is_ascii().then(utf8).flatten(),
        // UniversalString and BMPString.
        0x1c => wide(4),
        0x1e => wide(2),
        _ => return None,
    })
}

/// Returns whether the tags, lengths, and nesting of this element are valid
/// DER. The contents of primitive values and the order of the items in a SET
/// aren't checked. This function is recursive, with a limited depth.
fn is_der(one: &Element<'_>, deeper: usize) -> bool {
    let is_constructed = one.tag & 0x20 != 0;
    let is_known = match one.tag {
        // SEQUENCE and SET.
        0x30 | 0x31 => true,
        // Other universal types that are refused: the end marker of an
        // indefinite length, and types that no value of a name has.
        0x00 | 0x08 | 0x0b | 0x1d => false,
        // A string split into pieces is refused too, because it's another
        // encoding of the same value.
        0x01..=0x3f => !is_constructed && !matches!(one.tag, 0x10 | 0x11),
        _ => true,
    };
    if !is_known || !one.is_shortest || deeper == 0 {
        return false;
    }
    let mut rest = if is_constructed { one.contents } else { &[] };
    while !rest.is_empty() {
        match element(rest) {
            Some(within) if is_der(&within, deeper - 1) => rest = within.rest,
            _ => return false,
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_type_of_string_is_a_text() {
        for (digits, text) in [
            ("0c0161", "a"),
            ("0C02c3A9", "é"),
            ("0c00", ""),
            ("130161", "a"),
            ("120131", "1"),
            ("140161", "a"),
            ("160161", "a"),
            ("190161", "a"),
            ("1a0161", "a"),
            ("1b0161", "a"),
            ("1e020061", "a"),
            ("1e0400e90061", "éa"),
            ("1c0400000061", "a"),
            ("1c040001d11e", "\u{1d11e}"),
            // A length with more bytes than needed is still valid BER.
            ("0c810161", "a"),
            ("0c820001 61", "a"),
        ] {
            assert_eq!(read(&digits.replace(' ', "")), Some(Encoded::Text(text.into())), "{digits}");
        }
        let long = "00".repeat(200);
        assert!(matches!(read(&format!("0481c8{long}")), Some(Encoded::Bytes(_))));
        assert_eq!(read(&format!("048200c8{long}")), None, "a length that isn't the shortest");
        let long = format!("0c81c8{}", "61".repeat(200));
        assert_eq!(read(&long), Some(Encoded::Text("a".repeat(200))));
    }

    #[test]
    fn any_other_type_is_its_bytes() {
        for digits in ["0401ff", "020101", "0500", "3003020101", "30053003020101", "3100", "a003020101", "800101"] {
            assert_eq!(read(&digits.to_uppercase()), Some(Encoded::Bytes(digits.into())), "{digits}");
        }
    }

    #[test]
    fn what_is_no_encoding_is_refused() {
        for (digits, why) in [
            ("", "nothing"),
            ("0c", "no length"),
            ("0", "half a byte"),
            ("0c016", "half a byte"),
            ("0x0161", "no digit"),
            ("+c0161", "a sign"),
            ("0c0261", "too short"),
            ("0c016162", "too long"),
            ("0c80610000", "no length given"),
            ("30800000", "no length given"),
            ("0c81", "half a length"),
            ("0c85000000000161", "a length of five bytes"),
            ("0cffffffffff", "a length of 127 bytes"),
            ("0c84ffffffff61", "a length past the end"),
            ("1f810161", "a tag of several bytes"),
            ("0000", "the end of a length"),
            ("0c01ff", "no UTF-8"),
            ("1301ff", "no ASCII"),
            ("1401e9", "Latin-1 or T.61"),
            ("1e0161", "half a character"),
            ("1e02d800", "half a pair"),
            ("1c0400110000", "past Unicode"),
            ("2c030c0161", "a string in pieces"),
            ("2403040161", "bytes in pieces"),
            ("30030201", "the inner one is too short"),
            ("3002", "the inner one is missing"),
            ("300402810101", "an inner length that isn't the shortest"),
            ("02810101", "a length that isn't the shortest"),
            ("1003020101", "a sequence that says it has no elements"),
        ] {
            assert_eq!(read(digits), None, "{digits}: {why}");
        }
    }

    #[test]
    fn a_value_can_not_be_nested_without_end() {
        let nested =
            |levels: usize| (0..levels).fold(String::new(), |within, _| format!("30{:02x}{within}", within.len() / 2));
        assert!(read(&nested(DEEPEST)).is_some());
        assert_eq!(read(&nested(DEEPEST + 1)), None);
    }
}
