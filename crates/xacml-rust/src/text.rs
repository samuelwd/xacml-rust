//! The text of a value or a name. Most texts are short, and a request can have
//! very many of them, so a short text in Unicode Normalization Form C is stored
//! inline and needs no allocation.

use std::borrow::Borrow;
use std::cmp::Ordering;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::ops::Deref;
use std::str;
use std::sync::Arc;

use unicode_normalization::{IsNormalized, UnicodeNormalization, is_nfc_quick};

/// Maximum length of a text that is stored inline, in bytes.
const SHORT: usize = 22;

/// The names of core spec B that nearly every request has. A copy of one of
/// them needs no allocation.
const KNOWN: [&str; 9] = [
    crate::request::category::SUBJECT,
    crate::request::category::RESOURCE,
    crate::request::category::ACTION,
    crate::request::category::ENVIRONMENT,
    "urn:oasis:names:tc:xacml:1.0:subject:subject-id",
    "urn:oasis:names:tc:xacml:1.0:resource:resource-id",
    "urn:oasis:names:tc:xacml:1.0:action:action-id",
    "urn:oasis:names:tc:xacml:1.0:environment:current-dateTime",
    "urn:oasis:names:tc:xacml:2.0:subject:role",
];

/// An immutable string, used for values, identifiers, and messages.
///
/// Cloning is cheap: up to 22 bytes are stored inline if they are in Unicode
/// Normalization Form C, and all other strings are shared. `Text` dereferences
/// to `str`. To `match` on it, use [`Text::as_str`].
///
/// Two `Text`s are equal if their characters are the same, which is how section
/// 7.20 compares identifiers. A [`Value`](crate::Value) compares strings in
/// Unicode Normalization Form C (section 7.1.1).
///
/// # Examples
///
/// ```
/// use xacml_rust::{Text, Value};
///
/// // "\u{e9}" is one character, "e\u{301}" is an "e" and an accent.
/// assert_ne!(Text::from("caf\u{e9}"), Text::from("cafe\u{301}"));
/// assert_eq!(Value::string("caf\u{e9}"), Value::string("cafe\u{301}"));
/// ```
///
/// Match on a value:
///
/// ```
/// use xacml_rust::{Text, Value};
///
/// fn describe(value: &Value) -> String {
///     match value {
///         Value::String(team) if team.starts_with("pay") => format!("{} characters", team.chars().count()),
///         Value::String(team) => match team.as_str() {
///             "sales" => "the sales team".to_owned(),
///             other => format!("some team, {other}"),
///         },
///         _ => "no team".to_owned(),
///     }
/// }
///
/// assert_eq!(describe(&Value::string("payments")), "8 characters");
/// assert_eq!(describe(&Value::String("sales".into())), "the sales team");
/// assert_eq!(describe(&Value::from(7)), "no team");
///
/// // Create it from a `&str` or a `String`, and compare it with a `str`.
/// let text = Text::from("sales");
/// assert_eq!(text, "sales");
/// let owned: String = text.to_string();
/// assert_eq!(text, *owned);
/// ```
#[derive(Clone)]
pub struct Text(Kind);

/// A text in Unicode Normalization Form C is `Short` if it has at most `SHORT`
/// bytes, and `Long` or `Known` if it has more. Any other text is `Unusual`,
/// whatever its length. A `Short` text is therefore never equal to a text of
/// another kind.
#[derive(Clone)]
enum Kind {
    // The variants that have nothing to free come first, which makes dropping a
    // `Text` fast.
    /// The length, and the bytes, filled up with zeros.
    Short(u8, [u8; SHORT]),
    Known(&'static str),
    Long(Arc<str>),
    Unusual(Arc<Unusual>),
}

/// A text as it was written, and in Normalization Form C.
struct Unusual {
    written: Box<str>,
    normal: Text,
}

impl Text {
    pub(crate) const EMPTY: Text = Text(Kind::Short(0, [0; SHORT]));

    /// Creates a `Text` from a string slice.
    #[inline(always)]
    pub fn new(text: &str) -> Self {
        Self::short(text).unwrap_or_else(|| Self::long(text))
    }

    /// Creates any text that [`Text::short`] can't create.
    #[inline(always)]
    fn long(text: &str) -> Self {
        // The return values of these two functions fit in registers. A whole
        // `Text` doesn't fit, so short texts would also go through memory,
        // which takes far longer than creating them.
        if is_short_and_normal(text)
            && let Some(words) = Self::words(text)
        {
            return Self::of_words(text.len(), words);
        }
        match allocate(text) {
            Ok(text) => Text(Kind::Long(text)),
            Err(text) => Text(Kind::Unusual(text)),
        }
    }

    /// Returns the text to use for comparing values, which is in Normalization
    /// Form C. Every operation that could distinguish the forms must use it
    /// (core spec 7.1.1). Identifiers are compared as they are written (7.20).
    #[inline]
    pub(crate) fn compared(&self) -> &Text {
        match &self.0 {
            Kind::Unusual(unusual) => &unusual.normal,
            _ => self,
        }
    }

    /// Returns whether two texts are equal as values. See [`Text::compared`].
    #[inline]
    pub(crate) fn same(&self, other: &Self) -> bool {
        match (&self.0, &other.0) {
            (Kind::Short(length, bytes), Kind::Short(other_length, other)) => length == other_length && bytes == other,
            _ => self.same_beyond_short(other),
        }
    }

    /// This is a separate function so that `same`, which handles the usual
    /// case, is small enough to be inlined into loops.
    #[inline(never)]
    fn same_beyond_short(&self, other: &Self) -> bool {
        self.compared() == other.compared()
    }

    /// Returns the text in lowercase, to compare it with another lowercase
    /// text. The result doesn't depend on the Unicode normalization form of the
    /// input.
    pub(crate) fn lower_case(text: &str) -> Self {
        if text.is_ascii() {
            return Text::new(&text.to_ascii_lowercase());
        }
        let lower = Text::new(Text::new(text).compared()).to_lowercase();
        Text::new(&lower).compared().clone()
    }

    /// Hashes the text. Equal texts have equal hashes. This is faster than
    /// `hash`, which must return the same hash as for a `str`.
    #[inline]
    pub(crate) fn hash_quickly<H: Hasher>(&self, state: &mut H) {
        match &self.0 {
            Kind::Short(length, bytes) => {
                // Hashing numbers is faster than hashing bytes.
                let (words, rest) = bytes.as_chunks::<16>();
                for word in words {
                    state.write_u128(u128::from_le_bytes(*word));
                }
                let mut last = [*length; 8];
                last[..rest.len()].copy_from_slice(rest);
                state.write_u64(u64::from_le_bytes(last));
            }
            _ => self.as_str().hash(state),
        }
    }

    /// Creates a `Text` for a name. The usual names need no allocation.
    pub(crate) fn name(text: &str) -> Self {
        let known = || KNOWN.into_iter().find(|known| *known == text);
        Self::short(text).unwrap_or_else(|| known().map_or_else(|| Self::long(text), |known| Text(Kind::Known(known))))
    }

    /// Creates a short ASCII text, which is always in Normalization Form C.
    #[inline(always)]
    fn short(text: &str) -> Option<Self> {
        let words = Self::words(text)?;
        let is_ascii = (words[0] | words[1] | words[2]) & 0x8080_8080_8080_8080 == 0;
        is_ascii.then(|| Self::of_words(text.len(), words))
    }

    /// Returns the bytes of a short text as integers, which stay in registers
    /// until everything is written. This is about twice as fast as copying a
    /// slice.
    #[inline(always)]
    fn words(text: &str) -> Option<[u64; 3]> {
        let text = text.as_bytes();
        let length = text.len();
        let last =
            |ends_at: usize| text.last_chunk::<8>().map(|last| u64::from_le_bytes(*last) >> (8 * (ends_at - length)));
        let word = |at: usize| text.get(at..)?.first_chunk::<8>().map(|word| u64::from_le_bytes(*word));
        Some(match length {
            0..8 => [up_to_seven(text), 0, 0],
            8 => [word(0)?, 0, 0],
            9..=16 => [word(0)?, last(16)?, 0],
            17..=SHORT => [word(0)?, word(8)?, last(24)?],
            _ => return None,
        })
    }

    #[inline(always)]
    fn of_words(length: usize, words: [u64; 3]) -> Self {
        let [first, second, third] = words.map(u64::to_le_bytes);
        let mut bytes = [0; SHORT];
        bytes[..8].copy_from_slice(&first);
        bytes[8..16].copy_from_slice(&second);
        bytes[16..].copy_from_slice(&third[..SHORT - 16]);
        Text(Kind::Short(length as u8, bytes))
    }

    /// Returns the text as a `&str`.
    #[inline]
    pub fn as_str(&self) -> &str {
        match &self.0 {
            // The bytes were copied from a `str`, so they are valid UTF-8.
            Kind::Short(length, bytes) => str::from_utf8(&bytes[..usize::from(*length)]).unwrap_or_default(),
            Kind::Long(text) => text,
            Kind::Known(text) => text,
            Kind::Unusual(text) => &text.written,
        }
    }

    /// Returns the length in bytes.
    #[inline]
    pub(crate) fn len(&self) -> usize {
        match &self.0 {
            Kind::Short(length, _) => usize::from(*length),
            Kind::Long(text) => text.len(),
            Kind::Known(text) => text.len(),
            Kind::Unusual(text) => text.written.len(),
        }
    }

    /// Returns a number that is the same for equal texts, and rarely the same
    /// for different texts. It's cheaper than a hash, because only the ends of
    /// a long text are read.
    #[inline]
    pub(crate) fn mark(&self) -> u64 {
        let word = |bytes: Option<&[u8; 8]>| bytes.map_or(0, |bytes| u64::from_le_bytes(*bytes));
        let (bytes, middle) = match &self.0 {
            Kind::Short(_, bytes) => (&bytes[..], word(bytes[8..].first_chunk())),
            Kind::Long(text) => (text.as_bytes(), text.len() as u64),
            Kind::Known(text) => (text.as_bytes(), text.len() as u64),
            Kind::Unusual(text) => (text.written.as_bytes(), text.written.len() as u64),
        };
        let ends = word(bytes.first_chunk()) ^ word(bytes.last_chunk()).rotate_left(17) ^ middle.rotate_left(39);
        ends.wrapping_mul(0x9e37_79b9_7f4a_7c15)
    }
}

#[inline(never)]
fn is_short_and_normal(text: &str) -> bool {
    text.len() <= SHORT && is_normal(text)
}

/// Returns whether a text is in Unicode Normalization Form C.
fn is_normal(text: &str) -> bool {
    text.is_ascii()
        || match is_nfc_quick(text.chars()) {
            IsNormalized::Yes => true,
            IsNormalized::No => false,
            IsNormalized::Maybe => text.nfc().eq(text.chars()),
        }
}

/// Allocates a text that isn't short, or that isn't in Normalization Form C.
/// The error is a text that isn't in that form.
#[inline(never)]
fn allocate(text: &str) -> Result<Arc<str>, Arc<Unusual>> {
    if is_normal(text) {
        return Ok(text.into());
    }
    let normal = Text::new(&text.nfc().collect::<String>());
    Err(Arc::new(Unusual { written: text.into(), normal }))
}

/// Returns the bytes as the low bytes of an integer.
#[inline]
fn up_to_seven(text: &[u8]) -> u64 {
    if let (Some(first), Some(last)) = (text.first_chunk::<4>(), text.last_chunk::<4>()) {
        let last = u64::from(u32::from_le_bytes(*last)) << (8 * (text.len() - 4));
        return u64::from(u32::from_le_bytes(*first)) | last;
    }
    text.iter().rev().fold(0, |word, byte| word << 8 | u64::from(*byte))
}

impl Deref for Text {
    type Target = str;

    fn deref(&self) -> &str {
        self.as_str()
    }
}

impl PartialEq for Text {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        match (&self.0, &other.0) {
            (Kind::Short(length, bytes), Kind::Short(other_length, other)) => length == other_length && bytes == other,
            (Kind::Short(..), _) | (_, Kind::Short(..)) => false,
            (Kind::Long(text), Kind::Long(other)) if Arc::ptr_eq(text, other) => true,
            (Kind::Known(text), Kind::Known(other)) if std::ptr::eq(*text, *other) => true,
            _ => self.as_str() == other.as_str(),
        }
    }
}

impl Eq for Text {}

// The hash is the same as for a `str`, so that a map with `Text` keys can be
// searched for a `str`.
impl Hash for Text {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.as_str().hash(state);
    }
}

// The order is the same as for a `str`: by code point.
impl Ord for Text {
    fn cmp(&self, other: &Self) -> Ordering {
        self.as_str().cmp(other.as_str())
    }
}

impl PartialOrd for Text {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Borrow<str> for Text {
    fn borrow(&self) -> &str {
        self.as_str()
    }
}

impl AsRef<str> for Text {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

/// Implements comparisons with other string types, in both directions.
macro_rules! compares_with {
    ($($other:ty),*) => {$(
        impl PartialEq<$other> for Text {
            fn eq(&self, other: &$other) -> bool {
                *self.as_str() == **other
            }
        }

        impl PartialEq<Text> for $other {
            fn eq(&self, other: &Text) -> bool {
                **self == *other.as_str()
            }
        }
    )*};
}

compares_with!(&str, String);

impl PartialEq<str> for Text {
    #[inline]
    fn eq(&self, other: &str) -> bool {
        // Most different texts have different lengths, which is faster to
        // check.
        self.len() == other.len() && self.as_str() == other
    }
}

impl PartialEq<Text> for str {
    fn eq(&self, other: &Text) -> bool {
        self == other.as_str()
    }
}

impl Default for Text {
    fn default() -> Self {
        Text(Kind::Short(0, [0; SHORT]))
    }
}

impl From<&str> for Text {
    fn from(text: &str) -> Self {
        Text::name(text)
    }
}

impl From<String> for Text {
    fn from(text: String) -> Self {
        Text::name(&text)
    }
}

impl From<&String> for Text {
    fn from(text: &String) -> Self {
        Text::name(text)
    }
}

impl From<Text> for String {
    fn from(text: Text) -> Self {
        text.as_str().to_owned()
    }
}

impl fmt::Debug for Text {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.as_str().fmt(f)
    }
}

impl fmt::Display for Text {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self)
    }
}

#[cfg(test)]
mod tests {
    use std::hash::{BuildHasher, RandomState};

    use super::*;

    #[test]
    fn a_text_of_any_length_and_kind_is_itself() {
        let keys = RandomState::new();
        let mut texts: Vec<String> = (0..60).map(|length| "é".repeat(length / 2) + &"x".repeat(length % 2)).collect();
        texts.extend(KNOWN.map(str::to_owned));
        texts.extend(["\0".into(), "\0\0".into(), "a".into(), "a\0".into()]);
        // Texts that aren't in Normalization Form C, and some of their composed
        // forms: letters with a separate accent, the Angstrom sign, Hangul in
        // parts, and accents in the wrong order.
        texts.extend((1..12).map(|length| "e\u{301}".repeat(length)));
        texts.extend(
            ["\u{212b}", "\u{c5}", "\u{1100}\u{1161}", "\u{ac00}", "a\u{301}\u{323}", "a\u{323}\u{301}"]
                .map(String::from),
        );
        // The first text isn't in Normalization Form C either, and its normal
        // form is longer. The second one, a single accent, is.
        texts.extend(["\u{1d160}".repeat(9), "\u{301}".into()]);
        for (index, text) in texts.iter().enumerate() {
            assert_eq!(Text::new(text).as_str(), text);
            assert_eq!(Text::new(text).len(), text.len());
            for (other_index, other) in texts.iter().enumerate() {
                let (one, other) = (Text::new(text), Text::name(other));
                assert_eq!(one == other, index == other_index, "{one:?} {other:?}");
                assert_eq!(one.cmp(&other), text.cmp(&texts[other_index]));
                assert_eq!(keys.hash_one(&one), keys.hash_one(text), "as a str, which it can be looked up by");
                // Values are equal if their normal forms are equal.
                let normal = |text: &str| text.nfc().collect::<String>();
                let same = normal(text) == normal(&texts[other_index]);
                assert_eq!(one.same(&other), same, "{one:?} {other:?}");
                assert_eq!(one.compared() == other.compared(), same);
                assert_eq!(one.compared().as_str(), normal(text));
                let quick = |text: &Text| {
                    let mut state = keys.build_hasher();
                    text.compared().hash_quickly(&mut state);
                    state.finish()
                };
                assert!(!same || quick(&one) == quick(&other));
                assert!(!same || one.compared().mark() == other.compared().mark(), "{one:?}");
            }
        }
    }
}
