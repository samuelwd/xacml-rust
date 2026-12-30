//! Values of the primitive data types (core spec A.2).

use std::cmp::Ordering;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::sync::Arc;

use base64::Engine;

use crate::budget::Budget;
use crate::content::Content;
use crate::datatype::DataType;
use crate::error::{Failure, InvalidValue, quoted};
use crate::extension::{CustomDataType, CustomValue};
use crate::integer::Integer;
use crate::names::{Parts, Rfc822Name, X500Name, valid_dns_name, valid_ip_address};
use crate::temporal::{Date, DateTime, DayTimeDuration, Time, YearMonthDuration};
use crate::text::Text;
use crate::xml::escaped_length;
use crate::xpath::{Version, XPath};

/// An attribute value, with its data type.
///
/// Create one with [`Value::string`], `From`, or [`Value::parse`]. Cloning is
/// cheap, because clones share long values.
///
/// # Examples
///
/// ```
/// use xacml_rust::Value;
///
/// let value = Value::string("payments");
/// let Value::String(text) = &value else { panic!("a string is expected") };
/// assert_eq!(text.as_str(), "payments");
/// assert!(text.starts_with("pay"));
/// ```
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum Value {
    /// `xs:string`
    String(Text),
    /// `xs:boolean`
    Boolean(bool),
    /// `xs:integer`
    Integer(Integer),
    /// `xs:double`
    Double(f64),
    /// `xs:time`
    Time(Time),
    /// `xs:date`
    Date(Date),
    /// `xs:dateTime`
    DateTime(DateTime),
    /// `xs:anyURI`
    AnyUri(Text),
    /// `xs:hexBinary`
    HexBinary(Arc<[u8]>),
    /// `xs:base64Binary`
    Base64Binary(Arc<[u8]>),
    /// `xs:dayTimeDuration`
    DayTimeDuration(DayTimeDuration),
    /// `xs:yearMonthDuration`
    YearMonthDuration(YearMonthDuration),
    /// `x500Name`
    X500Name(Arc<X500Name>),
    /// `rfc822Name`
    Rfc822Name(Arc<Rfc822Name>),
    /// `ipAddress`. Creating this variant directly doesn't check the format.
    /// Use [`Value::parse`].
    IpAddress(Text),
    /// `dnsName`. Creating this variant directly doesn't check the format. Use
    /// [`Value::parse`].
    DnsName(Text),
    /// `xpathExpression`
    XPathExpression(Arc<XPathValue>),
    /// A value of a [`CustomDataType`]. Create it with [`Value::custom`].
    Custom(CustomValue),
}

/// An XPath expression, with its category and namespaces (section A.2).
#[derive(Debug, Clone)]
pub struct XPathValue {
    pub(crate) text: Text,
    /// The category whose `<Content>` the expression selects from.
    pub(crate) category: Text,
    /// The prefixes in the expression, with their namespaces.
    pub(crate) namespaces: Vec<(Text, Text)>,
    pub(crate) path: XPath,
}

impl XPathValue {
    /// Creates a value. `find` returns the namespace of a prefix at the place
    /// of the expression.
    pub(crate) fn new(
        text: &str,
        category: &str,
        version: Option<Version>,
        mut find: impl FnMut(&str) -> Option<Text>,
        parts: &mut Parts,
    ) -> Result<Self, String> {
        // Only the prefixes that the expression uses are kept, to write them
        // with the expression.
        let mut namespaces: Vec<(Text, Text)> = Vec::new();
        let mut find = |prefix: &str| {
            if let Some(known) = namespaces.iter().find(|known| known.0 == prefix) {
                return Some(known.1.clone());
            }
            let namespace = find(prefix)?;
            namespaces.push((prefix.into(), namespace.clone()));
            Some(namespace)
        };
        let path = XPath::parse(text, version, &mut find, parts)?;
        namespaces.shrink_to_fit();
        Ok(XPathValue { text: trim(text).into(), category: category.into(), namespaces, path })
    }

    /// Returns an expression for one of the nodes that this expression selects.
    /// It's a path of positions from the root, with at most one step for each
    /// level above the node. A namespace node is selected by its prefix. The
    /// path means the same in both XPath versions.
    pub(crate) fn to_node(&self, content: &Content, node: usize, budget: &Budget) -> Result<Self, Failure> {
        let (path, text) = XPath::to_node(content, node, budget)?;
        Ok(XPathValue { text: text.into(), category: self.category.clone(), namespaces: Vec::new(), path })
    }

    /// Returns the expression as it was written, without white space around it.
    pub fn text(&self) -> &str {
        &self.text
    }

    /// Returns the category whose `<Content>` the expression applies to.
    pub fn category(&self) -> &str {
        &self.category
    }
}

/// Removes XML white space from both ends.
pub(crate) fn trim(text: &str) -> &str {
    text.trim_matches(SPACE)
}

/// Like [`trim`], for an X.500 name. A space at the end belongs to the name if
/// there is a `\` before it (RFC 2253, 2.4), unless that `\` is itself escaped
/// by another one.
fn trim_name(text: &str) -> &str {
    let trimmed = trim(text);
    let escapes = trimmed.bytes().rev().take_while(|byte| *byte == b'\\').count();
    let longer = text.trim_start_matches(SPACE).get(..trimmed.len() + 1);
    longer.filter(|longer| escapes % 2 == 1 && longer.ends_with(' ')).unwrap_or(trimmed)
}

/// The white space characters of XML. Unicode has more.
pub(crate) const SPACE: [char; 4] = [' ', '\t', '\r', '\n'];

fn parse_double(text: &str) -> Option<f64> {
    match text {
        "INF" => return Some(f64::INFINITY),
        "-INF" => return Some(f64::NEG_INFINITY),
        "NaN" => return Some(f64::NAN),
        _ => {}
    }
    // Rust also accepts words such as "infinity", which XML Schema doesn't
    // allow.
    let numeric = |byte: u8| byte.is_ascii_digit() || matches!(byte, b'.' | b'+' | b'-' | b'e' | b'E');
    text.bytes().all(numeric).then(|| text.parse().ok())?
}

fn parse_hex(text: &str) -> Option<Arc<[u8]>> {
    let digit = |byte: u8| char::from(byte).to_digit(16);
    let (pairs, []) = text.as_bytes().as_chunks() else { return None };
    pairs.iter().map(|[high, low]| Some((digit(*high)? * 16 + digit(*low)?) as u8)).collect()
}

fn parse_base64(text: &str) -> Option<Arc<[u8]>> {
    let compact: String = text.chars().filter(|c| !matches!(c, ' ' | '\t' | '\r' | '\n')).collect();
    base64::engine::general_purpose::STANDARD.decode(compact).ok().map(Arc::from)
}

/// Returns whether a text is accepted as an `anyURI`. XML Schema allows nearly
/// any text. White space and control characters inside the text are refused
/// here.
fn valid_uri(text: &str) -> bool {
    !text.contains(|c: char| c.is_whitespace() || c.is_control())
}

/// Returns whether a text that [`valid_uri`] accepts also follows the main
/// syntax rules of RFC 3986. This is for functions that create a new URI from a
/// part of another one. A character that isn't allowed in a URI counts as
/// escaped, as in XML Schema (part 2, 3.2.17). IPv6 addresses and user
/// information aren't fully checked.
pub(crate) fn is_well_formed_uri(text: &str) -> bool {
    let (rest, fragment) = text.split_once('#').unwrap_or((text, ""));
    let (rest, query) = rest.split_once('?').unwrap_or((rest, ""));
    // The text starts with a scheme, or its first segment has no colon (4.2).
    let rest = match rest.split_once('/').map_or(rest, |(first, _)| first).split_once(':') {
        Some((scheme, _)) => {
            let letters = |c: char| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.');
            if !scheme.starts_with(|c: char| c.is_ascii_alphabetic()) || !scheme.chars().all(letters) {
                return false;
            }
            &rest[scheme.len() + 1..]
        }
        None => rest,
    };
    let (authority, path) = match rest.strip_prefix("//") {
        Some(rest) => rest.split_at(rest.find('/').unwrap_or(rest.len())),
        None => ("", rest),
    };
    // Brackets are only for IPv6 addresses and those of future versions
    // (3.2.2).
    let host = authority.rsplit_once('@').map_or(authority, |(_, host)| host);
    let (host, port) = match host.strip_prefix('[') {
        Some(host) => {
            let Some((host, port)) = host.split_once(']') else { return false };
            if !(host.contains(':') || is_future_address(host)) || !(port.is_empty() || port.starts_with(':')) {
                return false;
            }
            (host, port.strip_prefix(':').unwrap_or(""))
        }
        None => host.split_once(':').unwrap_or((host, "")),
    };
    let user = &authority[..authority.rfind('@').unwrap_or(0)];
    let escaped = |text: &str| {
        text.split('%').skip(1).all(|rest| rest.len() > 1 && rest.bytes().take(2).all(|byte| byte.is_ascii_hexdigit()))
    };
    port.bytes().all(|byte| byte.is_ascii_digit())
        && !fragment.contains('#')
        && ![user, host, path, query, fragment].iter().any(|part| part.contains(['[', ']']))
        && escaped(text)
}

/// `IPvFuture` of RFC 3986, 3.2.2: `v`, a hexadecimal version number, a dot,
/// and the address in the format of that version.
fn is_future_address(host: &str) -> bool {
    let Some((version, address)) = host.strip_prefix(['v', 'V']).and_then(|rest| rest.split_once('.')) else {
        return false;
    };
    let is_plain = |byte: u8| byte.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:".contains(&byte);
    let is_hexadecimal = !version.is_empty() && version.bytes().all(|byte| byte.is_ascii_hexdigit());
    is_hexadecimal && !address.is_empty() && address.bytes().all(is_plain)
}

impl Value {
    /// Creates an `xs:string`.
    #[inline]
    pub fn string(text: &str) -> Self {
        Value::String(Text::new(text))
    }

    /// Creates an `xs:anyURI` without checking the format. Use [`Value::parse`]
    /// to check it.
    pub fn uri(text: &str) -> Self {
        Value::AnyUri(Text::new(text))
    }

    /// Creates a value of a [`CustomDataType`].
    ///
    /// Add the same Rust type to the `Pdp` with
    /// [`PdpBuilder::data_type`](crate::PdpBuilder::data_type). A request that has
    /// a value of any other custom type is `Indeterminate`, also if the other type
    /// has the same [`IDENTIFIER`](CustomDataType::IDENTIFIER).
    pub fn custom(value: impl CustomDataType) -> Self {
        Value::Custom(CustomValue::new(value))
    }

    /// Returns the value of a [`CustomDataType`], or `None` if this is a value of
    /// another data type.
    pub fn as_custom<T: CustomDataType>(&self) -> Option<&T> {
        if let Value::Custom(value) = self { value.get() } else { None }
    }

    /// Parses a value from its text form in XACML.
    ///
    /// # Errors
    ///
    /// Returns [`InvalidValue`] if the text isn't valid for the data type, or if
    /// the data type is [`DataType::XPathExpression`], which also needs a category
    /// and namespaces.
    pub fn parse(data_type: DataType, text: &str) -> Result<Self, InvalidValue> {
        Self::read(data_type, text, &mut Parts::unlimited())
    }

    /// Parses a value of a document. `parts` limits how many more parts the
    /// values of the document can have.
    #[inline]
    pub(crate) fn read(data_type: DataType, text: &str, parts: &mut Parts) -> Result<Self, InvalidValue> {
        if data_type == DataType::String {
            return Ok(Value::string(text));
        }
        // A custom type decides itself whether white space around the text
        // matters.
        if let DataType::Custom(custom) = data_type {
            return custom.parse(text);
        }
        let text = if data_type == DataType::X500Name { trim_name(text) } else { trim(text) };
        let value = match data_type {
            DataType::String | DataType::XPathExpression | DataType::Custom(_) => None,
            DataType::Boolean => match text {
                "true" | "1" => Some(Value::Boolean(true)),
                "false" | "0" => Some(Value::Boolean(false)),
                _ => None,
            },
            DataType::Integer => return text.parse().map(Value::Integer),
            DataType::Double => parse_double(text).map(Value::Double),
            DataType::Time => Time::parse(text).map(Value::Time),
            DataType::Date => Date::parse(text).map(Value::Date),
            DataType::DateTime => DateTime::parse(text).map(Value::DateTime),
            DataType::AnyUri => valid_uri(text).then(|| Value::uri(text)),
            DataType::HexBinary => parse_hex(text).map(Value::HexBinary),
            DataType::Base64Binary => parse_base64(text).map(Value::Base64Binary),
            DataType::DayTimeDuration => DayTimeDuration::parse(text).map(Value::DayTimeDuration),
            DataType::YearMonthDuration => YearMonthDuration::parse(text).map(Value::YearMonthDuration),
            DataType::X500Name => X500Name::read(text, parts).map(|name| Value::X500Name(Arc::new(name))),
            DataType::Rfc822Name => Rfc822Name::parse(text).map(|name| Value::Rfc822Name(Arc::new(name))),
            DataType::IpAddress => valid_ip_address(text).then(|| Value::IpAddress(Text::new(text))),
            DataType::DnsName => valid_dns_name(text).then(|| Value::DnsName(Text::new(text))),
        };
        value.ok_or_else(|| {
            InvalidValue::new(format!("{} is not a value of the type {}", quoted(text), data_type.short_name()))
        })
    }

    /// Returns the data type.
    pub fn data_type(&self) -> DataType {
        match self {
            Value::String(_) => DataType::String,
            Value::Boolean(_) => DataType::Boolean,
            Value::Integer(_) => DataType::Integer,
            Value::Double(_) => DataType::Double,
            Value::Time(_) => DataType::Time,
            Value::Date(_) => DataType::Date,
            Value::DateTime(_) => DataType::DateTime,
            Value::AnyUri(_) => DataType::AnyUri,
            Value::HexBinary(_) => DataType::HexBinary,
            Value::Base64Binary(_) => DataType::Base64Binary,
            Value::DayTimeDuration(_) => DataType::DayTimeDuration,
            Value::YearMonthDuration(_) => DataType::YearMonthDuration,
            Value::X500Name(_) => DataType::X500Name,
            Value::Rfc822Name(_) => DataType::Rfc822Name,
            Value::IpAddress(_) => DataType::IpAddress,
            Value::DnsName(_) => DataType::DnsName,
            Value::XPathExpression(_) => DataType::XPathExpression,
            Value::Custom(value) => DataType::Custom(value.data_type()),
        }
    }

    /// The `type-equal` function of each data type (core spec A.3.1). Values of
    /// two types are never equal. Types without such a function (`ipAddress`,
    /// `dnsName`, `xpathExpression`) are never equal here either, because the
    /// loader refuses policies that compare them.
    #[inline]
    pub(crate) fn same(&self, other: &Self) -> bool {
        match (self, other) {
            // `anyURI-equal` compares two URIs as strings.
            (Value::String(a), Value::String(b)) | (Value::AnyUri(a), Value::AnyUri(b)) => a.same(b),
            (Value::Boolean(a), Value::Boolean(b)) => a == b,
            (Value::Integer(a), Value::Integer(b)) => a == b,
            // As defined in IEEE 754, NaN isn't equal to anything, and 0 is
            // equal to -0.
            (Value::Double(a), Value::Double(b)) => a == b,
            (Value::HexBinary(a), Value::HexBinary(b)) | (Value::Base64Binary(a), Value::Base64Binary(b)) => a == b,
            (Value::DayTimeDuration(a), Value::DayTimeDuration(b)) => a == b,
            (Value::YearMonthDuration(a), Value::YearMonthDuration(b)) => a == b,
            (Value::X500Name(a), Value::X500Name(b)) => a.same(b),
            (Value::Rfc822Name(a), Value::Rfc822Name(b)) => a.same(b),
            (Value::Time(a), Value::Time(b)) => a.utc() == b.utc(),
            (Value::Date(a), Value::Date(b)) => a.utc() == b.utc(),
            (Value::DateTime(a), Value::DateTime(b)) => a.utc() == b.utc(),
            (Value::Custom(a), Value::Custom(b)) => a.same(b),
            _ => false,
        }
    }

    /// Hashes the value. Two values that are the [`same`](Value::same) must
    /// have the same hash, so any difference that `same` ignores must also be
    /// ignored here.
    pub(crate) fn hash_same<H: Hasher>(&self, state: &mut H) {
        match self {
            Value::String(text) | Value::AnyUri(text) | Value::IpAddress(text) | Value::DnsName(text) => {
                text.compared().hash_quickly(state);
            }
            Value::Boolean(value) => value.hash(state),
            Value::Integer(value) => value.hash(state),
            // Adding 0 changes -0 to 0, which is equal to it, and changes no
            // other value.
            Value::Double(value) => (value + 0.0).to_bits().hash(state),
            Value::Time(value) => value.utc().hash(state),
            Value::Date(value) => value.utc().hash(state),
            Value::DateTime(value) => value.utc().hash(state),
            Value::HexBinary(bytes) | Value::Base64Binary(bytes) => bytes.hash(state),
            Value::DayTimeDuration(value) => value.hash(state),
            Value::YearMonthDuration(value) => value.hash(state),
            Value::X500Name(name) => name.hash_same(state),
            Value::Rfc822Name(name) => name.hash_same(state),
            Value::XPathExpression(path) => path.text.hash(state),
            // Only the custom type knows which values are equal, so bags of
            // them never get an index.
            Value::Custom(_) => {}
        }
    }

    /// Returns the order that the comparison functions use (core spec A.3.6 and
    /// A.3.8). Returns `None` if the values have no order, such as with NaN.
    pub(crate) fn order(&self, other: &Self) -> Option<Ordering> {
        match (self, other) {
            // The order of the UTF-8 bytes is the same as the order of the code
            // points.
            (Value::String(a), Value::String(b)) => Some(a.compared().cmp(b.compared())),
            (Value::Integer(a), Value::Integer(b)) => Some(a.cmp(b)),
            (Value::Double(a), Value::Double(b)) => a.partial_cmp(b),
            (Value::Time(a), Value::Time(b)) => Some(a.utc().cmp(&b.utc())),
            (Value::Date(a), Value::Date(b)) => Some(a.utc().cmp(&b.utc())),
            (Value::DateTime(a), Value::DateTime(b)) => Some(a.utc().cmp(&b.utc())),
            _ => None,
        }
    }

    /// Returns the text of a value that is stored as it was written. To compare
    /// the text or take a part of it, see [`Text::compared`].
    pub(crate) fn as_text(&self) -> Option<&Text> {
        match self {
            Value::String(text) | Value::AnyUri(text) | Value::IpAddress(text) | Value::DnsName(text) => Some(text),
            Value::X500Name(name) => Some(name.text()),
            Value::Rfc822Name(name) => Some(name.text()),
            Value::XPathExpression(path) => Some(&path.text),
            _ => None,
        }
    }

    /// Returns approximately how many bytes a comparison with this value reads.
    /// This is called for both values of each pair when two long bags are
    /// compared, so it's inlined to save the cost of a call.
    #[inline(always)]
    pub(crate) fn weight(&self) -> usize {
        match self {
            Value::String(text) | Value::AnyUri(text) => text.len(),
            Value::HexBinary(bytes) | Value::Base64Binary(bytes) => bytes.len(),
            // Each part of the name is a separate text, which can be a single
            // byte.
            Value::X500Name(name) => 16 * name.as_str().len(),
            Value::Rfc822Name(name) => name.as_str().len(),
            Value::Integer(value) => value.weight(),
            // It isn't known how a custom type compares values. It could
            // compare them byte by byte.
            Value::Custom(value) => value.size().saturating_mul(16),
            _ => 0,
        }
    }
}

/// Maximum length in bytes of the text of a date, time, double, duration,
/// Boolean, or integer that fits an `i64`. Most of these texts are shorter, but
/// every text also takes some additional space.
const LONGEST_MADE: usize = 40;

impl Value {
    /// Returns approximately how many bytes are read to hash this value.
    pub(crate) fn size(&self) -> usize {
        match self {
            Value::HexBinary(bytes) | Value::Base64Binary(bytes) => bytes.len(),
            Value::String(text) | Value::AnyUri(text) => text.len(),
            Value::Integer(value) => value.weight(),
            Value::Custom(value) => value.size(),
            _ => self.as_text().map_or(0, Text::len),
        }
    }

    /// Returns the approximate length of this value's text in a response, in
    /// bytes.
    pub(crate) fn written(&self) -> usize {
        match self {
            Value::XPathExpression(path) => {
                let namespaces = path.namespaces.iter().map(|(prefix, uri)| prefix.len() + escaped_length(uri) + 10);
                escaped_length(&path.text) + escaped_length(&path.category) + namespaces.sum::<usize>()
            }
            Value::HexBinary(bytes) => 2 * bytes.len(),
            Value::Base64Binary(bytes) => bytes.len() / 3 * 4,
            Value::Integer(value) => value.digits().unwrap_or(LONGEST_MADE),
            Value::Custom(value) => escaped_length(&value.to_string()),
            value => value.as_text().map_or(LONGEST_MADE, |text| escaped_length(text)),
        }
    }
}

/// Writes the canonical form of XML Schema part 2. Data types that section A.3.9
/// converts without changes are written as they were parsed.
impl fmt::Display for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(text) = self.as_text() {
            return f.write_str(text);
        }
        match self {
            Value::Boolean(value) => write!(f, "{value}"),
            Value::Integer(value) => write!(f, "{value}"),
            Value::Custom(value) => write!(f, "{value}"),
            Value::Double(value) if value.is_nan() => f.write_str("NaN"),
            Value::Double(value) if value.is_infinite() => f.write_str(if *value > 0.0 { "INF" } else { "-INF" }),
            Value::Double(value) => {
                let text = format!("{value:E}");
                match text.split_once('E') {
                    Some((number, power)) if !number.contains('.') => write!(f, "{number}.0E{power}"),
                    _ => f.write_str(&text),
                }
            }
            Value::Time(value) => write!(f, "{value}"),
            Value::Date(value) => write!(f, "{value}"),
            Value::DateTime(value) => write!(f, "{value}"),
            Value::DayTimeDuration(value) => write!(f, "{value}"),
            Value::YearMonthDuration(value) => write!(f, "{value}"),
            Value::HexBinary(bytes) => {
                // The digits are written in chunks, because one call of
                // `write_str` takes as long as many digits.
                let digit = |half: u8| char::from(b"0123456789ABCDEF"[usize::from(half)]);
                bytes.chunks(256).try_for_each(|some| {
                    let digits: String = some.iter().flat_map(|byte| [digit(byte >> 4), digit(byte & 15)]).collect();
                    f.write_str(&digits)
                })
            }
            Value::Base64Binary(bytes) => f.write_str(&base64::engine::general_purpose::STANDARD.encode(bytes)),
            _ => Ok(()),
        }
    }
}

/// Compares data types and values, like the `equal` functions of XACML. `NaN`
/// isn't equal to itself.
impl PartialEq for Value {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Value::IpAddress(a), Value::IpAddress(b)) | (Value::DnsName(a), Value::DnsName(b)) => a.same(b),
            (Value::XPathExpression(a), Value::XPathExpression(b)) => a.category == b.category && a.path == b.path,
            _ => self.same(other),
        }
    }
}

impl From<&str> for Value {
    fn from(text: &str) -> Self {
        Value::string(text)
    }
}

impl From<bool> for Value {
    fn from(value: bool) -> Self {
        Value::Boolean(value)
    }
}

impl From<i64> for Value {
    fn from(value: i64) -> Self {
        Value::Integer(value.into())
    }
}

impl From<Integer> for Value {
    fn from(value: Integer) -> Self {
        Value::Integer(value)
    }
}

impl From<f64> for Value {
    fn from(value: f64) -> Self {
        Value::Double(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_text_that_is_made_is_longer_than_it_is_counted() {
        for (data_type, text) in [
            (DataType::Boolean, "false"),
            (DataType::Integer, "-9223372036854775808"),
            (DataType::Integer, "-9223372036854775809"),
            (DataType::Integer, "9".repeat(4096).leak()),
            (DataType::Double, "-1.7976931348623157E-300"),
            (DataType::Time, "23:59:59.123456789"),
            (DataType::Date, "-999998-12-31+10:01"),
            (DataType::DateTime, "-999998-12-30T23:59:59.123456789"),
            (DataType::DayTimeDuration, "-P106751991167299DT23H59M59.123456789S"),
            (DataType::YearMonthDuration, "-P768614336404564650Y7M"),
        ] {
            let value = Value::parse(data_type, text).unwrap();
            assert_eq!(value.to_string(), text);
            assert!(text.len() <= value.written(), "{text}");
        }
    }

    /// Bags consist of values, and searches read them one by one, so a value
    /// must stay small.
    #[test]
    fn a_value_is_small() {
        assert_eq!(size_of::<Value>(), 32);
    }

    #[test]
    fn values_read_and_write() {
        for (data_type, text, canonical) in [
            (DataType::Integer, " +007 ", "7"),
            (DataType::Boolean, "1", "true"),
            (DataType::Double, "15", "1.5E1"),
            (DataType::Double, "1e0", "1.0E0"),
            (DataType::Double, "-INF", "-INF"),
            (DataType::HexBinary, "0fb7", "0FB7"),
            (DataType::Base64Binary, "aGk =", "aGk="),
            (DataType::String, " kept ", " kept "),
            (DataType::AnyUri, " http://a/ ", "http://a/"),
        ] {
            assert_eq!(Value::parse(data_type, text).unwrap().to_string(), canonical);
        }
    }

    #[test]
    fn wrong_texts_are_refused() {
        for (data_type, text) in [
            (DataType::Integer, "1.0"),
            (DataType::Integer, "1_000"),
            (DataType::Integer, ""),
            (DataType::Boolean, "True"),
            (DataType::Double, "infinity"),
            (DataType::Double, ""),
            (DataType::HexBinary, "abc"),
            (DataType::Base64Binary, "a"),
            (DataType::AnyUri, "a b"),
            (DataType::XPathExpression, "//a"),
        ] {
            assert!(Value::parse(data_type, text).is_err(), "{text}");
        }
    }

    #[test]
    fn no_value_equals_one_of_another_type() {
        assert_ne!(Value::string("a"), Value::uri("a"));
        assert_ne!(Value::Double(f64::NAN), Value::Double(f64::NAN));
        assert_eq!(Value::Double(0.0), Value::Double(-0.0));
    }
}
