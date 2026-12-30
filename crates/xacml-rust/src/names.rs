//! The four naming types of core spec A.2: X.500 names, email addresses, IP
//! addresses, and DNS names. Each value keeps the text that it was written as.

use std::borrow::Cow;
use std::hash::{Hash, Hasher};
use std::sync::Arc;

use crate::ber::{self, Encoded};
use crate::text::Text;

/// An X.500 distinguished name, written as in RFC 2253.
#[derive(Debug, Clone)]
pub struct X500Name {
    text: Text,
    parts: Arc<[Part]>,
}

/// One attribute type and its value, normalized for `x500Name-equal` (core spec
/// A.3.1). The parts of one relative name are sorted. Two names, or the ends of
/// two names, are the same if their parts are equal.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct Part {
    /// Whether this is the first part of a relative name.
    is_first: bool,
    of_type: Text,
    /// Whether the value is a sequence of bytes in hexadecimal instead of text.
    is_bytes: bool,
    value: Text,
}

/// How many more parts the values of a document can have, such as the parts of
/// X.500 names, and the steps and predicates of XPath expressions. A part can
/// be only two bytes of text but takes far more memory, so each part counts as
/// a node of the document.
pub(crate) struct Parts {
    left: usize,
    /// Whether a part was refused because none was left.
    pub ran_out: bool,
}

impl Parts {
    pub fn new(left: usize) -> Self {
        Parts { left, ran_out: false }
    }

    /// For values that aren't in a document. Their size is limited in another
    /// way.
    pub fn unlimited() -> Self {
        Parts::new(usize::MAX)
    }

    pub fn left(&self) -> usize {
        self.left
    }

    /// Subtracts the nodes of another document. That document was parsed with
    /// the remaining number as its limit.
    #[cfg(feature = "json")]
    pub fn take_nodes(&mut self, count: usize) {
        self.left = self.left.saturating_sub(count);
    }

    /// Takes one part. Returns `None` if none is left.
    pub fn take(&mut self) -> Option<()> {
        match self.left.checked_sub(1) {
            Some(left) => self.left = left,
            None => self.ran_out = true,
        }
        (!self.ran_out).then_some(())
    }
}

/// The attribute types that RFC 2253 gives a name to. A distinguished name can
/// use either the number or the name.
const TYPE_NUMBERS: [(&str, &str); 9] = [
    ("2.5.4.3", "cn"),
    ("2.5.4.7", "l"),
    ("2.5.4.8", "st"),
    ("2.5.4.10", "o"),
    ("2.5.4.11", "ou"),
    ("2.5.4.6", "c"),
    ("2.5.4.9", "street"),
    ("0.9.2342.19200300.100.1.25", "dc"),
    ("0.9.2342.19200300.100.1.1", "uid"),
];

fn normal_type(name: &str) -> Option<Text> {
    // Nearly every name is lowercase and doesn't need a copy.
    let mut name = Cow::Borrowed(name.trim());
    if name.bytes().any(|byte| byte.is_ascii_uppercase()) {
        name.to_mut().make_ascii_lowercase();
    }
    let number = name.strip_prefix("oid.").unwrap_or(&name);
    if number.starts_with(|first: char| first.is_ascii_digit()) {
        let valid = number.split('.').all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()));
        let known = TYPE_NUMBERS.iter().find(|entry| entry.0 == number).map(|entry| entry.1);
        return valid.then(|| Text::new(known.unwrap_or(number)));
    }
    let letters = name.starts_with(|first: char| first.is_ascii_lowercase())
        && name.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'-');
    letters.then(|| Text::new(&name))
}

/// Normalizes a value. Case, white space around the value, and the amount of
/// white space inside it don't matter (RFC 3280, 4.1.2.4).
fn normal_value(value: &str) -> Text {
    if value.bytes().all(|byte| byte.is_ascii_graphic() && !byte.is_ascii_uppercase()) {
        return Text::new(value);
    }
    Text::lower_case(&value.split_whitespace().collect::<Vec<_>>().join(" "))
}

/// Reads a value in the form of RFC 2253, 2.4 for values that may not be text:
/// `#` and the encoded value in hexadecimal. `after` is the text after the `#`.
/// Reading stops at the same characters as in [`read_value`]. Only plain spaces
/// can be around the value (RFC 2253, 4). Any other white space is part of a
/// text.
fn read_encoded_value(after: &str) -> Option<(Encoded, Option<char>, &str)> {
    let length = after.bytes().take_while(u8::is_ascii_hexdigit).count();
    let value = ber::read(&after[..length])?;
    let mut rest = after[length..].trim_start_matches(' ').chars();
    match rest.next() {
        end @ (None | Some(',' | ';' | '+')) => Some((value, end, rest.as_str())),
        _ => None,
    }
}

/// Reads one value up to a `,`, `;`, or `+` that is neither escaped nor in
/// quotes. Also returns that character, or `None` at the end of the name.
/// Quotes are only allowed around the whole value (RFC 2253, 3).
fn read_value<'t>(rest: &mut &'t str) -> Option<(Cow<'t, str>, Option<char>)> {
    // Most values have only plain characters and don't need a copy.
    let plain = |byte: &u8| byte.is_ascii_graphic() && !b",;+\"\\<>".contains(byte);
    let length = rest.bytes().take_while(plain).count();
    let end = rest[length..].chars().next();
    if matches!(end, None | Some(',' | ';' | '+')) {
        let value = &rest[..length];
        *rest = rest.get(length + 1..).unwrap_or_default();
        return Some((value.into(), end));
    }
    read_any_value(rest).map(|(value, end)| (value.into(), end))
}

fn read_any_value(rest: &mut &str) -> Option<(String, Option<char>)> {
    let mut chars = rest.char_indices().peekable();
    let mut bytes: Vec<u8> = Vec::new();
    let (mut quoted, mut closed) = (false, false);
    let mut end = None;
    while let Some((_, character)) = chars.next() {
        match character {
            other if closed && !matches!(other, ' ' | ',' | ';' | '+') => return None,
            ' ' if closed => {}
            '"' if quoted => (quoted, closed) = (false, true),
            '"' if bytes.iter().all(|byte| *byte == b' ') => quoted = true,
            '\\' => {
                let (_, escaped) = chars.next()?;
                // `\2C` is a byte in hexadecimal, and `\,` is the character
                // itself.
                match (escaped.to_digit(16), chars.peek().and_then(|next| next.1.to_digit(16))) {
                    (Some(high), Some(low)) => {
                        chars.next();
                        bytes.push((high * 16 + low) as u8);
                    }
                    _ if escaped.is_ascii_punctuation() || escaped == ' ' => bytes.push(escaped as u8),
                    _ => return None,
                }
            }
            ',' | ';' | '+' if !quoted => {
                end = Some(character);
                break;
            }
            '"' | '<' | '>' if !quoted => return None,
            other => bytes.extend_from_slice(other.encode_utf8(&mut [0; 4]).as_bytes()),
        }
    }
    if quoted {
        return None;
    }
    *rest = chars.peek().map_or("", |next| &rest[next.0..]);
    Some((String::from_utf8(bytes).ok()?, end))
}

impl X500Name {
    /// Parses a distinguished name. Returns `None` if it isn't valid.
    pub fn parse(text: &str) -> Option<Self> {
        Self::read(text, &mut Parts::unlimited())
    }

    pub(crate) fn read(text: &str, left: &mut Parts) -> Option<Self> {
        let mut parts: Vec<Part> = Vec::new();
        let mut rest = text;
        // The index of the first part of the current relative name.
        let mut first = 0;
        while !text.is_empty() {
            let (name, value) = rest.split_once('=')?;
            rest = value;
            // A `#` that is escaped or in quotes is an ordinary character.
            let (is_bytes, value, end) = if let Some(after) = rest.trim_start_matches(' ').strip_prefix('#') {
                let (value, end, after) = read_encoded_value(after)?;
                rest = after;
                match value {
                    Encoded::Text(text) => (false, normal_value(&text), end),
                    Encoded::Bytes(digits) => (true, Text::new(&digits), end),
                }
            } else {
                let (value, end) = read_value(&mut rest)?;
                (false, normal_value(&value), end)
            };
            left.take()?;
            parts.push(Part { is_first: false, of_type: normal_type(name)?, is_bytes, value });
            if end != Some('+') {
                parts[first..].sort_unstable();
                parts[first].is_first = true;
                first = parts.len();
            }
            if end.is_none() {
                break;
            }
        }
        Some(X500Name { text: text.into(), parts: parts.into() })
    }

    /// Returns the name as it was written.
    pub fn as_str(&self) -> &str {
        &self.text
    }

    pub(crate) fn text(&self) -> &Text {
        &self.text
    }

    pub(crate) fn same(&self, other: &Self) -> bool {
        self.parts == other.parts
    }

    /// Hashes what [`X500Name::same`] compares.
    pub(crate) fn hash_same<H: Hasher>(&self, state: &mut H) {
        self.parts.hash(state);
    }

    /// `x500Name-match` (A.3.14): returns whether the other name ends with this
    /// name.
    pub(crate) fn ends(&self, other: &Self) -> bool {
        other.parts.ends_with(&self.parts)
    }
}

/// An email address, in the `Mailbox` form of RFC 2821. The part before the `@`
/// is case-sensitive, and the domain isn't.
#[derive(Debug, Clone)]
pub struct Rfc822Name {
    text: Text,
    local: Text,
    domain: Text,
}

/// `Local-part = Dot-string / Quoted-string` (RFC 2821, 4.1.2), with the
/// characters that RFC 2822 defines (3.2.4 and 3.2.5). A quoted string can
/// contain spaces but no control characters.
fn valid_local_part(text: &str) -> bool {
    let atom = |byte: u8| byte.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~".contains(&byte);
    let Some(rest) = text.strip_prefix('"') else {
        return text.split('.').all(|part| !part.is_empty() && part.bytes().all(atom));
    };
    let Some(within) = rest.strip_suffix('"') else { return false };
    let mut bytes = within.bytes();
    while let Some(byte) = bytes.next() {
        let byte = match byte {
            b'"' => return false,
            b'\\' => bytes.next(),
            _ => Some(byte),
        };
        if !byte.is_some_and(|byte| matches!(byte, b' '..=b'~')) {
            return false;
        }
    }
    true
}

/// `sub-domain = Let-dig [Ldh-str]`, which is also RFC 2396's `domainlabel`.
fn valid_label(text: &str) -> bool {
    !text.is_empty()
        && !text.starts_with('-')
        && !text.ends_with('-')
        && text.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

/// `Domain` of RFC 2821, 4.1.2. A single label is allowed (section 2.3.5 of
/// that RFC). An address in brackets is also allowed, but only for IPv4 and
/// IPv6. Any other form needs a tag that a standard defines, and there is none.
fn valid_mail_domain(text: &str) -> bool {
    let Some(rest) = text.strip_prefix('[') else {
        return text.split('.').all(valid_label);
    };
    let Some(address) = rest.strip_suffix(']') else { return false };
    match address.split_at_checked(5) {
        Some((tag, address)) if tag.eq_ignore_ascii_case("IPv6:") => address.parse::<std::net::Ipv6Addr>().is_ok(),
        _ => address.parse::<std::net::Ipv4Addr>().is_ok(),
    }
}

impl Rfc822Name {
    /// Parses an email address. Returns `None` if it isn't valid.
    pub fn parse(text: &str) -> Option<Self> {
        // A domain never contains an `@`, but a quoted local part can.
        let (local, domain) = text.rsplit_once('@')?;
        if !valid_local_part(local) || !valid_mail_domain(domain) {
            return None;
        }
        let local = Text::new(local).compared().clone();
        Some(Rfc822Name { text: text.into(), local, domain: Text::lower_case(domain) })
    }

    /// Returns the address as it was written.
    pub fn as_str(&self) -> &str {
        &self.text
    }

    pub(crate) fn text(&self) -> &Text {
        &self.text
    }

    pub(crate) fn same(&self, other: &Self) -> bool {
        self.local == other.local && self.domain == other.domain
    }

    /// Hashes what [`Rfc822Name::same`] compares.
    pub(crate) fn hash_same<H: Hasher>(&self, state: &mut H) {
        self.local.hash(state);
        self.domain.hash(state);
    }

    /// `rfc822Name-match` (A.3.14). `pattern` is a whole address, a domain, or
    /// a domain with a leading dot, which matches the domain itself and
    /// everything below it. For example, `.east.sun.com` matches
    /// `Anderson@east.sun.com` and `anne.anderson@ISRG.EAST.SUN.COM`.
    pub(crate) fn matches(&self, pattern: &str) -> bool {
        if let Some((local, domain)) = pattern.rsplit_once('@') {
            return self.local == *Text::new(local).compared() && self.domain == Text::lower_case(domain);
        }
        let pattern = Text::lower_case(pattern);
        match pattern.strip_prefix('.') {
            // An address in brackets has no subdomains.
            Some(_) if self.domain.starts_with('[') => false,
            Some(domain) => *self.domain == *domain || self.domain.ends_with(pattern.as_str()),
            None => self.domain == pattern,
        }
    }
}

/// `portnumber | "-"portnumber | portnumber"-"[portnumber]` (A.2).
fn valid_ports(text: &str) -> bool {
    let port = |text: &str| !text.starts_with('+') && text.parse::<u16>().is_ok();
    match text.split_once('-') {
        None => port(text),
        Some(("", to)) => port(to),
        Some((from, "")) => port(from),
        Some((from, to)) => port(from) && port(to),
    }
}

/// `address [ "/" mask ] [ ":" [ portrange ] ]`. An IPv6 address or mask is in
/// square brackets (A.2).
pub(crate) fn valid_ip_address(text: &str) -> bool {
    fn address(text: &str) -> Option<&str> {
        if let Some(rest) = text.strip_prefix('[') {
            let (address, rest) = rest.split_once(']')?;
            return address.parse::<std::net::Ipv6Addr>().is_ok().then_some(rest);
        }
        let end = text.find(['/', ':']).unwrap_or(text.len());
        text[..end].parse::<std::net::Ipv4Addr>().is_ok().then_some(&text[end..])
    }
    let Some(mut rest) = address(text) else { return false };
    if let Some(mask) = rest.strip_prefix('/') {
        match address(mask) {
            Some(after) => rest = after,
            None => return false,
        }
    }
    match rest.strip_prefix(':') {
        Some(ports) => ports.is_empty() || valid_ports(ports),
        None => rest.is_empty(),
    }
}

/// `hostname [ ":" portrange ]`. The first label can be `*` (A.2).
pub(crate) fn valid_dns_name(text: &str) -> bool {
    let (host, ports) = match text.split_once(':') {
        Some((host, ports)) => (host, Some(ports)),
        None => (text, None),
    };
    let host = host.strip_suffix('.').unwrap_or(host);
    let labels = host.strip_prefix("*.").unwrap_or(host);
    // `toplabel = alpha | alpha *( alphanum | "-" ) alphanum` (RFC 2396,
    // 3.2.2). An IPv4 address is therefore not a host name.
    let top = labels.rsplit('.').next().unwrap_or_default();
    labels.split('.').all(valid_label)
        && top.starts_with(|first: char| first.is_ascii_alphabetic())
        && ports.is_none_or(valid_ports)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(text: &str) -> X500Name {
        X500Name::parse(text).unwrap_or_else(|| panic!("{text} should be a name"))
    }

    #[test]
    fn names_compare_as_the_rfcs_say() {
        assert!(name("CN=Steve Kille,O=Isode Limited,C=GB").same(&name("cn=steve  kille, o=Isode limited; c=gb")));
        assert!(name("OU=Sales+CN=J. Smith,O=W").same(&name("CN=J. Smith+OU=Sales,O=W")));
        assert!(name(r#"O="Sue, Grabbit and Runn",C=GB"#).same(&name(r"O=Sue\2C Grabbit and Runn,C=GB")));
        assert!(name("CN= \"a, b\" , O=\"\"").same(&name("CN=a\\, b,O=")));
        assert!(name("2.5.4.3=x").same(&name("CN=x")));
        assert!(!name("CN=a,O=b").same(&name("O=b,CN=a")));
    }

    /// RFC 2253, 2.4 and 4.
    #[test]
    fn a_value_in_hexadecimal_is_the_value_it_encodes() {
        for (first, second) in [
            ("cn=#0c0161", "cn=a"),
            ("CN = #0C0141 ,o=b", "cn=a,O=B"),
            ("2.5.4.3=#130161+ou=#1e020062", "ou=b+cn=a"),
            ("cn=#0c03206120", "cn=a"),
            ("cn=#0c00", "cn="),
            ("cn=#04024869", "cn=#04024869"),
            ("cn=#0401FF", "cn=#0401ff"),
            ("cn=\\#0c0161", "cn=\"#0c0161\""),
        ] {
            assert!(name(first).same(&name(second)), "{first} {second}");
        }
        for (first, second) in [
            ("cn=#0c0161", "cn=\\#0c0161"),
            ("cn=#040161", "cn=\\#040161"),
            ("cn=#040161", "cn=\"#040161\""),
            ("cn=#040161", "cn=a"),
            ("cn=#040161", "cn=040161"),
            ("cn=#020101", "cn=#0401ff"),
        ] {
            assert!(!name(first).same(&name(second)), "{first} {second}");
        }
        for wrong in [
            "cn=#",
            "cn=#x",
            "cn=#0c016",
            "cn=#0c01 61",
            "cn=#0c0161#",
            "cn=#0c0161 ou=b",
            "cn=#0c0161\\,",
            "cn=# 0c0161",
            "cn=#0c0261",
        ] {
            assert!(X500Name::parse(wrong).is_none(), "{wrong}");
        }
    }

    /// RFC 2253, 4 only allows plain spaces before and after a value. If a
    /// common name starts with other white space and a `#`, libraries write the
    /// `#` without escaping it.
    #[test]
    fn other_white_space_before_a_number_sign_makes_a_text() {
        assert!(name("cn=  #0c0161  ").same(&name("cn=a")));
        for space in ["\u{a0}", "\u{2028}", "\t", "\n", "\u{3000}"] {
            let before = name(&format!("cn={space}#0c0161"));
            assert!(!before.same(&name("cn=a")), "{space:?}");
            assert!(before.same(&name("cn=\\#0c0161")), "{space:?}");
            assert!(!name(&format!("cn= {space} #0c0161,o=b")).same(&name("cn=a,o=b")), "{space:?}");
            assert!(X500Name::parse(&format!("cn=#0c0161{space}")).is_none(), "{space:?}");
            assert!(X500Name::parse(&format!("cn=#0c0161{space},o=b")).is_none(), "{space:?}");
        }
    }

    #[test]
    fn a_name_matches_its_end_only() {
        let medico = name("O=Medico Corp,C=US");
        assert!(medico.ends(&name("cn=John Smith,o=Medico Corp, c=US")));
        assert!(!medico.ends(&name("cn=John Smith,o=Medico Corp, c=US,dc=x")));
        for wrong in [
            "John Smith",
            "CN=a,",
            "CN=\"a",
            "=a",
            "CN=a\\",
            "CN=\"a\"b",
            "CN=a\"b\"",
            "CN=\"a\"\"b\"",
            "CN=\"a\"\\,",
            "CN=\"\"\"\"",
        ] {
            assert!(X500Name::parse(wrong).is_none(), "{wrong}");
        }
    }

    #[test]
    fn a_plain_value_is_read_as_any_other() {
        let mut random = crate::generate::Random(9);
        for _ in 0..20_000 {
            let letters = ["a", "B", "-", "=", " ", ",", ";", "+", "\"", "\\", "<", "é"];
            let text: String = (0..random.below(6)).map(|_| random.pick(&letters)).collect();
            let (mut rest, mut same) = (&*text, &*text);
            let read = read_value(&mut rest).map(|(value, end)| (value.into_owned(), end));
            assert_eq!(read, read_any_value(&mut same), "{text:?}");
            assert!(read.is_none() || rest == same, "{text:?}");
        }
    }

    #[test]
    fn mail_addresses_match_by_domain() {
        let address = |text| Rfc822Name::parse(text).unwrap();
        assert!(address("Anderson@sun.com").matches("Anderson@SUN.COM"));
        assert!(!address("anderson@sun.com").matches("Anderson@sun.com"));
        assert!(address("Baxter@SUN.COM").matches("sun.com"));
        assert!(!address("Anderson@east.sun.com").matches("sun.com"));
        assert!(address("Anderson@east.sun.com").matches(".east.sun.com"));
        assert!(address("anne.anderson@ISRG.EAST.SUN.COM").matches(".east.sun.com"));
        assert!(!address("Anderson@northeast.sun.com").matches(".east.sun.com"));
        assert!(!address("a@b").matches("."));
        assert!(!address("Anderson@sun.com").matches(".east.sun.com"));
        assert!(!address("a@[10.0.0.1]").matches(".0.0.1]"));
        assert!(address("a@[10.0.0.1]").matches("[10.0.0.1]"));
        assert!(Rfc822Name::parse("nobody").is_none());
    }

    /// Core spec A.2 refers to RFC 2821, 4.1.2.
    #[test]
    fn an_address_is_a_mailbox() {
        for right in [
            "a@b",
            "a.b@c",
            "a+b@c-d.e",
            "a/b=c@d",
            "a!#$%&'*+-/=?^_`{|}~@b",
            "a@1.2.3.4",
            "\"\"@b",
            "\"a b\"@c.d",
            "\"a@b\"@c",
            "\"a\\\"b\"@c",
            "\"a\\\\\"@c",
            "a@[10.0.0.1]",
            "a@[IPv6:::1]",
            "a@[ipv6:2001:db8::1]",
        ] {
            assert!(Rfc822Name::parse(right).is_some(), "{right}");
        }
        for wrong in [
            "a@evil.com/.good.com",
            "a@evil.com;.good.com",
            "a@evil.com?.good.com",
            "a@x,.good.com",
            "a@x>.good.com",
            "(a@evil.com).good.com",
            "<evil.com>@good.com",
            "a,b;c@good.com",
            "a@evil.com,b@good.com",
            "\"@good.com",
            "\"a\"b\"@c",
            "\"a\\\"@c",
            "\"a\"b@c",
            "\"a\tb\"@c",
            "a b@c",
            "a..b@c",
            ".a@c",
            "a.@c",
            "@b",
            "a@",
            "a@b@c",
            "a@b..c",
            "a@.b",
            "a@b.",
            "a@-b",
            "a@b-",
            "a@b_c",
            "a@b (c)",
            "a@b c",
            " a@b",
            "a@[]",
            "a@[1.2.3]",
            "a@[1.2.3.256]",
            "a@[1.2.3.4",
            "a@[::1]",
            "a@[IPv6:1.2.3.4]",
            "a@[IPv6:fe80::1%eth0]",
            "a@[x:y]",
            "a@[IPv4:::1]",
            "a@[é]",
            "é@b",
            "a@é.c",
        ] {
            assert!(Rfc822Name::parse(wrong).is_none(), "{wrong}");
        }
    }

    #[test]
    fn addresses_have_masks_and_ports() {
        for right in ["10.0.0.1", "10.0.0.0/255.0.0.0", "10.0.0.1:80-", "[::1]/[ffff::]:-90", "10.0.0.1:"] {
            assert!(valid_ip_address(right), "{right}");
        }
        for wrong in ["10.0.0", "::1", "10.0.0.1/8", "10.0.0.1:a", "[::1"] {
            assert!(!valid_ip_address(wrong), "{wrong}");
        }
        assert!(valid_dns_name("*.example.com:80-90") && valid_dns_name("example.com"));
        for right in ["a.b1", "1.a", "1.b-2.c3", "a.b.", "*.a:80-", "x--y"] {
            assert!(valid_dns_name(right), "{right}");
        }
        for wrong in ["1", "a.1b", "a.1", "a.1b.", "*.1b", "1.2.3.4", "a.1b:80", "*", "*.", "."] {
            assert!(!valid_dns_name(wrong), "{wrong}");
        }
        assert!(!valid_dns_name("a.*.com") && !valid_dns_name("example.com:x") && !valid_dns_name(""));
    }
}
