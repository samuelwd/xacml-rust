//! A fast reader for requests in their usual form.
//!
//! It reads a `<Request>` with plain attributes in one pass, without building a
//! tree. If it finds anything else, including an error, it stops, and the whole
//! reader in [`crate::request`] reads the document from the start. Every error
//! and its message therefore comes from the whole reader. A document that this
//! reader accepts must give exactly the same request as with the whole reader.
//! `quick/tests.rs` compares the two.

use std::borrow::Cow;

use crate::datatype::DataType;
use crate::extension::{CustomType, find_type};
use crate::names::Parts;
use crate::request::{Attributes, Named, Request};
use crate::text::Text;
use crate::value::Value;
use crate::xml::{LONGEST_NAMESPACE, Limits, XACML, XML, XSI, is_schema_hint};

/// The nesting depth of the elements in a request without content.
const DEPTH: usize = 4;
/// Maximum number of namespaces that the `<Request>` tag can declare here, and
/// maximum number of its attributes, including the declarations. No other tag
/// has as many attributes.
const NAMESPACES: usize = 4;
const ATTRIBUTES: usize = 8;

/// The XML declarations that this reader accepts.
const DECLARATIONS: [&str; 5] = [
    r#"<?xml version="1.0" encoding="UTF-8"?>"#,
    r#"<?xml version="1.0" encoding="utf-8"?>"#,
    r#"<?xml version="1.0"?>"#,
    r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>"#,
    r#"<?xml version="1.0" encoding="UTF-8" standalone="no"?>"#,
];

/// Returns the number of bytes at the start that are neither in `stops` nor
/// below 0x20. It checks eight bytes at a time, as one integer.
pub(crate) fn plain<const N: usize>(text: &[u8], stops: [u8; N]) -> usize {
    const ONES: u64 = 0x0101_0101_0101_0101;
    const HIGHS: u64 = 0x8080_8080_8080_8080;
    let stops = stops.map(|stop| u64::from(stop) * ONES);
    let (words, rest) = text.as_chunks::<8>();
    let mut at = 0;
    for word in words {
        let word = u64::from_le_bytes(*word);
        // The subtraction borrows, and sets the high bit of a byte, if the byte
        // is smaller than the number subtracted from it. A borrow can also mark
        // a later byte by mistake, but never an earlier one, so the first mark
        // is always correct.
        let zero = |word: u64| word.wrapping_sub(ONES) & !word;
        let control = word.wrapping_sub(0x20 * ONES) & !word;
        let marks = stops.iter().fold(control, |marks, stop| marks | zero(word ^ stop)) & HIGHS;
        if marks != 0 {
            return at + marks.trailing_zeros() as usize / 8;
        }
        at += 8;
    }
    let ends = |byte: &u8| *byte < 0x20 || stops.iter().any(|stop| *stop as u8 == *byte);
    at + rest.iter().position(ends).unwrap_or(rest.len())
}

const DEFAULT_NAMESPACE: &str = r#" xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17""#;

/// The entity references that don't need a declaration.
const REFERENCES: [(&str, char); 5] = [("&amp;", '&'), ("&lt;", '<'), ("&gt;", '>'), ("&quot;", '"'), ("&apos;", '\'')];

/// Checks for the two characters above U+001F that XML doesn't allow.
fn has_no_character(text: &str) -> bool {
    !text.is_ascii() && text.contains(['\u{FFFE}', '\u{FFFF}'])
}

struct Reader<'t> {
    text: &'t str,
    at: usize,
    /// The number of nodes so far, counted in the same way as in the whole
    /// reader.
    nodes: u64,
    most_nodes: u64,
    /// The prefix of every element name, including the colon.
    prefix: &'t str,
    /// The last `<AttributeValue>` start tag and its data type. The next tag is
    /// usually the same.
    value_tag: (&'t str, DataType),
    types: &'t [CustomType],
}

/// Reads a request. Returns `None` if the whole reader has to read it.
pub(crate) fn read<'t>(text: &'t str, limits: &Limits, types: &'t [CustomType]) -> Option<Request> {
    let small = limits.depth < DEPTH || limits.attributes < ATTRIBUTES || limits.namespaces < NAMESPACES;
    if text.len() > limits.document_bytes || small {
        return None;
    }
    let mut reader = Reader {
        text,
        at: 0,
        nodes: 1,
        most_nodes: u64::from(limits.nodes),
        prefix: "",
        value_tag: ("", DataType::String),
        types,
    };
    if text.starts_with("<?xml") {
        let declaration = DECLARATIONS.iter().find(|declaration| text.starts_with(**declaration))?;
        reader.at = declaration.len();
    }
    reader.skip_space();
    while reader.take("<!--").is_some() {
        reader.comment()?;
        reader.skip_space();
    }
    let mut request = reader.root()?;
    let mut values = Vec::new();
    while reader.child("<Attributes")? {
        request.groups.push(reader.group(&mut values)?);
    }
    reader.tag("</Request>")?;
    reader.skip_space();
    let whole = reader.at == text.len() && !request.groups.is_empty() && reader.nodes <= reader.most_nodes;
    whole.then_some(request)
}

fn boolean(text: &str) -> Option<bool> {
    match text {
        "true" | "1" => Some(true),
        "false" | "0" => Some(false),
        _ => None,
    }
}

/// The ASCII characters that a name can start with, and those that can follow
/// (XML 5th edition, 2.3). Names with other characters are left to the whole
/// reader.
fn begins_name(byte: u8) -> bool {
    byte.is_ascii_alphabetic() || byte == b'_'
}

fn is_of_name(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.')
}

fn is_name(text: &str) -> bool {
    text.bytes().next().is_some_and(begins_name) && text.bytes().all(is_of_name)
}

/// Returns whether two prefixes are the same. Two empty prefixes aren't
/// compared with `==`, because reading 0 bytes at an address that isn't valid
/// memory can take 100 ns on some processors.
fn is_prefix(one: &str, other: &str) -> bool {
    one.len() == other.len() && (one.is_empty() || one == other)
}

/// Records a namespace declaration. Returns whether the prefix was declared
/// before, or `None` if the declaration isn't a plain one or there are too
/// many.
fn declare<'t>(known: &mut [(&'t str, &'t str)], count: &mut usize, prefix: &'t str, uri: &'t str) -> Option<bool> {
    let twice = known[..*count].iter().any(|known| is_prefix(known.0, prefix));
    if matches!(uri, "" | XML | "http://www.w3.org/2000/xmlns/") || uri.len() > LONGEST_NAMESPACE {
        return None;
    }
    if !(prefix.is_empty() || is_name(prefix)) {
        return None;
    }
    *known.get_mut(*count)? = (prefix, uri);
    *count += 1;
    Some(twice)
}

impl<'t> Reader<'t> {
    fn rest(&self) -> &'t [u8] {
        self.text.as_bytes().get(self.at..).unwrap_or_default()
    }

    fn peek(&self) -> Option<u8> {
        self.text.as_bytes().get(self.at).copied()
    }

    #[inline(always)]
    fn take(&mut self, expected: &str) -> Option<()> {
        self.rest().starts_with(expected.as_bytes()).then(|| self.at += expected.len())
    }

    /// Takes the bytes that fit, which can be none.
    fn take_while(&mut self, fits: impl Fn(u8) -> bool) -> Option<&'t str> {
        let start = self.at;
        self.at += self.rest().iter().take_while(|byte| fits(**byte)).count();
        self.text.get(start..self.at)
    }

    /// Returns whether there was any white space.
    fn skip_space(&mut self) -> bool {
        let start = self.at;
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.at += 1;
        }
        self.at > start
    }

    /// Takes the start of a tag, such as `<Attribute` or `</Attribute>`, with
    /// the prefix inserted. The text after the name of a start tag isn't
    /// checked here.
    #[inline(always)]
    fn tag(&mut self, whole: &'static str) -> Option<()> {
        if self.prefix.is_empty() {
            return self.take(whole);
        }
        let (start, name) = whole.split_at(if whole.as_bytes()[1] == b'/' { 2 } else { 1 });
        self.take(start)?;
        self.take(self.prefix)?;
        self.take(name)
    }

    /// Takes the start of the next child element, which must have this name.
    /// Returns `false` at the end of the parent element.
    #[inline(always)]
    fn child(&mut self, start: &'static str) -> Option<bool> {
        self.nodes += u64::from(self.skip_space());
        if self.rest().starts_with(b"</") {
            return Some(false);
        }
        self.nodes += 1;
        self.tag(start).map(|()| true)
    }

    /// Reads the next attribute of a start tag and returns its name and value.
    /// The inner `None` means that the tag ends here.
    fn attribute(&mut self) -> Option<Option<(&'t str, &'t str)>> {
        let spaced = self.skip_space();
        match self.peek()? {
            b'>' | b'/' => return Some(None),
            first if !spaced || !begins_name(first) => return None,
            _ => {}
        }
        let name = self.take_while(|byte| is_of_name(byte) || byte == b':')?;
        self.take("=")?;
        let quote = self.peek().filter(|quote| matches!(quote, b'"' | b'\''))?;
        self.at += 1;
        self.quoted(quote).map(|value| Some((name, value)))
    }

    /// Reads the value of an attribute and the closing quote. A space is the
    /// only white space that is accepted, because an XML reader has to replace
    /// the others.
    fn quoted(&mut self, quote: u8) -> Option<&'t str> {
        let start = self.at;
        self.at += plain(self.rest(), [b'<', b'&', quote]);
        let value = self.text.get(start..self.at)?;
        if self.peek() != Some(quote) || has_no_character(value) {
            return None;
        }
        self.at += 1;
        Some(value)
    }

    /// Reads the attributes of a start tag. Only the attributes in `known` are
    /// allowed, each at most once. `known` has the usual form of each one, as
    /// in ` Category="`, which is read fastest. Another order and single quotes
    /// are also accepted. Returns the values, and whether the element is empty.
    #[inline(always)]
    fn attributes<const N: usize>(&mut self, known: [&'static str; N]) -> Option<([Option<&'t str>; N], bool)> {
        let mut values = [None; N];
        // The usual form: in this order, with these quotes.
        for (name, value) in known.iter().zip(&mut values) {
            if self.take(name).is_some() {
                *value = Some(self.quoted(b'"')?);
            }
        }
        while let Some((name, value)) = self.attribute()? {
            let at = known.iter().position(|known| known[1..].strip_suffix("=\"") == Some(name))?;
            if values[at].replace(value).is_some() {
                return None;
            }
        }
        self.nodes += values.iter().flatten().count() as u64;
        Some((values, self.tag_end()?))
    }

    /// Reads the end of a start tag. Returns whether the tag is an empty
    /// element.
    fn tag_end(&mut self) -> Option<bool> {
        let empty = self.take("/").is_some();
        self.take(">")?;
        Some(empty)
    }

    /// Reads the rest of a comment, which can only have `--` at its end.
    fn comment(&mut self) -> Option<()> {
        let start = self.at;
        self.at += self.text.get(start..)?.find("--")?;
        let text = self.text.get(start..self.at)?;
        let control = |byte: u8| byte < 0x20 && !matches!(byte, b'\t' | b'\n' | b'\r');
        if text.bytes().any(control) || has_no_character(text) {
            return None;
        }
        self.nodes += 1;
        self.take("-->")
    }

    /// Reads the `<Request>` tag and its namespaces. All other elements must
    /// have the same prefix and can't declare namespaces.
    fn root(&mut self) -> Option<Request> {
        self.take("<")?;
        self.nodes += 1;
        let name = self.take_while(|byte| is_of_name(byte) || byte == b':')?;
        let (prefix, own) = name.split_once(':').unwrap_or(("", name));
        if own != "Request" {
            return None;
        }
        self.prefix = name.strip_suffix(own)?;
        if !(prefix.is_empty() || is_name(prefix)) || self.prefix == ":" {
            return None;
        }
        let (mut return_policy_ids, mut combined_decision) = (None, None);
        let mut declared = [("", ""); NAMESPACES];
        let mut declarations = 0;
        // The prefix of a schema hint such as `xsi:schemaLocation`, which has
        // no effect.
        let mut other = None;
        loop {
            // The usual attributes are checked first, and then any other.
            let twice = if self.take(DEFAULT_NAMESPACE).is_some() {
                declare(&mut declared, &mut declarations, "", XACML)?
            } else if self.take(" ReturnPolicyIdList=\"").is_some() {
                return_policy_ids.replace(boolean(self.quoted(b'"')?)?).is_some()
            } else if self.take(" CombinedDecision=\"").is_some() {
                combined_decision.replace(boolean(self.quoted(b'"')?)?).is_some()
            } else if let Some((name, value)) = self.attribute()? {
                match name.split_once(':') {
                    None if name == "ReturnPolicyIdList" => return_policy_ids.replace(boolean(value)?).is_some(),
                    None if name == "CombinedDecision" => combined_decision.replace(boolean(value)?).is_some(),
                    None if name == "xmlns" => declare(&mut declared, &mut declarations, "", value)?,
                    Some(("xmlns", prefix)) if !matches!(prefix, "" | "xml" | "xmlns") => {
                        declare(&mut declared, &mut declarations, prefix, value)?
                    }
                    Some((prefix, local)) if is_schema_hint(XSI, local) => other.replace(prefix).is_some(),
                    _ => return None,
                }
            } else {
                break;
            };
            if twice {
                return None;
            }
            self.nodes += 1;
        }
        let declared = &declared[..declarations];
        let is_xacml = declared.iter().any(|known| is_prefix(known.0, prefix) && known.1 == XACML);
        let is_hint =
            other.is_none_or(|other| declared.iter().any(|known| is_prefix(known.0, other) && known.1 == XSI));
        if !is_xacml || !is_hint || self.tag_end()? {
            return None;
        }
        Some(Request {
            return_policy_ids: return_policy_ids?,
            combined_decision: combined_decision?,
            ..Request::default()
        })
    }

    /// Reads the rest of an `<Attributes>` element. `values` is a buffer that
    /// is reused.
    fn group(&mut self, values: &mut Vec<Value>) -> Option<Attributes> {
        let ([category], empty) = self.attributes([" Category=\""])?;
        let mut group = Attributes::new(category?);
        if empty {
            return Some(group);
        }
        while self.child("<Attribute")? {
            let ([id, issuer, include], empty) =
                self.attributes([" AttributeId=\"", " Issuer=\"", " IncludeInResult=\""])?;
            let named = Named { id: id?.into(), issuer: issuer.map(Text::from), include_in_result: boolean(include?)? };
            if empty {
                return None;
            }
            self.values(values)?;
            named.add_all(values, &mut group.attributes);
            self.tag("</Attribute>")?;
        }
        self.tag("</Attributes>")?;
        Some(group)
    }

    /// Reads the values of an `<Attribute>`. There must be at least one.
    fn values(&mut self, values: &mut Vec<Value>) -> Option<()> {
        values.clear();
        loop {
            self.nodes += u64::from(self.skip_space());
            let tag = self.value_tag.0;
            if !tag.is_empty() && self.take(tag).is_some() {
                // Counts the `DataType` attribute.
                self.nodes += 1;
            } else if self.rest().starts_with(b"</") {
                return (!values.is_empty()).then_some(());
            } else if let Some(data_type) = self.other_tag()? {
                self.nodes += 1;
                values.push(Value::parse(data_type, "").ok()?);
                continue;
            }
            let start = self.at;
            let text = self.value_text()?;
            self.nodes += 1 + u64::from(self.at > start);
            values.push(match self.value_tag.1 {
                DataType::String => Value::string(&text),
                data_type => self.other_value(data_type, &text)?,
            });
            self.tag("</AttributeValue>")?;
        }
    }

    /// Reads an `<AttributeValue>` start tag that differs from the last one.
    /// Returns the data type if the element is empty. Otherwise, the tag is
    /// stored for the next value. This is a separate function because its
    /// variables would take registers from the usual case in the loop above.
    #[inline(never)]
    fn other_tag(&mut self) -> Option<Option<DataType>> {
        let start = self.at;
        self.tag("<AttributeValue")?;
        let ([uri], empty) = self.attributes([" DataType=\""])?;
        let data_type = find_type(self.types, uri?).filter(|data| *data != DataType::XPathExpression)?;
        if empty {
            return Some(Some(data_type));
        }
        self.value_tag = (self.text.get(start..self.at)?, data_type);
        Some(None)
    }

    /// Parses a value that isn't a string. Each part of an X.500 name counts as
    /// a node. This is a separate function because it made the loop above
    /// slower.
    #[inline(never)]
    fn other_value(&mut self, data_type: DataType, text: &str) -> Option<Value> {
        let left = usize::try_from(self.most_nodes.saturating_sub(self.nodes)).ok()?;
        let mut parts = Parts::new(left);
        let value = Value::read(data_type, text, &mut parts).ok()?;
        self.nodes += (left - parts.left()) as u64;
        Some(value)
    }

    /// Reads the text up to the next tag.
    fn value_text(&mut self) -> Option<Cow<'t, str>> {
        let text = self.run()?;
        if self.peek() != Some(b'&') {
            return Some(Cow::Borrowed(text));
        }
        let mut whole = text.to_owned();
        while self.peek() == Some(b'&') {
            let (name, character) = REFERENCES.iter().find(|(name, _)| self.rest().starts_with(name.as_bytes()))?;
            self.at += name.len();
            whole.push(*character);
            whole.push_str(self.run()?);
        }
        Some(Cow::Owned(whole))
    }

    /// Reads text that has no characters with a meaning in XML.
    fn run(&mut self) -> Option<&'t str> {
        let start = self.at;
        loop {
            self.at += plain(self.rest(), *b"<>&");
            // Tab and newline are the only control characters that are accepted
            // as text. A carriage return isn't, because an XML reader has to
            // replace it.
            if !matches!(self.peek(), Some(b'\t' | b'\n')) {
                break;
            }
            self.at += 1;
        }
        self.text.get(start..self.at).filter(|text| !has_no_character(text))
    }
}

#[cfg(test)]
mod tests;
