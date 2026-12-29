//! A quick reader of requests in their usual form.
//!
//! It reads a `<Request>` of plain attributes in one pass, with no tree.
//! Whatever else it meets, a fault too, it gives up on, and the whole reader
//! in [`crate::request`] reads the document from the start. So every refusal,
//! and its message, is the whole reader's. What is taken here must be read
//! exactly as it is there: `quick/tests.rs` compares the two.

use std::borrow::Cow;

use crate::datatype::DataType;
use crate::extension::{CustomType, find_type};
use crate::names::Parts;
use crate::request::{Attributes, Named, Request};
use crate::text::Text;
use crate::value::Value;
use crate::xml::{LONGEST_NAMESPACE, Limits, XACML, XML, XSI, is_schema_hint};

/// How deep the elements of a request without content nest.
const DEPTH: usize = 4;
/// The most namespaces, and attributes with them, that the `<Request>` tag may
/// have here. No other tag has as many attributes.
const NAMESPACES: usize = 4;
const ATTRIBUTES: usize = 8;

/// The XML declarations it knows.
const DECLARATIONS: [&str; 5] = [
    r#"<?xml version="1.0" encoding="UTF-8"?>"#,
    r#"<?xml version="1.0" encoding="utf-8"?>"#,
    r#"<?xml version="1.0"?>"#,
    r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>"#,
    r#"<?xml version="1.0" encoding="UTF-8" standalone="no"?>"#,
];

/// How many bytes from the start are plain text: neither one of `stops`, nor a
/// control character. It looks at eight at a time, as one number.
pub(crate) fn plain<const N: usize>(text: &[u8], stops: [u8; N]) -> usize {
    const ONES: u64 = 0x0101_0101_0101_0101;
    const HIGHS: u64 = 0x8080_8080_8080_8080;
    let stops = stops.map(|stop| u64::from(stop) * ONES);
    let (words, rest) = text.as_chunks::<8>();
    let mut at = 0;
    for word in words {
        let word = u64::from_le_bytes(*word);
        // The high bit of a byte is set where taking away more than it has
        // borrows. A borrow can also mark a byte after that one, never one
        // before it, so the first mark is right.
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

/// The references that need no declaration.
const REFERENCES: [(&str, char); 5] = [("&amp;", '&'), ("&lt;", '<'), ("&gt;", '>'), ("&quot;", '"'), ("&apos;", '\'')];

/// The two characters over U+001F that XML does not allow.
fn has_no_character(text: &str) -> bool {
    !text.is_ascii() && text.contains(['\u{FFFE}', '\u{FFFF}'])
}

struct Reader<'t> {
    text: &'t str,
    at: usize,
    /// The nodes as the whole reader counts them.
    nodes: u64,
    most_nodes: u64,
    /// What stands before the name of each element, its colon included.
    prefix: &'t str,
    /// The last `<AttributeValue>` start tag, for the next is mostly the same.
    value_tag: (&'t str, DataType),
    types: &'t [CustomType],
}

/// Reads a request, or gives `None` when the whole reader has to.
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

/// The ASCII characters that a name may begin with, and those that may follow
/// (XML 5th edition, 2.3). Any other is left to the whole reader.
fn begins_name(byte: u8) -> bool {
    byte.is_ascii_alphabetic() || byte == b'_'
}

fn is_of_name(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.')
}

fn is_name(text: &str) -> bool {
    text.bytes().next().is_some_and(begins_name) && text.bytes().all(is_of_name)
}

/// Whether a prefix is another. Two empty ones are not handed to `==`: it
/// would look at the 0 bytes at their address, which is none, and on some
/// processors that takes 100 ns.
fn is_prefix(one: &str, other: &str) -> bool {
    one.len() == other.len() && (one.is_empty() || one == other)
}

/// Notes a namespace, `None` for one that is not plain or is one too many.
/// Gives whether its prefix was declared before.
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

    /// Takes what fits, which may be nothing.
    fn take_while(&mut self, fits: impl Fn(u8) -> bool) -> Option<&'t str> {
        let start = self.at;
        self.at += self.rest().iter().take_while(|byte| fits(**byte)).count();
        self.text.get(start..self.at)
    }

    /// Whether there was any.
    fn skip_space(&mut self) -> bool {
        let start = self.at;
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.at += 1;
        }
        self.at > start
    }

    /// Takes a tag's start, such as `<Attribute` or `</Attribute>`, with the
    /// prefix put in. What follows a start tag's name is not looked at here.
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

    /// Takes the start of the next element within this one, which must have
    /// this name. Gives false at the end of this one.
    #[inline(always)]
    fn child(&mut self, start: &'static str) -> Option<bool> {
        self.nodes += u64::from(self.skip_space());
        if self.rest().starts_with(b"</") {
            return Some(false);
        }
        self.nodes += 1;
        self.tag(start).map(|()| true)
    }

    /// Reads the next attribute of a start tag, as its name and value, or
    /// gives `None` at the tag's end.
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

    /// An attribute's value and the quote after it. Of white space only the
    /// space is taken, for a reader has to change the others.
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

    /// Reads the attributes of a start tag that may have only these, each
    /// once and named as in ` Category="`. Gives their values and whether the
    /// element is an empty one.
    #[inline(always)]
    fn attributes<const N: usize>(&mut self, known: [&'static str; N]) -> Option<([Option<&'t str>; N], bool)> {
        let mut values = [None; N];
        // As they mostly come: in this order, with these quotes.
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

    /// Whether the start tag is a whole element.
    fn tag_end(&mut self) -> Option<bool> {
        let empty = self.take("/").is_some();
        self.take(">")?;
        Some(empty)
    }

    /// The rest of a comment, which may hold no `--` but at its end.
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

    /// The `<Request>` tag with its namespaces. All other elements must have
    /// the prefix that this one has, and may declare nothing.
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
        // The prefix of an `xsi:schemaLocation`, which changes nothing.
        let mut other = None;
        loop {
            // The usual ones, then any.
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

    /// The rest of an `<Attributes>`. `values` is only here to be used again.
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

    /// The values of an `<Attribute>`, one at least.
    fn values(&mut self, values: &mut Vec<Value>) -> Option<()> {
        values.clear();
        loop {
            self.nodes += u64::from(self.skip_space());
            let tag = self.value_tag.0;
            if !tag.is_empty() && self.take(tag).is_some() {
                // Its attribute.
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

    /// An `<AttributeValue>` start tag that is not as the last one: kept for the
    /// next, or its type if it is a whole element. Kept out of the loop above
    /// too, as what it holds would take the registers of the usual value.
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

    /// A value that is no string. Each part of an X.500 name counts as a node.
    /// Kept out of the loop above, which grew slower with it there.
    #[inline(never)]
    fn other_value(&mut self, data_type: DataType, text: &str) -> Option<Value> {
        let left = usize::try_from(self.most_nodes.saturating_sub(self.nodes)).ok()?;
        let mut parts = Parts::new(left);
        let value = Value::read(data_type, text, &mut parts).ok()?;
        self.nodes += (left - parts.left()) as u64;
        Some(value)
    }

    /// The text up to the next tag.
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

    /// Text with nothing in it that has a meaning in XML.
    fn run(&mut self) -> Option<&'t str> {
        let start = self.at;
        loop {
            self.at += plain(self.rest(), *b"<>&");
            // The two control characters that are text as they stand. A
            // carriage return is not, for a reader has to change it.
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
