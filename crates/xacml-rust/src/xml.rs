//! Reading XML documents within limits, and the small helpers both the
//! policy and the request reader use.

use std::collections::HashMap;

use roxmltree::{Document, Node, ParsingOptions};

use crate::datatype::DataType;
use crate::error::{LoadError, LoadErrorKind, quoted};
use crate::extension::{CustomType, find_type};
use crate::names::Parts;
use crate::quick::plain;
use crate::text::Text;
use crate::value::trim;
use crate::xpath::Version;

/// The namespace of a XACML 3.0 document (core spec B.1).
pub(crate) const XACML: &str = "urn:oasis:names:tc:xacml:3.0:core:schema:wd-17";
pub(crate) const XML: &str = "http://www.w3.org/XML/1998/namespace";
/// The namespace of what a document says of its schema.
pub(crate) const XSI: &str = "http://www.w3.org/2001/XMLSchema-instance";

/// The deepest that elements may nest, whatever [`Limits`] says.
pub(crate) const DEEPEST: usize = 400;
/// The deepest that expressions and policies may, which are read, evaluated
/// and freed by functions that call themselves. A thread's stack of 2 MiB
/// holds that many with no optimisation, and not many more.
pub(crate) const DEEPEST_EXPRESSION: usize = 100;

/// The longest namespace name, in bytes. The parser compares the whole names
/// of two namespaces for each pair of attributes with one local name.
pub(crate) const LONGEST_NAMESPACE: usize = 1024;

/// Limits on an XML or JSON document.
///
/// They apply to each policy document and each XML or JSON request, but not to a
/// [`Request`](crate::Request) that you build in Rust. A document that exceeds one
/// is rejected.
///
/// In a JSON request, each value is a node, and objects and arrays are nested like
/// elements. The XML in a `Content` member also counts toward `nodes`, and has the
/// other limits of an XML document.
///
/// | Field | [`Limits::policies`] | [`Limits::requests`] |
/// |---|---|---|
/// | `document_bytes` | 16,777,216 (16 MiB) | 4,194,304 (4 MiB) |
/// | `nodes` | 2,000,000 | 200,000 |
/// | `depth` | 100 | 100 |
/// | `expression_depth` | 100 | 100 |
/// | `attributes` | 64 | 128 |
/// | `namespaces` | 128 | 128 |
///
/// # Examples
///
/// ```
/// use xacml_rust::Limits;
///
/// let mut limits = Limits::requests();
/// limits.document_bytes = 100_000;
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Limits {
    /// Maximum size of the document in bytes.
    pub document_bytes: usize,
    /// Maximum number of XML nodes, including elements, attributes, texts, and
    /// comments. Each part of an X.500 name and each step, predicate, operator,
    /// function call, and literal of an XPath expression also counts as a node.
    ///
    /// Parsing takes up to about 200 bytes of memory for each node.
    pub nodes: u32,
    /// Maximum depth of nested elements. Values above 400 count as 400.
    pub depth: usize,
    /// Maximum depth of nested expressions, and of nested policy sets, including
    /// variable and policy references. Values above 100 count as 100, to prevent
    /// a stack overflow.
    pub expression_depth: usize,
    /// Maximum number of attributes on one element, including namespace
    /// declarations.
    pub attributes: usize,
    /// Maximum number of namespace declarations in scope: on an element and its
    /// ancestors.
    pub namespaces: usize,
}

impl Limits {
    /// Returns the default limits for a policy document.
    pub fn policies() -> Self {
        Limits {
            document_bytes: 16 << 20,
            nodes: 2_000_000,
            depth: 100,
            expression_depth: 100,
            attributes: 64,
            namespaces: 128,
        }
    }

    /// Returns the default limits for an XML or JSON request.
    pub fn requests() -> Self {
        Limits { document_bytes: 4 << 20, nodes: 200_000, attributes: 128, ..Limits::policies() }
    }

    /// With no depth past the deepest that is safe.
    pub(crate) fn within_the_stack(mut self) -> Self {
        self.depth = self.depth.min(DEEPEST);
        self.expression_depth = self.expression_depth.min(DEEPEST_EXPRESSION);
        self
    }
}

/// Parses a document. A DTD is refused, so no entity can be declared and
/// nothing outside the document is ever read.
pub(crate) fn parse<'t>(text: &'t str, limits: &Limits) -> Result<Document<'t>, LoadError> {
    if text.len() > limits.document_bytes {
        let message = format!("a document of {} bytes, over the limit of {}", text.len(), limits.document_bytes);
        return Err(LoadError::new(LoadErrorKind::Limit, message));
    }
    let attributes = check_tags(text, &limits.within_the_stack())?;
    let nodes_limit = limits.nodes.saturating_sub(u32::try_from(attributes).unwrap_or(u32::MAX));
    let options = ParsingOptions { allow_dtd: false, nodes_limit, ..ParsingOptions::default() };
    Document::parse_with_options(text, options).map_err(|error| {
        let kind = match error {
            roxmltree::Error::NodesLimitReached => LoadErrorKind::Limit,
            _ => LoadErrorKind::Xml,
        };
        LoadError { line: Some(error.pos().row), ..LoadError::new(kind, error.to_string()) }
    })
}

/// Reads through the tags of a document before the parser does, and gives the
/// number of attributes.
///
/// The parser compares each attribute with all others of its element, and
/// copies the list of namespaces in force for each element that adds one, so
/// both must be known to be few, and the names of namespaces short. It does so
/// as it reads, long before it knows that a tag has no end, so each limit is
/// looked at within the tag. It reads from the start as this does and stops at
/// the first fault. Where this loses its way, in what is not XML, the parser
/// has stopped, so what is not understood here is left to it.
fn check_tags(text: &str, limits: &Limits) -> Result<usize, LoadError> {
    let refuse = |at: usize, message: String| {
        let line = 1 + text.as_bytes()[..at].iter().filter(|byte| **byte == b'\n').count();
        Err(LoadError { line: u32::try_from(line).ok(), ..LoadError::new(LoadErrorKind::Limit, message) })
    };
    // Where the next of these begins, from `at` on.
    let find = |at: usize, wanted: &str| Some(at + text.get(at..)?.find(wanted)?);
    let find_one = |at: usize, wanted: char| Some(at + text.get(at..)?.find(wanted)?);
    // For each element that is open, the declarations in force within it.
    let mut open: Vec<usize> = Vec::new();
    let mut all = 0;
    let mut at = 0;
    while let Some(start) = find_one(at, '<') {
        let rest = &text[start..];
        let end = if rest.starts_with("<!--") {
            find(start + 4, "-->")
        } else if rest.starts_with("<![CDATA[") {
            find(start + 9, "]]>")
        } else if rest.starts_with("<?") {
            find(start + 2, "?>")
        } else if rest.starts_with("<!") {
            None
        } else if rest.starts_with("</") {
            open.pop();
            find_one(start + 2, '>')
        } else {
            let around = open.last().copied().unwrap_or(0);
            let tag = match Tag::read(text, start, around, limits) {
                Ok(Some(tag)) => tag,
                Ok(None) => return Ok(all),
                Err(message) => return refuse(start, message),
            };
            all += tag.attributes;
            if open.len() >= limits.depth {
                return refuse(start, format!("elements nested deeper than {}", limits.depth));
            }
            if !tag.is_empty {
                open.push(tag.namespaces);
            }
            Some(tag.end)
        };
        let Some(end) = end else { break };
        at = end + 1;
    }
    Ok(all)
}

/// What [`check_tags`] has to know of a start tag.
struct Tag {
    attributes: usize,
    /// Those around it too.
    namespaces: usize,
    /// Whether it is a whole element.
    is_empty: bool,
    /// Where its `>` is.
    end: usize,
}

impl Tag {
    /// Reads the tag that starts here, under elements with so many
    /// namespaces. `None` when it has no end, and an error at the first thing
    /// in it that is over a limit.
    fn read(text: &str, start: usize, namespaces: usize, limits: &Limits) -> Result<Option<Self>, String> {
        let bytes = text.as_bytes();
        let mut tag = Tag { attributes: 0, namespaces, is_empty: false, end: start + 1 };
        // Where the last value ended, after which the next name stands.
        let mut name = tag.end;
        let mut declares = false;
        loop {
            let Some(at) = next(bytes, tag.end, *b">=\"'") else { return Ok(None) };
            tag.end = at;
            match bytes[tag.end] {
                b'>' => {
                    tag.is_empty = bytes[tag.end - 1] == b'/';
                    return Ok(Some(tag));
                }
                b'=' => {
                    tag.attributes += 1;
                    let before = bytes[name..tag.end].trim_ascii_end();
                    let space = before.iter().rposition(u8::is_ascii_whitespace);
                    let last = &before[space.map_or(0, |space| space + 1)..];
                    declares = last == b"xmlns" || last.starts_with(b"xmlns:");
                    tag.namespaces += usize::from(declares);
                    if tag.attributes > limits.attributes {
                        return Err(format!("an element with more than {} attributes", limits.attributes));
                    }
                    if tag.namespaces > limits.namespaces {
                        return Err(format!("an element in more than {} namespaces", limits.namespaces));
                    }
                    name = tag.end + 1;
                }
                quote => {
                    let value = tag.end + 1;
                    let Some(at) = next(bytes, value, [quote]) else { return Ok(None) };
                    if declares && at - value > LONGEST_NAMESPACE {
                        return Err(format!("a namespace name longer than {LONGEST_NAMESPACE} bytes"));
                    }
                    (tag.end, name) = (at, at + 1);
                }
            }
            tag.end += 1;
        }
    }
}

/// Where the next of some bytes is, from `at` on.
fn next<const N: usize>(bytes: &[u8], mut at: usize, stops: [u8; N]) -> Option<usize> {
    loop {
        at += plain(&bytes[at..], stops);
        if stops.contains(bytes.get(at)?) {
            return Some(at);
        }
        // A line end, or the like.
        at += 1;
    }
}

/// The nodes of a document that was read within these limits, its attributes
/// too.
pub(crate) fn count_nodes(document: &Document<'_>, limits: &Limits) -> usize {
    let attributes = check_tags(document.input_text(), limits).unwrap_or(usize::MAX);
    document.descendants().count().saturating_add(attributes)
}

/// The namespaces of a document, each copied once. A long one may be in force
/// at very many elements, which would each read or copy all of it. The parser
/// keeps each of them once, so its address tells it from the others.
pub(crate) struct Namespaces<'a> {
    texts: HashMap<*const u8, (&'a str, Text)>,
    limits: Limits,
    /// The parts that the values of the document may still have, `None` until
    /// one has any.
    parts: Option<Parts>,
}

impl<'a> Namespaces<'a> {
    pub fn new(limits: Limits) -> Self {
        Namespaces { texts: HashMap::new(), limits, parts: None }
    }

    /// Takes the parts that are left, which [`Namespaces::put_parts`] puts
    /// back. Each counts as a node, so there may be as many as the nodes of
    /// the document leave of their limit.
    pub fn take_parts(&mut self, node: Node<'_, '_>) -> Parts {
        self.parts.take().unwrap_or_else(|| {
            let nodes = count_nodes(node.document(), &self.limits);
            Parts::new((self.limits.nodes as usize).saturating_sub(nodes))
        })
    }

    /// Puts parts back, or those of another document, `None` for one that is
    /// new. Gives those that were there.
    pub fn put_parts(&mut self, parts: Option<Parts>) -> Option<Parts> {
        std::mem::replace(&mut self.parts, parts)
    }

    pub fn share(&mut self, uri: &'a str) -> Text {
        match self.texts.get(&uri.as_ptr()) {
            Some((known, text)) if known.len() == uri.len() => text.clone(),
            _ => {
                let text = Text::new(uri);
                self.texts.insert(uri.as_ptr(), (uri, text.clone()));
                text
            }
        }
    }

    /// The namespace of a prefix at an element.
    pub fn of_prefix(&mut self, node: Node<'a, '_>, prefix: &str) -> Option<Text> {
        node.lookup_namespace_uri(Some(prefix)).map(|uri| self.share(uri))
    }
}

pub(crate) fn fail(node: Node<'_, '_>, kind: LoadErrorKind, message: impl Into<Text>) -> LoadError {
    let line = node.document().text_pos_at(node.range().start).row;
    LoadError { line: Some(line), ..LoadError::new(kind, message) }
}

pub(crate) fn syntax(node: Node<'_, '_>, message: impl Into<Text>) -> LoadError {
    fail(node, LoadErrorKind::Syntax, message)
}

/// The element's local name for a message, whatever its namespace.
#[expect(clippy::disallowed_methods, reason = "a message decides nothing")]
pub(crate) fn label<'a>(node: Node<'a, '_>) -> &'a str {
    node.tag_name().name()
}

/// The element's local name, when it is a XACML element.
#[expect(clippy::disallowed_methods, reason = "it looks at the namespace")]
pub(crate) fn name<'a>(node: Node<'a, '_>) -> Result<&'a str, LoadError> {
    match node.tag_name().namespace() {
        Some(XACML) => Ok(node.tag_name().name()),
        other => {
            let other =
                other.map_or_else(|| "no namespace".to_owned(), |other| format!("the namespace {}", quoted(other)));
            Err(syntax(node, format!("<{}> in {other}, not XACML 3.0's", label(node))))
        }
    }
}

/// The child elements of an element that may hold nothing else but space.
pub(crate) fn elements<'a, 'i>(node: Node<'a, 'i>) -> Result<Vec<Node<'a, 'i>>, LoadError> {
    let mut found = Vec::new();
    for child in node.children() {
        if child.is_element() {
            found.push(child);
        } else if child.is_text() && !trim(child.text().unwrap_or_default()).is_empty() {
            return Err(syntax(node, format!("text within <{}>", label(node))));
        }
    }
    Ok(found)
}

/// The value of the attribute that is in no namespace, as the schema has all
/// of XACML's (`attributeFormDefault="unqualified"`). An attribute with a
/// prefix is another one, whatever its local name (Namespaces in XML 1.0,
/// 6.2), even when the prefix is that of XACML's namespace.
#[expect(clippy::disallowed_methods, reason = "it looks at the namespace")]
pub(crate) fn attribute<'a>(node: Node<'a, '_>, name: &str) -> Option<&'a str> {
    node.attributes().find(|one| one.namespace().is_none() && one.name() == name).map(|one| one.value())
}

/// The `xml:id` of an `<Attributes>`, the one attribute of another namespace
/// that the schema names.
#[expect(clippy::disallowed_methods, reason = "it names the namespace")]
pub(crate) fn xml_id<'a>(node: Node<'a, '_>) -> Option<&'a str> {
    node.attribute((XML, "id"))
}

/// Whether this is `xsi:schemaLocation` or `xsi:noNamespaceSchemaLocation`,
/// which any element may have (XML Schema part 1, 2.6.3) and which only say
/// where a schema is.
pub(crate) fn is_schema_hint(namespace: &str, local: &str) -> bool {
    namespace == XSI && matches!(local, "schemaLocation" | "noNamespaceSchemaLocation")
}

/// Refuses an attribute the schema does not give this element: it may mean
/// something to its author that this engine would pass over. That goes for
/// attributes of other namespaces too. In the schema of core spec B.1 only
/// `<AttributeValue>` has an `anyAttribute`, and only `<Attributes>` an
/// `xml:id`, which is `"xml:id"` here.
pub(crate) fn only_attributes(node: Node<'_, '_>, allowed: &[&str]) -> Result<(), LoadError> {
    refuse_attribute(node, |namespace, local| match namespace {
        None => !allowed.contains(&local),
        Some(XML) => local != "id" || !allowed.contains(&"xml:id"),
        Some(other) => !is_schema_hint(other, local),
    })
}

/// Refuses what no attribute of an `<AttributeValue>` may say, which the
/// schema lets have any others: that it is of another type than the schema's,
/// or has no value (`xsi:type`, `xsi:nil`).
pub(crate) fn any_attributes(node: Node<'_, '_>) -> Result<(), LoadError> {
    refuse_attribute(node, |namespace, local| namespace == Some(XSI) && !is_schema_hint(XSI, local))
}

/// Refuses the first attribute that is wrong, by its namespace and name.
#[expect(clippy::disallowed_methods, reason = "it gives the namespace on")]
fn refuse_attribute(node: Node<'_, '_>, is_wrong: impl Fn(Option<&str>, &str) -> bool) -> Result<(), LoadError> {
    let Some(wrong) = node.attributes().find(|one| is_wrong(one.namespace(), one.name())) else { return Ok(()) };
    let namespace = wrong.namespace().map(|uri| format!(" in the namespace {}", quoted(uri))).unwrap_or_default();
    Err(syntax(node, format!("<{}> has the unknown attribute {}{namespace}", label(node), wrong.name())))
}

pub(crate) fn required<'a>(node: Node<'a, '_>, name: &str) -> Result<&'a str, LoadError> {
    attribute(node, name).ok_or_else(|| syntax(node, format!("<{}> has no {name}", label(node))))
}

pub(crate) fn required_boolean(node: Node<'_, '_>, attribute: &str) -> Result<bool, LoadError> {
    match trim(required(node, attribute)?) {
        "true" | "1" => Ok(true),
        "false" | "0" => Ok(false),
        other => Err(syntax(node, format!("{attribute} is {other:?}, not a boolean"))),
    }
}

/// The `DataType` of an element: a built-in one, or one of `types`.
pub(crate) fn data_type(node: Node<'_, '_>, types: &[CustomType]) -> Result<DataType, LoadError> {
    let uri = required(node, "DataType")?;
    find_type(types, uri)
        .ok_or_else(|| fail(node, LoadErrorKind::Unsupported, format!("the data type {uri:?} is not known")))
}

/// All the text of an element that may hold no other element.
pub(crate) fn text_only(node: Node<'_, '_>) -> Result<String, LoadError> {
    let mut text = String::new();
    for child in node.children() {
        if child.is_element() {
            return Err(syntax(node, format!("an element within <{}>", label(node))));
        }
        if child.is_text() {
            text.push_str(child.text().unwrap_or_default());
        }
    }
    Ok(text)
}

/// `<PolicyDefaults>`, `<PolicySetDefaults>` or `<RequestDefaults>`: gives
/// the XPath version that is declared.
pub(crate) fn defaults(node: Node<'_, '_>) -> Result<Option<Version>, LoadError> {
    only_attributes(node, &[])?;
    let children = elements(node)?;
    let [version] = children[..] else {
        return if children.is_empty() { Ok(None) } else { Err(syntax(node, "more than one default")) };
    };
    if name(version)? != "XPathVersion" {
        return Err(syntax(version, "an unknown default"));
    }
    only_attributes(version, &[])?;
    let found = xpath_version(trim(&text_only(version)?));
    found.map(Some).map_err(|error| fail(version, error.kind, error.message))
}

/// The XPath version with this name.
pub(crate) fn xpath_version(uri: &str) -> Result<Version, LoadError> {
    match uri {
        // The second is how XACML 2.0's own schema and the conformance suite
        // write the first.
        "http://www.w3.org/TR/1999/REC-xpath-19991116" | "http://www.w3.org/TR/1999/Rec-xpath-19991116" => {
            Ok(Version::One)
        }
        "http://www.w3.org/TR/2007/REC-xpath20-20070123" => Ok(Version::Two),
        other => Err(LoadError::new(LoadErrorKind::Unsupported, format!("the XPath version {}", quoted(other)))),
    }
}

/// XML 1.0, production 2.
pub(crate) fn is_xml(character: char) -> bool {
    matches!(character, '\t' | '\n' | '\r' | ' '..='\u{FFFD}' | '\u{10000}'..)
}

/// How a byte is written in XML, when not as itself, in content and in
/// attributes alike.
#[inline]
fn escaped(byte: u8) -> Option<&'static str> {
    Some(match byte {
        b'&' => "&amp;",
        b'<' => "&lt;",
        b'>' => "&gt;",
        b'"' => "&quot;",
        b'\t' => "&#9;",
        b'\n' => "&#10;",
        b'\r' => "&#13;",
        _ => return None,
    })
}

/// Gives the text in pieces, escaped for XML.
pub(crate) fn escape(text: &str, mut write: impl FnMut(&str)) {
    let mut from = 0;
    for (at, byte) in text.bytes().enumerate() {
        if let Some(instead) = escaped(byte) {
            write(&text[from..at]);
            write(instead);
            from = at + 1;
        }
    }
    write(&text[from..]);
}

/// How many bytes the text has once it is escaped.
pub(crate) fn escaped_length(text: &str) -> usize {
    text.len() + text.bytes().map(|byte| escaped(byte).map_or(0, |instead| instead.len() - 1)).sum::<usize>()
}

#[cfg(test)]
mod tests;
