//! Requests in JSON, by the JSON Profile of XACML 3.0, version 1.1. Section
//! numbers in this file are those of the profile, unless they say otherwise.
//!
//! A request is read in three steps: its values and depth are counted, before
//! anything is made of them; its members are read, each object with the members
//! that the profile gives it and no others, each once; and the parts are made
//! into a [`Request`], by the same functions as those of an XML request.
//!
//! `serde_json` never reads a number here. It would round one, and with its
//! feature `arbitrary_precision`, which any other crate of a build may turn on,
//! it gives a number as an object. So a `Value` is taken as the text it is
//! written in ([`RawValue`]).

mod read;
mod write;

use std::borrow::Cow;
use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::sync::Arc;

use base64::Engine;
use serde_json::value::RawValue;

use crate::content::Content;
use crate::datatype::DataType;
use crate::error::{InvalidValue, LoadError, LoadErrorKind, Status, quoted};
use crate::extension::{CustomType, find_type};
use crate::integer::MAX_DIGITS;
use crate::names::Parts;
use crate::quick::plain;
use crate::request::{Attribute, Attributes, Named, Request, refused};
use crate::text::Text;
use crate::value::{Value, XPathValue};
use crate::xml::{LONGEST_NAMESPACE, Limits, XML, count_nodes, parse, xpath_version};
use crate::xpath::Version;
use read::{AttributeObject, CategoryObject, DocumentObject, Read, Str, XPathObject};

/// A short name, and what it stands for.
type ShortName = (&'static str, &'static str);

/// The short names of the standard categories (4.2.2.1). The last but one is
/// `Codebase` in that table, and `CodeBase` as a member of the request (4.2.1).
pub(crate) const CATEGORIES: [ShortName; 9] = [
    ("Resource", "urn:oasis:names:tc:xacml:3.0:attribute-category:resource"),
    ("Action", "urn:oasis:names:tc:xacml:3.0:attribute-category:action"),
    ("Environment", "urn:oasis:names:tc:xacml:3.0:attribute-category:environment"),
    ("AccessSubject", "urn:oasis:names:tc:xacml:1.0:subject-category:access-subject"),
    ("RecipientSubject", "urn:oasis:names:tc:xacml:1.0:subject-category:recipient-subject"),
    ("IntermediarySubject", "urn:oasis:names:tc:xacml:1.0:subject-category:intermediary-subject"),
    ("CodeBase", CODEBASE),
    ("Codebase", CODEBASE),
    ("RequestingMachine", "urn:oasis:names:tc:xacml:1.0:subject-category:requesting-machine"),
];
const CODEBASE: &str = "urn:oasis:names:tc:xacml:1.0:subject-category:codebase";

/// The namespace that declares namespaces, which no prefix may have
/// (Namespaces in XML 1.0, 3).
const XMLNS: &str = "http://www.w3.org/2000/xmlns/";

/// The white space of JSON (RFC 8259, 2).
const SPACE: [u8; 4] = *b" \t\n\r";

/// The category that a name stands for: a short name's, or the name itself.
fn category(name: &str) -> &str {
    CATEGORIES.iter().find(|entry| entry.0 == name).map_or(name, |entry| entry.1)
}

fn syntax(message: impl Into<Text>) -> LoadError {
    LoadError::new(LoadErrorKind::Syntax, message)
}

impl Request {
    /// Parses a request in the format of the
    /// [JSON Profile](https://docs.oasis-open.org/xacml/xacml-json-http/v1.1/os/xacml-json-http-v1.1-os.html).
    /// It needs the feature `json`.
    ///
    /// For `limits`, pass [`Pdp::request_limits`](crate::Pdp::request_limits) or
    /// [`Limits::requests`]. A value of a [`CustomDataType`](crate::CustomDataType)
    /// is an error. To parse one, use
    /// [`Pdp::request_from_json`](crate::Pdp::request_from_json).
    ///
    /// # Errors
    ///
    /// Returns the [`Status`] for an `Indeterminate` result if:
    ///
    /// - The text isn't valid JSON, or isn't a request of the profile
    /// - An object has an unknown member, or the same member twice
    /// - A value isn't valid for its data type
    /// - It exceeds a limit
    ///
    /// # Examples
    ///
    /// ```
    /// use xacml_rust::{Limits, Request, Value, category};
    ///
    /// let json = r#"{"Request": {"Resource": [{"Attribute": [{"AttributeId": "price", "Value": [10, 12.5]}]}]}}"#;
    /// let request = Request::from_json(json, &Limits::requests()).unwrap();
    /// assert_eq!(request.groups[0].category, category::RESOURCE);
    /// assert_eq!(request.groups[0].attributes[0].values(), [10.0, 12.5].map(Value::Double));
    /// ```
    pub fn from_json(text: &str, limits: &Limits) -> Result<Self, Status> {
        Self::read_json(text, limits, &[])
    }

    /// Reads a document whose values may be of these types too.
    pub(crate) fn read_json(text: &str, limits: &Limits, types: &[CustomType]) -> Result<Self, Status> {
        read(text, limits, types).map_err(refused)
    }
}

fn read(text: &str, limits: &Limits, types: &[CustomType]) -> Result<Request, LoadError> {
    if text.len() > limits.document_bytes {
        let message = format!("a document of {} bytes, over the limit of {}", text.len(), limits.document_bytes);
        return Err(LoadError::new(LoadErrorKind::Limit, message));
    }
    let nodes = count(text, limits)?;
    let Read(DocumentObject { request }) = serde_json::from_str(text).map_err(|error| syntax(error.to_string()))?;
    let Read(read) = request.ok_or_else(|| syntax("a document with no \"Request\""))?;

    // Table 5.
    let xpath = read.xpath_version.as_ref().map(|version| xpath_version(version)).transpose()?;
    let mut reader =
        Reader { limits: *limits, types, parts: Parts::new((limits.nodes as usize).saturating_sub(nodes)), xpath };
    let mut request = Request {
        return_policy_ids: read.return_policy_ids,
        combined_decision: read.combined_decision,
        ..Request::default()
    };
    for (member, Read(group)) in &read.groups {
        request.groups.push(reader.group(*member, group)?);
    }
    if request.groups.is_empty() {
        // 4.2.2.2, and core spec 5.42.
        return Err(syntax("a request with no category"));
    }
    if let Some(Read(several)) = &read.multi_requests {
        let references = several.references.iter().flatten();
        let names = |names: &[Str<'_>]| names.iter().map(|name| Text::new(name)).collect();
        request.references = references.map(|Read(one)| names(one.names.as_deref().unwrap_or_default())).collect();
        if request.references.is_empty() {
            return Err(syntax("\"MultiRequests\" with no \"RequestReference\""));
        }
    }
    Ok(request)
}

/// Counts the values of a document, and refuses too many or too deep a nest.
/// What this misreads is no JSON, and is refused by the parser, which stops at
/// the first fault: up to there this has counted right.
fn count(text: &str, limits: &Limits) -> Result<usize, LoadError> {
    let bytes = text.as_bytes();
    let (mut nodes, mut depth) = (0_usize, 0_usize);
    let mut at = 0;
    while let Some(&byte) = bytes.get(at) {
        at += 1;
        match byte {
            b'"' => at = end_of_string(bytes, at),
            b'{' | b'[' => depth += 1,
            b'}' | b']' => {
                depth = depth.saturating_sub(1);
                continue;
            }
            // The string before it was a name, which is a part of its value.
            b':' => {
                nodes = nodes.saturating_sub(1);
                continue;
            }
            b',' => continue,
            _ if SPACE.contains(&byte) => continue,
            // A number, or a word such as `true`.
            _ => {
                let ends = |byte: &u8| SPACE.contains(byte) || b",:]}[{\"".contains(byte);
                at += bytes[at..].iter().position(ends).unwrap_or(bytes.len() - at);
            }
        }
        nodes += 1;
        if nodes > limits.nodes as usize {
            return Err(LoadError::new(LoadErrorKind::Limit, "nodes limit reached"));
        }
        if depth > limits.depth {
            let message = format!("objects and arrays nested deeper than {}", limits.depth);
            return Err(LoadError::new(LoadErrorKind::Limit, message));
        }
    }
    Ok(nodes)
}

/// Where the string ends whose first character is at `at`.
fn end_of_string(bytes: &[u8], mut at: usize) -> usize {
    while let Some(rest) = bytes.get(at..) {
        at += plain(rest, *b"\"\\") + 1;
        match bytes.get(at - 1) {
            Some(b'"') => return at,
            // Whatever is escaped does not end it.
            Some(b'\\') => at += 1,
            _ => {}
        }
    }
    bytes.len()
}

/// One element of a `Value`.
enum Element<'t> {
    Text(Str<'t>),
    Truth(bool),
    /// As it is written.
    Number(&'t str),
    Object(&'t RawValue),
}

struct Reader<'e> {
    limits: Limits,
    /// Those of the program's own. The profile gives them no short name, and
    /// none is ever inferred (3.3.1).
    types: &'e [CustomType],
    /// The nodes that are left for contents and for the parts of values.
    parts: Parts,
    /// The version that the request declares for its XPath expressions.
    xpath: Option<Version>,
}

impl Reader<'_> {
    /// A Category object (4.2.2), of a member of the request with a short name
    /// if it is not one of `Category`.
    fn group(&mut self, member: Option<ShortName>, group: &CategoryObject<'_>) -> Result<Attributes, LoadError> {
        let id = match (member, &group.id) {
            // "If it is provided the value MUST be the same as the short name of
            // the containing member" (4.2.2.2). One category has two short names
            // (4.2.1 and 4.2.2.1), and each stands for it in either's member.
            (Some((name, uri)), Some(id)) if !CATEGORIES.contains(&(&**id, uri)) => {
                return Err(syntax(format!("the \"CategoryId\" {} within {name:?}, which is {uri}", quoted(id))));
            }
            (Some((_, uri)), _) => uri,
            (None, Some(id)) => category(id),
            (None, None) => return Err(syntax("a category with no \"CategoryId\"")),
        };
        let mut out = Attributes::new(id);
        out.reference = group.reference.as_deref().map(Text::new);
        if let Some(content) = &group.content {
            let read = self.content(content).map_err(|error| within("content of the category", id, error))?;
            out.content = Some(Arc::new(read));
        }
        for Read(attribute) in group.attributes.iter().flatten() {
            self.attribute(attribute, &mut out.attributes)?;
        }
        Ok(out)
    }

    /// 4.2.3. Base64 has no `<`, and no XML is without one.
    fn content(&mut self, text: &str) -> Result<Content, LoadError> {
        let xml = if text.contains('<') { Cow::Borrowed(text) } else { Cow::Owned(decode(text)?) };
        let left = u32::try_from(self.parts.left()).unwrap_or(u32::MAX);
        let limits = Limits { nodes: left, ..self.limits };
        let document = parse(&xml, &limits)?;
        self.parts.take_nodes(count_nodes(&document, &limits));
        // The document itself is what `<Content>` would hold.
        Content::read(document.root())
    }

    /// 4.2.4.
    fn attribute(&mut self, read: &AttributeObject<'_>, out: &mut Vec<Attribute>) -> Result<(), LoadError> {
        let id = read.id.as_ref().ok_or_else(|| syntax("an attribute with no \"AttributeId\""))?;
        let values = self.values(read).map_err(|error| within("attribute", id, error))?;
        let issuer = read.issuer.as_deref().map(Text::new);
        Named { id: Text::new(id), issuer, include_in_result: read.include_in_result }.add(values, out);
        Ok(())
    }

    fn values(&mut self, read: &AttributeObject<'_>) -> Result<Vec<Value>, LoadError> {
        let elements = elements(read.value.ok_or_else(|| syntax("no \"Value\""))?)?;
        if elements.is_empty() {
            // As an <Attribute> with no <AttributeValue> (core spec 5.46).
            return Err(syntax("a \"Value\" with no value"));
        }
        let data = match read.data_type.as_deref() {
            None => inferred(&elements),
            Some(name) => DataType::from_short_name(name).or_else(|| find_type(self.types, name)).ok_or_else(|| {
                LoadError::new(LoadErrorKind::Unsupported, format!("the data type {} is not known", quoted(name)))
            })?,
        };
        let mut out = Vec::with_capacity(elements.len());
        for element in elements {
            out.push(match element {
                // As `value` reads it, which most values need nothing else of.
                Element::Text(text) if data == DataType::String => Value::string(&text),
                element => self.value(element, data)?,
            });
        }
        Ok(out)
    }

    fn value(&mut self, element: Element<'_>, data: DataType) -> Result<Value, LoadError> {
        let value = match (element, data) {
            (Element::Object(object), DataType::XPathExpression) => self.xpath(object),
            (Element::Object(_), _) => Err(syntax("an object that is no \"xpathExpression\" by its \"DataType\"")),
            (_, DataType::XPathExpression) => Err(syntax("an \"xpathExpression\" that is no object")),
            (Element::Text(text), _) => Value::read(data, &text, &mut self.parts).map_err(syntax),
            (Element::Number(text), DataType::Integer) => integer(text, &mut self.parts).map_err(syntax),
            (Element::Number(text), DataType::Double) => Value::parse(data, text).map_err(syntax),
            (Element::Truth(truth), DataType::Boolean) => Ok(Value::Boolean(truth)),
            // An array of several types is one of strings (3.3.2). The text of
            // a number or a Boolean is the one that it has in the document.
            (Element::Number(text), DataType::String) => Ok(Value::string(text)),
            (Element::Truth(truth), DataType::String) => Ok(Value::string(if truth { "true" } else { "false" })),
            (Element::Number(_) | Element::Truth(_), _) => {
                Err(syntax(format!("a number or Boolean for the type {}, which needs a string", data.short_name())))
            }
        };
        if self.parts.ran_out {
            return Err(LoadError::new(
                LoadErrorKind::Limit,
                "the XPaths, X.500 names and exponents have too many parts",
            ));
        }
        match value {
            // 3.3.4, and what is too large or too small for one of the others.
            Ok(Value::Double(number)) if !is_supported(number) => {
                Err(syntax("a double that the JSON Profile does not support: NaN, an infinity, or negative zero"))
            }
            value => value,
        }
    }

    /// 3.3.3.
    fn xpath(&mut self, object: &RawValue) -> Result<Value, LoadError> {
        if self.xpath.is_none() {
            // Table 5: "Mandatory if the XACML request contains XPath expressions".
            return Err(syntax("an XPath expression in a request with no \"XPathVersion\""));
        }
        let Read(read): Read<XPathObject<'_>> = serde_json::from_str(object.get()).map_err(part)?;
        let of = read.category.ok_or_else(|| syntax("an XPath expression with no \"XPathCategory\""))?;
        let path = read.path.ok_or_else(|| syntax("an XPath expression with no \"XPath\""))?;
        let declared = read.namespaces.unwrap_or_default();
        if declared.len() > self.limits.namespaces {
            let message = format!("an XPath expression in more than {} namespaces", self.limits.namespaces);
            return Err(LoadError::new(LoadErrorKind::Limit, message));
        }
        // The default namespace has no prefix. An XPath 1.0 never uses it.
        let mut namespaces: HashMap<Option<&str>, &str> = HashMap::with_capacity(declared.len());
        for Read(one) in &declared {
            let prefix = one.prefix.as_deref();
            let uri =
                one.namespace.as_deref().ok_or_else(|| syntax("a namespace declaration with no \"Namespace\""))?;
            check_namespace(prefix, uri)?;
            match namespaces.entry(prefix) {
                Entry::Occupied(_) => {
                    let which =
                        prefix.map_or_else(|| "the default namespace".into(), |it| format!("the prefix {it:?}"));
                    return Err(syntax(format!("{which} is declared twice")));
                }
                Entry::Vacant(entry) => entry.insert(uri),
            };
        }
        // A document need not declare this one.
        namespaces.entry(Some("xml")).or_insert(XML);
        let find = |prefix: &str| namespaces.get(&Some(prefix)).map(|uri| Text::new(uri));
        XPathValue::new(&path, category(&of), self.xpath, find, &mut self.parts)
            .map(|path| Value::XPathExpression(path.into()))
            .map_err(|error| LoadError::new(LoadErrorKind::Unsupported, error))
    }
}

/// How many zeros of an exponent count as a node of the document. A few bytes
/// of text make thousands of them, which each take time to read, to write and
/// to send. So many are about as long as a node is at its shortest.
const ZEROS_OF_A_NODE: usize = 8;

/// Reads the text of a JSON number that is an integer.
fn integer(text: &str, parts: &mut Parts) -> Result<Value, InvalidValue> {
    if !text.contains(['e', 'E']) {
        return text.parse().map(Value::Integer);
    }
    let (digits, zeros) =
        whole(text).ok_or_else(|| InvalidValue::new(format!("{} is not a value of the type integer", quoted(text))))?;
    // Before a zero is written: an exponent of few digits can ask for more of
    // them than any memory has.
    if zeros >= MAX_DIGITS {
        return Err(InvalidValue::new(format!("{} is an integer of more than {MAX_DIGITS} digits", quoted(text))));
    }
    for _ in 0..zeros / ZEROS_OF_A_NODE {
        parts.take().ok_or("no part is left")?;
    }
    format!("{digits}{:0<zeros$}", "").parse().map(Value::Integer)
}

/// Table 1: an integer is a "JSON number with no fractional portion". JSON has
/// no other mark of one: many programs write a large integer with an exponent.
/// This gives the digits of such a number and how many zeros follow them,
/// `None` for one that is written with a fraction, or that has one by its
/// exponent.
fn whole(number: &str) -> Option<(&str, usize)> {
    let (digits, exponent) = number.split_once(['e', 'E']).unwrap_or((number, ""));
    if digits.contains('.') {
        return None;
    }
    let significant = digits.trim_end_matches('0');
    if significant.is_empty() {
        return Some(("0", 0));
    }
    let own = digits.len() - significant.len();
    let size = exponent.trim_start_matches(['+', '-']).trim_start_matches('0');
    // The digits that no `usize` holds are more than any number may have.
    let size = if size.is_empty() { 0 } else { size.parse().unwrap_or(usize::MAX) };
    let zeros = if exponent.starts_with('-') { own.checked_sub(size)? } else { own.saturating_add(size) };
    Some((significant, zeros))
}

/// Whether JSON may hold this double (3.3.4).
fn is_supported(number: f64) -> bool {
    number.is_finite() && !(number == 0.0 && number.is_sign_negative())
}

/// Says where in the request an error is.
fn within(what: &str, name: &str, error: LoadError) -> LoadError {
    LoadError {
        line: error.line,
        ..LoadError::new(error.kind, format!("the {what} {}: {}", quoted(name), error.message))
    }
}

/// The error of a part that is read by itself, whose place in it says nothing.
fn part(error: serde_json::Error) -> LoadError {
    let message = error.to_string();
    syntax(message.rsplit_once(" at line ").map_or(&*message, |(message, _)| message))
}

/// The value or the values of a `Value`.
fn elements(value: &RawValue) -> Result<Vec<Element<'_>>, LoadError> {
    if !value.get().starts_with('[') {
        return Ok(vec![element(value)?]);
    }
    if let Some(texts) = plain_texts(value.get()) {
        return Ok(texts);
    }
    let values: Vec<&RawValue> = serde_json::from_str(value.get()).map_err(part)?;
    values.into_iter().map(element).collect()
}

/// The values of an array of plain strings alone, as most arrays are. `None`
/// for any other. The text is known to be an array in right JSON, so between
/// two strings there is one comma and white space (RFC 8259, 2 and 5).
fn plain_texts(array: &str) -> Option<Vec<Element<'_>>> {
    let space = |byte: char| matches!(byte, ' ' | '\t' | '\n' | '\r');
    let mut out = Vec::new();
    let mut rest = array.strip_prefix('[')?;
    loop {
        let (text, after) = Str::plain(rest.trim_start_matches(space))?;
        out.push(Element::Text(text));
        match after.trim_start_matches(space).strip_prefix(',') {
            Some(next) => rest = next,
            None => return Some(out),
        }
    }
}

fn element(value: &RawValue) -> Result<Element<'_>, LoadError> {
    let text = value.get();
    Ok(match text.as_bytes().first() {
        Some(b'"') => Element::Text(serde_json::from_str(text).map_err(part)?),
        Some(b't') => Element::Truth(true),
        Some(b'f') => Element::Truth(false),
        Some(b'{') => Element::Object(value),
        Some(b'[') => return Err(syntax("an array within the array of a \"Value\"")),
        // 3.2.4.
        Some(b'n') | None => return Err(syntax("a null, which the JSON Profile does not permit")),
        Some(_) => {
            // 3.3.4: however it is written.
            let digits = text.split(['e', 'E']).next().unwrap_or_default();
            if digits.starts_with('-') && !digits.contains(|digit: char| matches!(digit, '1'..='9')) {
                return Err(syntax("a negative zero, which the JSON Profile does not support"));
            }
            Element::Number(text)
        }
    })
}

/// The type of values with no `DataType` (3.3.1 and 3.3.2).
fn inferred(elements: &[Element<'_>]) -> DataType {
    let all = |is: fn(&Element<'_>) -> bool| elements.iter().all(is);
    if all(|one| matches!(one, Element::Truth(_))) {
        DataType::Boolean
    } else if all(|one| matches!(one, Element::Number(text) if whole(text).is_some())) {
        DataType::Integer
    } else if all(|one| matches!(one, Element::Number(_))) {
        DataType::Double
    } else {
        DataType::String
    }
}

/// What Namespaces in XML 1.0 says of a declaration (2.2 and 3), as the XML
/// parser holds those of a document to it.
fn check_namespace(prefix: Option<&str>, uri: &str) -> Result<(), LoadError> {
    if uri.len() > LONGEST_NAMESPACE {
        let message = format!("a namespace name longer than {LONGEST_NAMESPACE} bytes");
        return Err(LoadError::new(LoadErrorKind::Limit, message));
    }
    let is_right = match prefix {
        // The default namespace has no "Prefix" (3.3.3).
        Some("" | "xmlns") => false,
        Some("xml") => uri == XML,
        Some(_) => !matches!(uri, "" | XML | XMLNS),
        None => !matches!(uri, XML | XMLNS),
    };
    if is_right { Ok(()) } else { Err(syntax(format!("the prefix {prefix:?} for the namespace {}", quoted(uri)))) }
}

/// The document within Base64 (4.2.3.2). It is in UTF-8: one that says it is
/// in another encoding would be read as other characters than it has.
fn decode(text: &str) -> Result<String, LoadError> {
    let unsupported = |message| LoadError::new(LoadErrorKind::Unsupported, message);
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(text)
        .map_err(|error| syntax(format!("neither XML nor Base64: {error}")))?;
    let mut xml = String::from_utf8(bytes).map_err(|_| unsupported("a document that is not in UTF-8"))?;
    if xml.starts_with('\u{feff}') {
        xml.drain(..'\u{feff}'.len_utf8());
    }
    let declaration = xml.strip_prefix("<?xml").and_then(|rest| rest.split_once("?>")).map_or("", |(inside, _)| inside);
    if let Some((_, encoding)) = declaration.split_once("encoding") {
        let quoted = encoding.trim_start().strip_prefix('=').map(str::trim_start).unwrap_or_default();
        let name = quoted.get(1..).and_then(|rest| rest.split(['"', '\'']).next()).unwrap_or_default();
        if !name.eq_ignore_ascii_case("UTF-8") {
            return Err(unsupported("a document that is not in UTF-8"));
        }
    }
    Ok(xml)
}

#[cfg(all(test, feature = "testing"))]
mod tests;
