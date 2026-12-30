//! Writes an XML request in JSON, to compare the JSON reader with the XML
//! reader. The JSON is created from the XML document itself, not from what the
//! XML reader returned.

use base64::Engine;
use roxmltree::{Document, Node};
use serde_json::value::RawValue;

use crate::datatype::DataType;
use crate::error::StatusCode;
use crate::extension::CustomType;
use crate::json::CATEGORIES;
use crate::request::Request;
use crate::value::{Value, trim};
use crate::xml::{
    Limits, any_attributes, attribute, elements, escape, name, only_attributes, required_boolean, text_only, xml_id,
};

/// The different ways to write the same request. Each bit selects one of them.
#[derive(Clone, Copy)]
struct Style(u64);

impl Style {
    fn is(self, bit: u32) -> bool {
        self.0 >> bit & 1 == 1
    }

    /// Omits the `DataType` where it can be inferred.
    fn infers(self) -> bool {
        self.is(0)
    }

    fn has_short_types(self) -> bool {
        self.is(1)
    }

    /// Uses members such as `AccessSubject`, if that doesn't change the order.
    fn has_short_members(self) -> bool {
        self.is(2)
    }

    fn has_short_categories(self) -> bool {
        self.is(3)
    }

    fn has_base64(self) -> bool {
        self.is(4)
    }

    /// Writes every character as a `\u` escape.
    fn escapes_all(self) -> bool {
        self.is(5)
    }

    /// Writes a single value without an array.
    fn has_single_values(self) -> bool {
        self.is(6)
    }

    fn omits_defaults(self) -> bool {
        self.is(7)
    }

    /// Writes every integer with an exponent.
    fn has_exponents(self) -> bool {
        self.is(8)
    }

    /// Writes an integer. `text` must have no exponent.
    fn integer(self, text: String) -> String {
        if !self.has_exponents() {
            return text;
        }
        match text.trim_end_matches('0') {
            "" => "0E+7".to_owned(),
            digits if digits.len() == text.len() => format!("{text}00e-2"),
            digits => format!("{digits}e{}", text.len() - digits.len()),
        }
    }

    fn text(self, text: &str) -> String {
        if self.escapes_all() {
            let units: String = text.encode_utf16().map(|unit| format!("\\u{unit:04x}")).collect();
            return format!("\"{units}\"");
        }
        serde_json::to_string(text).expect("a string is JSON")
    }

    fn category(self, uri: &str) -> String {
        let short = CATEGORIES.iter().find(|entry| entry.1 == uri && self.has_short_categories());
        self.text(short.map_or(uri, |entry| entry.0))
    }
}

/// Parses an XML request and the same request in JSON. Returns the JSON, or
/// `None` if the document can't be written in JSON, for example because it
/// isn't a request.
///
/// `choice` selects how the JSON is written. Each of its lowest nine bits is
/// one option, which may have no effect on a particular request.
///
/// # Errors
///
/// Returns a message if the two results differ. If both readers refuse the
/// request, the results count as the same, even if the errors are different.
/// It's also not an error if only one reader refuses the request because of a
/// double that the JSON Profile doesn't support, or a limit that counts
/// differently in the two formats.
pub fn compare_with_json(xml: &str, limits: &Limits, choice: u64) -> Result<Option<String>, String> {
    compare_requests(xml, limits, &[], choice)
}

pub(crate) fn compare_requests(
    xml: &str,
    limits: &Limits,
    types: &[CustomType],
    choice: u64,
) -> Result<Option<String>, String> {
    let Some(json) = request_as_json(xml, choice) else { return Ok(None) };
    let (of_xml, of_json) = (Request::read(xml, limits, types), Request::read_json(&json, limits, types));
    let is_same = match (&of_xml, &of_json) {
        (Ok(one), Ok(other)) => format!("{one:?}") == format!("{other:?}"),
        (Err(_), Err(_)) => true,
        // Section 3.3.4 of the JSON Profile.
        (Ok(request), Err(status)) if has_unsupported_double(request) => status.code == StatusCode::SyntaxError,
        // In JSON, the element in a content also has the namespace declarations
        // from the elements around it, so it can exceed the limit for
        // attributes.
        (Ok(_), Err(status)) if status.message.contains("an element with more than") => true,
        // In XML, the elements around a content count toward the limit for
        // depth.
        (Err(status), Ok(_)) => status.code == StatusCode::ProcessingError,
        (Ok(_), Err(_)) => false,
    };
    match is_same {
        true => Ok(Some(json)),
        false => Err(format!("in XML: {of_xml:#?}\nin JSON: {of_json:#?}\n{xml}\n{json}")),
    }
}

fn has_unsupported_double(request: &Request) -> bool {
    let mut values = request.groups.iter().flat_map(|group| &group.attributes).flat_map(|one| one.values());
    values.any(|value| matches!(value, Value::Double(one) if !one.is_finite() || one.to_bits() == (-0.0_f64).to_bits()))
}

/// Writes an XML request in JSON. Returns `None` if the document can't be
/// written in JSON: if it isn't valid XML, isn't a request, or has a part that
/// XACML doesn't define.
pub fn request_as_json(xml: &str, choice: u64) -> Option<String> {
    let style = Style(choice);
    let document = Document::parse(xml).ok()?;
    let root = document.root_element();
    if name(root).ok()? != "Request" {
        return None;
    }
    only_attributes(root, &["ReturnPolicyIdList", "CombinedDecision"]).ok()?;
    let mut members = Vec::new();
    for flag in ["ReturnPolicyIdList", "CombinedDecision"] {
        let value = required_boolean(root, flag).ok()?;
        if value || !style.omits_defaults() {
            members.push(format!("{}:{value}", style.text(flag)));
        }
    }
    let (mut groups, mut references, mut version) = (Vec::new(), None, None);
    let children = elements(root).ok()?;
    let last = children.len().saturating_sub(1);
    for (at, child) in children.into_iter().enumerate() {
        match name(child).ok()? {
            "RequestDefaults" if at == 0 => {
                only_attributes(child, &[]).ok()?;
                version = match elements(child).ok()?[..] {
                    [] => None,
                    [one] if name(one).ok()? == "XPathVersion" => {
                        only_attributes(one, &[]).ok()?;
                        Some(trim(&text_only(one).ok()?).to_owned())
                    }
                    _ => return None,
                };
            }
            "Attributes" => groups.push(group(child, style)?),
            "MultiRequests" if at == last => references = Some(multi_requests(child, style)?),
            _ => return None,
        }
    }
    // The JSON Profile requires this member if there is an XPath expression.
    // XML doesn't.
    let default = "http://www.w3.org/TR/1999/REC-xpath-19991116";
    let version = version.or_else(|| groups.iter().any(|group| group.has_xpath).then(|| default.to_owned()));
    members.extend(version.map(|version| format!("{}:{}", style.text("XPathVersion"), style.text(&version))));
    members.extend(in_members(&groups, style));
    members.extend(references);
    Some(format!("{{\"Request\":{{{}}}}}", members.join(",\r\n\t ")))
}

/// Returns whether a category is the same text as one of the short names. JSON
/// can't express such a category, because the text stands for another category
/// there.
fn is_short(category: &str) -> bool {
    CATEGORIES.iter().any(|entry| entry.0 == category)
}

struct Group {
    /// `None` if the document has no category. The JSON then has none either.
    category: Option<String>,
    /// All members except the category.
    members: Vec<String>,
    has_xpath: bool,
}

/// Writes the groups as members of the request. The results are in the order of
/// the groups, so groups can only share a member if they are next to each
/// other.
fn in_members(groups: &[Group], style: Style) -> Vec<String> {
    let member =
        |group: &Group| CATEGORIES.iter().find(|entry| Some(entry.1) == group.category.as_deref()).map(|entry| entry.0);
    let mut runs: Vec<(Option<&str>, Vec<String>)> = Vec::new();
    for group in groups {
        let member = if style.has_short_members() { member(group) } else { None };
        let mut members = group.members.clone();
        // In a member with a short name, `CategoryId` is optional. If it's
        // there, it has that short name.
        if let Some(category) = &group.category
            && (member.is_none() || style.has_short_categories())
        {
            members.push(format!("{}:{}", style.text("CategoryId"), style.category(category)));
        }
        let object = format!("{{{}}}", members.join(", "));
        match runs.last_mut() {
            Some((last, objects)) if *last == member => objects.push(object),
            _ => runs.push((member, vec![object])),
        }
    }
    let is_split = runs.iter().enumerate().any(|(at, run)| runs[..at].iter().any(|other| other.0 == run.0));
    if is_split {
        return in_members(groups, Style(style.0 & !(1 << 2)));
    }
    runs.iter()
        .map(|(member, objects)| format!("{}:[{}]", style.text(member.unwrap_or("Category")), objects.join(",")))
        .collect()
}

fn multi_requests(node: Node<'_, '_>, style: Style) -> Option<String> {
    only_attributes(node, &[]).ok()?;
    let mut references = Vec::new();
    for reference in elements(node).ok()? {
        if name(reference).ok()? != "RequestReference" {
            return None;
        }
        only_attributes(reference, &[]).ok()?;
        let mut names = Vec::new();
        for one in elements(reference).ok()? {
            if name(one).ok()? != "AttributesReference" {
                return None;
            }
            only_attributes(one, &["ReferenceId"]).ok()?;
            names.push(style.text(attribute(one, "ReferenceId")?));
        }
        references.push(format!("{{\"ReferenceId\":[{}]}}", names.join(",")));
    }
    Some(format!("\"MultiRequests\":{{\"RequestReference\":[{}]}}", references.join(",")))
}

fn group(node: Node<'_, '_>, style: Style) -> Option<Group> {
    only_attributes(node, &["Category", "xml:id"]).ok()?;
    let category = attribute(node, "Category").map(str::to_owned);
    let mut out = Group { category, members: Vec::new(), has_xpath: false };
    if out.category.as_deref().is_some_and(is_short) {
        return None;
    }
    out.members.extend(xml_id(node).map(|id| format!("\"Id\":{}", style.text(id))));
    let mut attributes = Vec::new();
    for (at, child) in elements(node).ok()?.into_iter().enumerate() {
        match name(child).ok()? {
            "Content" if at == 0 => {
                let content = content(child)?;
                let content = match style.has_base64() {
                    true => base64::engine::general_purpose::STANDARD.encode(content),
                    false => content,
                };
                out.members.push(format!("\"Content\":{}", style.text(&content)));
            }
            "Attribute" => written(child, style, &mut attributes, &mut out.has_xpath)?,
            _ => return None,
        }
    }
    if !attributes.is_empty() || !style.omits_defaults() {
        out.members.push(format!("\"Attribute\":[{}]", attributes.join(",")));
    }
    Some(out)
}

/// Returns the content of `<Content>` as a separate document. Namespaces that
/// are declared around its element and used in the content are added to the
/// element.
fn content(node: Node<'_, '_>) -> Option<String> {
    only_attributes(node, &[]).ok()?;
    let text = node.document().input_text();
    // Around its element, a document can only have white space that is written
    // as such, and not for example as a CDATA section.
    let mut texts = node.children().filter(Node::is_text);
    if texts.any(|one| !text[one.range()].bytes().all(|byte| byte.is_ascii_whitespace())) {
        return None;
    }
    let ([element], Some(first), Some(last)) = (&elements(node).ok()?[..], node.first_child(), node.last_child())
    else {
        return None;
    };
    let tag = &text[element.range()];
    let end = tag.find(|c: char| matches!(c, '/' | '>') || c.is_ascii_whitespace())?;
    let own = names_of_attributes(&tag[end..]);
    let mut declared = String::new();
    for namespace in element.namespaces().filter(|one| one.name() != Some("xml")) {
        let name = namespace.name().map_or_else(|| "xmlns".to_owned(), |prefix| format!("xmlns:{prefix}"));
        // The other namespaces don't belong to the content (see
        // `Content::read`).
        if !own.contains(&&*name) && uses(*element, namespace.name()) {
            declared += &format!(" {name}=\"");
            escape(namespace.uri(), |piece| declared.push_str(piece));
            declared.push('"');
        }
    }
    let at = element.range().start + end;
    Some(format!("{}{declared}{}", &text[first.range().start..at], &text[at..last.range().end]))
}

/// Returns whether the element or anything in it has a name with this prefix.
/// For `None`, returns whether there is an element without a prefix that has a
/// namespace.
#[expect(clippy::disallowed_methods, reason = "names of every namespace count")]
fn uses(element: Node<'_, '_>, prefix: Option<&str>) -> bool {
    let text = element.document().input_text();
    let is_prefixed = |start: usize| {
        let name = &text[start..];
        let end = name.find(|c: char| matches!(c, ':' | '=' | '/' | '>') || c.is_ascii_whitespace());
        end.filter(|end| name[*end..].starts_with(':')).map(|end| &name[..end]) == prefix
    };
    element.descendants().filter(Node::is_element).any(|node| {
        (prefix.is_some() || node.tag_name().namespace().is_some()) && is_prefixed(node.range().start + 1)
            || prefix.is_some() && node.attributes().any(|one| is_prefixed(one.range().start))
    })
}

/// Returns the attribute names of a start tag. `rest` is the tag after its own
/// name.
fn names_of_attributes(mut rest: &str) -> Vec<&str> {
    let mut names = Vec::new();
    while let Some((name, after)) = rest.split_once('=') {
        let after = after.trim_start();
        if name.contains('>') || after.is_empty() {
            break;
        }
        names.push(name.trim());
        rest = after[1..].split_once(&after[..1]).map_or("", |(_, rest)| rest);
    }
    names
}

/// Writes one attribute for each data type among the values, as defined in core
/// spec 7.3.3.
fn written(node: Node<'_, '_>, style: Style, out: &mut Vec<String>, has_xpath: &mut bool) -> Option<()> {
    only_attributes(node, &["AttributeId", "Issuer", "IncludeInResult"]).ok()?;
    let id = attribute(node, "AttributeId");
    let include = required_boolean(node, "IncludeInResult").ok()?;
    let mut types: Vec<(&str, Vec<(String, bool)>)> = Vec::new();
    for value in elements(node).ok()? {
        if name(value).ok()? != "AttributeValue" {
            return None;
        }
        any_attributes(value).ok()?;
        let uri = attribute(value, "DataType")?;
        // Two data types also have an older identifier, which means the same
        // type.
        let uri = DataType::from_uri(uri).map_or(uri, |known| known.uri());
        *has_xpath |= uri == DataType::XPathExpression.uri();
        let json = value_as_json(value, uri, style)?;
        match types.iter_mut().find(|entry| entry.0 == uri) {
            Some((_, values)) => values.push(json),
            None => types.push((uri, vec![json])),
        }
    }
    if types.is_empty() {
        types.push((DataType::String.uri(), Vec::new()));
    }
    for (uri, values) in types {
        let mut members = Vec::from_iter(id.map(|id| format!("{}:{}", style.text("AttributeId"), style.text(id))));
        members.extend(attribute(node, "Issuer").map(|issuer| format!("\"Issuer\":{}", style.text(issuer))));
        if include || !style.omits_defaults() {
            members.push(format!("\"IncludeInResult\":{include}"));
        }
        // A double without a fraction is an integer in JSON. It's only inferred as
        // a double if another value in the array has a decimal point or isn't whole.
        let is_plain = match DataType::from_uri(uri) {
            Some(DataType::Double) => {
                let is_whole = |text: &str| text.parse().is_ok_and(|number: f64| number.fract() == 0.0);
                let has_part = |one: &(String, bool)| one.0.contains('.') || !is_whole(&one.0);
                values.iter().all(|one| one.1) && values.iter().any(has_part)
            }
            _ => values.iter().all(|one| one.1),
        };
        if !(is_plain && style.infers()) {
            let short = DataType::from_uri(uri).filter(|_| style.has_short_types()).map(DataType::short_name);
            members.push(format!("\"DataType\":{}", style.text(short.unwrap_or(uri))));
        }
        let values: Vec<String> = values.into_iter().map(|one| one.0).collect();
        members.push(match &values[..] {
            [one] if style.has_single_values() => format!("\"Value\" : {one}"),
            _ => format!("\"Value\" : [ {} ]", values.join(" , ")),
        });
        out.push(format!("{{{}}}", members.join(",")));
    }
    Some(())
}

/// Returns a value in JSON, and whether it's written in the JSON form of its
/// data type: a string, a number, or a Boolean. The type can then be inferred,
/// except for a double that looks like an integer (see `written`).
fn value_as_json(node: Node<'_, '_>, uri: &str, style: Style) -> Option<(String, bool)> {
    let whole = text_only(node).ok()?;
    let text = trim(&whole);
    let number = |text: &str| {
        let zero = text.starts_with('-') && !text.split(['e', 'E']).next()?.contains(|c| matches!(c, '1'..='9'));
        let is_number = text.starts_with(|c: char| c == '-' || c.is_ascii_digit()) && !zero;
        (is_number && serde_json::from_str::<&RawValue>(text).is_ok()).then(|| text.to_owned())
    };
    let plain = match DataType::from_uri(uri) {
        Some(DataType::String) => return Some((style.text(&whole), true)),
        Some(DataType::Boolean) => matches!(text, "true" | "false").then(|| text.to_owned()),
        Some(DataType::Integer) => {
            number(text).filter(|text| !text.contains(['.', 'e', 'E'])).map(|text| style.integer(text))
        }
        Some(DataType::Double) => number(text),
        Some(DataType::XPathExpression) => return Some((xpath(node, &whole, style)?, false)),
        _ => None,
    };
    let is_plain = plain.is_some();
    Some((plain.unwrap_or_else(|| style.text(&whole)), is_plain))
}

fn xpath(node: Node<'_, '_>, text: &str, style: Style) -> Option<String> {
    let namespaces = node.namespaces().filter(|one| one.name() != Some("xml")).map(|one| {
        let prefix = one.name().map(|prefix| format!("\"Prefix\":{},", style.text(prefix))).unwrap_or_default();
        format!("{{{prefix}\"Namespace\":{}}}", style.text(one.uri()))
    });
    let namespaces = namespaces.collect::<Vec<_>>().join(",");
    let category = attribute(node, "XPathCategory").filter(|category| !is_short(category))?;
    let category = style.category(category);
    Some(format!("{{\"XPathCategory\":{category},\"Namespaces\":[{namespaces}],\"XPath\":{}}}", style.text(text)))
}
