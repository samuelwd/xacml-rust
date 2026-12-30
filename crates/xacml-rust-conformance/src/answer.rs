//! A `<Response>` in a form that can be compared: every part is canonical text,
//! and lists that have no order in XACML are sorted. IDs and values are in
//! quotation marks with escapes, so that one text can't look like several.

use std::fmt::Write;

use roxmltree::{Document, Node};
use xacml_rust::{DataType, Value};

/// One `<Result>`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Single {
    pub decision: String,
    pub status: String,
    pub attributes: Vec<String>,
    pub obligations: Vec<String>,
    pub advice: Vec<String>,
    pub policies: Vec<String>,
}

/// The parts of a response that the runner compares. The order of the results
/// doesn't matter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    results: Vec<Single>,
}

type Part = (&'static str, fn(&Single) -> String);

const PARTS: [Part; 6] = [
    ("decision", |result| result.decision.clone()),
    ("status", |result| result.status.clone()),
    ("obligations", |result| result.obligations.join("; ")),
    ("advice", |result| result.advice.join("; ")),
    ("attributes", |result| result.attributes.join("; ")),
    ("policy list", |result| result.policies.join("; ")),
];

/// The namespace of every element of XACML 3.0.
const XACML: &str = "urn:oasis:names:tc:xacml:3.0:core:schema:wd-17";

impl Answer {
    /// Reads a `<Response>` document.
    ///
    /// # Errors
    ///
    /// Returns a message if the text isn't an XML `<Response>`, or if a result
    /// can't be read. This doesn't validate the response against the schema.
    pub fn read(xml: &str) -> Result<Self, String> {
        let document = Document::parse(xml).map_err(|error| format!("the response is not XML: {error}"))?;
        let root = document.root_element();
        if !is_xacml(root, "Response") {
            return Err("not a <Response>".into());
        }
        Ok(Answer::of(named(root, "Result").map(single).collect::<Result<_, _>>()?))
    }

    pub(crate) fn of(mut results: Vec<Single>) -> Self {
        results.sort();
        Answer { results }
    }

    /// Returns whether every result is `Indeterminate`.
    pub fn is_indeterminate(&self) -> bool {
        self.results.iter().all(|result| result.decision == "Indeterminate")
    }

    /// Returns the decisions as text to print.
    pub fn decisions(&self) -> String {
        self.join(PARTS[0].1)
    }

    fn join(&self, part: fn(&Single) -> String) -> String {
        self.results.iter().map(part).collect::<Vec<_>>().join(" / ")
    }

    /// Returns the names of the parts that differ, or only `decision` if the
    /// numbers of results differ. The order of the results makes no difference.
    pub fn differences(&self, other: &Self) -> Vec<&'static str> {
        if self.results.len() != other.results.len() {
            return vec!["decision"];
        }
        let of = |answer: &Self, part: &Part| answer.results.iter().map(part.1).collect::<Vec<_>>();
        PARTS.iter().filter(|part| of(self, part) != of(other, part)).map(|part| part.0).collect()
    }

    /// Returns the named parts as text to print.
    pub fn describe(&self, parts: &[&str]) -> String {
        let mut out = String::new();
        for (name, part) in PARTS.iter().filter(|part| parts.contains(&part.0)) {
            let _ = write!(out, "{name} [{}] ", self.join(*part));
        }
        out.trim_end().to_owned()
    }

    /// Returns whether this answer has more `Permit` decisions than the other.
    pub fn over_permits(&self, other: &Self) -> bool {
        let permits = |answer: &Self| answer.results.iter().filter(|result| result.decision == "Permit").count();
        permits(self) > permits(other)
    }
}

fn named<'a, 'i>(node: Node<'a, 'i>, name: &'static str) -> impl Iterator<Item = Node<'a, 'i>> {
    node.children().filter(move |child| is_xacml(*child, name))
}

/// Returns whether a node is an element of the XACML namespace with this name.
#[expect(clippy::disallowed_methods, reason = "it names the namespace")]
pub(crate) fn is_xacml(node: Node<'_, '_>, name: &str) -> bool {
    node.has_tag_name((XACML, name))
}

/// Returns the attribute with this name and no namespace. XACML's own
/// attributes have no namespace.
#[expect(clippy::disallowed_methods, reason = "it looks at the namespace")]
pub(crate) fn attribute<'a>(node: Node<'a, '_>, name: &str) -> Option<&'a str> {
    node.attributes().find(|one| one.namespace().is_none() && one.name() == name).map(|one| one.value())
}

/// Returns the text of an element. `Node::text` also returns the text of a
/// comment, which isn't part of the value.
fn text(node: Node<'_, '_>) -> String {
    node.children().filter(Node::is_text).filter_map(|child| child.text()).collect()
}

/// Returns a text in quotation marks, or `-` if there is none.
pub(crate) fn quoted(text: Option<&str>) -> String {
    text.map_or_else(|| "-".to_owned(), |text| format!("{text:?}"))
}

/// Returns the type and canonical text, so the integers `5` and `+5` compare
/// equal. For XPath, returns the category and the expression with surrounding
/// whitespace removed.
fn value(node: Node<'_, '_>) -> Result<String, String> {
    let uri = attribute(node, "DataType").ok_or("a value with no DataType")?;
    let data_type = DataType::from_uri(uri).ok_or_else(|| format!("the data type {uri}"))?;
    let text = text(node);
    if data_type == DataType::XPathExpression {
        return Ok(format!("xpath({}):{:?}", quoted(attribute(node, "XPathCategory")), text.trim()));
    }
    // Some expected values are invalid for their type, such as the time zones
    // in IIA023. If parsing fails, compare the text after trimming whitespace.
    let canonical = Value::parse(data_type, &text).map_or_else(|_| text.trim().to_owned(), |value| value.to_string());
    Ok(format!("{data_type:?}:{canonical:?}"))
}

fn duties(result: Node<'_, '_>, list: &'static str, item: &'static str, id: &str) -> Result<Vec<String>, String> {
    let mut found = Vec::new();
    for duty in named(result, list).flat_map(|list| named(list, item)) {
        let mut assignments = Vec::new();
        for assignment in named(duty, "AttributeAssignment") {
            let names = ["AttributeId", "Category", "Issuer"].map(|name| quoted(attribute(assignment, name))).join(" ");
            assignments.push(format!("{names} = {}", value(assignment)?));
        }
        assignments.sort();
        found.push(format!("{} {{{}}}", quoted(attribute(duty, id)), assignments.join(", ")));
    }
    found.sort();
    Ok(found)
}

fn single(result: Node<'_, '_>) -> Result<Single, String> {
    let decision = named(result, "Decision").next().map(text).ok_or("a <Result> with no <Decision>")?;
    let status = named(result, "Status").flat_map(|status| named(status, "StatusCode")).next();
    let mut attributes = Vec::new();
    for group in named(result, "Attributes") {
        let category = quoted(attribute(group, "Category"));
        for given in named(group, "Attribute") {
            let id = quoted(attribute(given, "AttributeId"));
            let issuer = quoted(attribute(given, "Issuer"));
            for one in named(given, "AttributeValue") {
                attributes.push(format!("{category} {id} {issuer} = {}", value(one)?));
            }
        }
    }
    attributes.sort();
    let mut policies: Vec<String> = named(result, "PolicyIdentifierList")
        .flat_map(|list| ["PolicyIdReference", "PolicySetIdReference"].map(|name| (list, name)))
        .flat_map(|(list, name)| named(list, name).map(move |policy| (name, policy)))
        .map(|(name, policy)| {
            let version = quoted(attribute(policy, "Version"));
            format!("{name} {:?} {version}", text(policy).trim())
        })
        .collect();
    policies.sort();
    Ok(Single {
        decision: decision.trim().to_owned(),
        status: quoted(status.and_then(|code| attribute(code, "Value"))),
        attributes,
        obligations: duties(result, "Obligations", "Obligation", "ObligationId")?,
        advice: duties(result, "AssociatedAdvice", "Advice", "AdviceId")?,
        policies,
    })
}
