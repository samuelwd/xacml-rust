//! Functions that this repository's tests and fuzz targets share. They aren't
//! part of the API.

use crate::xml::XACML;

#[cfg(feature = "json")]
mod json;
#[cfg(feature = "json")]
pub(crate) use json::compare_requests;
#[cfg(feature = "json")]
pub use json::{compare_with_json, request_as_json};

/// The names of XML attributes that XACML defines.
const NAMES: [&str; 26] = [
    "AdviceId",
    "AppliesTo",
    "AttributeId",
    "Category",
    "CombinedDecision",
    "ContextSelectorId",
    "DataType",
    "EarliestVersion",
    "Effect",
    "FulfillOn",
    "FunctionId",
    "IncludeInResult",
    "Issuer",
    "LatestVersion",
    "MatchId",
    "MaxDelegationDepth",
    "MustBePresent",
    "ObligationId",
    "Path",
    "PolicyCombiningAlgId",
    "PolicyId",
    "ReturnPolicyIdList",
    "RuleCombiningAlgId",
    "RuleId",
    "Version",
    "XPathCategory",
];

/// Values that are valid for some of these attributes.
const VALUES: [&str; 12] = [
    "Permit",
    "Deny",
    "true",
    "false",
    "1.0",
    "a",
    "//a",
    "http://www.w3.org/2001/XMLSchema#string",
    "urn:oasis:names:tc:xacml:1.0:function:string-equal",
    "urn:oasis:names:tc:xacml:3.0:attribute-category:action",
    "urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:permit-overrides",
    "urn:oasis:names:tc:xacml:3.0:policy-combining-algorithm:permit-overrides",
];

/// Returns the local name of an element, and the document with one more
/// attribute on that element. The new attribute has a name that XACML defines,
/// but with a namespace prefix, and comes before the other attributes of the
/// start tag.
///
/// A reader must refuse the changed document, or read it with the same meaning
/// as before. Otherwise, the reader ignored the namespace.
///
/// `choice` selects the tag, the name, the value, and the namespace. Returns
/// `None` if the document can't be changed safely, for example if it has
/// content, where any attribute has a meaning.
pub fn with_foreign_attribute(xml: &str, choice: u64) -> Option<(&str, String)> {
    let start = if xml.starts_with("<?xml ") { xml.find("?>")? + 2 } else { 0 };
    let mut tags = Vec::new();
    let mut at = start;
    while let Some(next) = xml[at..].find('<').map(|next| at + next) {
        let rest = &xml[next..];
        at = next + 1;
        if let Some(comment) = rest.strip_prefix("<!--") {
            at = next + 4 + comment.find("-->")?;
        } else if rest.starts_with("<!") || rest.starts_with("<?") {
            return None;
        } else if !rest.starts_with("</") {
            tags.push(at);
        }
    }
    if xml.contains("Content") {
        return None;
    }
    let mut choice = choice;
    let mut below = |end: usize| {
        let chosen = (choice % end as u64) as usize;
        choice /= end as u64;
        chosen
    };
    let namespace = ["urn:example:other", XACML][below(2)];
    let (name, value) = (NAMES[below(NAMES.len())], VALUES[below(VALUES.len())]);
    let tag = *tags.get(below(tags.len().max(1)))?;
    let end = tag + xml[tag..].find(|c: char| c.is_ascii_whitespace() || matches!(c, '/' | '>'))?;
    let (before, after) = xml.split_at(end);
    let local = before[tag..].rsplit(':').next()?;
    Some((local, format!("{before} xmlns:other-s=\"{namespace}\" other-s:{name}=\"{value}\"{after}")))
}
