//! Short ways to write policies, for tests.

use xacml_rust::{Decision, LoadError, Pdp, Request, Value, category};

pub const STRING: &str = "http://www.w3.org/2001/XMLSchema#string";
pub const V1: &str = "urn:oasis:names:tc:xacml:1.0:function:";

/// The namespace of every element of XACML 3.0.
pub const XACML: &str = "urn:oasis:names:tc:xacml:3.0:core:schema:wd-17";

/// Whether this is an element of XACML's with this name.
#[expect(clippy::disallowed_methods, reason = "it names the namespace")]
pub fn is_xacml(node: roxmltree::Node<'_, '_>, name: &str) -> bool {
    node.has_tag_name((XACML, name))
}

/// The attribute of this name that is in no namespace, as XACML's all are.
#[expect(clippy::disallowed_methods, reason = "it looks at the namespace")]
pub fn attribute<'a>(node: roxmltree::Node<'a, '_>, name: &str) -> Option<&'a str> {
    node.attributes().find(|one| one.namespace().is_none() && one.name() == name).map(|one| one.value())
}

/// A policy document; `rest` follows the target.
pub fn policy(id: &str, combining: &str, rest: &str) -> String {
    format!(
        r#"<Policy xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17" PolicyId="{id}" Version="1.0"
            RuleCombiningAlgId="urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:{combining}">
            <Target/>{rest}</Policy>"#
    )
}

pub fn set(id: &str, combining: &str, rest: &str) -> String {
    format!(
        r#"<PolicySet xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17" PolicySetId="{id}" Version="1.0"
            PolicyCombiningAlgId="urn:oasis:names:tc:xacml:3.0:policy-combining-algorithm:{combining}">
            <Target/>{rest}</PolicySet>"#
    )
}

/// A rule with a condition, or with none when it is empty.
pub fn rule(effect: &str, condition: &str) -> String {
    let condition = if condition.is_empty() { String::new() } else { format!("<Condition>{condition}</Condition>") };
    format!(r#"<Rule RuleId="{effect}" Effect="{effect}">{condition}</Rule>"#)
}

pub fn string(value: &str) -> String {
    typed("string", value)
}

pub fn typed(kind: &str, value: &str) -> String {
    format!(r#"<AttributeValue DataType="http://www.w3.org/2001/XMLSchema#{kind}">{value}</AttributeValue>"#)
}

/// The function is one of XACML 1.0's, unless it is a whole URI.
pub fn apply(function: &str, arguments: &[&str]) -> String {
    let uri = if function.starts_with("urn:") { function.to_owned() } else { format!("{V1}{function}") };
    format!(r#"<Apply FunctionId="{uri}">{}</Apply>"#, arguments.concat())
}

/// A bag of the subject's strings.
pub fn subject(id: &str, must_be_present: bool) -> String {
    format!(
        r#"<AttributeDesignator Category="{}" AttributeId="{id}" DataType="{STRING}"
            MustBePresent="{must_be_present}"/>"#,
        category::SUBJECT
    )
}

/// An expression that is "Indeterminate" for every request.
pub fn unknown() -> String {
    apply("string-is-in", &[&string("x"), &subject("never-there", true)])
}

pub fn load(xml: &str) -> Result<Pdp, LoadError> {
    Pdp::builder().root(xml).build()
}

pub fn request(id: &str, values: &[&str]) -> Request {
    Request::new().with(category::SUBJECT, id, values.iter().map(|value| Value::string(value)))
}

pub fn decide(xml: &str, request: &Request) -> Decision {
    let pdp = load(xml).unwrap_or_else(|error| panic!("{error}\n{xml}"));
    pdp.decide(request).expect("within the budget").decision
}

/// What a condition gives: true, false, or `None` for "Indeterminate".
pub fn truth(condition: &str, request: &Request) -> Option<bool> {
    match decide(&policy("p", "deny-overrides", &rule("Permit", condition)), request) {
        Decision::Permit => Some(true),
        Decision::NotApplicable => Some(false),
        _ => None,
    }
}
