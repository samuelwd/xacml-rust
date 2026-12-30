//! Tests what a response has besides the decision: obligations and advice (core
//! spec 7.18). Also tests the XML of a response (5.47 to 5.58) by parsing it.

use roxmltree::{Document, Node};
use xacml_rust::{Attribute, Attributes, DataType, Pdp, Request, Response, StatusCode, Value, category};

use crate::support::{STRING, apply, load, policy, rule, set, string};

/// Returns `<ObligationExpressions>` and `<AdviceExpressions>` with one obligation
/// and one advice each, for the decision `on`.
fn duties(name: &str, on: &str) -> String {
    format!(
        r#"<ObligationExpressions><ObligationExpression ObligationId="do-{name}" FulfillOn="{on}"/>
            </ObligationExpressions><AdviceExpressions><AdviceExpression AdviceId="know-{name}" AppliesTo="{on}"/>
            </AdviceExpressions>"#
    )
}

/// Returns the decision, and the sorted IDs of the obligations and advice.
fn told(xml: &str) -> (String, Vec<String>) {
    let outcome = load(xml).unwrap_or_else(|error| panic!("{error}\n{xml}")).decide(&Request::new()).unwrap();
    let duties = outcome.obligations.iter().chain(&outcome.advice);
    let mut names: Vec<String> = duties.map(|duty| duty.id.to_string()).collect();
    names.sort();
    (outcome.decision.name().to_owned(), names)
}

/// Core spec 7.18: a policy or policy set returns the obligations and advice for
/// its own decision from every child that was evaluated. None of the algorithms
/// here can stop at the first child, because the other decision would take
/// precedence over it (C.2 to C.7).
#[test]
fn the_duties_of_every_child_go_up_with_the_decision() {
    for (combining, on, other) in [
        ("deny-unless-permit", "Deny", "Permit"),
        ("permit-unless-deny", "Permit", "Deny"),
        ("deny-overrides", "Permit", "Deny"),
        ("permit-overrides", "Deny", "Permit"),
    ] {
        let expected = (on.to_owned(), ["do-a", "do-b", "know-a", "know-b"].map(str::to_owned).to_vec());
        let ruled = |name: &str, on: &str| {
            rule(on, "")
                .replace("</Rule>", &(duties(name, on) + "</Rule>"))
                .replace("RuleId=\"", &format!("RuleId=\"{name}-"))
        };
        assert_eq!(told(&policy("p", combining, &(ruled("a", on) + &ruled("b", on)))), expected, "rules, {combining}");
        let held = |name: &str| policy(name, "deny-overrides", &(rule(on, "") + &duties(name, on)));
        assert_eq!(told(&set("s", combining, &(held("a") + &held("b")))), expected, "policies, {combining}");
        // Obligations and advice for the other decision aren't returned (5.39 and
        // 5.40).
        let xml = policy("p", combining, &(rule(on, "") + &duties("a", other)));
        assert_eq!(told(&xml), (on.to_owned(), vec![]), "{combining}");
    }
}

/// Core spec 5.41: an assignment has the `Category` and `Issuer` of its expression,
/// and leaves out each one that the expression doesn't have.
#[test]
fn an_assignment_keeps_its_category_and_issuer() {
    let assignment = |more: &str| {
        format!(
            "<AttributeAssignmentExpression AttributeId=\"a\" {more}>{}</AttributeAssignmentExpression>",
            string("v")
        )
    };
    let duty = format!(
        r#"<ObligationExpressions><ObligationExpression ObligationId="o" FulfillOn="Permit">{}{}
            </ObligationExpression></ObligationExpressions>"#,
        assignment(r#"Category="urn:example:category" Issuer="ada &amp; eve""#),
        assignment("")
    );
    let pdp = load(&policy("p", "deny-overrides", &(rule("Permit", "") + &duty))).unwrap();
    let response = pdp.respond(&Request::new()).unwrap();
    let found = |at: usize| {
        let one = &response.results[0].obligations[0].assignments[at];
        (one.id.to_string(), one.category.as_deref().map(str::to_owned), one.issuer.as_deref().map(str::to_owned))
    };
    let named = Some("urn:example:category".to_owned());
    assert_eq!(found(0), ("a".to_owned(), named, Some("ada & eve".to_owned())));
    assert_eq!(found(1), ("a".to_owned(), None, None));

    let xml = to_xml(&response);
    let document = Document::parse(&xml).unwrap();
    let written = elements(&document, "AttributeAssignment");
    assert_eq!(
        attributes(written[0], &["AttributeId", "Category", "Issuer", "DataType"]),
        ["a", "urn:example:category", "ada & eve", STRING]
    );
    assert_eq!(attributes(written[1], &["AttributeId", "Category", "Issuer", "DataType"]), ["a", "-", "-", STRING]);
    assert_eq!(written[0].text(), Some("v"));
}

fn to_xml(response: &Response) -> String {
    response.to_xml().expect("XML can hold it")
}

fn elements<'a, 'i>(document: &'a Document<'i>, name: &str) -> Vec<Node<'a, 'i>> {
    let is_wanted = |node: &Node<'_, '_>| crate::support::is_xacml(*node, name);
    document.descendants().filter(is_wanted).collect()
}

fn attributes<'a>(node: Node<'a, '_>, names: &[&str]) -> Vec<&'a str> {
    names.iter().map(|name| crate::support::attribute(node, name).unwrap_or("-")).collect()
}

/// Text with characters that XML must escape, used as a value and as an issuer.
const AWKWARD: &str = r#"<a> & "b""#;

/// Core spec 5.46 and 5.48: an attribute in the result is the same as in the
/// request.
#[test]
fn an_attribute_sent_back_keeps_its_issuer() {
    let mut group = Attributes::new(category::SUBJECT);
    for issuer in [Some(AWKWARD), None] {
        let mut attribute = Attribute::new("a", vec![Value::string(AWKWARD)]).unwrap();
        attribute.issuer = issuer.map(Into::into);
        attribute.include_in_result = true;
        group.attributes.push(attribute);
    }
    let mut request = Request::new();
    request.groups.push(group);
    let xml = to_xml(&load(&policy("p", "deny-overrides", "")).unwrap().respond(&request).unwrap());
    let document = Document::parse(&xml).unwrap();
    let written = elements(&document, "Attribute");
    assert_eq!(attributes(written[0], &["AttributeId", "Issuer", "IncludeInResult"]), ["a", AWKWARD, "true"]);
    assert_eq!(attributes(written[1], &["AttributeId", "Issuer", "IncludeInResult"]), ["a", "-", "true"]);
    assert_eq!(elements(&document, "AttributeValue")[0].text(), Some(AWKWARD));
}

/// Core spec 5.58: the status detail has every part of the name of the missing
/// attribute.
#[test]
fn a_missing_attribute_is_named_in_full() {
    let ask = |issuer: &str| {
        let designator = format!(
            r#"<AttributeDesignator Category="urn:example:category" AttributeId="urn:example:id" DataType="{}" {issuer} MustBePresent="true"/>"#,
            DataType::Integer.uri()
        );
        let condition = apply("integer-is-in", &[&crate::support::typed("integer", "1"), &designator]);
        let pdp = load(&policy("p", "deny-overrides", &rule("Permit", &condition))).unwrap();
        let response = pdp.respond(&Request::new()).unwrap();
        assert_eq!(response.results[0].status.code, StatusCode::MissingAttribute);
        to_xml(&response)
    };
    for (issuer, named) in [("Issuer=\"urn:example:issuer\"", "urn:example:issuer"), ("", "-")] {
        let xml = ask(issuer);
        let document = Document::parse(&xml).unwrap();
        let detail = elements(&document, "MissingAttributeDetail");
        assert_eq!(
            attributes(detail[0], &["Category", "AttributeId", "DataType", "Issuer"]),
            ["urn:example:category", "urn:example:id", DataType::Integer.uri(), named]
        );
    }
}

/// Core spec 5.49. The ID of a policy is an `anyURI`, which can contain an
/// ampersand.
#[test]
fn the_ids_of_policies_can_be_read_back() {
    let inner = policy("urn:example:p?a=1&amp;b=2", "deny-overrides", &rule("Permit", ""));
    let pdp = Pdp::builder().root(set("urn:example:s?a=1&amp;b=2", "deny-overrides", &inner)).build().unwrap();
    let mut request = Request::new();
    request.return_policy_ids = true;
    let xml = to_xml(&pdp.respond(&request).unwrap());
    let document = Document::parse(&xml).unwrap();
    for (element, id) in
        [("PolicyIdReference", "urn:example:p?a=1&b=2"), ("PolicySetIdReference", "urn:example:s?a=1&b=2")]
    {
        let written = elements(&document, element);
        assert_eq!(
            (written.len(), written[0].text(), crate::support::attribute(written[0], "Version")),
            (1, Some(id), Some("1.0"))
        );
    }
}
