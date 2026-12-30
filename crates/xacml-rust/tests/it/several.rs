//! Tests requests for several decisions. `respond` makes each decision, and
//! `decide` refuses the request (Multiple Decision Profile, sections 3 and 5).

use xacml_rust::{
    Attribute, Attributes, DataType, Decision, LookupError, Outcome, Pdp, Request, ResourceHierarchy, Scope,
    StatusCode, Value, category,
};

use crate::support::{apply, policy, request, rule, set, string, subject};

const NODES: [&str; 2] = [
    "urn:oasis:names:tc:xacml:3.0:profile:multiple:content-selector",
    "urn:oasis:names:tc:xacml:3.0:multiple:content-selector",
];
const SCOPE: &str = "urn:oasis:names:tc:xacml:2.0:resource:scope";
const RESOURCE_ID: &str = "urn:oasis:names:tc:xacml:1.0:resource:resource-id";

struct Folders;

impl ResourceHierarchy for Folders {
    fn below(&self, resource: &Value, _: Scope) -> Result<Vec<Value>, LookupError> {
        if *resource == Value::string("top") {
            return Ok(vec!["a".into(), "b".into()]);
        }
        Err("no such folder".into())
    }
}

fn permit_all() -> Pdp {
    Pdp::builder().root(policy("p", "deny-overrides", &rule("Permit", ""))).hierarchy(Folders).build().unwrap()
}

/// Returns a request about a resource with content and these attributes. Each
/// attribute is given by its identifier and the XML inside the `<Attribute>`.
fn about(attributes: &[(&str, String)]) -> Request {
    let attributes: String = attributes
        .iter()
        .map(|(id, value)| format!(r#"<Attribute AttributeId="{id}" IncludeInResult="true">{value}</Attribute>"#))
        .collect();
    let xml = format!(
        r#"<Request xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17" ReturnPolicyIdList="false"
        CombinedDecision="false"><Attributes Category="{}"><Content><r xmlns=""><n/><n/></r></Content>{attributes}
        </Attributes></Request>"#,
        category::RESOURCE
    );
    Request::from_xml(&xml, permit_all().request_limits()).unwrap()
}

fn nodes(path: &str) -> String {
    let resource = category::RESOURCE;
    format!(
        r#"<AttributeValue DataType="urn:oasis:names:tc:xacml:3.0:data-type:xpathExpression" XPathCategory="{resource}">{path}</AttributeValue>"#
    )
}

fn answers(request: &Request) -> (Decision, Vec<Decision>) {
    let pdp = permit_all();
    let several = pdp.respond(request).unwrap().results.iter().map(|one| one.decision).collect();
    (pdp.decide(request).unwrap().decision, several)
}

#[test]
fn decide_refuses_whatever_asks_for_several() {
    use Decision::{Indeterminate, Permit};
    for name in NODES {
        // The request is refused even if the path selects only one node.
        assert_eq!(answers(&about(&[(name, nodes("/r"))])), (Indeterminate, vec![Permit]), "{name}");
        assert_eq!(answers(&about(&[(name, nodes("/r/n"))])), (Indeterminate, vec![Permit, Permit]), "{name}");
        // A value that isn't an XPath expression is an error for `respond`, and
        // `decide` refuses the request because of the attribute's name alone.
        assert_eq!(answers(&about(&[(name, string("/r/n"))])), (Indeterminate, vec![Indeterminate]), "{name}");
    }
    let scoped = |scope: &str| about(&[(SCOPE, string(scope)), (RESOURCE_ID, string("top"))]);
    assert_eq!(answers(&scoped("Immediate")), (Permit, vec![Permit]));
    assert_eq!(answers(&scoped("Children")), (Indeterminate, vec![Permit; 3]));
    assert_eq!(answers(&scoped("Descendants")), (Indeterminate, vec![Permit; 3]));
    assert_eq!(answers(&scoped("immediate")), (Indeterminate, vec![Indeterminate]));
    let uri = r#"<AttributeValue DataType="http://www.w3.org/2001/XMLSchema#anyURI">Children</AttributeValue>"#;
    assert_eq!(answers(&about(&[(SCOPE, uri.into())])), (Indeterminate, vec![Indeterminate]));
    // In another category, the attribute isn't the scope of a resource.
    assert_eq!(answers(&request(SCOPE, &["Children"])), (Permit, vec![Permit]));

    let mut reference = about(&[]);
    reference.groups[0].reference = Some("one".into());
    reference.references = vec![vec!["one".into()]];
    assert_eq!(answers(&reference), (Indeterminate, vec![Permit]));
    // A request for one combined decision is still a request for several.
    let mut combined = about(&[(NODES[0], nodes("/r/n"))]);
    combined.combined_decision = true;
    assert_eq!(answers(&combined), (Indeterminate, vec![Permit]));
}

/// A second selector, scope, or resource identifier is an error. If only the first
/// were used, a resource for which the policy denies could be left out.
#[test]
fn what_may_come_once_is_refused_when_it_comes_twice() {
    let refused = |attributes: &[(&str, String)]| {
        let results = permit_all().respond(&about(attributes)).unwrap().results;
        assert_eq!(results.len(), 1, "{attributes:?}");
        assert_eq!(results[0].decision, Decision::Indeterminate, "{attributes:?}");
        assert_eq!(results[0].status.code, StatusCode::SyntaxError, "{attributes:?}");
        assert_eq!(permit_all().decide(&about(attributes)).unwrap().decision, Decision::Indeterminate);
    };
    for (first, second) in [(0, 0), (0, 1), (1, 0), (1, 1)] {
        refused(&[(NODES[first], nodes("/r")), (NODES[second], nodes("/r/n"))]);
    }
    refused(&[(NODES[0], nodes("/r") + &nodes("/r/n"))]);
    let top = (RESOURCE_ID, string("top"));
    for (first, second) in [("Immediate", "Children"), ("Children", "Immediate"), ("Immediate", "Immediate")] {
        refused(&[(SCOPE, string(first)), (SCOPE, string(second)), top.clone()]);
        refused(&[(SCOPE, string(first) + &string(second)), top.clone()]);
    }
    refused(&[(SCOPE, string("Children")), top.clone(), (RESOURCE_ID, string("a"))]);
    refused(&[(SCOPE, string("Children")), (RESOURCE_ID, string("top") + &string("a"))]);
    refused(&[(SCOPE, string("Children"))]);
}

/// Section 5: an invalid part gives "Indeterminate" for its own result only. The
/// other results are unchanged and in their places.
#[test]
fn a_wrong_part_spoils_its_own_result_alone() {
    use Decision::{Deny, Indeterminate, Permit};
    let condition = apply("string-is-in", &[&string("good"), &subject("team", false)]);
    let xml = policy("p", "deny-unless-permit", &rule("Permit", &condition));
    let pdp = Pdp::builder().root(xml).hierarchy(Folders).build().unwrap();
    let mut request = Request::new();
    for (name, team) in [("a", "good"), ("b", "bad")] {
        let mut group = Attributes::new(category::SUBJECT);
        group.reference = Some(name.into());
        group.attributes.extend(Attribute::new("team", vec![team.into()]));
        request.groups.push(group);
    }
    let decisions = |request: &Request| -> Vec<Decision> {
        pdp.respond(request).unwrap().results.iter().map(|one| one.decision).collect()
    };
    let by = |names: &[&[&str]]| {
        let mut request = request.clone();
        request.references = names.iter().map(|names| names.iter().map(|name| (*name).into()).collect()).collect();
        request
    };
    assert_eq!(
        decisions(&by(&[&["a"], &["none"], &["b"], &["a", "none"], &[]])),
        [Permit, Indeterminate, Deny, Indeterminate, Indeterminate]
    );
    // If two groups have the same name, a reference to the name is invalid.
    let mut same = by(&[&["a"], &["b"]]);
    same.groups.push(same.groups[1].clone());
    assert_eq!(decisions(&same), [Permit, Indeterminate]);

    // By category: the request about one of the resources is invalid.
    let resource = |id: &str| {
        let mut group = Attributes::new(category::RESOURCE);
        group.attributes.extend(Attribute::new(SCOPE, vec!["Children".into()]));
        group.attributes.extend(Attribute::new(RESOURCE_ID, vec![id.into()]));
        group
    };
    let mut both = Request::new();
    both.groups = vec![request.groups[0].clone(), resource("lost"), resource("top")];
    assert_eq!(decisions(&both), [Indeterminate, Permit, Permit, Permit]);
    let first = &pdp.respond(&both).unwrap().results[0];
    assert!(first.status.message.contains("no such folder"), "{}", first.status.message);
}

#[test]
fn the_one_result_is_had_only_when_there_is_one() {
    let pdp = permit_all();
    let one = pdp.respond(&about(&[])).unwrap().single().unwrap();
    assert!(one.is_unconditional_permit());
    let mut several = about(&[]);
    several.groups.push(several.groups[0].clone());
    assert_eq!(pdp.respond(&several).unwrap().single().unwrap_err().count, 2);
    let mut none = pdp.respond(&several).unwrap();
    none.results.clear();
    assert_eq!(none.single().unwrap_err().count, 0);
}

#[test]
fn a_permit_with_an_obligation_is_not_an_unconditional_one() {
    let duty = |kind: &str| {
        let (list, id, on) = match kind {
            "Obligation" => ("Obligation", "ObligationId", "FulfillOn"),
            _ => ("Advice", "AdviceId", "AppliesTo"),
        };
        format!(r#"<{list}Expressions><{list}Expression {id}="tell" {on}="Permit"/></{list}Expressions>"#)
    };
    let outcome = |effect: &str, more: &str| {
        let xml = policy("p", "deny-overrides", &(rule(effect, "") + more));
        Pdp::builder().root(xml).build().unwrap().decide(&Request::new()).unwrap()
    };
    assert!(outcome("Permit", "").is_unconditional_permit());
    assert!(outcome("Permit", &duty("Advice")).is_unconditional_permit(), "advice may be passed over");
    let obliged = outcome("Permit", &duty("Obligation"));
    assert!(obliged.decision == Decision::Permit && !obliged.is_unconditional_permit());
    assert!(!outcome("Deny", "").is_unconditional_permit());
}

/// Core spec 5.48: an "Indeterminate" result also lists the policies that returned
/// Permit or Deny.
#[test]
fn an_indeterminate_answer_lists_the_policies_that_applied() {
    let permits = policy("permits", "deny-overrides", &rule("Permit", ""));
    let fails = policy("fails", "deny-overrides", &rule("Deny", &crate::support::unknown()));
    let pdp = Pdp::builder().root(set("s", "deny-overrides", &(permits + &fails))).build().unwrap();
    let mut request = Request::new();
    request.return_policy_ids = true;
    let outcome = pdp.decide(&request).unwrap();
    assert_eq!(outcome.decision, Decision::Indeterminate);
    assert_eq!(outcome.policies.iter().map(|one| one.id.as_str()).collect::<Vec<_>>(), ["permits"]);
}

#[test]
fn both_ways_give_back_what_asks_to_be_in_the_result() {
    let pdp = permit_all();
    let request = about(&[(RESOURCE_ID, string("top"))]);
    let (decided, answered) = (pdp.decide(&request).unwrap(), pdp.respond(&request).unwrap().single().unwrap());
    for outcome in [decided, answered] {
        assert_eq!(outcome.attributes.len(), 1);
        assert_eq!(outcome.attributes[0].attributes[0].values(), ["top".into()]);
    }
}

/// XML can't represent some characters, which a value that is created in Rust or
/// returned by a provider can have.
#[test]
fn what_xml_cannot_hold_is_not_written() {
    let pdp = permit_all();
    let mut request = Request::new().with(category::SUBJECT, "team", [Value::string("a\u{1}b")]);
    request.groups[0].attributes[0].include_in_result = true;
    let error = pdp.respond(&request).unwrap().to_xml().unwrap_err();
    assert!(error.to_string().contains(r"\u{1}"), "{error}");
    request.groups[0].attributes[0] = Attribute::new("team", vec![Value::string("a\t\u{FFFD}\u{10000}b")]).unwrap();
    request.groups[0].attributes[0].include_in_result = true;
    let xml = pdp.respond(&request).unwrap().to_xml().unwrap();
    assert!(xml.contains("\u{FFFD}\u{10000}b"), "{xml}");
    // A status message is only for people, so the character is replaced there.
    let broken = Request::new().with(category::RESOURCE, SCOPE, [Value::string("\u{1}")]);
    let mut response = pdp.respond(&broken).unwrap();
    response.results[0].status.message = "\u{1}".into();
    assert!(response.to_xml().unwrap().contains('\u{FFFD}'));
}

/// The length of a response is limited, and its text costs steps in the form in
/// which it's written. A short request can have a text of many quotation marks that
/// is repeated in each of a thousand results.
#[test]
fn a_response_has_a_longest_and_counts_as_it_is_written() {
    let ask = |text: &str, budget: u64| {
        let about = about(&[(NODES[0], nodes("//n")), ("note", string(text))]);
        let policy = policy("p", "deny-overrides", &rule("Permit", ""));
        let pdp = Pdp::builder().root(policy).budget(budget).build().unwrap();
        pdp.respond(&about).map(|response| response.to_xml().map(|xml| xml.len() as u64))
    };
    for text in ["&#34;", "&amp;", "e", "&#233;"] {
        let text = text.repeat(100_000);
        let long = ask(&text, u64::MAX).unwrap().unwrap();
        assert!(ask(&text, long / 9).is_err(), "{} takes more than {} steps", &text[..5], long / 9);
        assert!(ask(&text, long / 4).is_ok());
    }
    // There are two results, and each quotation mark takes 6 bytes.
    let quotes = |count: usize| ask(&"\"".repeat(count), u64::MAX).unwrap();
    assert!(quotes(1_390_000).is_ok());
    let error = quotes(1_400_000).unwrap_err();
    assert!(error.to_string().contains("longer than 16777216 bytes"), "{error}");
}

/// A rule that denies the string `urn:secret` doesn't find a URI with the same
/// text.
#[test]
fn resources_below_have_the_type_of_the_resource() {
    struct Below(Vec<Value>);
    impl ResourceHierarchy for Below {
        fn below(&self, _: &Value, _: Scope) -> Result<Vec<Value>, LookupError> {
            Ok(self.0.clone())
        }
    }
    let resource = subject(RESOURCE_ID, false).replace(category::SUBJECT, category::RESOURCE);
    let deny = rule("Deny", &apply("string-is-in", &[&string("urn:secret"), &resource]));
    let policy = policy("p", "deny-overrides", &(deny + &rule("Permit", "")));
    let ask = |below: Vec<Value>, top: Value| {
        let pdp = Pdp::builder().root(&policy).hierarchy(Below(below)).build().unwrap();
        let request = Request::new().with(category::RESOURCE, RESOURCE_ID, [top]).with(
            category::RESOURCE,
            SCOPE,
            [Value::string("Descendants")],
        );
        pdp.respond(&request).unwrap().results
    };
    let uri = |text: &str| Value::parse(DataType::AnyUri, text).unwrap();
    let decisions = |results: Vec<Outcome>| results.iter().map(|one| one.decision).collect::<Vec<_>>();
    let (secret, top) = (Value::string("urn:secret"), Value::string("urn:top"));
    assert_eq!(decisions(ask(vec![secret.clone()], top.clone())), [Decision::Permit, Decision::Deny]);
    assert_eq!(decisions(ask(vec![uri("urn:a")], uri("urn:top"))), [Decision::Permit; 2]);
    for (below, top) in [
        (vec![uri("urn:secret")], top.clone()),
        (vec!["a".into(), uri("urn:secret")], top.clone()),
        (vec![uri("urn:secret"), "a".into()], top),
        (vec![secret], uri("urn:top")),
    ] {
        let results = ask(below, top);
        assert_eq!(results[0].status.code, StatusCode::ProcessingError);
        assert!(results[0].status.message.contains("another type"), "{}", results[0].status.message);
        assert_eq!(decisions(results), [Decision::Indeterminate]);
    }
}

/// Without its last step, the path to a namespace node would select the element.
#[test]
fn a_namespace_node_is_never_taken_for_its_element() {
    let id = "urn:oasis:names:tc:xacml:3.0:content-selector";
    let selector = format!(
        r#"<AttributeSelector Category="{}" ContextSelectorId="{id}" Path="." DataType="http://www.w3.org/2001/XMLSchema#string" MustBePresent="true"/>"#,
        category::RESOURCE
    );
    let deny = rule("Deny", &apply("string-is-in", &[&string("the element"), &selector]));
    let version = "<XPathVersion>http://www.w3.org/TR/1999/REC-xpath-19991116</XPathVersion>";
    let policy = policy("p", "deny-overrides", &(rule("Permit", "") + &deny)).replacen(
        "<Target/>",
        &format!("<PolicyDefaults>{version}</PolicyDefaults><Target/>"),
        1,
    );
    let pdp = Pdp::builder().root(policy).build().unwrap();
    // An XPath can have at most 4,096 bytes.
    let longest = 4096 - "/namespace::".len();
    for combined in [false, true] {
        for (length, is_read) in [(1, true), (longest, true), (longest + 1, false), (100_000, false)] {
            let long = "p".repeat(length);
            let xml = format!(
                r#"<Request xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17" ReturnPolicyIdList="false"
                CombinedDecision="{combined}"><RequestDefaults>{version}</RequestDefaults><Attributes
                Category="{}"><Content><r xmlns="" xmlns:a="urn:a" xmlns:{long}="urn:p" xmlns:z="urn:z">the element</r>
                </Content><Attribute AttributeId="{}" IncludeInResult="false">{}</Attribute></Attributes></Request>"#,
                category::RESOURCE,
                NODES[0],
                nodes("/r/namespace::*[. != 'http://www.w3.org/XML/1998/namespace']")
            );
            let results = pdp.respond_to_xml(&xml).unwrap().results;
            let decisions: Vec<_> = results.iter().map(|one| one.decision).collect();
            let of_long = if is_read { Decision::Permit } else { Decision::Indeterminate };
            if combined {
                assert_eq!(decisions, [of_long], "{length}");
            } else {
                assert_eq!(decisions, [Decision::Permit, of_long, Decision::Permit], "{length}");
                let code = if is_read { StatusCode::Ok } else { StatusCode::SyntaxError };
                assert_eq!(results[1].status.code, code, "{length}");
            }
        }
    }
}
