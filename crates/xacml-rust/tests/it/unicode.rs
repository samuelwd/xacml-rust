//! Core spec 7.1.1: a text that can be written in several ways in Unicode is the
//! same value in each of them. If the index of a policy, the index of a bag, and
//! the evaluator treated such a text differently, a policy that denies could be
//! skipped.

use xacml_rust::{AttributeProvider, DataType, Decision, LookupError, MissingAttribute, Pdp, Request, Value, category};

use crate::support::{apply, load, policy, rule, set, string, subject};

/// Names in the composed form, the decomposed form, and a mixture of both.
const NAMES: [[&str; 3]; 3] = [
    ["Zoë", "Zoe\u{308}", "Zoe\u{308}"],
    ["\u{1e69}", "s\u{323}\u{307}", "s\u{307}\u{323}"],
    [
        "une-équipe-très-éloignée",
        "une-e\u{301}quipe-tre\u{300}s-e\u{301}loigne\u{301}e",
        "une-équipe-tre\u{300}s-éloignée",
    ],
];

struct Directory(Vec<Value>);

impl AttributeProvider for Directory {
    fn values(&self, _: &MissingAttribute) -> Result<Vec<Value>, LookupError> {
        Ok(self.0.clone())
    }
}

fn typed(condition: &str, kind: &str) -> String {
    condition.replace("function:string-", &format!("function:{kind}-")).replace("#string", &format!("#{kind}"))
}

/// Returns conditions that are true if the subject's team is this name.
fn conditions(name: &str) -> Vec<String> {
    let team = subject("team", false);
    let is_in = apply("string-is-in", &[&string(name), &team]);
    let pattern = |pattern: &str| {
        let function = r#"<Function FunctionId="urn:oasis:names:tc:xacml:1.0:function:string-regexp-match"/>"#;
        apply("any-of", &[function, &string(pattern), &team])
    };
    let any = |function: &str| {
        let function = format!(r#"<Function FunctionId="{function}"/>"#);
        apply("any-of", &[&function, &string(name), &team])
    };
    let bag = apply("string-bag", &[&string(name)]);
    vec![
        typed(&is_in, "anyURI"),
        is_in,
        pattern(&format!("^{name}$")),
        // The `.` matches one character, however it's written.
        pattern(&format!("^{}$", name.replace("Zoe\u{308}", "Zo.").replace("Zoë", "Zo."))),
        any("urn:oasis:names:tc:xacml:1.0:function:string-equal"),
        any("urn:oasis:names:tc:xacml:3.0:function:string-equal-ignore-case"),
        any("urn:oasis:names:tc:xacml:3.0:function:string-starts-with"),
        any("urn:oasis:names:tc:xacml:3.0:function:string-ends-with"),
        any("urn:oasis:names:tc:xacml:3.0:function:string-contains"),
        any("urn:oasis:names:tc:xacml:1.0:function:string-greater-than-or-equal"),
        apply("string-at-least-one-member-of", &[&bag, &team]),
        apply("string-subset", &[&bag, &team]),
        apply("string-is-in", &[&string(name), &apply("string-intersection", &[&team, &bag])]),
    ]
}

/// Tests a Deny under `permit-unless-deny`, with each form of the name in the
/// policy and in the request, for every source of the request's values, with and
/// without indexes.
#[test]
fn a_deny_is_found_whatever_form_a_name_is_in() {
    let mut decisions = 0;
    for name in NAMES {
        for in_policy in name {
            for condition in conditions(in_policy) {
                let is_uri = condition.contains("anyURI");
                let value = |text: &str| if is_uri { Value::uri(text) } else { Value::string(text) };
                // The policy has other rules, so that it gets an index.
                let others: String = (0..8)
                    .map(|other| {
                        let condition =
                            apply("string-is-in", &[&string(&format!("other-{other}")), &subject("team", false)]);
                        rule("Deny", &if is_uri { typed(&condition, "anyURI") } else { condition })
                    })
                    .collect();
                let xml = policy("p", "permit-unless-deny", &(others + &rule("Deny", &condition)));
                for in_request in name {
                    for long in [false, true] {
                        // A long bag gets its own index.
                        let more = (0..if long { 40 } else { 0 }).map(|index| value(&format!("team-{index}")));
                        let values: Vec<Value> = more.chain([value(in_request)]).collect();
                        let kind = if is_uri { "anyURI" } else { "string" };
                        let request = Request::new().with(category::SUBJECT, "team", values.clone());
                        let read = read(kind, &values);
                        for (index_from, plain_bags) in [(1, false), (usize::MAX, true), (usize::MAX, false)] {
                            let builder = || Pdp::builder().root(&*xml).index_from(index_from).plain_bags(plain_bags);
                            let pdp = builder().build().unwrap();
                            let provided = builder().attribute_provider(Directory(values.clone())).build().unwrap();
                            for _ in 0..3 {
                                for (from, outcome) in [
                                    ("Rust", pdp.decide(&request)),
                                    ("XML", pdp.decide(&read)),
                                    ("a provider", provided.decide(&Request::new())),
                                ] {
                                    let decision = outcome.unwrap().decision;
                                    assert_eq!(
                                        decision,
                                        Decision::Deny,
                                        "{in_request:?} from {from}, from {index_from}, {condition}"
                                    );
                                    decisions += 1;
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    assert!(decisions > 5000, "{decisions}");
}

fn read(kind: &str, values: &[Value]) -> Request {
    let values: String = values.iter().map(|value| crate::support::typed(kind, &value.to_string())).collect();
    let xml = format!(
        r#"<Request xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17" ReturnPolicyIdList="false"
        CombinedDecision="false"><Attributes Category="{}"><Attribute AttributeId="team"
        IncludeInResult="false">{values}</Attribute></Attributes></Request>"#,
        category::SUBJECT
    );
    Request::from_xml(&xml, &xacml_rust::Limits::requests()).unwrap()
}

/// An index over policies finds the policy that denies for both forms of `Zoë`.
#[test]
fn a_policy_that_denies_is_not_passed_over() {
    let policies: String = (0..20)
        .map(|index| {
            let team = if index == 13 { "Zoe\u{308}".to_owned() } else { format!("other-{index}") };
            policy(
                &format!("p{index}"),
                "deny-overrides",
                &rule("Deny", &apply("string-is-in", &[&string(&team), &subject("team", false)])),
            )
        })
        .collect();
    let pdp = load(&set("s", "permit-unless-deny", &policies)).unwrap();
    for (team, expected) in [("Zoë", Decision::Deny), ("Zoe\u{308}", Decision::Deny), ("Zoe", Decision::Permit)] {
        let request = Request::new().with(category::SUBJECT, "team", [Value::string(team)]);
        assert_eq!(pdp.decide(&request).unwrap().decision, expected, "{team:?}");
    }
}

#[test]
fn names_of_people_take_it_too() {
    for (kind, first, second) in [
        (DataType::X500Name, "CN=Zoë, O=Médecins", "cn=Zoe\u{308},o=Me\u{301}decins"),
        (DataType::AnyUri, "urn:zoë", "urn:zoe\u{308}"),
    ] {
        let both = [first, second].map(|text| Value::parse(kind, text).unwrap());
        let name = match kind {
            DataType::X500Name => "x500Name",
            _ => "anyURI",
        };
        let uri = kind.uri();
        for literal in [first, second] {
            for value in &both {
                let condition = format!(
                    r#"<Apply FunctionId="urn:oasis:names:tc:xacml:1.0:function:{name}-is-in"><AttributeValue DataType="{uri}">{literal}</AttributeValue>{}</Apply>"#,
                    subject("who", false).replace("http://www.w3.org/2001/XMLSchema#string", uri)
                );
                let request = Request::new().with(category::SUBJECT, "who", [value.clone()]);
                assert_eq!(crate::support::truth(&condition, &request), Some(true), "{literal:?} and {value:?}");
            }
        }
    }
}

/// Core spec 7.20: identifiers are compared code point by code point. An issuer is
/// compared like a string (7.3.4).
#[test]
fn identifiers_are_as_they_are_written() {
    let decide = |id: &str, issuer: Option<&str>, in_policy: &str| {
        let xml = policy("p", "deny-overrides", &rule("Permit", &apply("string-is-in", &[&string("a"), in_policy])));
        let mut request = Request::new().with(category::SUBJECT, id, [Value::string("a")]);
        request.groups[0].attributes[0].issuer = issuer.map(Into::into);
        load(&xml).unwrap().decide(&request).unwrap().decision
    };
    let composed = subject("zoë", false);
    assert_eq!(decide("zoë", None, &composed), Decision::Permit);
    assert_eq!(decide("zoe\u{308}", None, &composed), Decision::NotApplicable);
    let issued = |issuer: &str| subject("team", false).replace(" MustBe", &format!(" Issuer=\"{issuer}\" MustBe"));
    for (first, second) in [("Zoë", "Zoe\u{308}"), ("Zoe\u{308}", "Zoë"), ("Zoë", "Zoë")] {
        assert_eq!(decide("team", Some(first), &issued(second)), Decision::Permit);
    }
    assert_eq!(decide("team", Some("Zoe"), &issued("Zoë")), Decision::NotApplicable);
    assert_eq!(decide("team", None, &issued("Zoë")), Decision::NotApplicable);
}

/// Values that the response repeats keep the form in which they were written, and
/// so do the values of an obligation.
#[test]
fn an_answer_keeps_the_form_it_was_given() {
    let written = "Zoe\u{308}";
    let mut request = Request::new().with(category::SUBJECT, "team", [Value::string(written)]);
    request.groups[0].attributes[0].include_in_result = true;
    let duty = format!(
        r#"<ObligationExpressions><ObligationExpression ObligationId="tell" FulfillOn="Permit"><AttributeAssignmentExpression
        AttributeId="who">{}</AttributeAssignmentExpression></ObligationExpression></ObligationExpressions>"#,
        subject("team", false)
    );
    let pdp = load(&policy("p", "deny-overrides", &(rule("Permit", "") + &duty))).unwrap();
    let outcome = pdp.decide(&request).unwrap();
    assert_eq!(outcome.obligations[0].assignments[0].value.to_string(), written);
    assert_eq!(outcome.attributes[0].attributes[0].values()[0].to_string(), written);
    let xml = pdp.respond(&request).unwrap().to_xml().unwrap();
    assert_eq!(xml.matches(written).count(), 2, "{xml}");
}

/// The form makes no difference between a text in a path and a text in the content.
#[test]
fn a_path_finds_a_text_in_either_form() {
    let resource = category::RESOURCE;
    for (in_path, in_content) in [("é", "e\u{301}"), ("e\u{301}", "é"), ("é", "é"), ("é", "e")] {
        let selector = format!(
            r#"<AttributeSelector Category="{resource}" Path="r/n[@k='{in_path}']" DataType="http://www.w3.org/2001/XMLSchema#string" MustBePresent="false"/>"#
        );
        let xml = policy("p", "deny-overrides", &rule("Permit", &apply("string-is-in", &[&string("x"), &selector])))
            .replacen("<Target/>", "<PolicyDefaults><XPathVersion>http://www.w3.org/TR/1999/REC-xpath-19991116</XPathVersion></PolicyDefaults><Target/>", 1);
        let request = format!(
            r#"<Request xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17" ReturnPolicyIdList="false"
            CombinedDecision="false"><Attributes Category="{resource}"><Content><r xmlns=""><n k="{in_content}">x</n></r></Content></Attributes></Request>"#
        );
        let decision = load(&xml).unwrap().respond_to_xml(&request).unwrap().single().unwrap().decision;
        assert_eq!(decision == Decision::Permit, in_content != "e", "{in_path:?} {in_content:?}");
    }
}
