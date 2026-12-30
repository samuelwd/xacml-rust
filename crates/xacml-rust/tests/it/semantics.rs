//! Tests the meaning of policies in areas that the conformance suite barely covers.

use xacml_rust::{
    AttributeProvider, BrokenReferences, Combining, Decision, LookupError, MissingAttribute, Pdp, Request, StatusCode,
    Value, category,
};

use crate::support::{apply, decide, load, policy, request, rule, set, string, subject, truth, typed, unknown};

#[test]
fn an_error_does_not_hide_an_argument_that_decides() {
    let request = Request::new();
    let (yes, no) = (typed("boolean", "true"), typed("boolean", "false"));
    let error = unknown();
    assert_eq!(truth(&error, &request), None);
    assert_eq!(truth(&apply("or", &[&error, &yes]), &request), Some(true));
    assert_eq!(truth(&apply("or", &[&error, &no]), &request), None);
    assert_eq!(truth(&apply("and", &[&error, &no]), &request), Some(false));
    assert_eq!(truth(&apply("and", &[&error, &yes]), &request), None);
    assert_eq!(truth(&apply("or", &[]), &request), Some(false));
    assert_eq!(truth(&apply("and", &[]), &request), Some(true));
}

#[test]
fn n_of_asks_for_enough() {
    let request = Request::new();
    let (yes, no, error) = (typed("boolean", "true"), typed("boolean", "false"), unknown());
    let n_of = |wanted: &str, arguments: &[&str]| {
        let wanted = typed("integer", wanted);
        truth(&apply("n-of", &[&[&*wanted], arguments].concat()), &request)
    };
    assert_eq!(n_of("0", &[]), Some(true));
    assert_eq!(n_of("2", &[&yes, &no, &yes]), Some(true));
    assert_eq!(n_of("2", &[&yes, &no, &no]), Some(false));
    assert_eq!(n_of("2", &[&yes]), None, "more wanted than there are is an error");
    assert_eq!(n_of("1", &[&error, &yes]), Some(true));
    assert_eq!(n_of("2", &[&error, &no, &no]), Some(false), "the error could not have changed it");
    assert_eq!(n_of("1", &[&error, &no]), None);
}

#[test]
fn a_missing_attribute_is_an_empty_bag_or_an_error() {
    let optional = apply("string-is-in", &[&string("a"), &subject("team", false)]);
    let required = apply("string-is-in", &[&string("a"), &subject("team", true)]);
    assert_eq!(truth(&optional, &Request::new()), Some(false));
    assert_eq!(truth(&required, &Request::new()), None);
    assert_eq!(truth(&required, &request("team", &["b", "a"])), Some(true));
    // An attribute with the same name but another type is a different attribute.
    let integers = Request::new().with(category::SUBJECT, "team", [Value::from(1)]);
    assert_eq!(truth(&required, &integers), None);

    let pdp = load(&policy("p", "deny-overrides", &rule("Permit", &required))).unwrap();
    let outcome = pdp.decide(&Request::new()).unwrap();
    assert_eq!(outcome.status.code, StatusCode::MissingAttribute);
    assert_eq!(&*outcome.status.missing.unwrap().id, "team");
}

#[test]
fn a_variable_is_evaluated_once() {
    let double = |name: &str| {
        let part = format!(r#"<VariableReference VariableId="{name}"/>"#);
        apply("integer-add", &[&part, &part])
    };
    // Each variable refers twice to the one before it. If variables were evaluated
    // each time, `v0` would be evaluated 2^40 times.
    let mut variables =
        format!(r#"<VariableDefinition VariableId="v0">{}</VariableDefinition>"#, typed("integer", "1"));
    for index in 1..=40 {
        let sum = double(&format!("v{}", index - 1));
        variables += &format!(r#"<VariableDefinition VariableId="v{index}">{sum}</VariableDefinition>"#);
    }
    let total = typed("integer", &(1_u64 << 40).to_string());
    let condition = apply("integer-equal", &[r#"<VariableReference VariableId="v40"/>"#, &total]);
    let xml = policy("p", "deny-overrides", &(variables + &rule("Permit", &condition)));
    let outcome = load(&xml).unwrap().decide(&Request::new()).unwrap();
    assert_eq!(outcome.decision, Decision::Permit);
    assert!(outcome.steps < 1000, "{} steps", outcome.steps);
}

#[test]
fn arithmetic_that_goes_wrong_is_an_error_and_never_a_value() {
    let request = Request::new();
    let integer = |value: &str| typed("integer", value);
    let equal = |found: String, value: &str| truth(&apply("integer-equal", &[&found, &integer(value)]), &request);
    let max = i64::MAX.to_string();
    let past = "9223372036854775808";
    assert_eq!(equal(apply("integer-add", &[&integer(&max), &integer("1")]), past), Some(true));
    let most = "9".repeat(4096);
    assert_eq!(equal(apply("integer-add", &[&integer(&most), &integer("1")]), "0"), None);
    assert_eq!(equal(apply("integer-divide", &[&integer("1"), &integer("0")]), "0"), None);
    assert_eq!(equal(apply("integer-mod", &[&integer("1"), &integer("0")]), "0"), None);
    assert_eq!(equal(apply("integer-divide", &[&integer("-7"), &integer("2")]), "-3"), Some(true));
}

#[test]
fn an_obligation_goes_up_only_with_its_own_effect() {
    let duty = |on: &str, value: &str| {
        format!(
            r#"<ObligationExpressions><ObligationExpression ObligationId="log-{on}" FulfillOn="{on}">
                <AttributeAssignmentExpression AttributeId="who">{value}</AttributeAssignmentExpression>
            </ObligationExpression></ObligationExpressions>"#
        )
    };
    let outcome = |on: &str, value: &str, request: &Request| {
        let xml = policy("p", "deny-overrides", &(rule("Permit", "") + &duty(on, value)));
        load(&xml).unwrap().decide(request).unwrap()
    };
    let people = request("name", &["ada", "eve"]);
    let found = outcome("Permit", &subject("name", false), &people);
    assert_eq!(found.obligations.len(), 1);
    let values: Vec<&Value> = found.obligations[0].assignments.iter().map(|assignment| &assignment.value).collect();
    assert_eq!(values, [&Value::string("ada"), &Value::string("eve")], "one assignment for each value");

    assert!(outcome("Deny", &string("x"), &people).obligations.is_empty());
    // Core spec 7.18: if an obligation can't be evaluated, the decision isn't a
    // Permit.
    let failed = outcome("Permit", &subject("name", true), &Request::new());
    assert_eq!(failed.decision, Decision::Indeterminate);
    assert!(failed.obligations.is_empty());
}

#[test]
fn a_child_that_cannot_be_told_does_not_become_a_permit() {
    let error = policy("error", "deny-overrides", &rule("Deny", &unknown()));
    let permit = policy("permit", "deny-overrides", &rule("Permit", ""));
    let both = error + &permit;
    let request = Request::new();
    assert_eq!(decide(&set("s", "deny-overrides", &both), &request), Decision::Indeterminate);
    assert_eq!(decide(&set("s", "deny-unless-permit", &both), &request), Decision::Permit);
    assert_eq!(decide(&set("s", "permit-overrides", &both), &request), Decision::Permit);
}

#[test]
fn a_reference_takes_the_newest_version_that_fits() {
    let version = |version: &str, effect: &str| {
        policy("shared", "deny-overrides", &rule(effect, ""))
            .replace(r#"Version="1.0""#, &format!(r#"Version="{version}""#))
    };
    let decide = |reference: &str| {
        let xml = set("s", "deny-overrides", &format!("<PolicyIdReference {reference}>shared</PolicyIdReference>"));
        let pdp = Pdp::builder()
            .root(xml)
            .reference(version("1.9", "Deny"))
            .reference(version("1.10", "Permit"))
            .reference(version("2.0", "Deny"))
            .build();
        pdp.map(|pdp| pdp.decide(&Request::new()).unwrap().decision).ok()
    };
    assert_eq!(decide(""), Some(Decision::Deny));
    assert_eq!(decide(r#"Version="1.*""#), Some(Decision::Permit), "10 is after 9");
    assert_eq!(decide(r#"LatestVersion="1.9""#), Some(Decision::Deny));
    assert_eq!(decide(r#"EarliestVersion="1.10" LatestVersion="1.+""#), Some(Decision::Permit));
    assert_eq!(decide(r#"Version="3.0""#), None);
}

#[test]
fn a_broken_reference_can_be_let_in_as_an_error() {
    let xml = set("s", "deny-overrides", "<PolicyIdReference>nowhere</PolicyIdReference>");
    let pdp = Pdp::builder().root(xml).broken_references(BrokenReferences::Indeterminate).build().unwrap();
    let outcome = pdp.decide(&Request::new()).unwrap();
    assert_eq!((outcome.decision, outcome.status.code), (Decision::Indeterminate, StatusCode::ProcessingError));
}

#[test]
fn several_roots_need_a_way_to_combine_them() {
    let builder = || {
        Pdp::builder().root(policy("a", "deny-overrides", &rule("Permit", ""))).root(policy(
            "b",
            "deny-overrides",
            &rule("Deny", ""),
        ))
    };
    assert!(builder().build().is_err());
    let decide = |combining| builder().combine_roots(combining).build().unwrap().decide(&Request::new()).unwrap();
    assert_eq!(decide(Combining::DenyOverrides).decision, Decision::Deny);
    assert_eq!(decide(Combining::PermitOverrides).decision, Decision::Permit);
    assert_eq!(decide(Combining::OnlyOneApplicable).decision, Decision::Indeterminate);
}

#[test]
fn a_long_bag_that_is_searched_often_gives_the_same_answers() {
    // Some policies look for a value that the bag has, and some for a value that it
    // doesn't have, before and after the bag gets an index.
    let rules: String = (0..20)
        .map(|index| {
            let id = if index % 2 == 0 { format!("team-{index}") } else { format!("Team-{index}") };
            let condition = apply("string-is-in", &[&string(&id), &subject("team", false)]);
            policy(&format!("p{index}"), "deny-overrides", &rule("Permit", &condition))
        })
        .collect();
    let mut all = request("team", &[]);
    all.return_policy_ids = true;
    let all = all.with(category::SUBJECT, "team", (0..100).map(|index| Value::string(&format!("team-{index}"))));
    let outcome = load(&set("s", "deny-overrides", &rules)).unwrap().decide(&all).unwrap();
    let applied: Vec<&str> = outcome.policies.iter().map(|policy| policy.id.as_str()).collect();
    assert_eq!(applied, ["p0", "p2", "p4", "p6", "p8", "p10", "p12", "p14", "p16", "p18", "s"]);
}

struct Directory(Result<Vec<Value>, LookupError>);

impl AttributeProvider for Directory {
    fn values(&self, wanted: &MissingAttribute) -> Result<Vec<Value>, LookupError> {
        assert_eq!(&*wanted.id, "team");
        self.0.clone()
    }
}

#[test]
fn a_provider_fills_in_what_the_request_leaves_out() {
    let condition = apply("string-is-in", &[&string("a"), &subject("team", false)]);
    let decide = |answer, request: &Request| {
        let xml = policy("p", "deny-overrides", &rule("Permit", &condition));
        Pdp::builder()
            .root(xml)
            .attribute_provider(Directory(answer))
            .build()
            .unwrap()
            .decide(request)
            .unwrap()
            .decision
    };
    assert_eq!(decide(Ok(vec!["a".into()]), &Request::new()), Decision::Permit);
    assert_eq!(decide(Ok(vec![]), &Request::new()), Decision::NotApplicable);
    assert_eq!(decide(Err("down".into()), &Request::new()), Decision::Indeterminate);
    assert_eq!(decide(Ok(vec![Value::from(1)]), &Request::new()), Decision::Indeterminate);
    // If the request has the attribute, the provider isn't asked.
    assert_eq!(decide(Err("down".into()), &request("team", &["a"])), Decision::Permit);
}

#[test]
fn a_repeated_category_is_a_request_for_several_decisions() {
    let condition = apply("string-is-in", &[&string("a"), &subject("team", false)]);
    let pdp = load(&policy("p", "deny-unless-permit", &rule("Permit", &condition))).unwrap();
    let mut both = request("team", &["a"]);
    both.groups.extend(request("team", &["b"]).groups);
    assert_eq!(pdp.decide(&both).unwrap().decision, Decision::Indeterminate);
    let decisions: Vec<Decision> = pdp.respond(&both).unwrap().results.iter().map(|one| one.decision).collect();
    assert_eq!(decisions, [Decision::Permit, Decision::Deny]);
}
