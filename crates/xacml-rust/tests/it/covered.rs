//! Tests of `Outcome::covered_error`, the first error of a rule, policy, or policy
//! set that a combining algorithm covered. `examples.rs` also tests it with every
//! list of up to three children, for every algorithm except `only-one-applicable`,
//! and `specification.rs` with generated policies.

use xacml_rust::{
    Arguments, AttributeProvider, BrokenReferences, CustomFunction, DataType, Decision, ExpressionType,
    ExpressionValue, FunctionError, LookupError, MissingAttribute, Outcome, Pdp, Request, StatusCode, Value, category,
};

use crate::support::{V1, apply, load, policy, request, rule, set, string, subject, typed, unknown};

fn outcome(xml: &str, request: &Request) -> Outcome {
    load(xml).unwrap_or_else(|error| panic!("{error}\n{xml}")).decide(request).unwrap()
}

/// The ID of the missing attribute in `covered_error`.
fn covered(outcome: &Outcome) -> Option<&str> {
    outcome.covered_error.as_ref().map(|error| error.missing.as_ref().expect("a missing attribute").id.as_str())
}

/// A condition that fails if the subject has no attribute `id`.
fn needs(id: &str) -> String {
    apply("string-is-in", &[&string("x"), &subject(id, true)])
}

fn matching(id: &str, must_be_present: bool) -> String {
    let one = format!(r#"<Match MatchId="{V1}string-equal">{}{}</Match>"#, string("x"), subject(id, must_be_present));
    format!("<AnyOf><AllOf>{one}</AllOf></AnyOf>")
}

fn target(parts: &str) -> String {
    format!("<Target>{parts}</Target>")
}

fn with_target(xml: &str, parts: &str) -> String {
    xml.replacen("<Target/>", &target(parts), 1)
}

fn duty(kind: &str, on: &str, value: &str) -> String {
    let (list, id, effect) = match kind {
        "Obligation" => ("ObligationExpressions", "ObligationId", "FulfillOn"),
        _ => ("AdviceExpressions", "AdviceId", "AppliesTo"),
    };
    format!(
        r#"<{list}><{kind}Expression {id}="o" {effect}="{on}"><AttributeAssignmentExpression AttributeId="a">{value}</AttributeAssignmentExpression></{kind}Expression></{list}>"#
    )
}

/// Replaces the first `deny-overrides` in the document with `algorithm`, which is a
/// name such as `permit-overrides`, or a version and a name such as
/// `1.1 ordered-deny-overrides`. Without a version, it's 1.0 for `first-applicable`
/// and 3.0 for the others.
fn combining(xml: &str, algorithm: &str) -> String {
    let otherwise = if algorithm == "first-applicable" { "1.0" } else { "3.0" };
    let (version, name) = algorithm.split_once(' ').unwrap_or((otherwise, algorithm));
    let (before, after) = xml.split_once("CombiningAlgId=\"urn:oasis:names:tc:xacml:3.0:").expect("an algorithm");
    let after = after.replacen("algorithm:deny-overrides", &format!("algorithm:{name}"), 1);
    format!("{before}CombiningAlgId=\"urn:oasis:names:tc:xacml:{version}:{after}")
}

/// If a Deny rule fails and another rule permits, `deny-overrides` returns
/// "Indeterminate", and the other three algorithms return Permit and cover the error.
#[test]
fn a_deny_rule_that_fails_beside_a_permit() {
    let rules = rule("Deny", &needs("suspended")) + &rule("Permit", "");
    for (algorithm, decision, error) in [
        ("deny-overrides", Decision::Indeterminate, None),
        ("permit-overrides", Decision::Permit, Some("suspended")),
        ("permit-unless-deny", Decision::Permit, Some("suspended")),
        ("deny-unless-permit", Decision::Permit, Some("suspended")),
    ] {
        let xml = policy("p", algorithm, &rules);
        let failed = outcome(&xml, &Request::new());
        assert_eq!((failed.decision, covered(&failed)), (decision, error), "{algorithm}");
        let status = if error.is_some() { StatusCode::Ok } else { StatusCode::MissingAttribute };
        assert_eq!(failed.status.code, status);
        assert_eq!(failed.is_unconditional_permit(), decision == Decision::Permit, "it looks at the decision alone");
        // If the request has the attribute, no rule fails.
        let told = outcome(&xml, &request("suspended", &["no"]));
        assert_eq!((told.decision, covered(&told)), (Decision::Permit, None), "{algorithm}");
    }
}

/// `covered_error` reports the error of an "Indeterminate" rule, policy, or policy
/// set, whichever of its parts failed, if the algorithm around it returns Permit.
#[test]
fn every_cause_is_told() {
    let permit = rule("Permit", "");
    let failing = |inside: &str| format!(r#"<Rule RuleId="failing" Effect="Deny">{inside}</Rule>"#);
    let variable = format!(r#"<VariableDefinition VariableId="v">{}</VariableDefinition>"#, needs("a"));
    let in_policy = |rules: &str| policy("p", "permit-unless-deny", rules);
    let in_set = |child: &str| set("s", "permit-unless-deny", child);
    let denies = policy("inner", "deny-overrides", &rule("Deny", ""));
    let denies_with = |more: &str| denies.replace("</Policy>", &format!("{more}</Policy>"));
    for (what, xml) in [
        ("a target", in_policy(&(failing(&target(&matching("a", true))) + &permit))),
        ("a condition", in_policy(&rule("Deny", &needs("a")))),
        ("a variable", in_policy(&(variable + &rule("Deny", r#"<VariableReference VariableId="v"/>"#)))),
        ("an obligation of a rule", in_policy(&failing(&duty("Obligation", "Deny", &subject("a", true))))),
        ("advice of a rule", in_policy(&failing(&duty("Advice", "Deny", &subject("a", true))))),
        ("a policy's target", in_set(&with_target(&denies, &matching("a", true)))),
        ("a policy's obligation", in_set(&denies_with(&duty("Obligation", "Deny", &subject("a", true))))),
        ("a policy's advice", in_set(&denies_with(&duty("Advice", "Deny", &subject("a", true))))),
        ("a set's target", in_set(&with_target(&set("t", "deny-overrides", &denies), &matching("a", true)))),
        (
            "a rule two sets down",
            in_set(&set("t", "deny-overrides", &policy("q", "deny-overrides", &rule("Deny", &needs("a"))))),
        ),
    ] {
        let found = outcome(&xml, &Request::new());
        assert_eq!((found.decision, covered(&found)), (Decision::Permit, Some("a")), "{what}\n{xml}");
        let found = outcome(&xml, &request("a", &["y"]));
        assert_eq!(covered(&found), None, "{what}\n{xml}");
    }
}

/// `covered_error` also reports a broken policy reference (core spec 7.15), and the
/// error of an `AttributeProvider` or a function. These have a message and no missing
/// attribute.
#[test]
fn errors_that_are_no_missing_attribute_are_told_with_their_message() {
    struct Failing;
    impl AttributeProvider for Failing {
        fn values(&self, _: &MissingAttribute) -> Result<Vec<Value>, LookupError> {
            Err("the directory is down".into())
        }
    }
    let covered = |pdp: Pdp| {
        let outcome = pdp.decide(&Request::new()).unwrap();
        assert_eq!((outcome.decision, outcome.status.code), (Decision::Permit, StatusCode::Ok));
        let error = outcome.covered_error.expect("an error");
        assert_eq!((error.code, error.missing), (StatusCode::ProcessingError, None));
        error.message.to_string()
    };
    let broken = set("s", "permit-unless-deny", "<PolicyIdReference>nowhere</PolicyIdReference>");
    let pdp = Pdp::builder().root(broken).broken_references(BrokenReferences::Indeterminate).build().unwrap();
    assert!(covered(pdp).contains("nowhere"));

    let asks = apply("string-is-in", &[&string("x"), &subject("a", false)]);
    let xml = policy("p", "permit-unless-deny", &rule("Deny", &asks));
    let pdp = Pdp::builder().root(xml).attribute_provider(Failing).build().unwrap();
    assert!(covered(pdp).contains("the directory is down"));

    let by_zero = apply("integer-divide", &[&typed("integer", "1"), &typed("integer", "0")]);
    let fails = apply("integer-equal", &[&typed("integer", "1"), &by_zero]);
    assert!(!covered(load(&policy("p", "permit-unless-deny", &rule("Deny", &fails))).unwrap()).is_empty());
}

/// `only-one-applicable` (C.9) is "Indeterminate" if a target fails, and evaluates
/// only the policy that applies. The outer `permit-unless-deny` covers the error.
#[test]
fn only_one_applicable_is_covered_from_above() {
    let over = |children: &str| {
        let version = "urn:oasis:names:tc:xacml:1.0:policy-combining-algorithm:only-one-applicable";
        let only = set("only", "deny-overrides", children).replacen(
            "urn:oasis:names:tc:xacml:3.0:policy-combining-algorithm:deny-overrides",
            version,
            1,
        );
        outcome(&set("s", "permit-unless-deny", &only), &request("there", &["x"]))
    };
    let (permits, fails) = (rule("Permit", ""), rule("Deny", &needs("b")));
    let applies = |rules: &str| with_target(&policy("p", "deny-overrides", rules), &matching("there", true));
    let untold = with_target(&policy("q", "deny-overrides", &fails), &matching("a", true));
    let no_match = with_target(&policy("q", "deny-overrides", &fails), &matching("a", false));
    assert_eq!(covered(&over(&(applies(&permits) + &untold))), Some("a"));
    assert_eq!(covered(&over(&applies(&fails))), Some("b"));
    assert_eq!(covered(&over(&(applies(&permits) + &no_match))), None, "that policy has no part in it");
    let both = over(&(applies(&permits) + &applies(&permits).replace("\"p\"", "\"r\"")));
    assert_eq!(both.covered_error.unwrap().message, "more than one policy applies");
}

/// `covered_error` is the first of several errors. It's `None` if the decision is
/// "Indeterminate", because `status` then has the error.
#[test]
fn it_is_the_first_and_never_beside_an_error_that_shows() {
    let rules = rule("Deny", &needs("a")) + &rule("Deny", &needs("b")).replace("RuleId=\"", "RuleId=\"2-");
    let found = outcome(&policy("p", "permit-unless-deny", &rules), &Request::new());
    assert_eq!(covered(&found), Some("a"));
    let found = outcome(&policy("p", "deny-overrides", &rules), &Request::new());
    assert_eq!((found.decision, covered(&found)), (Decision::Indeterminate, None));
    // The first policy covers the errors of its rules. The second is "Indeterminate",
    // and so is the policy set, so only the second policy's error is reported.
    let children =
        policy("p", "permit-unless-deny", &rules) + &policy("q", "deny-overrides", &rule("Deny", &needs("c")));
    let found = outcome(&set("s", "deny-overrides", &children), &Request::new());
    assert_eq!((found.decision, covered(&found)), (Decision::Indeterminate, None));
    assert_eq!(found.status.missing.unwrap().id, "c");
}

/// The errors that `covered_error` doesn't report, as documented.
#[test]
fn what_it_does_not_tell() {
    let (permit, fails) = (rule("Permit", ""), rule("Deny", &needs("a")));
    // The rule comes after a Permit at which the algorithm stops.
    for algorithm in ["permit-overrides", "deny-unless-permit", "first-applicable"] {
        let tried = |rules: String| {
            let inner = combining(&policy("p", "deny-overrides", &rules), algorithm);
            let found = outcome(&set("s", "permit-unless-deny", &inner), &Request::new());
            assert_eq!(found.decision, Decision::Permit);
            covered(&found).map(str::to_owned)
        };
        assert_eq!(tried(permit.clone() + &fails), None);
        assert_eq!(tried(fails.clone() + &permit).as_deref(), Some("a"));
    }
    // The error doesn't change the result of its rule or policy, which is the same
    // for every value of the missing attribute.
    let truth = |truth: &str| typed("boolean", truth);
    let failing_target = matching("a", true);
    let never = with_target(&policy("q", "deny-overrides", &rule("Deny", &truth("false"))), &failing_target);
    let no_match =
        format!(r#"<Rule RuleId="r" Effect="Deny">{}</Rule>"#, target(&(failing_target + &matching("b", false))));
    for xml in [
        policy("p", "permit-unless-deny", &rule("Deny", &apply("and", &[&unknown(), &truth("false")]))),
        policy("p", "permit-unless-deny", &rule("Permit", &apply("or", &[&unknown(), &truth("true")]))),
        policy("p", "permit-unless-deny", &no_match),
        set("s", "permit-unless-deny", &never),
    ] {
        let found = outcome(&xml, &Request::new());
        assert_eq!((found.decision, covered(&found)), (Decision::Permit, None), "{xml}");
    }
}

/// `covered_error` doesn't report an error inside a target or condition whose result
/// is the same without it. Each case also has a rule in which the same error does
/// change the result, and is reported.
#[test]
fn an_error_that_a_target_or_condition_gets_over_is_not_told() {
    const V3: &str = "urn:oasis:names:tc:xacml:3.0:function:";
    let (yes, no) = (typed("boolean", "true"), typed("boolean", "false"));
    let n_of = |wanted: &str, other: &str| apply("n-of", &[&typed("integer", wanted), &unknown(), other]);
    let regexp = format!(r#"<Function FunctionId="{V1}string-regexp-match"/>"#);
    // `[` is an invalid pattern.
    let patterns = |other: &str| {
        let bag = apply("string-bag", &[&string("["), &string(other)]);
        apply(&format!("{V3}any-of-any"), &[&regexp, &bag, &subject("name", false)])
    };
    let either = |second: &str| {
        let [first, second] = [matching("a", true), matching(second, false)].map(|one| one.replace("</AnyOf>", ""));
        format!("{first}{}</AnyOf>", second.replace("<AnyOf>", ""))
    };
    let condition = |of: String| rule("Permit", &of);
    let on = |parts: String| format!(r#"<Rule RuleId="r" Effect="Permit">{}</Rule>"#, target(&parts));
    for (what, gets_over, fails) in [
        ("n-of that has enough", condition(n_of("1", &yes)), condition(n_of("1", &no))),
        ("n-of that cannot have enough", condition(n_of("2", &no)), condition(n_of("2", &yes))),
        ("a pattern beside one that matches", condition(patterns("x")), condition(patterns("z"))),
        ("an AllOf beside one that matches", on(either("name")), on(either("other"))),
    ] {
        let decide = |rule: &str| outcome(&policy("p", "permit-unless-deny", rule), &request("name", &["x"]));
        assert!(decide(&gets_over).covered_error.is_none(), "{what}\n{gets_over}");
        assert!(decide(&fails).covered_error.is_some(), "{what}\n{fails}");
    }
}

/// `covered_error` doesn't report the error of a `<Match>` whose function fails for one
/// value of the attribute and is true for another.
#[test]
fn a_match_that_another_value_makes_true_tells_no_error() {
    struct Fits;
    impl CustomFunction for Fits {
        fn identifier(&self) -> &str {
            "urn:example:function:fits"
        }
        fn parameters(&self) -> Vec<ExpressionType> {
            vec![DataType::String.into(); 2]
        }
        fn result(&self) -> ExpressionType {
            DataType::Boolean.into()
        }
        fn call(&self, arguments: &Arguments<'_>) -> Result<ExpressionValue, FunctionError> {
            match arguments.string(1)? {
                "bad" => Err("a bad value".into()),
                other => Ok((arguments.string(0)? == other).into()),
            }
        }
    }
    let own = matching("name", false).replace(&format!("{V1}string-equal"), "urn:example:function:fits");
    let rule = format!(r#"<Rule RuleId="r" Effect="Permit">{}</Rule>"#, target(&own));
    let pdp = Pdp::builder().root(policy("p", "permit-unless-deny", &rule)).function(Fits).build().unwrap();
    for (values, fails) in [(["bad", "x"], false), (["bad", "y"], true)] {
        let found = pdp.decide(&request("name", &values)).unwrap();
        assert_eq!((found.decision, found.covered_error.is_some()), (Decision::Permit, fails), "{values:?}");
    }
}

/// Tests each algorithm inside a policy set that covers its error. `covered_error` is
/// the first error before the algorithm stops, or `None`. In `LISTS`, `P` is a Permit
/// rule, `D` a Deny rule, and `a` and `b` are Deny rules that fail because the attribute
/// of that name is missing. `only_one_applicable_is_covered_from_above` tests the
/// remaining algorithm.
#[test]
fn the_first_error_that_each_inner_algorithm_met_is_told() {
    const LISTS: [&str; 4] = ["abP", "Pab", "Da", "aD"];
    let deny = [Some("a"), Some("a"), None, Some("a")];
    let permit = [Some("a"), None, Some("a"), Some("a")];
    let first = [Some("a"), None, None, Some("a")];
    for (algorithm, expected) in [
        ("3.0 deny-overrides", deny),
        ("3.0 ordered-deny-overrides", deny),
        ("3.0 permit-overrides", permit),
        ("3.0 ordered-permit-overrides", permit),
        ("3.0 deny-unless-permit", permit),
        ("3.0 permit-unless-deny", deny),
        ("1.0 first-applicable", first),
        ("1.0 deny-overrides", deny),
        ("1.1 ordered-deny-overrides", deny),
        ("1.0 permit-overrides", permit),
        ("1.1 ordered-permit-overrides", permit),
    ] {
        for (list, expected) in LISTS.iter().zip(expected) {
            let rules = list.chars().enumerate().map(|(index, one)| {
                let rule = match one {
                    'P' => rule("Permit", ""),
                    'D' => rule("Deny", ""),
                    missing => rule("Deny", &needs(&missing.to_string())),
                };
                rule.replace("RuleId=\"", &format!("RuleId=\"{index}-"))
            });
            let rules: Vec<String> = rules.collect();
            let of_rules = policy("p", "deny-overrides", &rules.concat());
            let policies = rules.iter().enumerate();
            let policies = policies.map(|(index, rule)| policy(&format!("p{index}"), "deny-overrides", rule));
            let of_policies = set("t", "deny-overrides", &policies.collect::<String>());
            for inner in [of_rules, of_policies] {
                let xml = set("s", "permit-unless-deny", &combining(&inner, algorithm));
                let found = outcome(&xml, &Request::new());
                assert_ne!(found.decision, Decision::Indeterminate);
                assert_eq!(covered(&found), expected, "{algorithm} over {list}\n{xml}");
            }
        }
    }
}

/// A policy with enough rules for an index. The index skips rules that can't apply, but
/// never a rule that fails.
#[test]
fn an_index_passes_over_no_error() {
    let waits = |number: usize, must_be_present: bool| {
        let id = format!("r{number}");
        let own = target(&matching(&format!("own-{number}"), must_be_present));
        format!(r#"<Rule RuleId="{id}" Effect="Deny">{own}</Rule>"#)
    };
    for algorithm in ["permit-unless-deny", "permit-overrides", "deny-unless-permit"] {
        for failing in 0..20 {
            let rules: String = (0..20).map(|number| waits(number, number == failing)).collect();
            let xml = policy("p", algorithm, &(rules + &rule("Permit", "")));
            let found = outcome(&xml, &Request::new());
            assert_eq!((found.decision, covered(&found)), (Decision::Permit, Some(&*format!("own-{failing}"))));
            let plain = Pdp::builder().root(&*xml).index_from(usize::MAX).build().unwrap();
            let plain = plain.decide(&Request::new()).unwrap();
            assert_eq!(plain.covered_error, found.covered_error);
            assert!(found.steps < plain.steps, "the index passed over no rule: {}", found.steps);
        }
    }
}

/// With several decisions, each result has its own `covered_error`. A combined result
/// has the first one, or none if the combined decision is "Indeterminate". The XML and
/// JSON formats don't contain it.
#[test]
fn results_of_several_decisions_have_their_own() {
    let xml = policy("p", "permit-unless-deny", &rule("Deny", &needs("suspended")));
    let pdp = load(&xml).unwrap();
    let about = |given: &[Option<&str>]| {
        let mut request = Request::new();
        for one in given {
            let mut group = xacml_rust::Attributes::new(category::SUBJECT);
            let id = if one.is_some() { "suspended" } else { "other" };
            group.attributes.push(xacml_rust::Attribute::new(id, vec![Value::string(one.unwrap_or("x"))]).unwrap());
            request.groups.push(group);
        }
        request
    };
    let mut request = about(&[Some("no"), None, Some("x")]);
    let response = pdp.respond(&request).unwrap();
    let found: Vec<_> = response.results.iter().map(|one| (one.decision, covered(one))).collect();
    assert_eq!(found, [(Decision::Permit, None), (Decision::Permit, Some("suspended")), (Decision::Deny, None)]);
    // The decisions differ, so the combined decision is "Indeterminate", and its status
    // has the reason.
    request.combined_decision = true;
    let one = pdp.respond(&request).unwrap().single().unwrap();
    assert_eq!((one.decision, covered(&one)), (Decision::Indeterminate, None));

    // The two decisions lack different attributes. The combined result has the error of
    // the first decision.
    let both = rule("Deny", &needs("a")) + &rule("Deny", &needs("b")).replace("RuleId=\"", "RuleId=\"2-");
    let two = load(&policy("p", "permit-unless-deny", &both)).unwrap();
    for (has, missing) in [(["b", "a"], "a"), (["a", "b"], "b")] {
        let mut request = Request::new();
        for id in has {
            let mut group = xacml_rust::Attributes::new(category::SUBJECT);
            group.attributes.push(xacml_rust::Attribute::new(id, vec![Value::string("no")]).unwrap());
            request.groups.push(group);
        }
        request.combined_decision = true;
        let one = two.respond(&request).unwrap().single().unwrap();
        assert_eq!((one.decision, covered(&one)), (Decision::Permit, Some(missing)));
    }

    for given in [&[None][..], &[Some("no"), None]] {
        let mut request = about(given);
        request.combined_decision = true;
        let response = pdp.respond(&request).unwrap();
        let one = &response.results[0];
        assert_eq!((one.decision, covered(one)), (Decision::Permit, Some("suspended")));
        let mut without = response.clone();
        without.results[0].covered_error = None;
        assert_eq!(response.to_xml().unwrap(), without.to_xml().unwrap());
        assert!(!response.to_xml().unwrap().contains("suspended"));
        #[cfg(feature = "json")]
        assert_eq!(response.to_json().unwrap(), without.to_json().unwrap());
    }
}
