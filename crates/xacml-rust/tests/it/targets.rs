//! Tests policies whose target is "Indeterminate", and only-one-applicable.

use xacml_rust::{Decision, Request};

use crate::support::{STRING, V1, decide, policy, rule, set};

/// Returns a target for the attribute `never`, which no request here has. If the
/// attribute must be present, the target is "Indeterminate". Otherwise, it doesn't
/// match.
fn target(must_be_present: bool) -> String {
    format!(
        r#"<Target><AnyOf><AllOf><Match MatchId="{V1}string-equal"><AttributeValue DataType="{STRING}">x</AttributeValue>
            <AttributeDesignator Category="c" AttributeId="never" DataType="{STRING}" MustBePresent="{must_be_present}"/>
            </Match></AllOf></AnyOf></Target>"#
    )
}

fn with_target(xml: &str, target: &str) -> String {
    xml.replacen("<Target/>", target, 1)
}

/// Returns which decisions an "Indeterminate" could have been. To find out,
/// combines the child with a sure decision by the overriding algorithms of version
/// 3.0 (C.2 and C.4).
fn extent(child: &str) -> &'static str {
    let request = Request::new();
    let sure = |effect: &str| policy("sure", "deny-overrides", &rule(effect, ""));
    let beside =
        |combining: &str, effect: &str| decide(&set("s", combining, &(child.to_owned() + &sure(effect))), &request);
    let alone = decide(&set("s", "deny-overrides", child), &request);
    match (alone, beside("deny-overrides", "Permit"), beside("permit-overrides", "Deny")) {
        (Decision::Indeterminate, Decision::Indeterminate, Decision::Indeterminate) => "DP",
        (Decision::Indeterminate, Decision::Indeterminate, Decision::Deny) => "D",
        (Decision::Indeterminate, Decision::Permit, Decision::Indeterminate) => "P",
        (Decision::NotApplicable, Decision::Permit, Decision::Deny) => "not applicable",
        other => panic!("{other:?}"),
    }
}

/// Core spec 7.14, Table 7.
#[test]
fn a_target_that_cannot_be_told_leaves_what_the_rules_could_give() {
    let (permit, deny) = (rule("Permit", ""), rule("Deny", ""));
    let error = |effect: &str| rule(effect, "").replace("></Rule>", &format!(">{}</Rule>", target(true)));
    for (rules, expected) in [
        (String::new(), "not applicable"),
        (permit.clone(), "P"),
        (deny.clone(), "D"),
        (error("Permit"), "P"),
        (error("Deny"), "D"),
        (error("Deny") + &permit, "DP"),
    ] {
        let xml = with_target(&policy("p", "deny-overrides", &rules), &target(true));
        assert_eq!(extent(&xml), expected, "{rules}");
        // The same applies to a policy set that contains the policy.
        let around =
            with_target(&set("around", "deny-overrides", &policy("p", "deny-overrides", &rules)), &target(true));
        assert_eq!(extent(&around), expected, "a set around {rules}");
    }
}

/// Core spec C.9.
#[test]
fn only_one_policy_may_apply() {
    let one = |children: &str| {
        let xml = set("s", "deny-overrides", children).replace(
            "urn:oasis:names:tc:xacml:3.0:policy-combining-algorithm:deny-overrides",
            "urn:oasis:names:tc:xacml:1.0:policy-combining-algorithm:only-one-applicable",
        );
        decide(&xml, &Request::new())
    };
    let permit = policy("p", "deny-overrides", &rule("Permit", ""));
    let nested = set("n", "deny-overrides", &permit);
    let elsewhere = with_target(&permit, &target(false));
    let unknown = with_target(&permit, &target(true));
    let broken = policy("p", "deny-overrides", &rule("Permit", &crate::support::unknown()));
    assert_eq!(one(""), Decision::NotApplicable);
    assert_eq!(one(&(elsewhere.clone() + &nested)), Decision::Permit);
    assert_eq!(one(&elsewhere), Decision::NotApplicable);
    assert_eq!(one(&(permit.clone() + &nested)), Decision::Indeterminate, "two apply");
    assert_eq!(one(&(permit + &unknown)), Decision::Indeterminate, "a second might");
    assert_eq!(one(&broken), Decision::Indeterminate);
}
