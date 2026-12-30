//! The tables, the algorithms and the examples of core spec 7 and appendix
//! C. Each expected answer is written out of the text of the section named,
//! and none out of what the library gives. The examples of appendix A are in
//! `data/answers.txt`, beside the other questions about functions.

use xacml_rust::{Decision, Request, category};

use crate::support::{
    STRING, V1, apply, decide, load, policy, request, rule, set, string, subject, truth, typed, unknown,
};

/// The value of a rule, a policy or a policy set. The last three are an
/// "Indeterminate" that could have been a Permit, a Deny, or either (7.10).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Worth {
    Permit,
    Deny,
    NotApplicable,
    ErrorP,
    ErrorD,
    ErrorDP,
}

use Worth::{Deny, ErrorD, ErrorDP, ErrorP, NotApplicable, Permit};

const ALL: [Worth; 6] = [Permit, Deny, NotApplicable, ErrorP, ErrorD, ErrorDP];

/// The value of a policy or a policy set. A response says only
/// "Indeterminate", so the rest is told by what deny-overrides makes of it
/// beside a Permit, and permit-overrides beside a Deny (C.2 and C.4).
fn worth(xml: &str) -> Worth {
    let request = request("there", &["x"]);
    match decide(&set("alone", "deny-overrides", xml), &request) {
        Decision::Permit => return Permit,
        Decision::Deny => return Deny,
        Decision::NotApplicable => return NotApplicable,
        Decision::Indeterminate => {}
    }
    let beside = |combining: &str, effect: &str| {
        let sure = policy("sure", "deny-overrides", &rule(effect, ""));
        decide(&set("beside", combining, &(xml.to_owned() + &sure)), &request)
    };
    match (beside("deny-overrides", "Permit"), beside("permit-overrides", "Deny")) {
        (Decision::Permit, Decision::Indeterminate) => ErrorP,
        (Decision::Indeterminate, Decision::Deny) => ErrorD,
        (Decision::Indeterminate, Decision::Indeterminate) => ErrorDP,
        other => panic!("{other:?} for {xml}"),
    }
}

/// A true, a false and an "Indeterminate" condition or match.
const TRUTHS: [Option<bool>; 3] = [Some(true), Some(false), None];

fn condition(truth: Option<bool>) -> String {
    truth.map_or_else(unknown, |truth| typed("boolean", &truth.to_string()))
}

fn one_match(truth: Option<bool>) -> String {
    let designator = match truth {
        Some(true) => subject("there", true),
        Some(false) => subject("never-there", false),
        None => subject("never-there", true),
    };
    format!(r#"<Match MatchId="{V1}string-equal">{}{designator}</Match>"#, string("x"))
}

/// A target of one match.
fn target(truth: Option<bool>) -> String {
    format!("<Target><AnyOf><AllOf>{}</AllOf></AnyOf></Target>", one_match(truth))
}

fn with_target(xml: &str, target: &str) -> String {
    xml.replacen("<Target/>", target, 1)
}

/// A policy of this value, with the empty target.
fn policy_of(id: &str, worth: Worth) -> String {
    let rules = match worth {
        Permit => rule("Permit", ""),
        Deny => rule("Deny", ""),
        NotApplicable => rule("Permit", &condition(Some(false))),
        ErrorP => rule("Permit", &unknown()),
        ErrorD => rule("Deny", &unknown()),
        ErrorDP => rule("Deny", &unknown()) + &rule("Permit", "").replace("RuleId=\"", "RuleId=\"other-"),
    };
    policy(id, "deny-overrides", &rules)
}

/// Every list of up to `longest` of these.
fn lists<T: Copy>(of: &[T], longest: usize) -> Vec<Vec<T>> {
    let mut all = vec![vec![]];
    let mut last = all.clone();
    for _ in 0..longest {
        last = last.iter().flat_map(|list| of.iter().map(|one| [&**list, &[*one]].concat())).collect();
        all.extend(last.clone());
    }
    all
}

/// Tables 1, 2 and 3 (7.7).
#[test]
fn targets_match_as_their_tables_say() {
    // `None` is "Indeterminate".
    let all_of = |matches: &[Option<bool>]| match matches {
        all if all.contains(&Some(false)) => Some(false),
        all if all.contains(&None) => None,
        _ => Some(true),
    };
    let any_of = |all_ofs: &[Option<bool>]| match all_ofs {
        any if any.contains(&Some(true)) => Some(true),
        any if any.contains(&None) => None,
        _ => Some(false),
    };
    // "At least one "No Match"" goes before "Otherwise", so as in Table 3.
    let whole = all_of;
    let wrap = |name: &str, parts: Vec<String>| format!("<{name}>{}</{name}>", parts.concat());
    let check = |target: &str, expected: Option<bool>| {
        // Table 5, and Table 7 for a policy that would permit.
        let expected = expected.map_or(ErrorP, |matches| if matches { Permit } else { NotApplicable });
        assert_eq!(worth(&with_target(&policy_of("p", Permit), target)), expected, "{target}");
    };
    // The schema asks for one part or more of each.
    let some = |longest| lists(&TRUTHS, longest).into_iter().filter(|list| !list.is_empty());
    for matches in some(3) {
        let all = wrap("AllOf", matches.iter().map(|truth| one_match(*truth)).collect());
        check(&format!("<Target><AnyOf>{all}</AnyOf></Target>"), whole(&[any_of(&[all_of(&matches)])]));
    }
    let any = |truths: &[Option<bool>]| {
        wrap("AnyOf", truths.iter().map(|truth| wrap("AllOf", vec![one_match(*truth)])).collect())
    };
    for truths in some(3) {
        check(&format!("<Target>{}</Target>", any(&truths)), any_of(&truths));
        let each = truths.iter().map(|truth| any(&[*truth])).collect();
        check(&wrap("Target", each), whole(&truths));
    }
    for first in some(2) {
        for second in some(2) {
            check(
                &format!("<Target>{}{}</Target>", any(&first), any(&second)),
                whole(&[any_of(&first), any_of(&second)]),
            );
        }
    }
    check("<Target/>", Some(true));
}

/// Table 4 (7.11), with 7.9: a condition that is not there is true.
#[test]
fn rules_have_the_values_of_their_table() {
    for (effect, sure, error) in [("Permit", Permit, ErrorP), ("Deny", Deny, ErrorD)] {
        for matches in [Some(Some(true)), Some(Some(false)), Some(None), None] {
            for holds in [Some(Some(true)), Some(Some(false)), Some(None), None] {
                let expected = match (matches.unwrap_or(Some(true)), holds.unwrap_or(Some(true))) {
                    (Some(true), Some(true)) => sure,
                    (Some(true), Some(false)) => NotApplicable,
                    (Some(true), None) => error,
                    (Some(false), _) => NotApplicable,
                    (None, _) => error,
                };
                let condition = holds.map(condition).unwrap_or_default();
                let target = matches.map(target).unwrap_or_default();
                let rule = rule(effect, &condition).replacen('>', &format!(">{target}"), 1);
                let found = worth(&policy("p", "deny-overrides", &rule));
                assert_eq!(found, expected, "{effect}, target {matches:?}, condition {holds:?}");
            }
        }
    }
}

/// Tables 5, 6 and 7 (7.12 to 7.14).
#[test]
fn policies_and_sets_have_the_values_of_their_tables() {
    let untold = |value| match value {
        NotApplicable => NotApplicable,
        Permit | ErrorP => ErrorP,
        Deny | ErrorD => ErrorD,
        ErrorDP => ErrorDP,
    };
    let check = |xml: &str, value: Worth| {
        for (truth, expected) in [(Some(true), value), (Some(false), NotApplicable), (None, untold(value))] {
            assert_eq!(worth(&with_target(xml, &target(truth))), expected, "{value:?} with a target {truth:?}");
        }
    };
    for value in ALL {
        check(&policy_of("p", value), value);
        check(&set("s", "deny-overrides", &policy_of("p", value)), value);
    }
    // An "Indeterminate" of an algorithm that tracks no more (C.1).
    let first = |xml: &str| older(xml, "first-applicable", "1.0");
    check(&first(&policy_of("p", ErrorP)), ErrorDP);
    check(&first(&set("s", "deny-overrides", &policy_of("p", ErrorD))), ErrorDP);
}

/// The document with the algorithm of this name and version for its own.
fn older(xml: &str, name: &str, version: &str) -> String {
    let found = xml.replacen("combining-algorithm:deny-overrides", &format!("combining-algorithm:{name}"), 1);
    let (before, after) = found.split_once("CombiningAlgId=\"urn:oasis:names:tc:xacml:3.0:").expect("an algorithm");
    format!("{before}CombiningAlgId=\"urn:oasis:names:tc:xacml:{version}:{after}")
}

/// C.2 to C.5, by their numbered steps: `strong` wins, and `weak` gives way.
fn overrides(children: &[Worth], [strong, weak, strong_error, weak_error]: [Worth; 4]) -> Worth {
    let any = |worth| children.contains(&worth);
    match () {
        () if any(strong) => strong,
        () if any(ErrorDP) => ErrorDP,
        () if any(strong_error) && (any(weak_error) || any(weak)) => ErrorDP,
        () if any(strong_error) => strong_error,
        () if any(weak) => weak,
        () if any(weak_error) => weak_error,
        () => NotApplicable,
    }
}

const DENY_FIRST: [Worth; 4] = [Deny, Permit, ErrorD, ErrorP];
const PERMIT_FIRST: [Worth; 4] = [Permit, Deny, ErrorP, ErrorD];

/// C.8. It tracks no more than "Indeterminate", which C.1 makes
/// "Indeterminate{DP}" to those that do.
fn first_applicable(children: &[Worth]) -> Worth {
    match children.iter().find(|child| **child != NotApplicable) {
        Some(Permit) => Permit,
        Some(Deny) => Deny,
        Some(_) => ErrorDP,
        None => NotApplicable,
    }
}

/// C.10 to C.13 for rules, by their numbered steps.
fn legacy_rules(children: &[Worth], [strong, weak, strong_error, weak_error]: [Worth; 4]) -> Worth {
    let any = |worth| children.contains(&worth);
    match () {
        () if any(strong) => strong,
        () if any(strong_error) => ErrorDP,
        () if any(weak) => weak,
        () if any(weak_error) => ErrorDP,
        () => NotApplicable,
    }
}

fn is_error(worth: &Worth) -> bool {
    matches!(worth, ErrorP | ErrorD | ErrorDP)
}

/// C.10 and C.11 for policies: an error is a Deny.
fn legacy_deny(children: &[Worth]) -> Worth {
    match () {
        () if children.contains(&Deny) || children.iter().any(is_error) => Deny,
        () if children.contains(&Permit) => Permit,
        () => NotApplicable,
    }
}

/// C.12 and C.13 for policies: an error gives way to a Deny.
fn legacy_permit(children: &[Worth]) -> Worth {
    match () {
        () if children.contains(&Permit) => Permit,
        () if children.contains(&Deny) => Deny,
        () if children.iter().any(is_error) => ErrorDP,
        () => NotApplicable,
    }
}

type Combine = fn(&[Worth]) -> Worth;

/// Appendix C but for C.9: the identifier's version and name, and what the
/// algorithm makes of rules and of policies.
const ALGORITHMS: [(&str, &str, Combine, Combine); 11] = {
    const DENY: Combine = |all| overrides(all, DENY_FIRST);
    const PERMIT: Combine = |all| overrides(all, PERMIT_FIRST);
    const UNLESS_PERMIT: Combine = |all| if all.contains(&Permit) { Permit } else { Deny };
    const UNLESS_DENY: Combine = |all| if all.contains(&Deny) { Deny } else { Permit };
    const OLD_DENY: Combine = |all| legacy_rules(all, DENY_FIRST);
    const OLD_PERMIT: Combine = |all| legacy_rules(all, PERMIT_FIRST);
    [
        ("3.0", "deny-overrides", DENY, DENY),
        ("3.0", "ordered-deny-overrides", DENY, DENY),
        ("3.0", "permit-overrides", PERMIT, PERMIT),
        ("3.0", "ordered-permit-overrides", PERMIT, PERMIT),
        ("3.0", "deny-unless-permit", UNLESS_PERMIT, UNLESS_PERMIT),
        ("3.0", "permit-unless-deny", UNLESS_DENY, UNLESS_DENY),
        ("1.0", "first-applicable", first_applicable, first_applicable),
        ("1.0", "deny-overrides", OLD_DENY, legacy_deny),
        ("1.1", "ordered-deny-overrides", OLD_DENY, legacy_deny),
        ("1.0", "permit-overrides", OLD_PERMIT, legacy_permit),
        ("1.1", "ordered-permit-overrides", OLD_PERMIT, legacy_permit),
    ]
};

/// Whether an algorithm looks no further once it has met this child: "return"
/// in the pseudo-code of appendix C.
fn ends(version: &str, name: &str, of_policies: bool, child: Worth) -> bool {
    match name {
        "first-applicable" => child != NotApplicable,
        "permit-overrides" | "ordered-permit-overrides" | "deny-unless-permit" => child == Permit,
        // C.10 and C.11 for policies: "if (decision == Indeterminate) return Deny".
        _ if version < "3.0" && of_policies && is_error(&child) => true,
        _ => child == Deny,
    }
}

/// `Outcome::covered_error` is the first error that the algorithm met, and only
/// for a decision that isn't "Indeterminate" itself. The error of child 1 is
/// that `never-there-1` is missing.
fn check_covered(xml: &str, children: &[Worth], ends: impl Fn(Worth) -> bool) {
    let outcome = load(xml).unwrap().decide(&request("there", &["x"])).unwrap();
    let met = children.iter().position(|child| ends(*child)).map_or(children, |last| &children[..=last]);
    let first = met.iter().position(is_error).filter(|_| outcome.decision != Decision::Indeterminate);
    let found = outcome.covered_error.map(|error| error.missing.unwrap().id.to_string());
    assert_eq!(found, first.map(|index| format!("never-there-{index}")), "{children:?}\n{xml}");
}

/// Each algorithm over every list of up to three children, of every value.
#[test]
fn algorithms_combine_as_appendix_c_says() {
    for (version, name, of_rules, of_policies) in ALGORITHMS {
        for children in lists(&[Permit, Deny, NotApplicable, ErrorP, ErrorD], 3) {
            let rules = children.iter().enumerate().map(|(index, child)| {
                let rule = match child {
                    Permit => rule("Permit", ""),
                    Deny => rule("Deny", ""),
                    ErrorP => rule("Permit", &unknown()),
                    ErrorD => rule("Deny", &unknown()),
                    _ => rule(if index % 2 == 0 { "Deny" } else { "Permit" }, &condition(Some(false))),
                };
                rule.replace("RuleId=\"", &format!("RuleId=\"{index}-"))
                    .replace("never-there", &format!("never-there-{index}"))
            });
            let xml = older(&policy("p", "deny-overrides", &rules.collect::<String>()), name, version);
            assert_eq!(worth(&xml), of_rules(&children), "{version} {name} over the rules {children:?}");
            check_covered(&xml, &children, |child| ends(version, name, false, child));
        }
        for children in lists(&ALL, 3) {
            let policies = children.iter().enumerate().map(|(index, child)| {
                policy_of(&format!("p{index}"), *child).replace("never-there", &format!("never-there-{index}"))
            });
            let xml = older(&set("s", "deny-overrides", &policies.collect::<String>()), name, version);
            assert_eq!(worth(&xml), of_policies(&children), "{version} {name} over the policies {children:?}");
            check_covered(&xml, &children, |child| ends(version, name, true, child));
        }
    }
}

/// C.9, which asks of each policy whether its target matches, and evaluates
/// only the one that applies.
#[test]
fn only_one_applicable_asks_the_targets_as_c_9_says() {
    let kinds: Vec<(Option<bool>, Worth)> = TRUTHS
        .into_iter()
        .flat_map(|truth| [Permit, Deny, NotApplicable, ErrorP].map(|value| (truth, value)))
        .collect();
    for children in lists(&kinds, 3) {
        let applicable: Vec<Worth> =
            children.iter().filter(|(truth, _)| *truth == Some(true)).map(|(_, value)| *value).collect();
        let expected = match &applicable[..] {
            _ if children.iter().any(|(truth, _)| truth.is_none()) => ErrorDP,
            [] => NotApplicable,
            // An "Indeterminate" of this algorithm says no more (C.1).
            [one] if is_error(one) => ErrorDP,
            [one] => *one,
            _ => ErrorDP,
        };
        let policies = children
            .iter()
            .enumerate()
            .map(|(index, (truth, value))| with_target(&policy_of(&format!("p{index}"), *value), &target(*truth)));
        let xml = older(&set("s", "deny-overrides", &policies.collect::<String>()), "only-one-applicable", "1.0");
        assert_eq!(worth(&xml), expected, "{children:?}");
    }
}

/// 7.6: "the target match expression that compares a "subject-name" starting
/// with the name "John"", and the same as an `<Apply>` in a condition.
#[test]
fn a_match_and_its_condition_are_the_same() {
    const ID: &str = "urn:oasis:names:tc:xacml:1.0:subject:subject-id";
    for must_be_present in [false, true] {
        let (pattern, designator) = (string("John.*"), subject(ID, must_be_present));
        let matched = format!(
            r#"<Target><AnyOf><AllOf><Match MatchId="{V1}string-regexp-match">{pattern}{designator}</Match></AllOf></AnyOf></Target>"#
        );
        let function = format!(r#"<Function FunctionId="{V1}string-regexp-match"/>"#);
        let applied = apply("urn:oasis:names:tc:xacml:3.0:function:any-of", &[&function, &pattern, &designator]);
        for (names, expected) in [
            (&["John"][..], Some(true)),
            (&["Johnny Smith"], Some(true)),
            (&["Paul", "John Smith"], Some(true)),
            (&["Paul"], Some(false)),
            (&["john"], Some(false)),
            // An empty bag is "False", and an error is "Indeterminate".
            (&[], if must_be_present { None } else { Some(false) }),
        ] {
            let request = if names.is_empty() { Request::new() } else { request(ID, names) };
            let decision =
                decide(&with_target(&policy("p", "deny-overrides", &rule("Permit", "")), &matched), &request);
            let found = match decision {
                Decision::Permit => Some(true),
                Decision::NotApplicable => Some(false),
                _ => None,
            };
            assert_eq!(found, expected, "the match with {names:?}");
            assert_eq!(truth(&applied, &request), expected, "the condition with {names:?}");
        }
    }
}

/// 7.3.1: an element that is a value, as a string with its markup escaped.
#[test]
fn a_structured_attribute_can_be_compared_as_a_string() {
    let limits = xacml_rust::Limits::requests();
    let request = format!(
        r#"<Request xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17" ReturnPolicyIdList="false" CombinedDecision="false">
            <Attributes Category="{}"><Attribute AttributeId="key" IncludeInResult="false">
            <AttributeValue DataType="{STRING}">
                &lt;ds:KeyName&gt;jhibbert-key&lt;/ds:KeyName&gt;
            </AttributeValue></Attribute></Attributes></Request>"#,
        category::SUBJECT
    );
    let request = Request::from_xml(&request, &limits).unwrap();
    let asks = |pattern: &str| {
        let function = format!(r#"<Function FunctionId="{V1}string-regexp-match"/>"#);
        apply("urn:oasis:names:tc:xacml:3.0:function:any-of", &[&function, &string(pattern), &subject("key", true)])
    };
    assert_eq!(truth(&asks("&lt;ds:KeyName&gt;jhibbert-key&lt;/ds:KeyName&gt;"), &request), Some(true));
    assert_eq!(truth(&asks("&lt;ds:KeyName&gt;jhibbert&lt;/ds:KeyName&gt;"), &request), Some(false));
}
