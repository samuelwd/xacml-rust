//! What an index must not change, in policies made for it.

use std::collections::BTreeMap;

use xacml_rust::{Decision, Pdp, Request, Value};

use super::{V3, answer};
use crate::support::{apply, policy, set, string, typed};

/// Under many small policies a long bag is not read through for each: the
/// index then asks for its own values instead, and must find the same ones.
#[test]
fn a_long_bag_is_searched_for_the_few_values_of_each_policy() {
    // Some are kept in place, and some are too long to be.
    let team = |number: usize| {
        let before = if number.is_multiple_of(3) { "a-rather-long-name:" } else { "" };
        format!("{before}team-{number}")
    };
    let rules = |policy: usize| {
        let rules = (0..9).map(|rule| {
            let effect = if (policy + rule).is_multiple_of(3) { "Deny" } else { "Permit" };
            let team = string(&team(policy * 7 + rule * 5));
            crate::support::rule(effect, &apply("string-is-in", &[&team, &crate::support::subject("team", false)]))
        });
        // Nothing is known of the last, so no policy is passed over whole.
        rules.collect::<String>() + &crate::support::rule("Deny", &typed("boolean", "false"))
    };
    let policies: String = (0..30).map(|index| policy(&format!("p{index}"), "deny-overrides", &rules(index))).collect();
    let strings = set("s", "permit-overrides", &policies);
    let uris = strings.replace("string-is-in", "anyURI-is-in").replace("#string", "#anyURI");
    for (xml, are_uris) in [(strings, false), (uris, true)] {
        let value = |text: &str| if are_uris { Value::uri(text) } else { Value::string(text) };
        let build = |index_from, plain_bags| {
            Pdp::builder().root(&*xml).index_from(index_from).plain_bags(plain_bags).build().unwrap()
        };
        let plain = build(usize::MAX, true);
        let quick = [build(6, true), build(6, false), build(usize::MAX, false)];
        let mut decisions = BTreeMap::new();
        for wanted in 0..260 {
            let mut teams: Vec<Value> = (0..400).map(|index| value(&format!("other-{index}"))).collect();
            teams[wanted % 300 + 50] = value(&team(wanted));
            // Mostly of one policy, which then has two rules to evaluate.
            teams[wanted % 40] = value(&team(wanted + 5));
            let mut request = Request::new().with(xacml_rust::category::SUBJECT, "team", teams);
            request.return_policy_ids = true;
            let (expected, _) = answer(&plain, &request).unwrap();
            *decisions.entry(plain.decide(&request).unwrap().decision.name()).or_insert(0) += 1;
            for pdp in &quick {
                // Again and again, for the bag's index is made in one of them
                // and kept for the rest. A copy of the request starts anew.
                let (_, steps) = answer(pdp, &request.clone()).unwrap();
                for time in 0..3 {
                    let found = answer(pdp, &request).unwrap();
                    assert_eq!(found, (expected.clone(), steps), "team {wanted}, time {time}");
                }
            }
        }
        assert!(decisions.len() == 3 && decisions.values().all(|times| *times > 20), "{decisions:?}");
    }
}

/// Policies that deny by default, passed over or not: one whose own target
/// does not match denies nothing, and does not speak for the others.
#[test]
fn a_default_decision_counts_only_where_the_target_is_empty() {
    let team = |name: &str| apply("string-is-in", &[&string(name), &crate::support::subject("team", false)]);
    let one = |id: &str, target: &str| {
        let rule = crate::support::rule("Permit", &team(id));
        policy(id, "deny-unless-permit", &rule).replacen("<Target/>", target, 1)
    };
    // Not an equality, so an index knows nothing of it.
    let elsewhere = format!(
        r#"<Target><AnyOf><AllOf><Match MatchId="{V3}string-starts-with">{}{}</Match></AllOf></AnyOf></Target>"#,
        string("x"),
        crate::support::subject("team", false)
    );
    let decide = |children: &str| {
        let xml = set("s", "permit-overrides", children);
        let request = crate::support::request("team", &["none"]);
        [1, usize::MAX].map(|from| {
            let pdp = Pdp::builder().root(&*xml).index_from(from).build().unwrap();
            let outcome = pdp.decide(&request).unwrap();
            (outcome.decision, outcome.obligations.len())
        })
    };
    assert_eq!(decide(&one("a", &elsewhere)), [(Decision::NotApplicable, 0); 2]);
    assert_eq!(decide(&(one("a", &elsewhere) + &one("b", "<Target/>"))), [(Decision::Deny, 0); 2]);
    assert_eq!(decide(&(one("a", "<Target/>") + &one("b", &elsewhere))), [(Decision::Deny, 0); 2]);
    // Nor does one with an obligation for it (core spec 7.18).
    let duty = r#"<ObligationExpressions><ObligationExpression ObligationId="tell" FulfillOn="Deny"/></ObligationExpressions></Policy>"#;
    let telling = |id: &str| one(id, "<Target/>").replace("</Policy>", duty);
    assert_eq!(decide(&(telling("a") + &telling("b"))), [(Decision::Deny, 2); 2]);
}
