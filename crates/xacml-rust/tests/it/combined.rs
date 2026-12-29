//! `CombinedDecision`: one result for all decisions of a request (Multiple
//! Decision Profile, section 4). The expected answers are written out of the
//! four rules of that section, and of core spec 5.48 for the list of policies.

use xacml_rust::{Attribute, Attributes, Decision, Outcome, Pdp, Request, Response, StatusCode, category};

use crate::support::{XACML, apply, policy, request, rule, set, string, subject};

use Decision::{Deny, Indeterminate, NotApplicable, Permit};

const ALL: [Decision; 4] = [Permit, Deny, Indeterminate, NotApplicable];

/// A policy that applies to a team of its own name, with one rule.
fn named(name: &str, effect: &str, more: &str) -> String {
    let condition = apply("string-is-in", &[&string(name), &subject("team", false)]);
    policy(name, "deny-overrides", &(rule(effect, &condition) + more))
}

fn duty(kind: &str, effect: &str) -> String {
    match kind {
        "obligation" => format!(
            r#"<ObligationExpressions><ObligationExpression ObligationId="tell" FulfillOn="{effect}"/></ObligationExpressions>"#
        ),
        _ => format!(
            r#"<AdviceExpressions><AdviceExpression AdviceId="tell" AppliesTo="{effect}"/></AdviceExpressions>"#
        ),
    }
}

/// Decides by the subject's team, which has the name of the decision. The team
/// `Indeterminate` has no `level`, which is an error.
fn by_team() -> Pdp {
    let level = apply("string-is-in", &[&string("x"), &subject("level", true)]);
    let is = apply("string-is-in", &[&string("Indeterminate"), &subject("team", false)]);
    let fails = policy("Indeterminate", "deny-overrides", &rule("Permit", &apply("and", &[&is, &level])));
    let policies = [
        named("Permit", "Permit", ""),
        named("Deny", "Deny", ""),
        named("obliged-permit", "Permit", &duty("obligation", "Permit")),
        named("obliged-deny", "Deny", &duty("obligation", "Deny")),
        named("advised-permit", "Permit", &duty("advice", "Permit")),
        named("advised-deny", "Deny", &duty("advice", "Deny")),
        fails,
    ];
    Pdp::builder().root(set("all", "deny-overrides", &policies.concat())).build().unwrap()
}

/// A request for one decision about each team, with all to be sent back.
fn about(teams: &[&str]) -> Request {
    let mut request = Request::new();
    request.return_policy_ids = true;
    for team in teams {
        let mut group = Attributes::new(category::SUBJECT);
        let mut attribute = Attribute::new("team", vec![(*team).into()]).unwrap();
        attribute.include_in_result = true;
        group.attributes.push(attribute);
        request.groups.push(group);
    }
    request
}

fn combined(mut request: Request) -> Request {
    request.combined_decision = true;
    request
}

/// What is true of every combined result.
fn one(response: Response) -> Outcome {
    let outcome = response.single().expect("a single <Result>");
    assert!(outcome.attributes.is_empty() && outcome.obligations.is_empty() && outcome.advice.is_empty());
    assert!(outcome.status.missing.is_none(), "core spec 5.57: no <StatusDetail> with these codes");
    let code = if outcome.decision == Indeterminate { StatusCode::ProcessingError } else { StatusCode::Ok };
    assert_eq!(outcome.status.code, code);
    assert_eq!(outcome.status.message.is_empty(), outcome.decision != Indeterminate);
    outcome
}

/// Rules 3 and 4, for every list of up to four decisions, in every order.
#[test]
fn it_is_the_decision_that_all_have() {
    let pdp = by_team();
    let mut lists: Vec<Vec<Decision>> = vec![Vec::new()];
    let mut permits = 0;
    for _ in 0..4 {
        lists = lists.iter().flat_map(|list| ALL.map(|next| [&list[..], &[next]].concat())).collect();
        for list in &lists {
            let request = about(&list.iter().map(|decision| decision.name()).collect::<Vec<_>>());
            let single = pdp.respond(&request).unwrap().results;
            assert_eq!(single.iter().map(|one| one.decision).collect::<Vec<_>>(), *list, "one by one");
            let outcome = one(pdp.respond(&combined(request)).unwrap());
            let expected = if list.iter().all(|decision| *decision == list[0]) { list[0] } else { Indeterminate };
            assert_eq!(outcome.decision, expected, "{list:?}");
            permits += usize::from(outcome.decision == Permit);
            if list.len() == 1 {
                assert_eq!(outcome.steps, single[0].steps);
            }
        }
    }
    assert_eq!(permits, 4, "only the lists of nothing but Permit");
}

/// Rule 2, which goes before the others: also for one decision, and when all
/// of them have the same decision and the same duties.
#[test]
fn it_has_no_obligations_or_advice() {
    let pdp = by_team();
    for team in ["obliged-permit", "obliged-deny", "advised-permit", "advised-deny"] {
        let effect = if team.ends_with("permit") { "Permit" } else { "Deny" };
        for teams in [&[team][..], &[team, team], &[team, effect], &[effect, team], &[effect, team, effect]] {
            let request = about(teams);
            let results = pdp.respond(&request).unwrap().results;
            assert!(results.iter().all(|one| one.decision.name() == effect), "{teams:?}");
            let outcome = one(pdp.respond(&combined(request)).unwrap());
            assert_eq!(outcome.decision, Indeterminate, "{teams:?}");
            assert!(outcome.status.message.contains("obligations or advice"), "{}", outcome.status.message);
        }
    }
}

/// Core spec 5.48: "all policies which were found to be fully applicable".
#[test]
fn it_lists_the_policies_of_every_decision_once() {
    let pdp = by_team();
    let list = |teams: &[&str], asked: bool| {
        let mut request = combined(about(teams));
        request.return_policy_ids = asked;
        let mut names: Vec<_> =
            one(pdp.respond(&request).unwrap()).policies.iter().map(|one| one.id.to_string()).collect();
        names.sort();
        names
    };
    assert_eq!(list(&["Permit", "Permit"], true), ["Permit", "all"]);
    assert_eq!(list(&["Permit", "Deny", "Permit", "advised-deny"], true), ["Deny", "Permit", "advised-deny", "all"]);
    assert_eq!(list(&["Permit", "Deny"], false), [""; 0]);
    assert_eq!(list(&["NotApplicable", "Indeterminate"], true), [""; 0]);
}

/// Section 5: the errors of the splitting are results to combine as well.
#[test]
fn a_wrong_part_counts_as_a_decision() {
    let pdp = by_team();
    let decide = |wanted: &[&[&str]]| {
        let mut request = combined(about(&["Permit", "Permit"]));
        for (group, name) in request.groups.iter_mut().zip(["a", "b"]) {
            group.reference = Some(name.into());
        }
        request.references = wanted.iter().map(|names| names.iter().map(|name| (*name).into()).collect()).collect();
        one(pdp.respond(&request).unwrap()).decision
    };
    assert_eq!(decide(&[&["a"], &["b"]]), Permit);
    assert_eq!(decide(&[&["a"], &["none"]]), Indeterminate);
    assert_eq!(decide(&[&["none"], &["a"], &["b"]]), Indeterminate);
    assert_eq!(decide(&[&["none"]]), Indeterminate);
    let too_many = one(pdp.respond(&combined(about(&["Permit"; 1001]))).unwrap());
    assert_eq!(too_many.decision, Indeterminate);
    assert!(too_many.status.message.contains("more than 1000"), "{}", too_many.status.message);
    assert_eq!(one(pdp.respond(&combined(about(&["Permit"; 1000]))).unwrap()).decision, Permit);
}

/// `decide` makes one decision, whatever becomes of it.
#[test]
fn decide_combines_only_one() {
    let pdp = by_team();
    let decide = |teams: &[&str]| pdp.decide(&combined(about(teams))).unwrap();
    for decision in ALL {
        let outcome = one(pdp.respond(&combined(about(&[decision.name()]))).unwrap());
        assert_eq!(outcome.decision, decision);
        let decided = decide(&[decision.name()]);
        assert_eq!(format!("{decided:?}"), format!("{outcome:?}"));
    }
    assert_eq!(decide(&["obliged-permit"]).decision, Indeterminate);
    assert!(decide(&["Permit"]).is_unconditional_permit());
    assert_eq!(decide(&["Permit", "Permit"]).decision, Indeterminate);
}

/// That the steps ran out is no decision to combine.
#[test]
fn a_stopped_call_gives_no_combined_decision() {
    let xml = named("Permit", "Permit", "");
    let request = combined(about(&["Permit"; 100]));
    let steps = one(Pdp::builder().root(&xml).build().unwrap().respond(&request).unwrap()).steps;
    assert!(Pdp::builder().root(&xml).budget(steps / 2).build().unwrap().respond(&request).is_err());
}

#[test]
fn it_is_one_result_in_xml() {
    let pdp = by_team();
    let ask = |combined: &str, teams: [&str; 2]| {
        let groups = teams.map(|team| {
            format!(
                r#"<Attributes Category="{}"><Attribute AttributeId="team" IncludeInResult="true">{}</Attribute></Attributes>"#,
                category::SUBJECT,
                string(team)
            )
        });
        let xml = format!(
            r#"<Request xmlns="{XACML}" ReturnPolicyIdList="false" CombinedDecision="{combined}">{}</Request>"#,
            groups.concat()
        );
        pdp.respond_to_xml(&xml).unwrap().to_xml().unwrap()
    };
    let several = ask("false", ["Permit", "Permit"]);
    assert_eq!((several.matches("<Result>").count(), several.matches("<Attributes").count()), (2, 2));
    for yes in ["true", "1"] {
        let result = |teams| {
            let xml = ask(yes, teams);
            assert_eq!(xml.matches("<Result>").count(), 1);
            assert!(!xml.contains("<Attributes") && !xml.contains("<StatusDetail"), "{xml}");
            xml
        };
        let permit = result(["Permit", "Permit"]);
        assert!(permit.contains("<Decision>Permit</Decision>") && permit.contains("status:ok"), "{permit}");
        for teams in [["Permit", "Deny"], ["Indeterminate", "Indeterminate"], ["Permit", "obliged-permit"]] {
            let xml = result(teams);
            assert!(xml.contains("<Decision>Indeterminate</Decision>"), "{xml}");
            assert!(xml.contains("status:processing-error"), "{xml}");
        }
    }
}

/// An ordinary request that also has the flag, as many clients send.
#[test]
fn a_request_for_one_decision_keeps_it() {
    let xml = policy(
        "p",
        "deny-unless-permit",
        &rule("Permit", &apply("string-is-in", &[&string("a"), &subject("team", false)])),
    );
    let pdp = Pdp::builder().root(xml).build().unwrap();
    for (team, expected) in [("a", Permit), ("b", Deny)] {
        assert_eq!(one(pdp.respond(&combined(request("team", &[team]))).unwrap()).decision, expected);
    }
}
