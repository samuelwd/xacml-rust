//! Tests that an evaluation that takes too long is stopped, and never returns a
//! Permit.

use std::time::Duration;

use xacml_rust::{Attribute, Attributes, Decision, Limits, LoadErrorKind, Pdp, Request, Value, category};

use crate::support::{apply, policy, request, rule, set, string, subject};

/// Returns a condition that compares each of the subject's teams with all teams
/// until it finds an equal one.
fn slow() -> String {
    let equal = r#"<Function FunctionId="urn:oasis:names:tc:xacml:1.0:function:string-equal"/>"#;
    let bag = subject("team", false);
    apply("urn:oasis:names:tc:xacml:1.0:function:all-of-any", &[equal, &bag, &bag])
}

fn values(count: usize) -> Request {
    // In this order, each value is found only after all values before it.
    Request::new().with(category::SUBJECT, "team", (0..count).map(|index| Value::string(&format!("team-{index}"))))
}

#[test]
fn a_slow_condition_is_stopped_in_every_algorithm() {
    let slow = policy("slow", "deny-overrides", &rule("Deny", &slow()));
    let permit = policy("permit", "deny-overrides", &rule("Permit", ""));
    for combining in ["deny-overrides", "permit-overrides", "deny-unless-permit", "permit-unless-deny"] {
        let xml = set("s", combining, &(slow.clone() + &permit));
        let pdp = Pdp::builder().root(xml).budget(10_000).build().unwrap();
        assert!(pdp.decide(&values(5)).is_ok(), "{combining}");
        let stopped = pdp.decide(&values(1000)).expect_err(combining);
        assert_eq!(stopped.limit, 10_000);
    }
}

#[test]
fn an_error_function_does_not_swallow_the_stop() {
    let yes = r#"<AttributeValue DataType="http://www.w3.org/2001/XMLSchema#boolean">true</AttributeValue>"#;
    let xml = policy("p", "deny-overrides", &rule("Permit", &apply("or", &[&slow(), yes])));
    let pdp = Pdp::builder().root(xml).budget(10_000).build().unwrap();
    assert!(pdp.decide(&values(1000)).is_err());
}

#[test]
fn long_strings_and_large_bags_count() {
    let long = "a".repeat(1_000_000);
    let xml = policy(
        "p",
        "deny-overrides",
        &rule(
            "Permit",
            &apply(
                "string-regexp-match",
                &[&string("(a|b)*c"), &apply("string-one-and-only", &[&subject("text", false)])],
            ),
        ),
    );
    let pdp = Pdp::builder().root(xml).budget(1000).build().unwrap();
    assert_eq!(pdp.decide(&request("text", &["abc"])).unwrap().decision, Decision::Permit);
    assert!(pdp.decide(&request("text", &[&long])).is_err());

    let xml = policy(
        "p",
        "deny-overrides",
        &rule("Permit", &apply("string-is-in", &[&string("x"), &subject("team", false)])),
    );
    let pdp = Pdp::builder().root(xml).budget(1000).build().unwrap();
    assert!(pdp.decide(&values(500)).is_ok());
    assert!(pdp.decide(&values(2000)).is_err());
}

#[test]
fn several_decisions_share_one_budget() {
    let xml = policy("p", "deny-overrides", &rule("Permit", &slow()));
    let pdp = Pdp::builder().root(xml).budget(10_000).build().unwrap();
    let one = values(80);
    assert!(pdp.respond(&one).is_ok());
    let mut several = one.clone();
    (0..20).for_each(|_| several.groups.extend(one.groups.clone()));
    assert!(pdp.respond(&several).is_err());
}

/// Loading and evaluating are both recursive, up to a depth that the limits set.
/// With the default limits, and with the highest values to which they can be
/// raised, this must fit in a thread's usual stack of 2 MiB, even without
/// optimization. The thread of a test has a stack of this size.
#[test]
fn the_deepest_policy_that_loads_fits_the_stack() {
    deepest(Limits::policies(), 100);
    let mut raised = Limits::policies();
    (raised.depth, raised.expression_depth) = (1_000_000, 1_000_000);
    deepest(raised, 100);
    // The limit can't be raised further: one more level is refused, and doesn't
    // abort the process.
    let mut nested = policy("p", "deny-overrides", "");
    (0..100).for_each(|_| nested = set("s", "deny-overrides", &nested));
    let refused = Pdp::builder().root(nested).limits(raised).build();
    assert_eq!(refused.err().map(|error| error.kind), Some(LoadErrorKind::Limit));

    // Content can be nested as deeply as any other element.
    let content = |depth: usize| "<a>".repeat(depth) + "x" + &"</a>".repeat(depth);
    let decide = |depth: usize| {
        let xml = nodes(1, false, 1).replace("<b/>", &content(depth)).replace("//b", "//a[a]");
        Pdp::builder()
            .root(policy("p", "deny-overrides", &rule("Permit", "")))
            .request_limits(raised)
            .build()
            .unwrap()
            .respond_to_xml(&xml)
            .unwrap()
            .results
    };
    assert!(decide(390).iter().all(|one| one.decision == Decision::Permit));
    assert_eq!(decide(400)[0].decision, Decision::Indeterminate);
}

fn deepest(limits: Limits, depth: usize) {
    let not = |inner: &str| apply("not", &[inner]);
    let mut variables = format!(
        r#"<VariableDefinition VariableId="v0">{}</VariableDefinition>"#,
        crate::support::typed("boolean", "true")
    );
    // The variables are defined from last to first, so that loading the first one
    // recurses to the full depth.
    for index in 1..depth / 2 - 1 {
        let previous = format!(r#"<VariableReference VariableId="v{}"/>"#, index - 1);
        variables = format!(r#"<VariableDefinition VariableId="v{index}">{}</VariableDefinition>"#, not(&previous))
            + &variables;
    }
    let condition = not(&format!(r#"<VariableReference VariableId="v{}"/>"#, depth / 2 - 2));
    let mut builder =
        Pdp::builder().reference(policy("p", "deny-overrides", &(variables + &rule("Permit", &condition))));
    let mut below = "<PolicyIdReference>p</PolicyIdReference>".to_owned();
    for index in 0..depth - 2 {
        builder = builder.reference(set(&format!("s{index}"), "deny-overrides", &below));
        below = format!("<PolicySetIdReference>s{index}</PolicySetIdReference>");
    }
    let builder = builder.limits(limits);
    let pdp = builder.root(set("root", "deny-overrides", &below)).build().unwrap();
    // The condition has an odd number of `not`s before `true`.
    assert_eq!(pdp.decide(&Request::new()).unwrap().decision, Decision::NotApplicable);
}

fn permit_all() -> Pdp {
    Pdp::builder().root(policy("p", "deny-overrides", &rule("Permit", ""))).build().unwrap()
}

/// Returns a request with this many categories, each with one value.
fn categories(count: usize) -> Request {
    let mut request = Request::new();
    for index in 0..count {
        let mut group = Attributes::new(format!("urn:example:category-{index}"));
        group.reference = Some(format!("group-{index}").into());
        group.attributes.extend(Attribute::new("a", vec![Value::from(1)]));
        request.groups.push(group);
    }
    request
}

/// The time once grew with the square of the number of groups and wasn't counted in
/// steps: 80,000 groups took 3 s for a decision and 48 s for a response.
#[test]
fn very_many_groups_are_read_through_once() {
    let pdp = permit_all();
    let mut request = categories(100_000);
    let begun = crate::Clock::start();
    assert_eq!(pdp.decide(&request).unwrap().decision, Decision::Permit);
    assert_eq!(pdp.respond(&request).unwrap().results.len(), 1);
    // Requests one decision about all groups, by their names.
    request.references = vec![(0..100_000).map(|index| format!("group-{index}").into()).collect()];
    assert_eq!(pdp.respond(&request).unwrap().results.len(), 1);
    // The limit is far more than the time that this needs, and far less than time
    // in proportion to the square would be.
    assert!(begun.elapsed() < Duration::from_secs(20), "{:?}", begun.elapsed());
}

#[test]
fn many_decisions_over_many_groups_are_stopped() {
    let mut request = categories(100_000);
    let group = request.groups[0].clone();
    request.groups.extend(std::iter::repeat_n(group, 999));
    assert!(permit_all().respond(&request).is_err());
}

/// Returns a request about each of `count` nodes.
fn nodes(count: usize, include: bool, values: usize) -> String {
    let resource = category::RESOURCE;
    let values =
        "<AttributeValue DataType=\"http://www.w3.org/2001/XMLSchema#string\">v</AttributeValue>".repeat(values);
    format!(
        r#"<Request xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17" ReturnPolicyIdList="false"
            CombinedDecision="false"><Attributes Category="{resource}"><Content><a xmlns="">{}</a></Content>
            <Attribute AttributeId="urn:oasis:names:tc:xacml:3.0:multiple:content-selector" IncludeInResult="false">
            <AttributeValue DataType="urn:oasis:names:tc:xacml:3.0:data-type:xpathExpression"
            XPathCategory="{resource}">//b</AttributeValue></Attribute>
            <Attribute AttributeId="v" IncludeInResult="{include}">{values}</Attribute></Attributes></Request>"#,
        "<b/>".repeat(count)
    )
}

/// When the values were copied for each node, all at once, this request took 632 MB.
#[test]
fn a_decision_about_each_node_copies_no_values() {
    let response = permit_all().respond_to_xml(&nodes(1000, false, 20_000)).unwrap();
    assert_eq!(response.results.len(), 1000);
    assert!(response.results.iter().all(|result| result.decision == Decision::Permit));
}

#[test]
fn repeating_a_long_list_in_every_result_is_stopped() {
    let pdp = permit_all();
    assert!(pdp.respond_to_xml(&nodes(1000, true, 100)).is_ok());
    assert!(pdp.respond_to_xml(&nodes(1000, true, 20_000)).is_err());
    // In a single result, the list is written once.
    assert!(pdp.respond_to_xml(&nodes(1, true, 20_000)).is_ok());
}

/// Each attribute is compared with every designator that has the same identifier.
#[test]
fn many_attributes_of_many_designators_are_stopped() {
    let designators: String = (0..2000)
        .map(|index| subject("a", false).replace(" MustBe", &format!(" Issuer=\"issuer-{index}\" MustBe")))
        .collect();
    let any = apply("string-is-in", &[&string("x"), &apply("string-union", &[&designators])]);
    let pdp = Pdp::builder().root(policy("p", "deny-overrides", &rule("Permit", &any))).build().unwrap();
    let asked = |count: usize| {
        let mut group = Attributes::new(category::SUBJECT);
        group.attributes.extend((0..count).filter_map(|_| Attribute::new("a", vec![Value::string("x")])));
        let mut request = Request::new();
        request.groups.push(group);
        request
    };
    assert_eq!(pdp.decide(&asked(10)).unwrap().decision, Decision::NotApplicable);
    assert!(pdp.decide(&asked(100_000)).is_err());
}

/// Returns the lowest budget that is enough for the request.
fn needed(request: &Request) -> u64 {
    let is_enough = |budget: u64| {
        let xml = policy("p", "deny-overrides", &rule("Permit", ""));
        Pdp::builder().root(xml).budget(budget).build().unwrap().respond(request).is_ok()
    };
    let (mut too_little, mut enough) = (0, 10_000_000);
    assert!(is_enough(enough));
    while enough - too_little > 1 {
        let budget = u64::midpoint(too_little, enough);
        if is_enough(budget) { enough = budget } else { too_little = budget }
    }
    enough
}

/// Finding a namespace node, and naming it for the decision about it, each read all
/// namespaces that are in scope. With `count` namespaces, this happens `count`
/// times for each of the two.
#[test]
fn a_decision_about_each_namespace_counts_those_in_scope() {
    let needed = |count: usize| {
        let declared: String = (0..count).map(|index| format!(r#" xmlns:p{index}="urn:{index}""#)).collect();
        let xml = nodes(1, false, 1).replace("<b/>", &format!("<b{declared}/>")).replace("//b", "//b/namespace::*");
        let version = "<RequestDefaults><XPathVersion>http://www.w3.org/TR/1999/REC-xpath-19991116</XPathVersion></RequestDefaults><Attributes ";
        let xml = xml.replacen("<Attributes ", version, 1);
        let request = Request::from_xml(&xml, &Limits::requests()).unwrap();
        // One more than `count`, because of the prefix `xml`.
        assert_eq!(permit_all().respond(&request).unwrap().results.len(), count + 1);
        needed(&request)
    };
    // The subtraction removes the steps that grow in proportion to the number of
    // namespaces. The remaining steps are 2 for each of the 2 × 100 × 100 reads,
    // minus twice those for 2 × 50 × 50, which is 20,000.
    let more = needed(100) - 2 * needed(50);
    assert!((19_000..21_000).contains(&more), "{more}");
}

/// Each value of an obligation is copied into the result and into the response.
#[test]
fn the_values_of_an_obligation_count_by_their_length() {
    let duty = format!(
        r#"<ObligationExpressions><ObligationExpression ObligationId="tell" FulfillOn="Permit"><AttributeAssignmentExpression AttributeId="team">{}</AttributeAssignmentExpression></ObligationExpression></ObligationExpressions>"#,
        subject("team", false)
    );
    let pdp = Pdp::builder().root(policy("p", "deny-overrides", &(rule("Permit", "") + &duty))).build().unwrap();
    let steps = |length: usize| {
        let teams = ["a", "b", "c"].map(|team| Value::string(&team.repeat(length)));
        let outcome = pdp.decide(&Request::new().with(category::SUBJECT, "team", teams)).unwrap();
        assert_eq!(outcome.obligations[0].assignments.len(), 3);
        outcome.steps
    };
    // Copying takes one step for each 8 bytes.
    assert_eq!(steps(80_010) - steps(10), 3 * 10_000);
}

/// Creating the text of an integer takes time in proportion to the square of its
/// length. Other values don't.
#[test]
fn the_text_of_a_long_integer_counts_by_its_square() {
    let one = r#"<AttributeDesignator Category="c" AttributeId="a" DataType="http://www.w3.org/2001/XMLSchema#integer" MustBePresent="true"/>"#;
    let text =
        apply("urn:oasis:names:tc:xacml:3.0:function:string-from-integer", &[&apply("integer-one-and-only", &[one])]);
    let pdp = policy("p", "deny-overrides", &rule("Permit", &apply("string-equal", &[&text, &string("x")])));
    let pdp = Pdp::builder().root(pdp).build().unwrap();
    let steps = |digits: usize| {
        let number = Value::Integer("7".repeat(digits).parse().unwrap());
        pdp.decide(&Request::new().with("c", "a", [number])).unwrap().steps
    };
    // The subtraction removes the steps that grow in proportion to the length.
    let more = steps(4096) - 2 * steps(2048);
    assert!((400..600).contains(&more), "{more}");
}
