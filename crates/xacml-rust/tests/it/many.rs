//! The 1,000 decisions that one request can ask for, in each of the ways of
//! the Multiple Decision Profile, and texts that a policy joins.

use xacml_rust::{
    Attribute, Attributes, Decision, Limits, LookupError, Pdp, PdpBuilder, Request, ResourceHierarchy, Scope, Value,
    category,
};

use crate::support::{V1, XACML, apply, load, policy, request, rule, set, string, subject, unknown};

/// So many resources below each.
struct Below(usize);

impl ResourceHierarchy for Below {
    fn below(&self, _: &Value, _: Scope) -> Result<Vec<Value>, LookupError> {
        Ok((0..self.0).map(|index| Value::string(&index.to_string())).collect())
    }
}

fn permits() -> PdpBuilder {
    Pdp::builder().root(policy("p", "deny-overrides", &rule("Permit", "")))
}

/// Whether each of so many decisions was made. If not, one "Indeterminate"
/// answers all of the request, and the budget is not what stopped it.
fn decided(pdp: &Pdp, request: &Request, count: usize) -> bool {
    let results = pdp.respond(request).expect("within the budget").results;
    if results.len() == count && results.iter().all(|one| one.decision == Decision::Permit) {
        return true;
    }
    assert_eq!(results.iter().map(|one| one.decision).collect::<Vec<_>>(), [Decision::Indeterminate]);
    false
}

/// So many groups of one category, each with a name of its own.
fn groups(category: &str, count: usize) -> impl Iterator<Item = Attributes> {
    (0..count).map(move |index| {
        let mut group = Attributes::new(category);
        group.attributes.extend(Attribute::new("a", vec![Value::from(index as i64)]));
        group
    })
}

fn of(groups: impl Iterator<Item = Attributes>) -> Request {
    let mut request = Request::new();
    request.groups.extend(groups);
    request
}

/// Asks about each combination of the nodes, of which each category has so many.
fn nodes(counts: &[(&str, usize)]) -> Request {
    let groups: String = counts
        .iter()
        .map(|(category, count)| {
            format!(
                r#"<Attributes Category="{category}"><Content><a xmlns="">{}</a></Content>
                <Attribute AttributeId="urn:oasis:names:tc:xacml:3.0:multiple:content-selector" IncludeInResult="false">
                <AttributeValue DataType="urn:oasis:names:tc:xacml:3.0:data-type:xpathExpression"
                XPathCategory="{category}">a/b</AttributeValue></Attribute></Attributes>"#,
                "<b/>".repeat(*count)
            )
        })
        .collect();
    let xml = format!(
        r#"<Request xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17" ReturnPolicyIdList="false"
            CombinedDecision="false">{groups}</Request>"#
    );
    Request::from_xml(&xml, &Limits::requests()).unwrap()
}

/// About a resource and all below it.
fn scoped() -> Request {
    Request::new()
        .with(category::RESOURCE, "urn:oasis:names:tc:xacml:1.0:resource:resource-id", [Value::string("top")])
        .with(category::RESOURCE, "urn:oasis:names:tc:xacml:2.0:resource:scope", [Value::string("Descendants")])
}

/// The limit that `Pdp::respond` names.
#[test]
fn a_thousand_decisions_are_made_and_no_more() {
    let pdp = permits().build().unwrap();
    for (count, allowed) in [(1000, true), (1001, false)] {
        let mut named = of(groups("c", 1));
        named.groups[0].reference = Some("one".into());
        named.references = vec![vec!["one".into()]; count];
        assert_eq!(decided(&pdp, &named, count), allowed, "{count} references");
        assert_eq!(decided(&pdp, &of(groups("c", count)), count), allowed, "{count} groups of a category");
        assert_eq!(decided(&pdp, &nodes(&[(category::RESOURCE, count)]), count), allowed, "{count} nodes");
        let folders = permits().hierarchy(Below(count - 1)).build().unwrap();
        assert_eq!(decided(&folders, &scoped(), count), allowed, "{count} resources");
    }
    // Two ways at once give the product of both.
    let two = |second: usize| of(groups("c", 100).chain(groups("d", second)));
    assert!(decided(&pdp, &two(10), 1000));
    assert!(!decided(&pdp, &two(11), 1100));
}

/// A request that asks for far too many is refused before they are made: a
/// budget much smaller than their number is not used up.
#[test]
fn too_many_decisions_are_refused_before_they_are_made() {
    let pdp = permits().budget(100_000).build().unwrap();
    let four = ["a", "b", "c", "d"].into_iter().flat_map(|category| groups(category, 100));
    assert!(!decided(&pdp, &of(four), 100_000_000));
    let three = [category::SUBJECT, category::RESOURCE, category::ACTION].map(|category| (category, 200));
    assert!(!decided(&pdp, &nodes(&three), 8_000_000));
    let folders = permits().budget(100_000).hierarchy(Below(200_000)).build().unwrap();
    assert!(!decided(&folders, &scoped(), 200_001));
}

/// One step for each 16 bytes, so 1,000 steps are too few for this text.
#[test]
fn a_text_that_is_joined_takes_steps() {
    let text = apply("string-one-and-only", &[&subject("text", false)]);
    let joined = apply("urn:oasis:names:tc:xacml:2.0:function:string-concatenate", &[&string("a"), &text]);
    // The size of a bag looks at no text.
    let one = apply(
        "integer-equal",
        &[&apply("string-bag-size", &[&apply("string-bag", &[&joined])]), &crate::support::typed("integer", "1")],
    );
    let pdp = Pdp::builder().root(policy("p", "deny-overrides", &rule("Permit", &one))).budget(1000).build().unwrap();
    assert_eq!(pdp.decide(&request("text", &["b"])).unwrap().decision, Decision::Permit);
    assert!(pdp.decide(&request("text", &[&"b".repeat(100_000)])).is_err());
}

/// The hash maps of the library are in another order in each process and each
/// `Pdp`. Nothing that a caller sees may depend on it, the steps included.
#[test]
fn nothing_depends_on_the_order_of_a_map() {
    // Many small policies under one long attribute: each looks up its own few
    // values in it.
    let one = |at: usize| {
        let rules = (0..8).map(|number| {
            // The first ones find nothing, so the attribute is not searched
            // before the way that goes through the values of the policies.
            let own = if at < 9 { format!("none{number}") } else { format!("v{}", (at * 8 + number) * 7 % 1000) };
            let matches =
                format!("<Match MatchId=\"{V1}string-equal\">{}{}</Match>", string(&own), subject("s", false));
            let target = format!("<Target><AnyOf><AllOf>{matches}</AllOf></AnyOf></Target>");
            format!("<Rule RuleId=\"{number}\" Effect=\"Permit\">{target}<Condition>{}</Condition></Rule>", unknown())
        });
        // One that no index can pass over, so neither can one of the set pass
        // over this policy.
        let never = rule("Permit", &apply("string-equal", &[&string("a"), &string("b")]));
        policy(&format!("p{at}"), "deny-overrides", &(rules.collect::<String>() + &never))
    };
    let policies = set("s", "deny-overrides", &(0..40).map(one).collect::<String>());
    let xml = format!(
        "<Request xmlns=\"{XACML}\" ReturnPolicyIdList=\"true\" CombinedDecision=\"false\"><Attributes \
         Category=\"{}\"><Content><a xmlns=\"urn:a\"><b xmlns=\"urn:b\"/><c xmlns=\"urn:c\" d:e=\"\" xmlns:d=\"urn:d\"/></a>\
         </Content><Attribute AttributeId=\"s\" IncludeInResult=\"true\">{}</Attribute></Attributes></Request>",
        category::SUBJECT,
        (0..1000).map(|at| string(&format!("v{at}"))).collect::<String>()
    );
    let answer = || {
        let pdp = load(&policies).unwrap();
        let request = Request::from_xml(&xml, pdp.request_limits()).unwrap();
        let response = pdp.respond(&request).unwrap();
        (format!("{request:?}"), format!("{response:?}"), response.to_xml().unwrap())
    };
    let first = answer();
    for _ in 0..20 {
        assert!(answer() == first, "another answer, or other steps");
    }
}
