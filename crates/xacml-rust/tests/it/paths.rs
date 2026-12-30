//! Tests attribute selectors (core spec 5.30 and 7.3.7) and functions of XPath
//! expressions (A.3.15) that `content.rs` doesn't cover.

use xacml_rust::{BudgetExceeded, DataType, Decision, LoadErrorKind, Outcome, Pdp, PdpBuilder, category};

use crate::support::{apply, policy, rule, string};

const V3: &str = "urn:oasis:names:tc:xacml:3.0:function:";

/// Returns the builder of a PDP with a policy that permits if the condition is true.
fn builder(condition: &str) -> PdpBuilder {
    let xpath = "<PolicyDefaults><XPathVersion>http://www.w3.org/TR/1999/REC-xpath-19991116</XPathVersion></PolicyDefaults><Target/>";
    Pdp::builder().root(policy("p", "deny-overrides", &rule("Permit", condition)).replacen("<Target/>", xpath, 1))
}

fn selector(path: &str, data: DataType, must_be_present: bool) -> String {
    let (category, data) = (category::RESOURCE, data.uri());
    format!(
        r#"<AttributeSelector Category="{category}" Path="{path}" DataType="{data}" MustBePresent="{must_be_present}"/>"#
    )
}

/// Returns a request in which each of these categories has the content.
fn asking(content: &str, categories: &[&str]) -> String {
    let groups: String = categories
        .iter()
        .map(|category| format!(r#"<Attributes Category="{category}"><Content>{content}</Content></Attributes>"#))
        .collect();
    format!(
        r#"<Request xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17" ReturnPolicyIdList="false"
            CombinedDecision="false">{groups}</Request>"#
    )
}

fn answer(pdp: &Pdp, content: &str) -> Result<Outcome, BudgetExceeded> {
    let response = pdp.respond_to_xml(&asking(content, &[category::RESOURCE, category::SUBJECT]))?;
    Ok(response.results.into_iter().next().expect("a result"))
}

fn decide(condition: &str, content: &str) -> Decision {
    let pdp = builder(condition).build().unwrap_or_else(|error| panic!("{error}\n{condition}"));
    answer(&pdp, content).expect("within the budget").decision
}

/// Core spec 5.30: "Indeterminate" or an empty bag "in the event the XPath
/// expression selects no node".
#[test]
fn a_selector_that_finds_nothing_is_an_error_if_it_must_be_present() {
    let holds = |path: &str, must: bool| {
        decide(
            &apply("string-is-in", &[&string("a"), &selector(path, DataType::String, must)]),
            r#"<r xmlns=""><v>a</v></r>"#,
        )
    };
    assert_eq!(holds("r/w", true), Decision::Indeterminate);
    assert_eq!(holds("r/w", false), Decision::NotApplicable);
    assert_eq!(holds("r/v", true), Decision::Permit);
    assert_eq!(holds("r/v", false), Decision::Permit);
}

/// Core spec A.3.15: two nodes are equal "if they have the same identity". Nodes of
/// two categories never have the same identity, even if they look the same.
#[test]
fn nodes_of_two_categories_are_not_the_same() {
    let path = |category: &str| {
        format!(
            r#"<AttributeValue DataType="{}" XPathCategory="{category}">r</AttributeValue>"#,
            DataType::XPathExpression.uri()
        )
    };
    for function in ["xpath-node-equal", "xpath-node-match"] {
        let compare = |first: &str, second: &str| {
            decide(&apply(&format!("{V3}{function}"), &[&path(first), &path(second)]), r#"<r xmlns=""/>"#)
        };
        assert_eq!(compare(category::RESOURCE, category::RESOURCE), Decision::Permit, "{function}");
        assert_eq!(compare(category::RESOURCE, category::SUBJECT), Decision::NotApplicable, "{function}");
    }
}

/// Core spec 7.3.7 defines how a value of each type is created from a node, except
/// for these five types.
#[test]
fn a_selector_of_a_type_that_no_node_gives_is_refused() {
    let count = |data: DataType| {
        let version = if matches!(data, DataType::IpAddress | DataType::DnsName) { "2.0" } else { "1.0" };
        let size = format!("urn:oasis:names:tc:xacml:{version}:function:{}-bag-size", data.short_name());
        let none = crate::support::typed("integer", "0");
        builder(&apply("integer-equal", &[&apply(&size, &[&selector("r", data, false)]), &none])).build()
    };
    for data in [DataType::X500Name, DataType::Rfc822Name, DataType::IpAddress, DataType::DnsName] {
        assert_eq!(count(data).err().map(|error| error.kind), Some(LoadErrorKind::Unsupported), "{data:?}");
    }
    for data in [DataType::String, DataType::AnyUri, DataType::Date, DataType::HexBinary] {
        assert!(count(data).is_ok(), "{data:?}");
    }
    // No function takes a bag of XPath expressions, but a `<Match>` compares each
    // value of one.
    let literal = format!(
        r#"<AttributeValue DataType="{}" XPathCategory="{}">r</AttributeValue>"#,
        DataType::XPathExpression.uri(),
        category::RESOURCE
    );
    let selected = selector("r", DataType::XPathExpression, false);
    let target = format!(
        r#"<PolicyDefaults><XPathVersion>http://www.w3.org/TR/1999/REC-xpath-19991116</XPathVersion></PolicyDefaults>
            <Target><AnyOf><AllOf><Match MatchId="{V3}xpath-node-equal">{literal}{selected}</Match></AllOf></AnyOf></Target>"#
    );
    let refused = Pdp::builder().root(policy("p", "deny-overrides", "").replacen("<Target/>", &target, 1)).build();
    assert_eq!(refused.err().map(|error| error.kind), Some(LoadErrorKind::Unsupported));
}

/// XPath 1.0, 3.4: a node-set equals a string if any of its nodes has that
/// string-value, whatever the node's position.
#[test]
fn a_predicate_holds_for_any_node_it_finds() {
    let found = |values: &str| {
        let content = format!(r#"<r xmlns=""><p>{values}<n>found</n></p></r>"#);
        decide(
            &apply("string-is-in", &[&string("found"), &selector("r/p[v='a']/n", DataType::String, false)]),
            &content,
        )
    };
    for values in ["<v>a</v><v>b</v>", "<v>b</v><v>a</v>", "<v>b</v><v>a</v><v>c</v>"] {
        assert_eq!(found(values), Decision::Permit, "{values}");
    }
    assert_eq!(found("<v>b</v><v>c</v>"), Decision::NotApplicable);
    assert_eq!(found(""), Decision::NotApplicable);
}

/// `//nothing` visits each node three times: as a node below the root, as a node
/// whose children are read, and as a child that could have the name.
#[test]
fn each_node_that_a_path_visits_takes_steps() {
    let size = apply("string-bag-size", &[&selector("//nothing", DataType::String, false)]);
    let pdp = builder(&apply("integer-equal", &[&size, &crate::support::typed("integer", "0")])).build().unwrap();
    let steps = |nodes: usize| {
        let outcome = answer(&pdp, &format!(r#"<r xmlns="">{}</r>"#, "<v/>".repeat(nodes))).unwrap();
        assert_eq!(outcome.decision, Decision::Permit);
        outcome.steps
    };
    assert!(steps(1000) - steps(0) >= 3000, "{}", steps(1000) - steps(0));
}

#[test]
fn a_long_text_that_a_selector_finds_takes_steps() {
    let size = apply("string-bag-size", &[&selector("r", DataType::String, false)]);
    let one = apply("integer-equal", &[&size, &crate::support::typed("integer", "1")]);
    let pdp = builder(&one).budget(1000).build().unwrap();
    let decide = |length: usize| answer(&pdp, &format!(r#"<r xmlns="">{}</r>"#, "a".repeat(length)));
    assert_eq!(decide(100).unwrap().decision, Decision::Permit);
    assert!(decide(1_000_000).is_err());
}
