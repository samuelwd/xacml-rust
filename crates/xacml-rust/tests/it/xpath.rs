//! Tests XPath expressions in policies and requests, depending on the version that
//! they declare (core spec 5.5, 5.43, and 7.3.7). `src/xpath/tests.rs` tests XPath
//! itself.

use xacml_rust::{Decision, LoadErrorKind, Pdp, Response, Status, StatusCode, category};

use crate::support::{apply, policy, rule, set, typed};

const V3: &str = "urn:oasis:names:tc:xacml:3.0:function:";
const XPATH: &str = "urn:oasis:names:tc:xacml:3.0:data-type:xpathExpression";
const ONE: &str = "1999/REC-xpath-19991116";
const TWO: &str = "2007/REC-xpath20-20070123";
const CONTENT: &str = r#"<r xmlns="" xmlns:p="urn:p" at="9"><a n="1">x</a><a n="2"><b>10</b></a><p:a/></r>"#;

fn defaults(of: &str, version: &str) -> String {
    format!("<{of}Defaults><XPathVersion>http://www.w3.org/TR/{version}</XPathVersion></{of}Defaults>")
}

fn escaped(path: &str) -> String {
    path.replace('&', "&amp;").replace('<', "&lt;")
}

fn literal(path: &str) -> String {
    let (resource, path) = (category::RESOURCE, escaped(path));
    format!(r#"<AttributeValue DataType="{XPATH}" XPathCategory="{resource}">{path}</AttributeValue>"#)
}

/// Returns two conditions that are true if the path selects this many nodes: one
/// with a selector, and one with an XPath expression.
fn counts(path: &str, count: usize) -> [String; 2] {
    let (resource, selected) = (category::RESOURCE, escaped(path));
    let selector = format!(
        r#"<AttributeSelector Category="{resource}" Path="{selected}" DataType="http://www.w3.org/2001/XMLSchema#string" MustBePresent="false"/>"#
    );
    let count = typed("integer", &count.to_string());
    [
        apply("integer-equal", &[&apply("string-bag-size", &[&selector]), &count]),
        apply("integer-equal", &[&apply(&format!("{V3}xpath-node-count"), &[&literal(path)]), &count]),
    ]
}

/// Returns a policy that permits if the condition is true, and that declares this
/// version.
fn declaring(version: Option<&str>, condition: &str) -> String {
    let defaults = version.map_or(String::new(), |version| defaults("Policy", version));
    policy("p", "deny-overrides", &rule("Permit", condition)).replacen("<Target/>", &(defaults + "<Target/>"), 1)
}

fn request(defaults: &str, attribute: &str) -> String {
    let resource = category::RESOURCE;
    format!(
        r#"<Request xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17" ReturnPolicyIdList="false" CombinedDecision="false">{defaults}<Attributes Category="{resource}"><Content>{CONTENT}</Content>{attribute}</Attributes></Request>"#
    )
}

fn ask(xml: &str) -> Response {
    let pdp = Pdp::builder().root(xml).build().unwrap_or_else(|error| panic!("{error}\n{xml}"));
    pdp.respond_to_xml(&request("", "")).unwrap()
}

/// Returns how many nodes the path selects, or the status code of the error.
fn selected(version: Option<&str>, path: &str) -> Result<usize, StatusCode> {
    let each = [0, 1].map(|way| {
        for count in 0..20 {
            let outcome = ask(&declaring(version, &counts(path, count)[way])).results.remove(0);
            match outcome.decision {
                Decision::Permit => return Ok(count),
                Decision::NotApplicable => {}
                _ => return Err(outcome.status.code),
            }
        }
        panic!("{path}");
    });
    assert_eq!(each[0], each[1], "a selector and an expression: {path}");
    each[0]
}

#[test]
fn an_expression_means_what_its_version_says() {
    for (path, in_first, in_second) in [
        // The order of two nodes' texts: compared as numbers in 1.0, and as strings
        // in 2.0.
        ("//a[b < //a/@n]", Ok(0), Ok(1)),
        // Several nodes for a string: 1.0 uses the first one, and 2.0 gives an
        // error.
        ("//a[string(//a) = 'x']", Ok(2), Err(StatusCode::ProcessingError)),
        ("//a[starts-with(//a, 'x')]", Ok(2), Err(StatusCode::ProcessingError)),
        // A text that isn't a number: NaN in 1.0, and an error in 2.0.
        ("//a[. != 1]", Ok(2), Err(StatusCode::ProcessingError)),
        ("//a[b = 10]", Ok(1), Ok(1)),
        // Compares an empty node-set with a boolean.
        ("//a[c = false()]", Ok(2), Ok(0)),
        // Dividing integers can give a fraction in both versions. Arithmetic with
        // an empty node-set gives NaN in 1.0, and nothing in 2.0.
        ("//a[3 div 2 = 1.5]", Ok(2), Ok(2)),
        ("//a[c + 1]", Ok(0), Ok(0)),
        ("//a[string(c + 1) = 'NaN']", Ok(2), Ok(0)),
        ("//a[string(1000000 * 1.0) = '1000000']", Ok(2), Ok(2)),
        ("//a[string(number('1000000')) = '1000000']", Ok(2), Ok(0)),
    ] {
        assert_eq!(selected(Some(ONE), path), in_first, "{path}");
        assert_eq!(selected(Some(TWO), path), in_second, "{path}");
    }
}

#[test]
fn every_form_can_be_selected() {
    for (path, count) in [
        ("//a | //b", 3),
        ("(//a)[2]/following-sibling::*", 1),
        ("//*[local-name() = 'a' and not(@n)]", 1),
        ("//b/ancestor::*[position() < 3]", 2),
        ("/r/@at", 1),
    ] {
        assert_eq!(selected(Some(ONE), path), Ok(count), "{path}");
        assert_eq!(selected(Some(TWO), path), Ok(count), "{path}");
        // A policy must declare the version for its selectors and XPath functions
        // (core spec 5.5).
        for condition in counts(path, count) {
            let refused = Pdp::builder().root(declaring(None, &condition)).build();
            assert!(refused.is_err_and(|error| error.message.contains("<XPathVersion>")), "{path}");
        }
    }
    // Only the namespaces `p` and `xml` are in scope on `r`.
    assert_eq!(selected(Some(ONE), "/r/namespace::*"), Ok(2));
    assert_eq!(selected(Some(TWO), "for $a in //a return $a/b"), Ok(1));
}

/// Core spec 5.5: the nearest declaration applies. "The value of the XPath version"
/// of a policy set also applies to the policies in it that don't declare one.
#[test]
fn the_nearest_version_holds() {
    let only_later = &counts("//a except //b", 3)[1];
    let build = |outer: Option<&str>, inner: Option<&str>| {
        let outer = outer.map_or(String::new(), |version| defaults("PolicySet", version));
        let inner = declaring(inner, only_later);
        let xml = set("s", "deny-overrides", &inner).replacen("<Target/>", &(outer + "<Target/>"), 1);
        Pdp::builder().root(xml).build().is_ok()
    };
    assert!(build(Some(TWO), None) && build(Some(ONE), Some(TWO)) && build(None, Some(TWO)));
    assert!(!build(Some(ONE), None) && !build(Some(TWO), Some(ONE)) && !build(None, None));
}

/// Core spec 7.3.7: "the status code shall be syntax-error" if the expression
/// selects something other than nodes.
#[test]
fn what_selects_no_nodes_is_an_error() {
    for (version, path) in [(ONE, "count(//a)"), (TWO, "count(//a)"), (ONE, "'a'"), (TWO, "//a/string()")] {
        for condition in counts(path, 1) {
            let error = Pdp::builder().root(declaring(Some(version), &condition)).build().err().unwrap();
            assert_eq!(error.kind, LoadErrorKind::Unsupported, "{error}");
            assert!(error.to_string().contains("nodes"), "{error}");
        }
    }
    assert_eq!(selected(Some(TWO), "data(//a)"), Err(StatusCode::SyntaxError));
    assert_eq!(selected(Some(TWO), "data(//none)"), Ok(0));
    // An error of XPath itself (core spec 7.3.7 and section 6).
    assert_eq!(selected(Some(TWO), "//a[b + 'x']"), Err(StatusCode::ProcessingError));
    assert_eq!(selected(Some(TWO), "//a[1 div 0 = 1]"), Err(StatusCode::ProcessingError));
    assert_eq!(selected(Some(ONE), "//a[1 div 0 = 1]"), Ok(0));
}

/// Core spec 5.43: `<RequestDefaults>` has the version for the expressions in the
/// request.
#[test]
fn a_request_has_a_version_of_its_own() {
    let many = |path: &str| {
        let id = "urn:oasis:names:tc:xacml:3.0:multiple:content-selector";
        format!(r#"<Attribute AttributeId="{id}" IncludeInResult="false">{}</Attribute>"#, literal(path))
    };
    let pdp = Pdp::builder().root(policy("p", "deny-overrides", &rule("Permit", ""))).build().unwrap();
    let ask = |defaults: &str, path: &str| {
        let response = pdp.respond_to_xml(&request(defaults, &many(path))).unwrap();
        let mut permits = 0;
        for one in &response.results {
            match (one.decision, &one.status) {
                (Decision::Permit, _) => permits += 1,
                (Decision::Indeterminate, Status { code, .. }) => return Err(*code),
                other => panic!("{other:?}"),
            }
        }
        Ok(permits)
    };
    let (one, two) = (defaults("Request", ONE), defaults("Request", TWO));
    assert_eq!(ask("", "//a"), Ok(2));
    assert_eq!(ask("", "//a[last()]"), Err(StatusCode::ProcessingError), "no version");
    assert_eq!(ask(&one, "//a[last()] | //b"), Ok(2));
    assert_eq!(ask(&one, "//a except //b"), Err(StatusCode::ProcessingError));
    assert_eq!(ask(&two, "//a except //b"), Ok(2));
    assert_eq!(ask(&two, "//a/string()"), Err(StatusCode::ProcessingError), "refused when it is read");
    assert_eq!(ask(&two, "data(//a)"), Err(StatusCode::SyntaxError));
    assert_eq!(ask(&two, "//a[b + 'x']"), Err(StatusCode::ProcessingError));
}

/// Expressions of both versions stop at the budget, and never give a Permit.
#[test]
fn an_expression_stops_at_the_budget() {
    for (version, path) in [
        (TWO, "for $a in 1 to 1000000000 return //a"),
        (TWO, "//a[every $a in 1 to 1000000, $b in 1 to 1000000 satisfies $a + $b > 0]"),
        (TWO, "//a[string-join(for $a in 1 to 1000000000 return 'abc', '') = '']"),
        (TWO, "//a[count(reverse(1 to 1000000000)) = 1]"),
        (ONE, "//node()[count(//node()[count(//node()[count(//node()[count(//node()) > 1]) > 1]) > 1]) > 1]"),
    ] {
        for condition in counts(path, 0) {
            let pdp = Pdp::builder().root(declaring(Some(version), &condition)).budget(3000).build().unwrap();
            assert_eq!(pdp.respond_to_xml(&request("", "")).unwrap_err().limit, 3000, "{path}");
        }
    }
}

/// The deepest condition that loads must fit in a test's stack of 2 MiB, even in a
/// build without optimization.
#[test]
fn the_deepest_expression_fits_the_stack_of_the_deepest_condition() {
    // Expressions of each kind that can be nested, seven levels deep. With the
    // condition around them, some are over the limit and must be refused.
    let nest = |open: &str, close: &str| "//a[".to_owned() + &open.repeat(7) + "1=1" + &close.repeat(7) + "]";
    for path in [
        nest("a[", "]"),
        nest("(1+-(2*3)=", ")"),
        nest("not(a|b or 1+", ")"),
        nest("(for $a in b return ", ")"),
        nest("(if (a) then b else ", ")"),
        nest("(some $a in b, $c in b satisfies $a=", ")").replace("satisfies $a=", "satisfies "),
    ] {
        for way in [0, 1] {
            let mut condition = counts(&path, 0)[way].clone();
            for _ in 0..40 {
                condition = apply("not", &[&condition]);
            }
            if let Err(error) = Pdp::builder().root(declaring(Some(TWO), &condition)).build() {
                assert!(error.to_string().contains("nested too deep"), "{path}: {error}");
                continue;
            }
            assert_eq!(ask(&declaring(Some(TWO), &condition)).results.len(), 1, "{path}");
        }
    }
}

/// `Content` and `xpathExpression` of the JSON Profile (4.2.3 and 4.2.4) mean the
/// same as in XML, in each version.
#[cfg(feature = "json")]
#[test]
fn a_request_in_json_means_the_same() {
    let permits = |xml: &str, json: &str| {
        let pdp = Pdp::builder().root(policy("p", "deny-overrides", &rule("Permit", ""))).build().unwrap();
        let count = |response: Response| {
            let decisions = response.results.iter().map(|one| (one.decision, one.status.code));
            decisions.collect::<Vec<_>>()
        };
        let (xml, json) = (count(pdp.respond_to_xml(xml).unwrap()), count(pdp.respond_to_json(json).unwrap()));
        assert_eq!(xml, json);
        json.iter().filter(|(decision, _)| *decision == Decision::Permit).count()
    };
    let quoted = |text: &str| serde_json::to_string(text).unwrap();
    let id = "urn:oasis:names:tc:xacml:3.0:multiple:content-selector";
    let mut found = Vec::new();
    for (version, path) in [
        (ONE, "//a[last()] | //b"),
        (ONE, "//p:a/preceding-sibling::*[1]"),
        (ONE, "//p:a/namespace::*"),
        (ONE, "//a except //b"),
        (TWO, "//a except //b"),
        (TWO, "for $a in //a return $a/@n"),
        (TWO, "data(//a)"),
        (TWO, "//a[b + 'x']"),
    ] {
        let attribute =
            format!(r#"<Attribute AttributeId="{id}" IncludeInResult="false">{}</Attribute>"#, literal(path));
        let xml =
            request(&defaults("Request", version), &attribute).replacen("<Request ", "<Request xmlns:p=\"urn:p\" ", 1);
        let json = format!(
            r#"{{"Request": {{"XPathVersion": "http://www.w3.org/TR/{version}", "Resource": [{{"Content": {}, "Attribute":
            [{{"AttributeId": "{id}", "DataType": "xpathExpression", "Value": {{"XPathCategory": "Resource",
            "Namespaces": [{{"Prefix": "p", "Namespace": "urn:p"}}], "XPath": {}}}}}]}}]}}}}"#,
            quoted(CONTENT),
            quoted(path)
        );
        found.push(permits(&xml, &json));
    }
    assert_eq!(found, [2, 1, 2, 0, 2, 2, 0, 0]);
}
