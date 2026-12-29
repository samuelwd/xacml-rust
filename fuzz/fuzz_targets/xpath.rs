//! Loads the input as an XPath expression, a zero byte, and the elements of a
//! `<Content>`, and selects from it as XPath 1.0, as 2.0, and with no version
//! declared.
//!
//! The target fails if the library panics or overflows the stack, if selecting
//! takes too long for its steps, or if an expression that needs no version means
//! something else in one of them. `fuzz/README.md` says how to run it.

#![no_main]

use std::fmt::Write as _;
use std::sync::LazyLock;
use std::time::Instant;

use xacml_rust::{BudgetExceeded, Decision, Pdp, Response};

const BUDGET: u64 = 200_000;
/// How much slower than a release build this one is, with its checks.
const SLOWER: u128 = 40;

const CATEGORY: &str = "urn:oasis:names:tc:xacml:3.0:attribute-category:resource";

fn escaped(text: &str) -> String {
    text.chars().fold(String::new(), |mut out, c| {
        match c {
            // A line end in an attribute is a space unless it is a reference.
            '<' | '>' | '&' | '"' | '\t' | '\n' | '\r' => write!(out, "&#{};", u32::from(c)).expect("a string"),
            c => out.push(c),
        }
        out
    })
}

/// A policy that names what the expression selects as advice, so that the
/// answer shows it.
fn policy(expression: &str, version: &str) -> String {
    let expression = escaped(expression);
    let string = "http://www.w3.org/2001/XMLSchema#string";
    format!(
        r#"<Policy xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17" xmlns:p="urn:p"
        xmlns:fn="http://www.w3.org/2005/xpath-functions" PolicyId="x" Version="1.0"
        RuleCombiningAlgId="urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:permit-overrides">
        <PolicyDefaults><XPathVersion>{version}</XPathVersion></PolicyDefaults><Target/>
        <Rule RuleId="r" Effect="Permit"/><AdviceExpressions><AdviceExpression AdviceId="a" AppliesTo="Permit">
        <AttributeAssignmentExpression AttributeId="nodes"><AttributeSelector MustBePresent="false"
        Category="{CATEGORY}" DataType="{string}" Path="{expression}"/></AttributeAssignmentExpression>
        </AdviceExpression></AdviceExpressions></Policy>"#
    )
}

/// A request with this content, and for one decision about each node that the
/// expression selects, if there is one.
fn request(xml: &str, expression: Option<&str>, version: Option<&str>) -> String {
    let defaults = version.map_or(String::new(), |version| {
        format!("<RequestDefaults><XPathVersion>{version}</XPathVersion></RequestDefaults>")
    });
    let attribute = expression.map_or(String::new(), |expression| {
        format!(
            r#"<Attribute AttributeId="urn:oasis:names:tc:xacml:3.0:multiple:content-selector" IncludeInResult="true">
            <AttributeValue DataType="urn:oasis:names:tc:xacml:3.0:data-type:xpathExpression"
            XPathCategory="{CATEGORY}">{}</AttributeValue></Attribute>"#,
            escaped(expression)
        )
    });
    format!(
        r#"<Request xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17" xmlns:p="urn:p"
        xmlns:fn="http://www.w3.org/2005/xpath-functions" ReturnPolicyIdList="false" CombinedDecision="false">{defaults}
        <Attributes Category="{CATEGORY}"><c:Content xmlns:c="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17"
        xmlns="">{xml}</c:Content>{attribute}</Attributes></Request>"#
    )
}

fn decide(pdp: &Pdp, request: &str) -> Result<Response, BudgetExceeded> {
    let start = Instant::now();
    let response = pdp.respond_to_xml(request);
    let steps = response.as_ref().map_or(BUDGET, |response| response.results.iter().map(|one| one.steps).sum());
    let most = 100_000_000 + SLOWER * 100 * (u128::from(steps) + request.len() as u128);
    // Another process may have had the processor the first time.
    if start.elapsed().as_nanos() > most {
        let start = Instant::now();
        drop(pdp.respond_to_xml(request));
        assert!(start.elapsed().as_nanos() <= most, "{} ns for {steps} steps", start.elapsed().as_nanos());
    }
    response
}

const ONE: &str = "http://www.w3.org/TR/1999/REC-xpath-19991116";
const TWO: &str = "http://www.w3.org/TR/2007/REC-xpath20-20070123";

static PERMITS: LazyLock<Pdp> = LazyLock::new(|| {
    let policy = r#"<Policy xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17" PolicyId="p" Version="1.0"
        RuleCombiningAlgId="urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:permit-overrides"><Target/>
        <Rule RuleId="r" Effect="Permit"/></Policy>"#;
    Pdp::builder().root(policy).budget(BUDGET).build().expect("the policy loads")
});

libfuzzer_sys::fuzz_target!(|input: &str| {
    let (expression, xml) = input.split_once('\0').unwrap_or((input, "<a><b n='1'>x</b><b n='2'/></a>"));
    let plain = request(xml, None, None);
    for version in [ONE, TWO] {
        if let Ok(pdp) = Pdp::builder().root(policy(expression, version)).budget(BUDGET).build() {
            drop(decide(&pdp, &plain));
        }
    }
    let [alike, first, second] = [None, Some(ONE), Some(TWO)].map(|version| {
        let response = decide(&PERMITS, &request(xml, Some(expression), version)).ok()?;
        let is_permit = response.results.iter().all(|one| one.decision == Decision::Permit);
        is_permit.then(|| response.results.iter().map(|one| format!("{:?}", one.attributes)).collect::<Vec<_>>())
    });
    if alike.is_some() {
        assert_eq!(alike, first, "with no version and as XPath 1.0");
        assert_eq!(alike, second, "with no version and as XPath 2.0");
    }
});
