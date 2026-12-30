//! Tests that an attribute in another namespace is never read as the XACML
//! attribute with the same name, anywhere in a policy or request. In the schema
//! (core spec B.1), XACML's attributes have no namespace.

use std::fs;

use xacml_rust::testing::with_foreign_attribute;
use xacml_rust::{Decision, Limits, LoadError, Pdp, Request};

use crate::support::{STRING, XACML, load, policy, set, string, subject};

/// Declares the prefix `x` for a namespace of its own, and `same` for the namespace
/// of XACML.
fn declared(xml: &str) -> String {
    xml.replacen(" xmlns=", &format!(" xmlns:x=\"urn:x\" xmlns:same=\"{XACML}\" xmlns="), 1)
}

/// An `Effect` in another namespace must not make a rule permit if its own `Effect`
/// is Deny or missing.
#[test]
fn a_foreign_effect_is_no_effect() {
    let decide = |rule: &str| {
        let pdp = load(&declared(&policy("p", "deny-overrides", rule)))?;
        Ok::<_, LoadError>(pdp.decide(&Request::new()).unwrap().decision)
    };
    assert_eq!(decide(r#"<Rule RuleId="r" Effect="Deny"/>"#), Ok(Decision::Deny));
    for rule in [
        r#"<Rule RuleId="r" x:Effect="Permit" Effect="Deny"/>"#,
        r#"<Rule RuleId="r" Effect="Deny" x:Effect="Permit"/>"#,
        r#"<Rule RuleId="r" same:Effect="Permit" Effect="Deny"/>"#,
        r#"<Rule RuleId="r" x:Effect="Permit"/>"#,
        r#"<Rule RuleId="r" same:Effect="Permit"/>"#,
    ] {
        let error = decide(rule).unwrap_err();
        assert!(error.message.contains("the unknown attribute Effect in the namespace"), "{rule}: {error}");
    }
}

/// Another program that checks the request first could read this attribute's ID as
/// `note`. The engine must then not read it as `role`.
#[test]
fn a_foreign_attribute_id_is_no_attribute_id() {
    let admin = format!(
        "<Rule RuleId=\"r\" Effect=\"Permit\"><Target><AnyOf><AllOf><Match MatchId=\"{}string-equal\">{}{}</Match>\
         </AllOf></AnyOf></Target></Rule>",
        crate::support::V1,
        string("admin"),
        subject("role", false)
    );
    let pdp = load(&policy("p", "deny-overrides", &admin)).unwrap();
    let decide = |id: &str, value: &str| {
        let request = format!(
            r#"<Request xmlns="{XACML}" ReturnPolicyIdList="false" CombinedDecision="false"><Attributes
                Category="{}"><Attribute {id} IncludeInResult="false"><AttributeValue {value}>admin</AttributeValue>
                </Attribute></Attributes></Request>"#,
            xacml_rust::category::SUBJECT
        );
        let mut response = pdp.respond_to_xml(&declared(&request)).unwrap();
        response.results.remove(0).decision
    };
    let string = format!("DataType=\"{STRING}\"");
    assert_eq!(decide(r#"AttributeId="role""#, &string), Decision::Permit);
    assert_eq!(decide(r#"AttributeId="note""#, &string), Decision::NotApplicable);
    for id in [
        r#"x:AttributeId="role" AttributeId="note""#,
        r#"same:AttributeId="role" AttributeId="note""#,
        r#"AttributeId="note" x:AttributeId="role""#,
        r#"x:AttributeId="role""#,
        r#"xml:lang="en" AttributeId="role""#,
        r#"xml:id="i" AttributeId="role""#,
    ] {
        assert_eq!(decide(id, &string), Decision::Indeterminate, "{id}");
    }
    // The schema allows an `<AttributeValue>` to have attributes of other namespaces.
    // They change nothing, and don't replace a missing `DataType`. Only `xsi:type`
    // and `xsi:nil` are refused.
    let other = "x:DataType=\"http://www.w3.org/2001/XMLSchema#integer\"";
    for (value, decision) in [
        (format!("{other} {string}"), Decision::Permit),
        (other.to_owned(), Decision::Indeterminate),
        (format!("xmlns:xsi=\"{XSI}\" xsi:type=\"x:Number\" {string}"), Decision::Indeterminate),
        (format!("xmlns:xsi=\"{XSI}\" xsi:nil=\"true\" {string}"), Decision::Indeterminate),
    ] {
        assert_eq!(decide(r#"AttributeId="role""#, &value), decision, "{value}");
    }
}

const XSI: &str = "http://www.w3.org/2001/XMLSchema-instance";

/// XML Schema part 1, 2.6: any element can have a hint at the location of a schema,
/// which changes nothing. `xsi:type` and `xsi:nil` are refused.
#[test]
fn a_hint_at_the_schema_changes_nothing() {
    let with = |attribute: &str| {
        load(&policy(
            "p",
            "deny-overrides",
            &format!("<Rule xmlns:xsi=\"{XSI}\" {attribute} RuleId=\"r\" Effect=\"Permit\"/>"),
        ))
    };
    assert!(with("xsi:schemaLocation=\"a b\"").is_ok());
    assert!(with("xsi:noNamespaceSchemaLocation=\"b\"").is_ok());
    assert!(with("xsi:type=\"RuleType\"").is_err());
    assert!(with("xsi:nil=\"false\"").is_err());
    assert!(with("xml:id=\"a\"").is_err());
}

/// Returns a policy set and a request that together have most of the elements that
/// this engine reads. `<Content>` is missing, because `with_foreign_attribute`
/// changes no document that has it.
fn every_element() -> (String, String) {
    let xpath = "<XPathVersion>http://www.w3.org/TR/1999/REC-xpath-19991116</XPathVersion>";
    let value = string("a");
    let designator = subject("a", false);
    let duties = |effect: &str| {
        let assigned =
            format!("<AttributeAssignmentExpression AttributeId=\"a\">{value}</AttributeAssignmentExpression>");
        format!(
            "<ObligationExpressions><ObligationExpression ObligationId=\"o\" FulfillOn=\"{effect}\">{assigned}\
             </ObligationExpression></ObligationExpressions><AdviceExpressions><AdviceExpression AdviceId=\"o\" \
             AppliesTo=\"{effect}\">{assigned}</AdviceExpression></AdviceExpressions>"
        )
    };
    let v1 = crate::support::V1;
    let matches = |sources: &[&str]| {
        let one = |source: &&str| format!("<AllOf><Match MatchId=\"{v1}string-equal\">{value}{source}</Match></AllOf>");
        format!("<Target><AnyOf>{}</AnyOf></Target>", sources.iter().map(one).collect::<String>())
    };
    let selector =
        format!("<AttributeSelector Category=\"c\" Path=\"//a\" DataType=\"{STRING}\" MustBePresent=\"false\"/>");
    let condition = format!(
        "<Condition><Apply FunctionId=\"urn:oasis:names:tc:xacml:3.0:function:any-of\"><Description>d</Description>\
         <Function FunctionId=\"{v1}string-equal\"/>{value}<VariableReference VariableId=\"v\"/></Apply></Condition>"
    );
    let rest = format!(
        "<VariableDefinition VariableId=\"v\">{designator}</VariableDefinition><Rule RuleId=\"r\" Effect=\"Permit\">\
         <Description>d</Description>{}{condition}{}</Rule>{}",
        matches(&[&selector, &designator]),
        duties("Permit"),
        duties("Permit")
    );
    let defaults = |kind: &str| format!("<{kind}Defaults>{xpath}</{kind}Defaults>");
    let inner = policy("p", "deny-overrides", &rest).replacen(
        "<Target/>",
        &format!("<Description>d</Description>{}<Target/>", defaults("Policy")),
        1,
    );
    let below = format!("{inner}<PolicyIdReference Version=\"1.0\">q</PolicyIdReference>{}", duties("Permit"));
    let outer = set("s", "deny-overrides", &below).replacen(
        "<Target/>",
        &format!("{}{}", defaults("PolicySet"), matches(&[&designator])),
        1,
    );
    let request = format!(
        "<Request xmlns=\"{XACML}\" ReturnPolicyIdList=\"false\" CombinedDecision=\"false\"><RequestDefaults>{xpath}\
         </RequestDefaults><Attributes Category=\"{}\" xml:id=\"i\"><Attribute AttributeId=\"a\" Issuer=\"i\" \
         IncludeInResult=\"true\">{value}</Attribute></Attributes><MultiRequests><RequestReference>\
         <AttributesReference ReferenceId=\"i\"/></RequestReference></MultiRequests></Request>",
        xacml_rust::category::SUBJECT
    );
    (outer, request)
}

fn build(xml: &str) -> Result<Pdp, LoadError> {
    Pdp::builder().root(xml).reference(policy("q", "deny-overrides", "")).build()
}

/// Adds an attribute with one of XACML's own names in another namespace to a start
/// tag, for many choices of the tag, the name, and the value.
#[test]
fn no_element_takes_a_foreign_attribute() {
    let limits = Limits::requests();
    let (every_policy, every_request) = every_element();
    let answer = build(&every_policy).unwrap().respond_to_xml(&every_request).unwrap();
    assert_eq!(answer.results[0].decision, Decision::Permit);
    assert_eq!((answer.results[0].obligations.len(), answer.results[0].advice.len()), (3, 3));

    let mut documents = vec![every_policy, every_request];
    for entry in fs::read_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/../../conformance/own")).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_string_lossy();
        if name.ends_with("Policy.xml") || name.ends_with("Request.xml") {
            documents.push(fs::read_to_string(&path).unwrap());
        }
    }
    let (mut refused, mut ignored) = (0, 0);
    for xml in &documents {
        let is_request = xml.contains("<Request ");
        let read = |xml: &str| Request::from_xml(xml, &limits).map(|request| format!("{request:?}"));
        for choice in 0..1000_u64 {
            // Spreads the choices over the tags, names, and values.
            let choice = choice.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 8;
            let Some((element, changed)) = with_foreign_attribute(xml, choice) else { break };
            if is_request && element == "AttributeValue" {
                assert_eq!(read(&changed).unwrap(), read(xml).unwrap(), "{changed}");
                ignored += 1;
            } else {
                let is_refused = if is_request { read(&changed).is_err() } else { build(&changed).is_err() };
                assert!(is_refused, "{changed}");
                refused += 1;
            }
        }
    }
    assert!(refused > 10_000 && ignored > 1000, "{refused} refused, {ignored} ignored");
}

/// An unprefixed XPath name test selects an attribute without a namespace.
/// A prefixed name test selects the attribute in the prefix's namespace.
#[test]
fn content_keeps_the_namespace_of_an_attribute() {
    let xpath =
        "<PolicyDefaults><XPathVersion>http://www.w3.org/TR/1999/REC-xpath-19991116</XPathVersion></PolicyDefaults>";
    let decide = |path: &str| {
        let selector = format!(
            "<AttributeSelector Category=\"c\" Path=\"{path}\" DataType=\"{STRING}\" MustBePresent=\"false\"/>"
        );
        let condition = crate::support::apply("string-is-in", &[&string("admin"), &selector]);
        let rules = policy("p", "deny-overrides", &crate::support::rule("Permit", &condition));
        let pdp = load(&declared(&rules.replace("<Target/>", &format!("{xpath}<Target/>")))).unwrap();
        let request = format!(
            "<Request xmlns=\"{XACML}\" ReturnPolicyIdList=\"false\" CombinedDecision=\"false\"><Attributes \
             Category=\"c\"><Content><user xmlns=\"\" x:role=\"admin\" role=\"none\"/></Content></Attributes></Request>"
        );
        pdp.respond_to_xml(&declared(&request)).unwrap().results.remove(0).decision
    };
    assert_eq!(decide("/user/@role"), Decision::NotApplicable);
    assert_eq!(decide("/user/@x:role"), Decision::Permit);
}
