//! Tests attribute selectors, XPath, and requests for several decisions.

use xacml_rust::{Decision, LookupError, Pdp, ResourceHierarchy, Response, Scope, Value, category};

use crate::support::{V1, apply, policy, rule, string, typed};

const V3: &str = "urn:oasis:names:tc:xacml:3.0:function:";
const XPATH: &str = "urn:oasis:names:tc:xacml:3.0:data-type:xpathExpression";

const DEFAULTS: &str =
    "<PolicyDefaults><XPathVersion>http://www.w3.org/TR/1999/REC-xpath-19991116</XPathVersion></PolicyDefaults>";

/// Returns a policy that uses XPath, with one Permit rule that has this condition.
fn selecting(condition: &str) -> Pdp {
    let xml = policy("p", "deny-overrides", &rule("Permit", condition)).replacen(
        "<Target/>",
        &format!("{DEFAULTS}<Target/>"),
        1,
    );
    Pdp::builder().root(xml).hierarchy(Folders).build().unwrap()
}

fn selector(path: &str, kind: &str, more: &str) -> String {
    let resource = category::RESOURCE;
    format!(
        r#"<AttributeSelector Category="{resource}" Path="{path}" DataType="http://www.w3.org/2001/XMLSchema#{kind}" MustBePresent="false" {more}/>"#
    )
}

fn xpath(path: &str, category: &str) -> String {
    format!(r#"<AttributeValue DataType="{XPATH}" XPathCategory="{category}">{path}</AttributeValue>"#)
}

/// Sends a request with a small document, and another attribute of the resource if
/// `id` isn't empty.
fn ask(pdp: &Pdp, id: &str, value: &str) -> Response {
    let resource = category::RESOURCE;
    let attribute = if id.is_empty() {
        String::new()
    } else {
        format!(r#"<Attribute AttributeId="{id}" IncludeInResult="false">{value}</Attribute>"#)
    };
    let request = format!(
        r#"<Request xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17" ReturnPolicyIdList="false" CombinedDecision="false">
        <Attributes Category="{resource}"><Content><list xmlns=""><item owner="ada">1</item><item owner="eve">two</item><note><!--hidden--><?do this?>seen</note></list></Content>{attribute}</Attributes></Request>"#
    );
    pdp.respond_to_xml(&request).unwrap()
}

fn truth(condition: &str, id: &str, value: &str) -> Option<bool> {
    match ask(&selecting(condition), id, value).results[..] {
        [ref one] if one.decision == Decision::Permit => Some(true),
        [ref one] if one.decision == Decision::NotApplicable => Some(false),
        _ => None,
    }
}

#[test]
fn a_selector_reads_the_content() {
    let owned_by = |path: &str| apply("string-is-in", &[&string("eve"), &selector(path, "string", "")]);
    assert_eq!(truth(&owned_by("list/item/@owner"), "", ""), Some(true));
    assert_eq!(truth(&owned_by("list/item[1]/@owner"), "", ""), Some(false));
    assert_eq!(truth(&owned_by("//nothing"), "", ""), Some(false));
    // A node whose text doesn't have the data type is an error, not a missing
    // value.
    let number = |path: &str| apply("integer-is-in", &[&typed("integer", "1"), &selector(path, "integer", "")]);
    assert_eq!(truth(&number("list/item[1]/text()"), "", ""), Some(true));
    assert_eq!(truth(&number("list/item/text()"), "", ""), None);
}

/// XPath 1.0, section 5: comments and processing instructions have a string value
/// of their own, which isn't part of the string value of the element around them.
#[test]
fn comments_and_instructions_have_a_text() {
    let texts = |path: &str, expected: &[&str]| {
        let expected: Vec<String> = expected.iter().map(|text| string(text)).collect();
        let expected: Vec<&str> = expected.iter().map(String::as_str).collect();
        let expected = apply("string-bag", &expected);
        let condition = apply("string-set-equals", &[&expected, &selector(path, "string", "")]);
        assert_eq!(truth(&condition, "", ""), Some(true), "{path}");
    };
    texts("list/note/node()", &["hidden", "this", "seen"]);
    texts("list/note", &["seen"]);
    texts("list/note[node()='hidden']/text()", &["seen"]);
}

/// Core spec 7.3.7: the expression that `ContextSelectorId` refers to must select
/// exactly one node.
#[test]
fn a_selector_can_start_at_a_node_the_request_names() {
    let selector = selector("@owner", "string", r#"ContextSelectorId="start""#);
    let condition = apply("string-is-in", &[&string("eve"), &selector]);
    let resource = category::RESOURCE;
    assert_eq!(truth(&condition, "start", &xpath("list/item[2]", resource)), Some(true));
    assert_eq!(truth(&condition, "start", &xpath("list/item[1]", resource)), Some(false));
    assert_eq!(truth(&condition, "start", &xpath("list/item", resource)), None, "two nodes");
    assert_eq!(truth(&condition, "start", &xpath("list/other", resource)), None, "no node");
    assert_eq!(truth(&condition, "start", &xpath("list/item[2]", category::ACTION)), None, "of another category");
    assert_eq!(truth(&condition, "", ""), None, "no such attribute");
}

/// Core spec A.3.15.
#[test]
fn nodes_are_counted_and_compared() {
    let resource = category::RESOURCE;
    let count = |path: &str, category: &str| {
        apply(
            "integer-equal",
            &[&apply(&format!("{V3}xpath-node-count"), &[&xpath(path, category)]), &typed("integer", "2")],
        )
    };
    assert_eq!(truth(&count("//item", resource), "", ""), Some(true));
    assert_eq!(truth(&count("//item", category::ACTION), "", ""), Some(false), "no content");
    let compare = |name: &str, first: &str, second: &str| {
        apply(&format!("{V3}xpath-node-{name}"), &[&xpath(first, resource), &xpath(second, resource)])
    };
    assert_eq!(truth(&compare("equal", "//item", "list/item[2]"), "", ""), Some(true));
    assert_eq!(truth(&compare("equal", "list", "list/item"), "", ""), Some(false));
    assert_eq!(truth(&compare("match", "list", "list/item"), "", ""), Some(true), "below it");
    assert_eq!(truth(&compare("match", "list/item", "list"), "", ""), Some(false), "above it");
}

/// Any function of single values can be given to a higher-order one.
#[test]
fn a_logical_function_can_be_given_to_another() {
    let bag = |values: &[&str]| {
        apply(
            "boolean-bag",
            &values
                .iter()
                .map(|value| typed("boolean", value))
                .collect::<Vec<_>>()
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>(),
        )
    };
    let given = |name: &str| format!(r#"<Function FunctionId="{V1}{name}"/>"#);
    let no = typed("boolean", "false");
    let ask = |outer: &str, arguments: &[&str]| truth(&apply(&format!("{V3}{outer}"), arguments), "", "");
    assert_eq!(ask("any-of", &[&given("not"), &bag(&["true", "false"])]), Some(true));
    assert_eq!(ask("all-of", &[&given("not"), &bag(&["true", "false"])]), Some(false));
    assert_eq!(ask("all-of", &[&given("or"), &no, &bag(&["true", "true"])]), Some(true));
    assert_eq!(ask("any-of", &[&given("and"), &no, &bag(&["true"])]), Some(false));
    assert_eq!(ask("any-of", &[&given("not"), &bag(&[])]), Some(false));
    assert_eq!(ask("all-of", &[&given("not"), &bag(&[])]), Some(true));
}

struct Folders;

impl ResourceHierarchy for Folders {
    fn below(&self, resource: &Value, scope: Scope) -> Result<Vec<Value>, LookupError> {
        match (resource.to_string().as_str(), scope) {
            ("top", Scope::Children) => Ok(vec!["a".into()]),
            ("top", Scope::Descendants) => Ok(vec!["a".into(), "b".into()]),
            _ => Err("an unknown folder".into()),
        }
    }
}

fn decisions(response: &Response) -> Vec<Decision> {
    response.results.iter().map(|one| one.decision).collect()
}

/// Multiple Decision Profile 2.2 and 2.3.
#[test]
fn one_request_can_ask_about_several_nodes_or_folders() {
    use Decision::{Indeterminate, NotApplicable, Permit};
    let resource = category::RESOURCE;
    let one_node = format!(
        r#"<AttributeDesignator Category="{resource}" AttributeId="urn:oasis:names:tc:xacml:3.0:content-selector" DataType="{XPATH}" MustBePresent="true"/>"#
    );
    // No function takes one value out of a bag of XPath expressions, so a
    // target compares them.
    let target = format!(
        r#"<Target><AnyOf><AllOf><Match MatchId="{V3}xpath-node-equal">{}{one_node}</Match></AllOf></AnyOf></Target>"#,
        xpath("list/item[1]", resource)
    );
    let xml =
        policy("p", "deny-overrides", &rule("Permit", "")).replacen("<Target/>", &(DEFAULTS.to_owned() + &target), 1);
    let pdp = Pdp::builder().root(xml).build().unwrap();
    let many = "urn:oasis:names:tc:xacml:3.0:multiple:content-selector";
    assert_eq!(decisions(&ask(&pdp, many, &xpath("list/item", resource))), [Permit, NotApplicable]);
    assert_eq!(decisions(&ask(&pdp, many, &xpath("list/none", resource))), [Indeterminate]);
    assert_eq!(decisions(&ask(&pdp, many, &xpath("list/item", category::ACTION))), [Indeterminate]);
    assert_eq!(decisions(&ask(&pdp, many, &string("list/item"))), [Indeterminate]);

    let is_a = apply(
        "string-is-in",
        &[
            &string("a"),
            &format!(
                r#"<AttributeDesignator Category="{resource}" AttributeId="{RESOURCE_ID}" DataType="http://www.w3.org/2001/XMLSchema#string" MustBePresent="true"/>"#
            ),
        ],
    );
    let pdp = selecting(&is_a);
    let scope = |scope: &str, folder: &str| {
        // Closes the attribute that `ask` writes and opens the next.
        let more = format!(
            r#"{}</Attribute><Attribute AttributeId="{RESOURCE_ID}" IncludeInResult="false">{}"#,
            string(scope),
            string(folder)
        );
        decisions(&ask(&pdp, "urn:oasis:names:tc:xacml:2.0:resource:scope", &more))
    };
    assert_eq!(scope("Immediate", "top"), [NotApplicable]);
    assert_eq!(scope("Children", "top"), [NotApplicable, Permit]);
    assert_eq!(scope("Descendants", "top"), [NotApplicable, Permit, NotApplicable]);
    assert_eq!(scope("Children", "elsewhere"), [Indeterminate]);
    assert_eq!(scope("Everything", "top"), [Indeterminate]);
}

const RESOURCE_ID: &str = "urn:oasis:names:tc:xacml:1.0:resource:resource-id";

/// Returns the string values of the nodes that a path selects in this content.
fn selected(content: &str, path: &str) -> Vec<String> {
    let response = ask_for(content, path);
    assert_eq!(response.results[0].decision, Decision::Permit, "{path} in {content}");
    response.results[0].obligations[0].assignments.iter().map(|one| one.value.to_string()).collect()
}

/// Sends a request with this content to a policy that permits, with an obligation
/// that has the values that the path selects.
fn ask_for(content: &str, path: &str) -> Response {
    let resource = category::RESOURCE;
    let duty = format!(
        r#"<ObligationExpressions><ObligationExpression ObligationId="o" FulfillOn="Permit">
            <AttributeAssignmentExpression AttributeId="a">{}</AttributeAssignmentExpression>
            </ObligationExpression></ObligationExpressions>"#,
        selector(path, "string", "")
    );
    let xml = policy("p", "deny-overrides", &(rule("Permit", "") + &duty));
    let xml = xml.replacen("<Target/>", &format!("{DEFAULTS}<Target/>"), 1);
    let request = format!(
        r#"<Request xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17" ReturnPolicyIdList="false" CombinedDecision="false"><Attributes Category="{resource}"><Content>{content}</Content></Attributes></Request>"#
    );
    Pdp::builder().root(xml).build().unwrap().respond_to_xml(&request).unwrap()
}

/// "A text node always has at least one character of data", and "a text node never
/// has an immediately following or preceding sibling that is a text node" (XPath
/// 1.0, 5.7). Saxon and the JDK give the same answers.
#[test]
fn an_empty_cdata_section_is_no_node() {
    let nothing: [&str; 0] = [];
    for (label, path, expected) in [
        ("<![CDATA[]]>", "text()", &nothing[..]),
        ("<![CDATA[]]>", "node()", &nothing),
        ("<![CDATA[]]><b/>secret", "text()[1]", &["secret"]),
        ("<![CDATA[]]><b/>secret", "node()[2]", &["secret"]),
        ("<b/><![CDATA[]]><b/>", "node()", &["", ""]),
        ("a<![CDATA[]]>b<![CDATA[c]]><![CDATA[]]>&#100;", "text()", &["abcd"]),
        ("<![CDATA[]]>a<!--x--><![CDATA[]]>b<![CDATA[]]>", "node()", &["a", "b", "x"]),
        ("<![CDATA[]]><![CDATA[ ]]>", "text()", &[" "]),
    ] {
        let mut found =
            selected(&format!("<doc xmlns=\"\"><label>{label}</label></doc>"), &format!("/doc/label/{path}"));
        found.sort();
        assert_eq!(found, expected, "{path} in {label}");
    }
}

/// Core spec 7.3.7: the document has the contents of `<Content>`, "including any
/// comment and processing-instruction markup". Saxon and the JDK give the same
/// answers for the same text as a document of its own.
#[test]
fn comments_beside_the_one_element_are_in_the_document() {
    let before = "<!--secret--><doc xmlns=\"\">x</doc>";
    let around = " <?a one?> <!--two-->\n<doc xmlns=\"\"><!--in-->x</doc><!--three--> <?b four?> ";
    for (content, path, expected) in [
        (before, "/node()", &["secret", "x"][..]),
        (before, "/node()[1]", &["secret"]),
        (before, "/node()[2]", &["x"]),
        (before, "/node()[2]/node()", &["x"]),
        (before, "/*", &["x"]),
        (before, "/*[1]", &["x"]),
        (before, "/", &["x"]),
        (before, "/doc/../node()", &["secret", "x"]),
        (before, "//node()", &["secret", "x", "x"]),
        (before, "//text()", &["x"]),
        (around, "/node()", &["one", "two", "x", "three", "four"]),
        (around, "/node()[4]", &["three"]),
        (around, "//node()", &["one", "two", "x", "in", "x", "three", "four"]),
        (around, "/text()", &[]),
    ] {
        let mut found = selected(content, path);
        let mut expected = expected.to_vec();
        found.sort();
        expected.sort_unstable();
        assert_eq!(found, expected, "{path} in {content}");
    }
    // A document needs exactly one root element, and can't have text beside it other
    // than whitespace, so this content is invalid.
    for content in ["x<doc/>", "<doc/>x", "<doc/><![CDATA[x]]>", "<!--x-->", "<doc/><!--x--><doc/>"] {
        assert_eq!(ask_for(content, "/doc").results[0].decision, Decision::Indeterminate, "{content}");
    }
}

/// The path that identifies the node of each decision counts comments too. It
/// therefore selects the same node in the caller's own XPath engine.
#[test]
fn a_split_decision_names_its_node_beside_comments() {
    let resource = category::RESOURCE;
    let many = "urn:oasis:names:tc:xacml:3.0:multiple:content-selector";
    let request = format!(
        r#"<Request xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17" ReturnPolicyIdList="false" CombinedDecision="false"><Attributes Category="{resource}"><Content><!--one--><list xmlns=""><i/><i/></list></Content><Attribute AttributeId="{many}" IncludeInResult="true">{}</Attribute></Attributes></Request>"#,
        xpath("list/i", resource)
    );
    let response = selecting("").respond_to_xml(&request).unwrap().to_xml().unwrap();
    assert!(response.contains(">/node()[2]/node()[1]<"), "{response}");
    assert!(response.contains(">/node()[2]/node()[2]<"), "{response}");
}
