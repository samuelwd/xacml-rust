//! Tests what `respond_with` passes to its function for each result.

use std::panic::{AssertUnwindSafe, catch_unwind};

use xacml_rust::{
    Attribute, Attributes, Decision, LookupError, Pdp, Request, ResourceHierarchy, Response, Scope, Value, category,
};

use crate::support::{apply, policy, rule, string, subject};

const NODES: &str = "urn:oasis:names:tc:xacml:3.0:profile:multiple:content-selector";
const NODE: &str = "urn:oasis:names:tc:xacml:3.0:content-selector";
const SCOPE: &str = "urn:oasis:names:tc:xacml:2.0:resource:scope";
const RESOURCE_ID: &str = "urn:oasis:names:tc:xacml:1.0:resource:resource-id";

struct Folders;

impl ResourceHierarchy for Folders {
    fn below(&self, _: &Value, _: Scope) -> Result<Vec<Value>, LookupError> {
        Ok(vec!["a".into(), "b".into()])
    }
}

/// Permits the team `good`.
fn pdp(budget: u64) -> Pdp {
    let condition = apply("string-is-in", &[&string("good"), &subject("team", false)]);
    let xml = policy("p", "deny-unless-permit", &rule("Permit", &condition));
    Pdp::builder().root(xml).hierarchy(Folders).budget(budget).build().unwrap()
}

fn group(category: &str, name: &str, attributes: &[(&str, &str)]) -> Attributes {
    let mut group = Attributes::new(category);
    group.reference = Some(name.into());
    let attributes = attributes.iter().filter_map(|(id, value)| Attribute::new(*id, vec![Value::string(value)]));
    group.attributes.extend(attributes);
    group
}

/// Returns a request with two teams.
fn teams() -> Request {
    let mut request = Request::new();
    request.groups =
        vec![group(category::SUBJECT, "a", &[("team", "good")]), group(category::SUBJECT, "b", &[("team", "bad")])];
    request
}

/// Each decision with the attributes of each of its requests, as `<id>=<values>`. The
/// values are separated by commas. A value that isn't a string is replaced by the end
/// of its type's identifier.
type Seen = Vec<(Decision, Vec<Vec<String>>)>;

fn observe(pdp: &Pdp, request: &Request) -> (Response, Seen) {
    let mut seen = Vec::new();
    let response = pdp.respond_with(request, |outcome, requests| {
        let requests = requests.iter().map(|request| {
            let text = |value: &Value| match value {
                Value::String(text) => text.to_string(),
                other => other.data_type().uri().rsplit(':').next().unwrap_or_default().to_owned(),
            };
            let one = |(_, attribute): (&str, &Attribute)| {
                format!("{}={}", attribute.id, attribute.values().iter().map(text).collect::<Vec<_>>().join(","))
            };
            request.attributes().map(one).collect()
        });
        seen.push((outcome.decision, requests.collect()));
    });
    let response = response.unwrap();
    let plain = pdp.respond(request).unwrap();
    assert_eq!(format!("{:?}", response.results), format!("{:?}", plain.results));
    assert_eq!(seen.iter().map(|(decision, _)| *decision).collect::<Vec<_>>(), decisions(&response));
    (response, seen)
}

fn decisions(response: &Response) -> Vec<Decision> {
    response.results.iter().map(|one| one.decision).collect()
}

/// Returns each result with its only request.
fn each(request: &Request) -> Vec<(Decision, Vec<String>)> {
    let one = |(decision, mut requests): (Decision, Vec<Vec<String>>)| {
        assert_eq!(requests.len(), 1);
        (decision, requests.remove(0))
    };
    observe(&pdp(1_000_000), request).1.into_iter().map(one).collect()
}

#[test]
fn each_result_comes_with_its_own_request() {
    use Decision::{Deny, Indeterminate, Permit};
    let of = |attributes: &[&str]| attributes.iter().map(ToString::to_string).collect::<Vec<_>>();
    assert_eq!(each(&teams()), [(Permit, of(&["team=good"])), (Deny, of(&["team=bad"]))]);

    let mut references = teams();
    references.groups.push(group(category::RESOURCE, "r", &[("door", "1")]));
    references.references = vec![vec!["b".into()], vec!["none".into()], vec!["r".into(), "a".into()], Vec::new()];
    assert_eq!(
        each(&references),
        [
            (Deny, of(&["team=bad"])),
            (Indeterminate, Vec::new()),
            (Permit, of(&["door=1", "team=good"])),
            (Indeterminate, Vec::new())
        ]
    );

    // By scope: each request has its own resource, and doesn't have the scope.
    let mut scoped = Request::new();
    scoped.groups = vec![group(category::RESOURCE, "r", &[(SCOPE, "Children"), (RESOURCE_ID, "top"), ("door", "1")])];
    let about = |resource: &str| (Deny, vec![format!("{RESOURCE_ID}={resource}"), "door=1".into()]);
    assert_eq!(each(&scoped), [about("top"), about("a"), about("b")]);

    // By node: each request has a selector for one node.
    let xml = format!(
        r#"<Request xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17" ReturnPolicyIdList="false"
        CombinedDecision="false"><Attributes Category="{0}"><Content><r xmlns=""><n/><n/></r></Content>
        <Attribute AttributeId="{NODES}" IncludeInResult="false">
        <AttributeValue DataType="urn:oasis:names:tc:xacml:3.0:data-type:xpathExpression" XPathCategory="{0}">/r/n</AttributeValue>
        </Attribute></Attributes></Request>"#,
        category::RESOURCE
    );
    let request = pdp(1_000_000).request_from_xml(&xml).unwrap();
    assert_eq!(each(&request), vec![(Deny, vec![format!("{NODE}=xpathExpression")]); 2]);

    // If there would be too many requests, none are created, and the only result has
    // no attributes.
    let mut many = teams();
    many.references = vec![vec!["a".into()]; 1001];
    assert_eq!(each(&many), [(Indeterminate, Vec::new())]);
}

#[test]
fn a_combined_result_comes_with_all_its_requests() {
    let mut request = teams();
    request.combined_decision = true;
    let (response, seen) = observe(&pdp(1_000_000), &request);
    assert_eq!(decisions(&response), [Decision::Indeterminate]);
    assert_eq!(seen, [(Decision::Indeterminate, vec![vec!["team=good".to_owned()], vec!["team=bad".to_owned()]])]);
}

#[test]
fn nothing_is_shown_of_a_call_that_is_stopped() {
    let mut request = teams();
    request.references = vec![vec!["a".into()]; 500];
    let mut seen = 0;
    assert!(pdp(100).respond_with(&request, |_, _| seen += 1).is_err());
    assert_eq!(seen, 0);
}

#[test]
fn a_panic_leaves_no_response() {
    let (pdp, request) = (pdp(1_000_000), teams());
    let panics = || pdp.respond_with(&request, |_, _| panic!("full")).map(|response| response.results.len());
    assert!(catch_unwind(AssertUnwindSafe(panics)).is_err());
    assert_eq!(decisions(&pdp.respond(&request).unwrap()), [Decision::Permit, Decision::Deny]);
}
