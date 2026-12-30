//! Tests what a `<Request>` must have (core spec 5.42 to 5.51), and what the
//! library adds to it.

use std::time::{SystemTime, UNIX_EPOCH};

use xacml_rust::{DateTime, Decision, Limits, Request, StatusCode, category};

use crate::support::{STRING, apply, load, policy, rule, typed};

/// Returns the results of the fast parser, which passes on what it doesn't support
/// to the general one, and of the general parser alone.
fn read(xml: &str) -> [Result<Request, StatusCode>; 2] {
    let limits = Limits::requests();
    [Request::from_xml(xml, &limits), Request::from_xml_whole(xml, &limits)]
        .map(|read| read.map_err(|status| status.code))
}

fn refused(xml: &str) -> bool {
    read(xml).iter().all(|read| matches!(read, Err(StatusCode::SyntaxError)))
}

fn request(groups: &str) -> String {
    format!(
        r#"<Request xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17" ReturnPolicyIdList="false" CombinedDecision="false">{groups}</Request>"#
    )
}

fn attribute(id: &str, include: bool) -> String {
    format!(
        r#"<Attribute AttributeId="{id}" IncludeInResult="{include}"><AttributeValue DataType="{STRING}">v</AttributeValue></Attribute>"#
    )
}

/// The attributes that the schema declares with `use="required"`.
#[test]
fn a_required_attribute_cannot_be_left_out() {
    let whole = request(&format!(r#"<Attributes Category="c">{}</Attributes>"#, attribute("a", false)));
    assert!(read(&whole).iter().all(Result::is_ok));
    let data = format!(r#" DataType="{STRING}""#);
    for required in [
        r#" ReturnPolicyIdList="false""#,
        r#" CombinedDecision="false""#,
        r#" Category="c""#,
        r#" AttributeId="a""#,
        r#" IncludeInResult="false""#,
        &data,
    ] {
        assert!(whole.contains(required), "{required}");
        assert!(refused(&whole.replacen(required, "", 1)), "without{required}");
    }
}

/// Core spec 5.44: at most one `<Content>`, before every `<Attribute>`.
#[test]
fn content_comes_once_and_first() {
    let content = r#"<Content><r xmlns=""/></Content>"#;
    let holds = |parts: &str| request(&format!(r#"<Attributes Category="c">{parts}</Attributes>"#));
    let one = attribute("a", false);
    assert!(read(&holds(&(content.to_owned() + &one))).iter().all(Result::is_ok));
    assert!(refused(&holds(&(content.to_owned() + content))));
    assert!(refused(&holds(&(content.to_owned() + content + &one))));
    assert!(refused(&holds(&(one + content))));
}

/// Core spec 7.3.6: if a request doesn't have the time, the engine adds "the date
/// and time that apply to the decision request".
#[test]
fn the_time_is_now_when_the_request_has_none() {
    let now = |later: u64| {
        let since = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        DateTime::from_unix((since.as_secs() + later).try_into().unwrap(), since.subsec_nanos()).unwrap()
    };
    let current = |kind: &str| {
        let designator = format!(
            r#"<AttributeDesignator Category="{}" AttributeId="urn:oasis:names:tc:xacml:1.0:environment:current-{kind}"
                DataType="http://www.w3.org/2001/XMLSchema#{kind}" MustBePresent="true"/>"#,
            category::ENVIRONMENT
        );
        apply(&format!("{kind}-one-and-only"), &[&designator])
    };
    let between = |kind: &str, first: String, last: String| {
        let from = apply(&format!("{kind}-greater-than-or-equal"), &[&current(kind), &typed(kind, &first)]);
        let to = apply(&format!("{kind}-less-than-or-equal"), &[&current(kind), &typed(kind, &last)]);
        apply("and", &[&from, &to])
    };
    // The policy has to name the end of the range in advance, so the end is a
    // minute away.
    let (begun, soon) = (now(0), now(60));
    let times = [&current("time"), &typed("time", &begun.time().to_string()), &typed("time", &soon.time().to_string())];
    for condition in [
        between("dateTime", begun.to_string(), soon.to_string()),
        between("date", begun.date().to_string(), soon.date().to_string()),
        apply("urn:oasis:names:tc:xacml:2.0:function:time-in-range", &times.map(String::as_str)),
    ] {
        let pdp = load(&policy("p", "deny-overrides", &rule("Permit", &condition))).unwrap();
        assert_eq!(pdp.decide(&Request::new()).unwrap().decision, Decision::Permit, "{condition}");
    }
}

/// Core spec 5.46, for attributes in several categories.
#[test]
fn an_attribute_of_any_category_can_be_sent_back() {
    let group = |category: &str, parts: &str| format!(r#"<Attributes Category="{category}">{parts}</Attributes>"#);
    let xml = request(
        &(group("first", &(attribute("a", true) + &attribute("b", false)))
            + &group("second", &attribute("c", false))
            + &group("third", &(attribute("d", false) + &attribute("e", true)))),
    );
    let response = load(&policy("p", "deny-overrides", "")).unwrap().respond_to_xml(&xml).unwrap();
    let sent = response.results[0].attributes.iter().map(|group| {
        let ids: Vec<&str> = group.attributes.iter().map(|attribute| &*attribute.id).collect();
        (&*group.category, ids)
    });
    assert_eq!(sent.collect::<Vec<_>>(), [("first", vec!["a"]), ("third", vec!["e"])]);
}

/// Multiple Decision Profile 3.4.3: an invalid reference gives an "Indeterminate"
/// with the status syntax-error. An `xml:id` is unique in its document, so a
/// reference to a name that two groups have is invalid.
#[test]
fn a_reference_names_one_group() {
    let ask = |wanted: &str| {
        let group = |id: &str, category: &str| {
            format!(r#"<Attributes xml:id="{id}" Category="{category}">{}</Attributes>"#, attribute("a", false))
        };
        let references = format!(
            r#"<MultiRequests><RequestReference><AttributesReference ReferenceId="{wanted}"/></RequestReference></MultiRequests>"#
        );
        let xml = request(&(group("one", "first") + &group("two", "first") + &group("two", "second") + &references));
        let response = load(&policy("p", "deny-overrides", &rule("Permit", ""))).unwrap().respond_to_xml(&xml).unwrap();
        response.results.iter().map(|result| (result.decision, result.status.code)).collect::<Vec<_>>()
    };
    assert_eq!(ask("one"), [(Decision::Permit, StatusCode::Ok)]);
    assert_eq!(ask("two"), [(Decision::Indeterminate, StatusCode::SyntaxError)]);
    assert_eq!(ask("three"), [(Decision::Indeterminate, StatusCode::SyntaxError)]);
}
