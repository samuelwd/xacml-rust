//! Tests where the current time comes from (core spec 7.3.5, 10.2.5, and B.7), and
//! that a request can't change it with `CurrentTime::System`.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use xacml_rust::{
    Attribute, AttributeProvider, Attributes, CurrentTime, DataType, Decision, LookupError, MissingAttribute, Outcome,
    Pdp, PdpBuilder, Request, StatusCode, Value, category,
};

use crate::support::{XACML, apply, policy, rule, string, typed};

const KINDS: [&str; 3] = ["time", "date", "dateTime"];

fn id(kind: &str) -> String {
    format!("urn:oasis:names:tc:xacml:1.0:environment:current-{kind}")
}

/// Returns a designator for one of the three attributes, with any data type and
/// issuer.
fn designator(kind: &str, data_type: &str, issuer: Option<&str>, must_be_present: bool) -> String {
    let issuer = issuer.map(|issuer| format!(r#" Issuer="{issuer}""#)).unwrap_or_default();
    format!(
        r#"<AttributeDesignator Category="{}" AttributeId="{}" DataType="http://www.w3.org/2001/XMLSchema#{data_type}"
            MustBePresent="{must_be_present}"{issuer}/>"#,
        category::ENVIRONMENT,
        id(kind)
    )
}

/// Returns the builder of a PDP that always permits, with an obligation that has the
/// values of the designators. If a designator fails, the decision is
/// "Indeterminate".
fn tells(designators: &[String]) -> PdpBuilder {
    let told: String = designators
        .iter()
        .enumerate()
        .map(|(at, one)| {
            format!(r#"<AttributeAssignmentExpression AttributeId="{at}">{one}</AttributeAssignmentExpression>"#)
        })
        .collect();
    let duty = format!(
        r#"<ObligationExpressions><ObligationExpression ObligationId="tell" FulfillOn="Permit">{told}</ObligationExpression></ObligationExpressions>"#
    );
    Pdp::builder().root(policy("p", "deny-overrides", &(rule("Permit", "") + &duty)))
}

/// Returns the values that the designators returned, each with the index of its
/// designator.
fn told(outcome: &Outcome) -> Vec<(&str, &Value)> {
    assert_eq!(outcome.decision, Decision::Permit, "{:?}", outcome.status);
    outcome.obligations[0].assignments.iter().map(|one| (&*one.id, &one.value)).collect()
}

/// Returns a time in the past, for each kind.
fn past(kind: &str) -> Value {
    let (data_type, text) = match kind {
        "time" => (DataType::Time, "00:00:00.000000001Z"),
        "date" => (DataType::Date, "1999-12-31Z"),
        _ => (DataType::DateTime, "1999-12-31T00:00:00Z"),
    };
    Value::parse(data_type, text).unwrap()
}

/// Returns a request that has each of the three times as its own type and as a
/// string. Each value occurs without an issuer, with an empty one, and with a named
/// one. All of them have `IncludeInResult` set.
fn claims() -> Request {
    let mut group = Attributes::new(category::ENVIRONMENT);
    for kind in KINDS {
        for value in [past(kind), Value::string("then")] {
            for issuer in [None, Some(""), Some("notary")] {
                let mut attribute = Attribute::new(id(kind), vec![value.clone()]).unwrap();
                attribute.issuer = issuer.map(Into::into);
                attribute.include_in_result = true;
                group.attributes.push(attribute);
            }
        }
    }
    let mut request = Request::new();
    request.groups.push(group);
    request
}

/// Returns the request as XML. If `spelled` is true, the category and each ID have
/// a character reference, which the fast parser leaves to the general one.
fn written(request: &Request, spelled: bool) -> String {
    let attributes: String = request.groups[0]
        .attributes
        .iter()
        .map(|one| {
            let issuer = one.issuer.as_ref().map(|issuer| format!(r#" Issuer="{issuer}""#)).unwrap_or_default();
            let (data_type, value) = (one.data_type().uri(), &one.values()[0]);
            format!(
                r#"<Attribute AttributeId="{}" IncludeInResult="true"{issuer}><AttributeValue DataType="{data_type}">{value}</AttributeValue></Attribute>"#,
                one.id
            )
        })
        .collect();
    let xml = format!(
        r#"<Request xmlns="{XACML}" ReturnPolicyIdList="false" CombinedDecision="false"><Attributes Category="{}">{attributes}</Attributes></Request>"#,
        category::ENVIRONMENT
    );
    if spelled {
        xml.replace(":environment:current", ":envir&#111;nment:current").replace("category:env", "category:&#x65;nv")
    } else {
        xml
    }
}

#[test]
fn the_system_clock_alone_is_asked() {
    let designators = KINDS.map(|kind| designator(kind, kind, None, true));
    let from_system = tells(&designators).current_time(CurrentTime::System).build().unwrap();
    let by_default = tells(&designators).build().unwrap();
    let claims = claims();
    let limits = from_system.request_limits();
    for request in [
        claims.clone(),
        Request::from_xml(&written(&claims, false), limits).unwrap(),
        Request::from_xml(&written(&claims, true), limits).unwrap(),
        Request::new(),
    ] {
        let outcome = from_system.decide(&request).unwrap();
        let told = told(&outcome);
        let [("0", Value::Time(time)), ("1", Value::Date(date)), ("2", Value::DateTime(now))] = told[..] else {
            panic!("one value of each is expected: {told:?}");
        };
        assert!(now.to_string().as_str() > "2026-12-01", "{now}");
        assert_eq!(now.to_string(), format!("{}T{time}", date.to_string().trim_end_matches('Z')), "one reading");
        assert!(outcome.attributes.is_empty(), "none of them is the time that was used");
    }
    // By default, the attributes of the request are used, whatever their issuer,
    // and are included in the result.
    let outcome = by_default.decide(&claims).unwrap();
    let expected: Vec<Value> = KINDS.iter().flat_map(|kind| vec![past(kind); 3]).collect();
    assert_eq!(told(&outcome).into_iter().map(|(_, value)| value.clone()).collect::<Vec<_>>(), expected);
    assert_eq!(outcome.attributes[0].attributes, claims.groups[0].attributes);
}

/// If a designator asks for another data type than the one in B.7, the attribute is
/// missing with `CurrentTime::System`, even if the request has strings for it. With
/// `CurrentTime::RequestOrSystem`, the strings in the request are used.
#[test]
fn a_time_of_another_type_is_missing() {
    for kind in KINDS {
        let of = |must_be_present| {
            let builder = tells(&[designator(kind, "string", None, must_be_present)]);
            builder.current_time(CurrentTime::System).build().unwrap()
        };
        assert_eq!(told(&of(false).decide(&claims()).unwrap()), []);
        let outcome = of(true).decide(&claims()).unwrap();
        assert_eq!(outcome.decision, Decision::Indeterminate);
        assert_eq!(outcome.status.code, StatusCode::MissingAttribute);
        assert_eq!(*outcome.status.missing.unwrap().id, *id(kind));
    }
    // An index over many rules doesn't use the strings either.
    let named = |name: usize| {
        let (value, designator) = (string(&format!("then{name}")), designator("time", "string", None, false));
        rule("Permit", &apply("string-is-in", &[&value, &designator]))
            .replace("RuleId=\"Permit\"", &format!("RuleId=\"{name}\""))
    };
    let rules: String = (0..40).map(named).collect();
    let request = Request::new().with(category::ENVIRONMENT, id("time"), [Value::string("then7")]);
    for (current_time, expected) in
        [(CurrentTime::System, Decision::NotApplicable), (CurrentTime::RequestOrSystem, Decision::Permit)]
    {
        let builder = Pdp::builder().root(policy("p", "deny-overrides", &rules)).current_time(current_time);
        assert_eq!(builder.build().unwrap().decide(&request).unwrap().decision, expected);
    }
}

/// Core spec 7.3.4: a designator with an issuer gets the values of that issuer, and
/// not the time of the clock.
#[test]
fn a_designator_with_an_issuer_gets_what_the_issuer_says() {
    for kind in KINDS {
        for data_type in [kind, "string"] {
            let pdp = tells(&[designator(kind, data_type, Some("notary"), false)]);
            let pdp = pdp.current_time(CurrentTime::System).build().unwrap();
            let expected = if data_type == "string" { Value::string("then") } else { past(kind) };
            let outcome = pdp.decide(&claims()).unwrap();
            assert_eq!(told(&outcome), [("0", &expected)]);
            assert!(outcome.attributes.is_empty(), "the result has no time but the clock's");
            assert_eq!(told(&pdp.decide(&Request::new()).unwrap()), []);
        }
    }
}

/// Records what it's asked for, and returns times in the past.
struct Historian(Arc<Mutex<Vec<String>>>);

impl AttributeProvider for Historian {
    fn values(&self, wanted: &MissingAttribute) -> Result<Vec<Value>, LookupError> {
        let kind = wanted.id.rsplit('-').next().unwrap_or_default();
        self.0.lock().unwrap().push(format!("{kind} {:?} {:?}", wanted.data_type, wanted.issuer));
        Ok(if wanted.data_type == DataType::String { vec!["then".into()] } else { vec![past(kind)] })
    }
}

#[test]
fn a_provider_is_asked_only_for_what_an_issuer_says() {
    let ask = |current_time, issuer: Option<&str>, data_type: Option<&str>| {
        let asked = Arc::new(Mutex::new(Vec::new()));
        let designators = KINDS.map(|kind| designator(kind, data_type.unwrap_or(kind), issuer, false));
        let pdp = tells(&designators)
            .attribute_provider(Historian(asked.clone()))
            .current_time(current_time)
            .build()
            .unwrap();
        let outcome = pdp.decide(&Request::new()).unwrap();
        let times = told(&outcome).into_iter().map(|(_, value)| value.clone()).collect::<Vec<_>>();
        (asked.lock().unwrap().len(), times)
    };
    let the_past = KINDS.map(past).to_vec();
    let (asked, times) = ask(CurrentTime::System, None, None);
    assert_eq!((asked, times.len()), (0, 3));
    assert!(times.iter().zip(&the_past).all(|(time, past)| time != past), "{times:?}");
    assert_eq!(ask(CurrentTime::System, None, Some("string")), (0, vec![]));
    assert_eq!(ask(CurrentTime::System, Some("notary"), None), (3, the_past.clone()));
    assert_eq!(ask(CurrentTime::RequestOrSystem, None, None), (3, the_past));
}

/// An attribute with another category or ID doesn't come from the clock.
#[test]
fn only_the_three_attributes_of_the_environment_are_the_clocks() {
    let elsewhere = designator("time", "time", None, true).replace(category::ENVIRONMENT, category::RESOURCE);
    let other = designator("time", "time", None, true).replace("current-time", "local-time");
    let pdp = tells(&[elsewhere, other]).current_time(CurrentTime::System).build().unwrap();
    let mut request = Request::new()
        .with(category::RESOURCE, id("time"), [past("time")])
        .with(category::ENVIRONMENT, id("time").replace("current", "local"), [past("time")])
        .with(category::ENVIRONMENT, id("time"), [past("time")]);
    request.groups.iter_mut().flat_map(|group| &mut group.attributes).for_each(|one| one.include_in_result = true);
    let outcome = pdp.decide(&request).unwrap();
    assert_eq!(told(&outcome), [("0", &past("time")), ("1", &past("time"))]);
    let sent: Vec<usize> = outcome.attributes.iter().map(|group| group.attributes.len()).collect();
    assert_eq!(sent, [1, 1], "without the one that was ignored");
}

/// A provider that takes long enough for the time to change.
struct Slow;

impl AttributeProvider for Slow {
    fn values(&self, _: &MissingAttribute) -> Result<Vec<Value>, LookupError> {
        std::thread::sleep(Duration::from_millis(2));
        Ok(Vec::new())
    }
}

/// B.7: "the same value SHALL be assigned to each occurrence". Tests this across
/// all decisions of one call.
#[test]
fn all_decisions_of_a_call_have_one_time() {
    let other = designator("dateTime", "string", Some("slow"), false);
    let designators = [designator("dateTime", "dateTime", None, true), other, designator("time", "time", None, true)];
    let mut request = Request::new();
    for name in ["a", "b", "c"] {
        let mut group = Attributes::new(category::RESOURCE);
        group.attributes.extend(Attribute::new("name", vec![name.into()]));
        request.groups.push(group);
        // Each of these groups has a time in the past. Together with the three
        // resources, they give nine decisions.
        let mut claim = claims().groups.remove(0);
        claim.attributes.truncate(1);
        request.groups.push(claim);
    }
    let pdp = tells(&designators).attribute_provider(Slow).current_time(CurrentTime::System).build().unwrap();
    let results = pdp.respond(&request).unwrap().results;
    assert_eq!(results.len(), 9);
    assert!(results.iter().all(|one| told(one).len() == 2 && told(one) == told(&results[0])));
    let next = pdp.respond(&request).unwrap().results;
    assert_ne!(told(&next[0]), told(&results[0]), "and the next call its own");
}

/// Core spec 7.3.7: a selector reads the content of the request as it is, even if
/// it has a time.
#[test]
fn a_selector_reads_the_content_as_it_is() {
    let selector = format!(
        r#"<AttributeSelector Category="{}" Path="/now/text()" DataType="http://www.w3.org/2001/XMLSchema#dateTime" MustBePresent="true"/>"#,
        category::ENVIRONMENT
    );
    let condition = apply("dateTime-is-in", &[&typed("dateTime", "1999-12-31T00:00:00Z"), &selector]);
    let xml = policy("p", "deny-overrides", &rule("Permit", &condition)).replace(
        "<Target/>",
        "<PolicyDefaults><XPathVersion>http://www.w3.org/TR/1999/REC-xpath-19991116</XPathVersion></PolicyDefaults><Target/>",
    );
    let pdp = Pdp::builder().root(xml).current_time(CurrentTime::System).build().unwrap();
    let request = format!(
        r#"<Request xmlns="{XACML}" ReturnPolicyIdList="false" CombinedDecision="false"><Attributes Category="{}"><Content><now xmlns="">1999-12-31T00:00:00Z</now></Content></Attributes></Request>"#,
        category::ENVIRONMENT
    );
    assert_eq!(pdp.respond_to_xml(&request).unwrap().single().unwrap().decision, Decision::Permit);
}
