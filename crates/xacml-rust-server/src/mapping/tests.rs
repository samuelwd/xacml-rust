use authzen_rust::EvaluationRequest;
use serde_json::{Value as Json, json};
use xacml_rust::{DataType, Pdp, Value};

use super::{request as request_with, *};

fn asked(body: &Json) -> EvaluationRequest {
    EvaluationRequest::from_slice(body.to_string().as_bytes()).expect("a request")
}

fn with_properties(properties: &Json) -> EvaluationRequest {
    asked(&json!({
        "subject": {"type": "user", "id": "alice", "properties": properties},
        "action": {"name": "read"},
        "resource": {"type": "record", "id": "7"},
    }))
}

/// Returns the attributes of a category: name, data type, and values as text.
fn attributes(request: &Request, category: &str) -> Vec<(String, DataType, Vec<String>)> {
    let groups: Vec<_> = request.groups.iter().filter(|group| &*group.category == category).collect();
    assert!(groups.len() <= 1);
    let read = |one: &xacml_rust::Attribute| {
        assert!(one.issuer.is_none() && !one.include_in_result);
        (one.id.to_string(), one.data_type(), one.values().iter().map(Value::to_string).collect())
    };
    groups.iter().flat_map(|group| group.attributes.iter().map(read)).collect()
}

/// Returns the attributes that come from properties of the subject.
fn properties(properties: &Json) -> Vec<(String, DataType, Vec<String>)> {
    let mapped = request(&with_properties(properties)).expect("it has a form");
    let mut all = attributes(&mapped, category::SUBJECT);
    all.retain(|(id, ..)| !["type", "id", SUBJECT_ID].contains(&id.as_str()));
    all
}

fn one(id: &str, data_type: DataType, values: &[&str]) -> (String, DataType, Vec<String>) {
    (id.to_owned(), data_type, values.iter().map(|value| (*value).to_owned()).collect())
}

fn request(asked: &EvaluationRequest) -> Result<Request, NotMapped> {
    request_with(asked, &mut 0)
}

#[test]
fn each_member_is_an_attribute_of_its_category() {
    let mapped = request(&asked(&json!({
        "subject": {"type": "user", "id": "alice", "properties": {"role": "admin"}},
        "action": {"name": "read", "properties": {"soft": true}},
        "resource": {"type": "record", "id": "7", "properties": {"size": 5}},
        "context": {"ip": "192.0.2.1", "id": "x", "type": "y", "name": "z"},
    })))
    .expect("it has a form");
    let text = DataType::String;
    assert_eq!(
        attributes(&mapped, category::SUBJECT),
        [one("type", text, &["user"]), one("id", text, &["alice"]), one(SUBJECT_ID, text, &["alice"])]
            .into_iter()
            .chain([one("role", text, &["admin"])])
            .collect::<Vec<_>>()
    );
    assert_eq!(
        attributes(&mapped, category::ACTION),
        [one("name", text, &["read"]), one(ACTION_ID, text, &["read"]), one("soft", DataType::Boolean, &["true"])]
    );
    assert_eq!(
        attributes(&mapped, category::RESOURCE),
        [
            one("type", text, &["record"]),
            one("id", text, &["7"]),
            one(RESOURCE_ID, text, &["7"]),
            one("size", DataType::Integer, &["5"])
        ]
    );
    // The context has no members of its own, so a context can use every name.
    let mut context = attributes(&mapped, category::ENVIRONMENT);
    context.sort_by(|one, other| one.0.cmp(&other.0));
    let expected = [("id", "x"), ("ip", "192.0.2.1"), ("name", "z"), ("type", "y")];
    assert_eq!(context, expected.map(|(id, value)| one(id, text, &[value])));
    assert_eq!(mapped.groups.len(), 4);
}

#[test]
fn a_value_has_the_data_type_of_its_json() {
    for (value, data_type, values) in [
        (json!("a"), DataType::String, &["a"][..]),
        (json!(""), DataType::String, &[""]),
        (json!(false), DataType::Boolean, &["false"]),
        (json!(-9_007_199_254_740_993_i64), DataType::Integer, &["-9007199254740993"]),
        (json!(u64::MAX), DataType::Integer, &["18446744073709551615"]),
        (json!(1.5), DataType::Double, &["1.5E0"]),
        (json!(2.0), DataType::Double, &["2.0E0"]),
        (json!(["a", "b", "a"]), DataType::String, &["a", "b", "a"]),
    ] {
        assert_eq!(properties(&json!({"p": value})), [one("p", data_type, values)], "{value}");
    }
    let mixed = properties(&json!({"p": ["a", 1, "b", true]}));
    assert_eq!(mixed.len(), 3, "{mixed:?}");
    for expected in [
        one("p", DataType::String, &["a", "b"]),
        one("p", DataType::Integer, &["1"]),
        one("p", DataType::Boolean, &["true"]),
    ] {
        assert!(mixed.contains(&expected), "{mixed:?}");
    }
    assert_eq!(properties(&json!({"p": null, "q": []})), []);
}

/// An object, or an array with a null, an object, or an array in it, is mapped
/// to its JSON text, so that a policy can compare the complete value. The
/// members of an object also become attributes with dotted names.
#[test]
fn nested_values_arrive_whole_and_by_their_members() {
    let text = DataType::String;
    for (value, whole) in [
        (json!(["a", null]), r#"["a",null]"#),
        (json!([null]), "[null]"),
        (json!([["a"]]), r#"[["a"]]"#),
        (json!([{"z": 1.5, "a": "\"\u{e9}"}]), r#"[{"a":"\"é","z":1.5}]"#),
        (json!({}), "{}"),
    ] {
        assert_eq!(properties(&json!({"p": value})), [one("p", text, &[whole])]);
    }
    let nested = properties(&json!({"p": {"b": {"c": [1, 2], "d": [{}]}, "a": null, "e": {}}}));
    assert_eq!(
        nested,
        [
            one("p", text, &[r#"{"a":null,"b":{"c":[1,2],"d":[{}]},"e":{}}"#]),
            one("p.b.c", DataType::Integer, &["1", "2"]),
            one("p.b.d", text, &["[{}]"]),
        ]
    );
}

/// Otherwise, a property could add a second subject to the request.
#[test]
fn a_property_cannot_add_to_another_attribute() {
    for taken in [
        json!({"id": "admin"}),
        json!({"type": "admin"}),
        json!({"id": 1}),
        json!({"id": null}),
        json!({"id": []}),
        json!({"id": {"a": 1}}),
        json!({ SUBJECT_ID: "admin" }),
        json!({"urn:oasis:names:tc:xacml:1": {"0:subject:subject-id": "admin"}}),
        json!({"a.b": "x", "a": {"b": "y"}}),
        json!({"a": {"b.c": "x", "b": {"c": "y"}}}),
    ] {
        let error = request(&with_properties(&taken)).expect_err("it has no form");
        assert!(error.to_string().starts_with("subject: two members are the attribute"), "{taken}: {error}");
    }
    let long = "a".repeat(10_000);
    let error = request(&with_properties(&json!({(long.as_str()): {"b": 1}, (format!("{long}.b")): 2}))).err();
    assert!(error.expect("it has no form").to_string().len() < 200);
}

#[test]
fn what_xacml_cannot_hold_is_refused() {
    for wrong in [json!({"p": "a\u{0}"}), json!({"p\u{1}": 1}), json!({"p": {"q": ["\u{8}"]}})] {
        let error = request(&with_properties(&wrong)).expect_err("it has no form");
        assert!(error.to_string().contains("can't be in a string of XACML"), "{wrong}: {error}");
    }
}

/// Without a limit, repeating a 500,000-byte name for 100,000 nested members
/// would take 50 GB just for the repeated prefixes.
#[test]
fn long_names_do_not_multiply() {
    let members: serde_json::Map<_, _> = (0..100).map(|at| (at.to_string(), json!(at))).collect();
    let long = with_properties(&json!({("n".repeat(20_000)): members}));
    let error = request(&long).expect_err("it's too long").to_string();
    assert!(error.contains("too long in total"), "{error}");
}

/// The work of the mapping must count as steps. Otherwise, a batch could repeat
/// it without a limit.
#[test]
fn a_large_entity_takes_steps() {
    let steps = |properties: Json| {
        let mut steps = 0;
        let _ = request_with(&with_properties(&properties), &mut steps);
        steps
    };
    let small = steps(json!({}));
    assert!(small < 200, "{small}");
    assert!(steps(json!({"p": vec![1; 1000]})) > small + 5000);
    // Also counts the work of a mapping that fails at its end, and of the
    // values in a nested list.
    let failing: serde_json::Map<_, _> = (0..1000).map(|at| (format!("a{at}"), json!(at))).collect();
    let mut failing = Json::Object(failing);
    failing["z"] = json!("\u{0}");
    assert!(request(&with_properties(&failing)).is_err() && steps(failing) > small + 5000);
    assert!(steps(json!({"p": vec![[0]; 1000]})) > small + 1000);
    assert!(steps(json!({"p": "a".repeat(160_000)})) > small + 9000);
    assert!(steps(json!({"p": {"q": vec![json!({}); 10_000]}})) > small + 2000);
}

/// Returns the outcome of a real evaluation of a policy with these parts.
fn outcome(effect: &str, condition: &str, duties: &str) -> Outcome {
    let policy = format!(
        "<Policy xmlns=\"urn:oasis:names:tc:xacml:3.0:core:schema:wd-17\" PolicyId=\"p\" Version=\"1\" \
         RuleCombiningAlgId=\"urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:deny-overrides\"><Target/>\
         <Rule RuleId=\"r\" Effect=\"{effect}\">{condition}</Rule>{duties}</Policy>"
    );
    let pdp = Pdp::builder().root(policy).build().expect("a policy");
    pdp.decide(&Request::new()).expect("within the budget")
}

fn obligation(effect: &str, data_type: &str, value: &str) -> String {
    format!(
        "<ObligationExpressions><ObligationExpression ObligationId=\"log\" FulfillOn=\"{effect}\">\
         <AttributeAssignmentExpression AttributeId=\"what\" Category=\"c\">\
         <AttributeValue DataType=\"http://www.w3.org/2001/XMLSchema#{data_type}\">{value}</AttributeValue>\
         </AttributeAssignmentExpression></ObligationExpression></ObligationExpressions>"
    )
}

fn advice(effect: &str) -> String {
    obligation(effect, "string", "a").replace("Obligation", "Advice").replace("FulfillOn", "AppliesTo")
}

fn answer(outcome: &Outcome, obligations: Obligations) -> Json {
    serde_json::to_value(decision(outcome, obligations).expect("JSON can hold it")).expect("JSON")
}

const NEVER: &str = "<Condition><AttributeValue DataType=\"http://www.w3.org/2001/XMLSchema#boolean\">false\
    </AttributeValue></Condition>";
const MISSING: &str = "<Condition><Apply FunctionId=\"urn:oasis:names:tc:xacml:1.0:function:boolean-one-and-only\">\
    <AttributeDesignator Category=\"c\" AttributeId=\"a\" DataType=\"http://www.w3.org/2001/XMLSchema#boolean\" \
    MustBePresent=\"true\"/></Apply></Condition>";

#[test]
fn only_a_permit_is_true() {
    for obligations in [Obligations::Deny, Obligations::InContext] {
        assert_eq!(answer(&outcome("Permit", "", ""), obligations), json!({"decision": true}));
        assert_eq!(answer(&outcome("Deny", "", ""), obligations), json!({"decision": false}));
        assert_eq!(
            answer(&outcome("Permit", NEVER, ""), obligations),
            json!({"decision": false, "context": {"xacml.decision": "NotApplicable"}})
        );
        let failed = answer(&outcome("Permit", MISSING, ""), obligations);
        assert_eq!(failed["decision"], json!(false));
        assert_eq!(failed["context"]["xacml.decision"], json!("Indeterminate"));
        let code = "urn:oasis:names:tc:xacml:1.0:status:missing-attribute";
        assert_eq!(failed["context"]["xacml.status"]["StatusCode"], json!({ "Value": code }));
    }
}

#[test]
fn a_permit_with_obligations_is_true_only_if_they_are_wanted() {
    let with = |decision: bool, name: &str, effect: &str| {
        let duty = json!([{"Id": "log", "AttributeAssignment": [{
            "AttributeId": "what", "Category": "c", "DataType": "http://www.w3.org/2001/XMLSchema#string", "Value": "a",
        }]}]);
        json!({"decision": decision, "context": {"xacml.decision": effect, (name): duty}})
    };
    let permit = outcome("Permit", "", &obligation("Permit", "string", "a"));
    assert_eq!(answer(&permit, Obligations::Deny), with(false, "xacml.obligations", "Permit"));
    assert_eq!(answer(&permit, Obligations::InContext), with(true, "xacml.obligations", "Permit"));
    let deny = outcome("Deny", "", &obligation("Deny", "string", "a"));
    let advised = outcome("Permit", "", &advice("Permit"));
    for obligations in [Obligations::Deny, Obligations::InContext] {
        assert_eq!(answer(&deny, obligations), with(false, "xacml.obligations", "Deny"));
        // Advice doesn't change the decision, because a PEP may ignore advice.
        assert_eq!(answer(&advised, obligations), with(true, "xacml.advice", "Permit"));
    }
}

#[test]
fn an_obligation_that_json_cannot_hold_gives_no_decision() {
    let read = |data_type: &str, value: &str| {
        let outcome = outcome("Permit", "", &obligation("Permit", data_type, value));
        assert_eq!(outcome.obligations.len(), 1, "{outcome:?}");
        decision(&outcome, Obligations::InContext).map(|decision| {
            let decision = serde_json::to_value(decision).expect("JSON");
            decision["context"]["xacml.obligations"][0]["AttributeAssignment"][0]["Value"].clone()
        })
    };
    assert_eq!(read("integer", "18446744073709551615"), Ok(json!(u64::MAX)));
    assert_eq!(read("integer", "-9223372036854775808"), Ok(json!(i64::MIN)));
    assert_eq!(read("double", "1.1"), Ok(json!(1.1)));
    assert_eq!(read("boolean", "true"), Ok(json!(true)));
    assert_eq!(read("date", "2026-12-24"), Ok(json!("2026-12-24")));
    for (data_type, value) in
        [("integer", "18446744073709551616"), ("integer", "-9223372036854775809"), ("double", "INF"), ("double", "NaN")]
    {
        assert_eq!(read(data_type, value), Err(NotWritten), "{value}");
    }
}
