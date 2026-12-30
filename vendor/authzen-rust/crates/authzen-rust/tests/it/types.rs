//! Tests of the types against the examples and rules in sections 5 to 8.

use authzen_rust::{
    Action, ActionSearchRequest, Decision, EntityType, Evaluation, EvaluationRequest,
    EvaluationsRequest, Metadata, ParseError, ParseErrorCode, PdpIdentifier, Resource,
    ResourceSearchRequest, Scheme, SearchRequest, Semantic, Subject, SubjectSearchRequest,
};
use serde_json::{Value, json};

fn bytes(value: &Value) -> Vec<u8> {
    serde_json::to_vec(value).unwrap()
}

/// Returns the code and path of the error.
fn fault<T: std::fmt::Debug>(result: Result<T, ParseError>) -> (ParseErrorCode, String) {
    let error = result.unwrap_err();
    (error.code(), error.path().to_string())
}

fn evaluation() -> Value {
    json!({
        "subject": { "type": "user", "id": "alice@example.com" },
        "resource": { "type": "account", "id": "123" },
        "action": { "name": "can_read", "properties": { "method": "GET" } },
        "context": { "time": "1985-10-26T01:22-07:00" }
    })
}

#[test]
fn the_request_of_section_6_1_reads_and_writes_the_same() {
    let request = EvaluationRequest::from_slice(&bytes(&evaluation())).unwrap();
    assert_eq!(*request.subject, Subject::new("user", "alice@example.com"));
    assert_eq!(*request.resource, Resource::new("account", "123"));
    assert_eq!(
        *request.action,
        Action::new("can_read").with_property("method", "GET")
    );
    assert_eq!(
        request.context.as_ref().unwrap()["time"],
        "1985-10-26T01:22-07:00"
    );
    assert_eq!(serde_json::to_value(&request).unwrap(), evaluation());
}

#[test]
fn properties_hold_any_json_and_unknown_members_are_ignored() {
    let subject = json!({
        "type": "user", "id": "alice", "future": [1],
        "properties": { "a": null, "b": [1, { "c": 1.5 }], "d": { "e": false }, "f": "x" }
    });
    let mut body = evaluation();
    body["subject"] = subject.clone();
    body["futureField"] = json!({ "nested": true });
    let request = EvaluationRequest::from_value(body).unwrap();
    assert_eq!(
        Value::Object(request.subject.properties.clone()),
        subject["properties"]
    );
    assert_eq!(
        serde_json::to_value(&request.subject)
            .unwrap()
            .as_object()
            .unwrap()
            .keys()
            .collect::<Vec<_>>(),
        ["id", "properties", "type"]
    );
}

#[test]
fn a_missing_or_wrong_member_is_named() {
    use ParseErrorCode::*;
    for (pointer, value, code) in [
        ("subject", None, Missing),
        ("action", None, Missing),
        ("resource", None, Missing),
        ("subject.type", None, Missing),
        ("subject.id", None, Missing),
        ("action.name", None, Missing),
        ("resource.type", None, Missing),
        ("resource.id", None, Missing),
        ("subject", Some(json!("alice")), WrongType),
        ("subject", Some(json!(null)), WrongType),
        ("subject", Some(json!([])), WrongType),
        ("subject.id", Some(json!(1)), WrongType),
        ("subject.id", Some(json!(null)), WrongType),
        ("subject.id", Some(json!("")), Empty),
        ("subject.type", Some(json!("")), Empty),
        ("action.name", Some(json!(123)), WrongType),
        ("action.name", Some(json!("")), Empty),
        ("subject.properties", Some(json!([])), WrongType),
        ("context", Some(json!("x")), WrongType),
        ("resource.type", Some(json!("")), Empty),
        ("resource.id", Some(json!("")), Empty),
    ] {
        let mut body = evaluation();
        let (parent, name) = match pointer.split_once('.') {
            Some((parent, name)) => (body.get_mut(parent).unwrap(), name),
            None => (&mut body, pointer),
        };
        match value {
            Some(value) => parent[name] = value,
            None => drop(parent.as_object_mut().unwrap().remove(name)),
        }
        assert_eq!(
            fault(EvaluationRequest::from_value(body)),
            (code, pointer.to_string())
        );
    }
    for body in [json!([]), json!("x"), json!(null), json!(true)] {
        assert_eq!(
            fault(EvaluationRequest::from_value(body)),
            (WrongType, String::new())
        );
    }
}

#[test]
fn a_decision_needs_a_boolean() {
    use ParseErrorCode::*;
    assert!(
        Decision::from_slice(br#"{"decision":true}"#)
            .unwrap()
            .is_unconditional_permit()
    );
    assert!(
        Decision::from_slice(br#"{"decision":true,"context":{}}"#)
            .unwrap()
            .is_unconditional_permit()
    );
    let null = Decision::from_slice(br#"{"decision":true,"context":null}"#).unwrap();
    assert_eq!(null, Decision::permit());
    let with_context =
        Decision::from_slice(br#"{"decision":true,"context":{"obligation":"log"},"x":1}"#).unwrap();
    assert!(with_context.is_permit() && !with_context.is_unconditional_permit());
    assert!(
        !Decision::from_slice(br#"{"decision":false}"#)
            .unwrap()
            .is_permit()
    );
    for (body, code) in [
        (r#"{}"#, Missing),
        (r#"{"Decision":true}"#, Missing),
        (r#"{"decision":null}"#, WrongType),
        (r#"{"decision":"true"}"#, WrongType),
        (r#"{"decision":1}"#, WrongType),
        (r#"{"decision":[true]}"#, WrongType),
        (r#"{"decision":true,"context":[]}"#, WrongType),
        (r#"[{"decision":true}]"#, WrongType),
        (r#"true"#, WrongType),
        (r#"{"decision":false,"decision":true}"#, DuplicateMember),
        (r#"{"decision":true"#, Syntax),
        (r#"{"decision":true}{"decision":false}"#, Syntax),
        (r#""#, Syntax),
    ] {
        assert_eq!(
            Decision::from_slice(body.as_bytes()).unwrap_err().code(),
            code,
            "{body}"
        );
    }
}

/// The third example of section 7.1.1.
fn batch() -> Value {
    json!({
        "subject": { "type": "user", "id": "alice@example.com" },
        "context": { "time": "2024-05-31T15:22-07:00" },
        "action": { "name": "can_read" },
        "evaluations": [
            { "resource": { "type": "document", "id": "boxcarring.md" } },
            { "resource": { "type": "document", "id": "subject-search.md" } },
            { "action": { "name": "can_edit" }, "resource": { "type": "document", "id": "resource-search.md" } }
        ]
    })
}

/// Returns the evaluations of a batch, and panics if one of them is an error.
fn whole(request: &EvaluationsRequest) -> Vec<EvaluationRequest> {
    let resolved = request.resolve().unwrap().into_iter();
    resolved.map(Result::unwrap).collect()
}

#[test]
fn defaults_fill_in_and_an_evaluation_replaces_them_whole() {
    let mut body = batch();
    body["action"]["properties"] = json!({ "method": "GET" });
    body["evaluations"][2]["context"] = json!({});
    let request = EvaluationsRequest::from_value(body.clone()).unwrap();
    assert_eq!(serde_json::to_value(&request).unwrap(), body);
    assert_eq!(request.semantic(), Semantic::ExecuteAll);
    let resolved = whole(&request);
    assert_eq!(
        resolved
            .iter()
            .map(|r| r.action.name.as_str())
            .collect::<Vec<_>>(),
        ["can_read", "can_read", "can_edit"]
    );
    assert!(resolved.iter().all(|r| r.subject.id == "alice@example.com"));
    assert_eq!(
        resolved[0].context.as_ref().unwrap()["time"],
        "2024-05-31T15:22-07:00"
    );
    // The evaluation keeps nothing of the default action or context.
    assert!(resolved[2].action.properties.is_empty());
    assert!(resolved[2].context.as_ref().unwrap().is_empty());
    // The evaluations share the default subject instead of copying it.
    assert!(std::sync::Arc::ptr_eq(
        &resolved[0].subject,
        &resolved[1].subject
    ));
}

#[test]
fn an_evaluation_without_a_part_is_an_error_of_the_request() {
    use ParseErrorCode::*;
    let mut body = batch();
    body["evaluations"][1] = json!({});
    let request = EvaluationsRequest::from_value(body).unwrap();
    assert_eq!(
        fault(request.resolve()),
        (Missing, "evaluations[1].resource".to_string())
    );

    let mut body = batch();
    body["evaluations"][1]["resource"] = json!({ "type": "document" });
    assert_eq!(
        fault(EvaluationsRequest::from_value(body)),
        (Missing, "evaluations[1].resource.id".to_string())
    );

    for (name, value, code, path) in [
        ("evaluations", json!({}), WrongType, "evaluations"),
        ("evaluations", json!([[]]), WrongType, "evaluations[0]"),
        ("evaluations", json!([null]), WrongType, "evaluations[0]"),
        // A default must be valid even if no evaluation uses it.
        (
            "resource",
            json!({ "type": "document" }),
            Missing,
            "resource.id",
        ),
        ("options", json!([]), WrongType, "options"),
        (
            "options",
            json!({ "evaluations_semantic": 1 }),
            WrongType,
            "options.evaluations_semantic",
        ),
        (
            "options",
            json!({ "evaluations_semantic": "EXECUTE_ALL" }),
            UnknownSemantic,
            "options.evaluations_semantic",
        ),
        (
            "options",
            json!({ "evaluations_semantic": "first" }),
            UnknownSemantic,
            "options.evaluations_semantic",
        ),
    ] {
        let mut body = batch();
        body[name] = value;
        assert_eq!(
            fault(EvaluationsRequest::from_value(body)),
            (code, path.to_string())
        );
    }
}

/// Section 11.5 with its errata: `null` is accepted for an optional member.
#[test]
fn null_for_an_optional_member_is_the_same_as_none() {
    let mut body = evaluation();
    let plain = {
        let mut body = body.clone();
        body.as_object_mut().unwrap().remove("context");
        body["action"].as_object_mut().unwrap().remove("properties");
        EvaluationRequest::from_value(body).unwrap()
    };
    body["context"] = json!(null);
    for part in ["subject", "action", "resource"] {
        body[part]["properties"] = json!(null);
    }
    assert_eq!(EvaluationRequest::from_value(body.clone()).unwrap(), plain);

    body["options"] = json!({ "evaluations_semantic": null, "x": null });
    let request = EvaluationsRequest::from_value(body.clone()).unwrap();
    assert_eq!(request.semantic(), Semantic::ExecuteAll);
    assert_eq!(whole(&request), [plain]);
    body["options"] = json!(null);
    body["subject"] = json!(null);
    let request = EvaluationsRequest::from_value(body.clone()).unwrap();
    assert_eq!(
        fault(request.resolve()),
        (ParseErrorCode::Missing, "subject".into())
    );

    let mut body = evaluation();
    let request = ActionSearchRequest::from_value(body.clone()).unwrap();
    for page in [
        json!(null),
        json!({ "token": null, "limit": null, "properties": null }),
    ] {
        body["page"] = page;
        assert_eq!(
            ActionSearchRequest::from_value(body.clone()).unwrap(),
            request
        );
    }
    let answer = br#"{"page":null,"context":null,"results":[{"name":"read","properties":null}]}"#;
    let answer = request.read_response(answer).unwrap();
    assert_eq!((answer.page, answer.context), (None, None));
    assert_eq!(answer.results, [Action::new("read")]);
    let answer = br#"{"page":{"next_token":"","count":null,"total":null},"results":[]}"#;
    assert!(request.read_response(answer).unwrap().page.is_some());
}

#[test]
fn null_instead_of_a_default_is_an_error_of_that_evaluation_alone() {
    use ParseErrorCode::*;
    let mut body = batch();
    body["resource"] = json!({ "type": "document", "id": "default" });
    for name in ["subject", "action", "resource", "context"] {
        let mut body = body.clone();
        body["evaluations"][1][name] = json!(null);
        let request = EvaluationsRequest::from_value(body.clone()).unwrap();
        // The JSON keeps the `null`, because without it a reader would use the
        // default.
        assert_eq!(serde_json::to_value(&request).unwrap(), body);
        let mut resolved = request.resolve().unwrap();
        assert!(resolved[0].is_ok() && resolved[2].is_ok());
        assert_eq!(
            fault(resolved.remove(1)),
            (WrongType, format!("evaluations[1].{name}"))
        );

        // If there is no default, `null` means the same as a missing member.
        body.as_object_mut().unwrap().remove(name);
        for item in [0, 2] {
            body["evaluations"][item][name] = body["evaluations"][2][name].clone();
        }
        if name == "context" {
            body["evaluations"][0][name] = json!({});
            body["evaluations"][2][name] = json!({});
        }
        if name == "subject" {
            body["evaluations"][0][name] = json!({ "type": "user", "id": "bob" });
            body["evaluations"][2][name] = json!({ "type": "user", "id": "bob" });
        }
        let request = EvaluationsRequest::from_value(body).unwrap();
        if name == "context" {
            assert_eq!(whole(&request)[1].context, None);
        } else {
            let expected = (Missing, format!("evaluations[1].{name}"));
            assert_eq!(fault(request.resolve()), expected);
        }
    }
    // A part that the program sets replaces the `null` from the JSON.
    body["evaluations"][1]["context"] = json!(null);
    let mut request = EvaluationsRequest::from_value(body).unwrap();
    request.evaluations[1].context = Some(Default::default());
    assert!(whole(&request)[1].context.as_ref().unwrap().is_empty());
}

#[test]
fn a_batch_without_evaluations_is_the_request_of_its_defaults() {
    for evaluations in [None, Some(json!(null)), Some(json!([]))] {
        let mut body = evaluation();
        if let Some(evaluations) = evaluations {
            body["evaluations"] = evaluations;
        }
        let request = EvaluationsRequest::from_value(body).unwrap();
        assert_eq!(
            whole(&request),
            [EvaluationRequest::from_value(evaluation()).unwrap()]
        );
    }
    let empty = EvaluationsRequest::from_slice(b"{}").unwrap();
    assert_eq!(
        fault(empty.resolve()),
        (ParseErrorCode::Missing, "subject".to_string())
    );
}

#[test]
fn other_options_stay() {
    let options =
        json!({ "evaluations_semantic": "permit_on_first_permit", "another_option": "value" });
    let mut body = batch();
    body["options"] = options.clone();
    let request = EvaluationsRequest::from_value(body).unwrap();
    assert_eq!(request.semantic(), Semantic::PermitOnFirstPermit);
    assert_eq!(request.options.other["another_option"], "value");
    assert_eq!(serde_json::to_value(&request).unwrap()["options"], options);
}

/// The strict parser rejects an object with the same member twice, so the
/// request must contain the semantic only once.
#[test]
fn the_semantic_is_written_once() {
    let mut request = EvaluationsRequest::from_value(batch()).unwrap();
    let other = &mut request.options.other;
    other.insert("evaluations_semantic".into(), json!("execute_all"));
    other.insert("another_option".into(), json!(1));
    for semantic in [None, Some(Semantic::DenyOnFirstDeny)] {
        request.options.evaluations_semantic = semantic;
        let written = serde_json::to_vec(&request).unwrap();
        let read = EvaluationsRequest::from_slice(&written).unwrap();
        assert_eq!(read.options.evaluations_semantic, semantic);
        assert_eq!(read.options.other["another_option"], 1);
    }
}

fn three(semantic: Semantic) -> EvaluationsRequest {
    let items =
        ["1", "2", "3"].map(|id| Evaluation::new().with_resource(Resource::new("document", id)));
    let request = EvaluationsRequest::new(items).with_semantic(semantic);
    request
        .with_subject(Subject::new("user", "alice"))
        .with_action(Action::new("read"))
}

/// Tests every response with zero to four decisions to a batch of three evaluations.
/// `valid` states the rule in a different way than the library.
#[test]
fn a_batch_answer_has_the_length_that_its_semantic_allows() {
    for semantic in [
        Semantic::ExecuteAll,
        Semantic::DenyOnFirstDeny,
        Semantic::PermitOnFirstPermit,
    ] {
        let request = three(semantic);
        for length in 0..=4_usize {
            for bits in 0..1_u32 << length {
                let decisions: Vec<bool> = (0..length).map(|i| bits & (1 << i) != 0).collect();
                let items: Vec<_> = decisions.iter().map(|d| json!({ "decision": d })).collect();
                let result = request.read_response(&bytes(&json!({ "evaluations": items })));
                let short = |ending: bool| {
                    (1..3).contains(&length)
                        && decisions.iter().position(|d| *d == ending) == Some(length - 1)
                };
                let valid = length == 3
                    || match semantic {
                        Semantic::ExecuteAll => false,
                        Semantic::DenyOnFirstDeny => short(false),
                        _ => short(true),
                    };
                assert_eq!(result.is_ok(), valid, "{semantic:?} {decisions:?}");
                let Ok(response) = result else { continue };
                assert_eq!(response.requested(), 3);
                assert_eq!(
                    response.all_unconditional_permits(),
                    decisions == [true, true, true]
                );
                assert_eq!(
                    response.any_unconditional_permit(),
                    decisions.contains(&true)
                );
                for index in 0..5 {
                    assert_eq!(
                        response.is_unconditional_permit(index),
                        decisions.get(index) == Some(&true)
                    );
                    assert_eq!(response.get(index).is_some(), index < length);
                }
            }
        }
    }
}

#[test]
fn a_batch_answer_with_another_form_is_an_error() {
    use ParseErrorCode::*;
    let request = three(Semantic::ExecuteAll);
    for (body, code, path) in [
        (json!({ "decision": true }), Missing, "evaluations"),
        (json!({ "evaluations": null }), WrongType, "evaluations"),
        (json!({ "evaluations": {} }), WrongType, "evaluations"),
        (
            json!({ "evaluations": [true, true, true] }),
            WrongType,
            "evaluations[0]",
        ),
        (
            json!({ "evaluations": [{ "decision": true }, {}, { "decision": true }] }),
            Missing,
            "evaluations[1].decision",
        ),
    ] {
        assert_eq!(
            fault(request.read_response(&bytes(&body))),
            (code, path.to_string())
        );
    }
    // Section 7.2: `decision` is ignored if the response also has `evaluations`.
    let denied = json!({ "decision": true, "evaluations": vec![json!({ "decision": false }); 3] });
    assert!(
        !request
            .read_response(&bytes(&denied))
            .unwrap()
            .any_unconditional_permit()
    );
    // An empty batch has no permits, so `all_unconditional_permits` returns false.
    let nothing = EvaluationsRequest::default();
    assert!(
        !nothing
            .read_response(br#"{"evaluations":[]}"#)
            .unwrap()
            .all_unconditional_permits()
    );
}

#[test]
fn a_permit_with_context_isn_t_counted_as_permitted_in_a_batch() {
    let answer = json!({ "evaluations": [
        { "decision": true }, { "decision": true, "context": { "obligation": "log" } }, { "decision": true }
    ] });
    let response = three(Semantic::ExecuteAll)
        .read_response(&bytes(&answer))
        .unwrap();
    assert!(
        response.is_unconditional_permit(0)
            && !response.is_unconditional_permit(1)
            && !response.all_unconditional_permits()
    );
    assert!(response.get(1).unwrap().is_permit());
}

#[test]
fn searches_ignore_the_id_that_is_searched_for_and_need_the_others() {
    use ParseErrorCode::*;
    let body = json!({
        "subject": { "type": "user", "id": 7, "properties": { "a": 1 } },
        "action": { "name": "can_read" },
        "resource": { "type": "account", "id": "123" },
        "page": { "limit": 2, "properties": { "sort": "id" } }
    });
    let request = SubjectSearchRequest::from_slice(&bytes(&body)).unwrap();
    assert_eq!(
        request.subject,
        EntityType::new("user").with_property("a", 1)
    );
    assert_eq!(
        (request.page.limit, request.page.properties.len()),
        (Some(2), 1)
    );

    let without_ids = json!({
        "subject": { "type": "user" }, "action": { "name": "read" }, "resource": { "type": "record" }
    });
    assert_eq!(
        fault(SubjectSearchRequest::from_value(without_ids.clone())),
        (Missing, "resource.id".into())
    );
    assert_eq!(
        fault(ResourceSearchRequest::from_value(without_ids.clone())),
        (Missing, "subject.id".into())
    );
    assert_eq!(
        fault(ActionSearchRequest::from_value(without_ids)),
        (Missing, "subject.id".into())
    );

    // In an Action Search, `action` is an unknown member and is ignored.
    let mut with_action = evaluation();
    with_action["action"] = json!(5);
    let request = ActionSearchRequest::from_value(with_action).unwrap();
    assert!(
        serde_json::to_value(&request)
            .unwrap()
            .get("action")
            .is_none()
    );

    for (page, code, path) in [
        (json!({ "limit": -1 }), WrongType, "page.limit"),
        (json!({ "limit": 1.5 }), WrongType, "page.limit"),
        (json!({ "limit": 2.0 }), WrongType, "page.limit"),
        (json!({ "limit": "1" }), WrongType, "page.limit"),
        (json!({ "token": 1 }), WrongType, "page.token"),
        (json!({ "properties": [] }), WrongType, "page.properties"),
    ] {
        let mut body = evaluation();
        body["page"] = page;
        assert_eq!(
            fault(ActionSearchRequest::from_value(body)),
            (code, path.into())
        );
    }
}

#[test]
fn search_answers_have_only_the_type_asked_for() {
    use ParseErrorCode::*;
    let request = ResourceSearchRequest::new(
        Subject::new("user", "alice"),
        Action::new("read"),
        EntityType::new("account"),
    );
    // The first response of section 8.2.3.
    let body = json!({
        "page": { "next_token": "a3M9NDU2O3N6PTI=", "count": 2, "total": 3 },
        "results": [{ "type": "account", "id": "123" }, { "type": "account", "id": "456" }]
    });
    let response = request.read_response(&bytes(&body)).unwrap();
    assert_eq!(response.next_token(), Some("a3M9NDU2O3N6PTI="));
    assert_eq!(
        response.results,
        [
            Resource::new("account", "123"),
            Resource::new("account", "456")
        ]
    );
    assert_eq!(serde_json::to_value(&response).unwrap(), body);
    // Section 8.3 recommends `page` as the first member.
    assert!(
        serde_json::to_string(&response)
            .unwrap()
            .starts_with(r#"{"page":"#)
    );

    let last = request
        .read_response(br#"{"results":[],"page":{"next_token":""}}"#)
        .unwrap();
    assert_eq!(last.next_token(), None);
    assert_eq!(
        request
            .read_response(br#"{"results":[]}"#)
            .unwrap()
            .next_token(),
        None
    );

    for (body, code, path) in [
        (json!({}), Missing, "results"),
        (json!({ "results": null }), WrongType, "results"),
        (
            json!({ "results": [{ "type": "document", "id": "1" }] }),
            Inconsistent,
            "results[0]",
        ),
        (
            json!({ "results": [{ "type": "account" }] }),
            Missing,
            "results[0].id",
        ),
        (
            json!({ "results": [{ "type": "account", "id": "" }] }),
            Empty,
            "results[0].id",
        ),
        (
            json!({ "results": [{ "type": "", "id": "1" }] }),
            Empty,
            "results[0].type",
        ),
        (json!({ "results": ["1"] }), WrongType, "results[0]"),
        // `next_token` is required. The errata added it to the example in section 8.3.
        (
            json!({ "results": [], "page": { "count": 0 } }),
            Missing,
            "page.next_token",
        ),
        (
            json!({ "results": [], "page": { "next_token": null } }),
            WrongType,
            "page.next_token",
        ),
        (
            json!({ "results": [], "page": { "next_token": "", "count": 1 } }),
            Inconsistent,
            "page.count",
        ),
    ] {
        assert_eq!(
            fault(request.read_response(&bytes(&body))),
            (code, path.into()),
            "{body}"
        );
    }
}

#[test]
fn an_action_without_a_name_isn_t_a_result() {
    let request =
        ActionSearchRequest::new(Subject::new("user", "alice"), Resource::new("account", "1"));
    assert_eq!(
        fault(request.read_response(br#"{"results":[{"name":""}]}"#)),
        (ParseErrorCode::Empty, "results[0].name".into())
    );
}

#[test]
fn errors_quote_nothing_of_the_document() {
    let body = br#"{"subject":{"type":"user","id":["hunter2"]},"hunter2":1}"#;
    let error = EvaluationRequest::from_slice(body).unwrap_err();
    assert_eq!(error.to_string(), "subject.id has the wrong JSON type");
    assert!(!format!("{error:?}").contains("hunter2"));
}

/// The client reads a decision with [`Decision::from_slice`], so the limit of
/// 100,000 values also applies to a response.
#[test]
fn the_number_of_values_is_limited() {
    // The document, `decision`, `context`, and the array itself also count as values.
    for (zeros, right) in [(99_996, true), (99_997, false)] {
        let body = bytes(&json!({ "decision": true, "context": { "a": vec![0; zeros] } }));
        match Decision::from_slice(&body) {
            Ok(_) => assert!(right),
            Err(error) => assert_eq!(
                (error.code(), right),
                (ParseErrorCode::TooManyValues, false)
            ),
        }
    }
}

/// The example of section 9.2.2.
#[test]
fn metadata_reads_and_writes_the_same() {
    let document = json!({
        "policy_decision_point": "https://pdp.example.com",
        "access_evaluation_endpoint": "https://pdp.example.com/access/v1/evaluation",
        "search_subject_endpoint": "https://pdp.example.com/access/v1/search/subject",
        "search_resource_endpoint": "https://pdp.example.com/access/v1/search/resource"
    });
    let metadata = Metadata::from_slice(&bytes(&document)).unwrap();
    assert_eq!(metadata.access_evaluations_endpoint, None);
    assert_eq!(serde_json::to_value(&metadata).unwrap(), document);
}

#[test]
fn metadata_is_valid_only_with_urls_that_can_be_called() {
    let identifier: PdpIdentifier = "https://pdp.example.com".parse().unwrap();
    let names = [
        "access_evaluation_endpoint",
        "access_evaluations_endpoint",
        "search_subject_endpoint",
        "search_resource_endpoint",
        "search_action_endpoint",
    ];
    let read = |changed: Option<&str>| {
        let mut document = json!({ "policy_decision_point": identifier.as_str() });
        for name in names {
            document[name] = json!("https://pdp.example.com/x");
        }
        if let Some(name) = changed {
            document[name] = json!("http://pdp.example.com/x");
        }
        let metadata = Metadata::from_slice(&bytes(&document)).unwrap();
        metadata.validate(&identifier, Scheme::HttpsOnly)
    };
    assert_eq!(read(None), Ok(()));
    for name in names {
        assert_eq!(read(Some(name)).unwrap_err().path(), name);
    }
}
