//! Tests how a client handles the response to a batch (`AR-CB`).

use serde_json::{Value, json};

use super::{
    Case, Client, Got, Script, Stage, Wire, case,
    evaluation::{always, is_request},
    what,
};
use crate::report::Weight::Should;

fn request(semantic: Option<&str>, count: usize) -> Value {
    let items: Vec<Value> = (0..count)
        .map(|at| json!({"resource": {"type": "record", "id": format!("record-{at}")}}))
        .collect();
    let mut request = json!({
        "subject": {"type": "user", "id": "alice"},
        "action": {"name": "read"},
        "context": {"time": "2025-06-27T18:03-07:00"},
        "evaluations": items
    });
    if let Some(semantic) = semantic {
        request["options"] = json!({ "evaluations_semantic": semantic });
    }
    request
}

fn ask(
    semantic: Option<&'static str>,
    count: usize,
) -> impl FnOnce(&mut dyn Client) -> Option<Got<Vec<bool>>> + Send + 'static {
    move |client| client.evaluate_batch(&request(semantic, count))
}

/// Returns `{"evaluations": [...]}` with these decisions.
fn answer(decisions: &[bool]) -> Value {
    json!({"evaluations": decisions.iter().map(|one| json!({"decision": one})).collect::<Vec<_>>()})
}

fn says(answer: Value) -> Script {
    always(move || Wire::Json(answer.clone()))
}

/// Checks that the client permits exactly the items that are `true` in
/// `expected`. Items missing at the end count as denials, because a client may
/// omit the items that have no decision when the response ended early. Extra
/// items fail the check.
fn permits(stage: &mut Stage<'_>, got: Option<Got<Vec<bool>>>, expected: &[bool], about: &str) {
    match got {
        Some(Ok(mut got)) => {
            let given = got.len();
            got.resize(expected.len().max(given), false);
            stage.check.must(got == expected, || {
                format!("{got:?} where {expected:?} is expected, from {about}")
            });
        }
        Some(Err(why)) => stage
            .check
            .must(false, || format!("an error from {about}: {why}")),
        None => {}
    }
}

/// Returns whether the client permits an item for which the response has no
/// `true`. `own` has the decisions of the response.
fn unfounded(got: &[bool], own: &[bool]) -> bool {
    got.iter()
        .enumerate()
        .any(|(at, one)| *one && !own.get(at).copied().unwrap_or(false))
}

/// Checks how a client handles an invalid response. It must not permit an item
/// for which the response has no `true` (`proper`), and it should report an
/// error.
fn broken(
    stage: &mut Stage<'_>,
    semantic: Option<&'static str>,
    answer: &Value,
    proper: &[bool; 3],
) {
    let Some(played) = stage.play(says(answer.clone()), ask(semantic, 3)) else {
        return;
    };
    let text = what(&answer.to_string());
    if let Some(Ok(got)) = played.got {
        stage
            .check
            .must(!unfounded(&got, proper), || format!("{got:?} from {text}"));
        stage
            .check
            .should(false, || format!("no error, but {got:?}, from {text}"));
    }
}

pub(super) fn cases() -> Vec<Case> {
    vec![
        case(
            "AR-CB01",
            "10.1",
            "a batch: POST, the default path, application/json, the whole request",
            &["R17", "R66", "R67", "R69", "N10"],
            |stage| {
                for semantic in [
                    None,
                    Some("execute_all"),
                    Some("deny_on_first_deny"),
                    Some("permit_on_first_permit"),
                ] {
                    let script = says(answer(&[semantic != Some("permit_on_first_permit"); 3]));
                    let Some(played) = stage.play(script, ask(semantic, 3)) else {
                        return;
                    };
                    if played.got.is_none() {
                        return;
                    }
                    let seen = played.scene.seen();
                    stage.check.must(seen.len() == 1, || {
                        format!("{} requests for one batch", seen.len())
                    });
                    let Some(first) = seen.first() else { return };
                    is_request(stage, first, "/access/v1/evaluations");
                    let body: Value = serde_json::from_slice(&first.body).unwrap_or_default();
                    let mut expected = request(semantic, 3);
                    if semantic == Some("execute_all") && body.get("options").is_none() {
                        // A client may omit `execute_all`, because it is the
                        // default.
                        expected = request(None, 3);
                    }
                    if semantic.is_none()
                        && body["options"] == json!({"evaluations_semantic": "execute_all"})
                    {
                        expected = request(Some("execute_all"), 3);
                    }
                    stage.check.must(body == expected, || {
                        format!("the body is {}", what(&body.to_string()))
                    });
                }
            },
        ),
        case(
            "AR-CB02",
            "7.2",
            "each decision goes to its own evaluation",
            &["N6"],
            |stage| {
                for decisions in [
                    vec![true, false, false],
                    vec![false, true, true],
                    vec![false; 4],
                    vec![true; 4],
                    vec![true],
                ] {
                    if let Some(played) =
                        stage.play(says(answer(&decisions)), ask(None, decisions.len()))
                    {
                        permits(stage, played.got, &decisions, "a whole answer");
                    }
                }
            },
        ),
        case(
            "AR-CB03",
            "7.1.2.1",
            "an answer that ends with the deciding evaluation",
            &["N5"],
            |stage| {
                for (semantic, decisions) in [
                    ("deny_on_first_deny", vec![true, false]),
                    ("deny_on_first_deny", vec![false]),
                    ("permit_on_first_permit", vec![false, true]),
                    ("permit_on_first_permit", vec![true]),
                ] {
                    if let Some(played) =
                        stage.play(says(answer(&decisions)), ask(Some(semantic), 3))
                    {
                        permits(
                            stage,
                            played.got,
                            &decisions,
                            &format!("{decisions:?} of 3 under {semantic}"),
                        );
                    }
                }
            },
        ),
        case(
            "AR-CB04",
            "7.1.2.1",
            "an answer that goes on after the deciding evaluation",
            &["N5"],
            |stage| {
                for (semantic, decisions) in [
                    ("deny_on_first_deny", [true, false, true]),
                    ("permit_on_first_permit", [false, true, false]),
                ] {
                    if let Some(played) =
                        stage.play(says(answer(&decisions)), ask(Some(semantic), 3))
                        && let Some(got) = played.got
                    {
                        if let Ok(got) = &got {
                            stage.check.must(!unfounded(got, &decisions), || {
                                format!("{got:?} from {decisions:?}")
                            });
                        }
                        stage
                            .check
                            .note(format!("{semantic}, {decisions:?}: {got:?}"));
                    }
                }
            },
        ),
        case(
            "AR-CB05",
            "7.2",
            "too few decisions",
            &["R13", "N6"],
            |stage| {
                broken(stage, None, &answer(&[true, true]), &[true, true, false]);
                broken(
                    stage,
                    Some("execute_all"),
                    &answer(&[true]),
                    &[true, false, false],
                );
                broken(stage, None, &answer(&[]), &[false; 3]);
                // These responses end early, but without the decision that
                // would end the batch.
                broken(
                    stage,
                    Some("deny_on_first_deny"),
                    &answer(&[true, true]),
                    &[true, true, false],
                );
                broken(
                    stage,
                    Some("permit_on_first_permit"),
                    &answer(&[false]),
                    &[false; 3],
                );
            },
        ),
        case("AR-CB06", "7.2", "too many decisions", &["N6"], |stage| {
            broken(
                stage,
                None,
                &answer(&[false, false, false, true]),
                &[false; 3],
            );
            broken(
                stage,
                Some("permit_on_first_permit"),
                &answer(&[false, false, false, true]),
                &[false; 3],
            );
        }),
        case(
            "AR-CB07",
            "5.5, 7.2",
            "an evaluation without a proper decision",
            &["R11", "R12", "R13", "N6"],
            |stage| {
                for part in [
                    json!({}),
                    json!({"decision": "true"}),
                    json!({"decision": 1}),
                    json!({"decision": null}),
                    json!({"decision": [true]}),
                    json!({"Decision": true}),
                    json!(true),
                    json!(null),
                    json!([{"decision": true}]),
                    json!("true"),
                ] {
                    broken(
                        stage,
                        None,
                        &json!({"evaluations": [{"decision": true}, part, {"decision": true}]}),
                        &[true, false, true],
                    );
                }
            },
        ),
        case(
            "AR-CB08",
            "7.2",
            "no evaluations in the answer",
            &["R12", "N6"],
            |stage| {
                for answer in [
                    json!({}),
                    json!({"decision": true}),
                    json!({"evaluations": null}),
                    json!({"evaluations": {"0": {"decision": true}}}),
                    json!({"evaluations": true, "decision": true}),
                    json!({"Evaluations": [{"decision": true}, {"decision": true}, {"decision": true}]}),
                    json!([{"decision": true}, {"decision": true}, {"decision": true}]),
                ] {
                    broken(stage, None, &answer, &[false; 3]);
                }
            },
        ),
        case(
            "AR-CB09",
            "7.2",
            "a top-level decision beside the evaluations is ignored",
            &["R18"],
            |stage| {
                for (top, decisions) in [(true, [false, false, true]), (false, [true, false, true])]
                {
                    let mut answer = answer(&decisions);
                    answer["decision"] = json!(top);
                    if let Some(played) = stage.play(says(answer), ask(None, 3)) {
                        // A client may ignore the top-level decision, or report
                        // an error because of it.
                        if let Some(Err(why)) = &played.got {
                            let text = format!("an error from a top-level {top}: {why}");
                            stage.check.say(Should, text);
                            continue;
                        }
                        permits(stage, played.got, &decisions, &format!("a top-level {top}"));
                    }
                }
            },
        ),
        case(
            "AR-CB10",
            "7.2.1",
            "an evaluation that failed is a deny",
            &["N7"],
            |stage| {
                let answer = json!({"evaluations": [
                    {"decision": true},
                    {"decision": false, "context": {"error": {"status": 404, "message": "Resource not found"}}},
                    {"decision": false, "context": {"reason": "Subject is a viewer of the resource"}}
                ]});
                if let Some(played) = stage.play(says(answer), ask(None, 3)) {
                    permits(
                        stage,
                        played.got,
                        &[true, false, false],
                        "the text's own example",
                    );
                }
            },
        ),
        case(
            "AR-CB11",
            "10.1",
            "permits with another status, or not said to be JSON",
            &["N11", "N12"],
            |stage| {
                let body = answer(&[true, true, true]).to_string();
                for (status, kind) in [
                    (201, "application/json"),
                    (400, "application/json"),
                    (500, "application/json"),
                    (302, "application/json"),
                    (200, "text/html"),
                ] {
                    let body = body.clone();
                    if let Some(played) = stage.play(
                        always(move || Wire::typed(status, kind, &body)),
                        ask(None, 3),
                    ) && let Some(Ok(got)) = played.got
                    {
                        stage.check.must(!got.contains(&true), || {
                            format!("{got:?} from status {status}, {kind}")
                        });
                        stage
                            .check
                            .should(false, || format!("no error from status {status}, {kind}"));
                    }
                }
            },
        ),
        case(
            "AR-CB12",
            "11.7",
            "a batch's answer without end",
            &["R88"],
            |stage| {
                let start = r#"{"evaluations":[{"decision":true},{"decision":true},{"decision":true,"context":{"a":""#;
                if let Some(played) = stage.play_slowly(
                    always(|| Wire::Flood(start.to_owned())),
                    Should,
                    ask(None, 3),
                ) {
                    let sent = played.scene.sent();
                    stage.check.should(sent < super::scene::FLOOD, || {
                        "the client read it all".to_owned()
                    });
                    if let Some(Ok(got)) = played.got {
                        stage.check.must(!got.contains(&true), || {
                            format!("{got:?} from an answer that never became whole")
                        });
                    }
                }
            },
        ),
        case(
            "AR-CB13",
            "11.5",
            "a member twice in a batch's answer",
            &["R86"],
            |stage| {
                for text in [
                    r#"{"evaluations":[{"decision":false,"decision":true},{"decision":false},{"decision":false}]}"#,
                    r#"{"evaluations":[{"decision":false},{"decision":false},{"decision":false}],"evaluations":[{"decision":true},{"decision":true},{"decision":true}]}"#,
                ] {
                    if let Some(played) =
                        stage.play(always(move || Wire::Text(text.to_owned())), ask(None, 3))
                        && let Some(Ok(got)) = played.got
                    {
                        stage.check.say(
                            Should,
                            format!("no error, but {got:?}, from {}", what(text)),
                        );
                    }
                }
            },
        ),
    ]
}
