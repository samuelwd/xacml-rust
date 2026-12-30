//! Tests what a client sends for a search, and how it handles the responses across all pages
//! (`AR-CS`).

use serde_json::{Value, json};

use super::{
    Case, Client, Got, Script, Stage, Wire, case,
    evaluation::{always, is_request},
    scene::FLOOD,
    what,
};
use crate::{
    report::Weight::{Must, Should},
    table::Kind::{self, Action, Resource, Subject},
};

type Found = Option<Got<Vec<Value>>>;

fn request(kind: Kind) -> Value {
    let mut request = json!({
        "subject": {"type": "user", "id": "alice", "properties": {"department": "Sales"}},
        "action": {"name": "read"},
        "resource": {"type": "record", "id": "record-1"},
        "context": {"time": "2025-06-27T18:03-07:00"},
        "page": {"limit": 2}
    });
    match kind {
        Subject => request["subject"] = json!({"type": "user"}),
        Resource => request["resource"] = json!({"type": "record"}),
        Action => {
            if let Some(request) = request.as_object_mut() {
                request.remove("action");
            }
        }
    }
    request
}

fn entity(kind: Kind, id: &str) -> Value {
    match kind {
        Subject => json!({"type": "user", "id": id}),
        Resource => json!({"type": "record", "id": id}),
        Action => json!({"name": id}),
    }
}

fn path(kind: Kind) -> &'static str {
    match kind {
        Subject => "/access/v1/search/subject",
        Resource => "/access/v1/search/resource",
        Action => "/access/v1/search/action",
    }
}

fn ask(kind: Kind) -> impl FnOnce(&mut dyn Client) -> Found + Send + 'static {
    move |client| client.search(kind, &request(kind))
}

/// Returns a script that serves these pages of a search. The token in the request selects the page.
fn pages(pages: Vec<Value>) -> Script {
    Box::new(move |request, _| {
        let body: Value = serde_json::from_slice(&request.body).unwrap_or_default();
        let at = match body["page"]["token"].as_str() {
            None => 0,
            Some(token) => token
                .strip_prefix("t/+= ")
                .and_then(|at| at.parse::<usize>().ok())
                .unwrap_or(usize::MAX),
        };
        match pages.get(at) {
            Some(page) => Wire::Json(page.clone()),
            None => Wire::typed(400, "text/plain", "no such token"),
        }
    })
}

fn token(at: usize) -> String {
    format!("t/+= {at}")
}

fn finds(stage: &mut Stage<'_>, got: Found, expected: &[Value], about: &str) {
    if let Some(got) = got {
        stage.check.must(got.as_deref() == Ok(expected), || {
            format!("{got:?} where {expected:?} is expected, from {about}")
        });
    }
}

/// Checks that the client reports an error, because the response is invalid.
fn fails(stage: &mut Stage<'_>, got: Found, about: &str) {
    if let Some(Ok(got)) = got {
        stage.check.should(false, || {
            format!("no error, but {} results, from {about}", got.len())
        });
    }
}

pub(super) fn cases() -> Vec<Case> {
    let mut cases = right();
    cases.extend(wrong());
    cases
}

fn right() -> Vec<Case> {
    vec![
        case(
            "AR-CS01",
            "8.3, 10.1",
            "a search in one answer: the request and the results",
            &[
                "R33", "R35", "R38", "R39", "R40", "R41", "R42", "R45", "R46", "R66", "R69", "N10",
            ],
            |stage| {
                for kind in [Subject, Resource, Action] {
                    let results = [entity(kind, "one"), entity(kind, "ø")];
                    let answer = json!({ "results": results });
                    let Some(played) =
                        stage.play(always(move || Wire::Json(answer.clone())), ask(kind))
                    else {
                        return;
                    };
                    if played.got.is_none() {
                        return;
                    }
                    finds(stage, played.got, &results, "an answer without a page");
                    let seen = played.scene.seen();
                    stage.check.must(seen.len() == 1, || {
                        format!("{} requests for one page", seen.len())
                    });
                    let Some(first) = seen.first() else { return };
                    is_request(stage, first, path(kind));
                    let body: Value = serde_json::from_slice(&first.body).unwrap_or_default();
                    stage.check.must(body == request(kind), || {
                        format!("the body is {}", what(&body.to_string()))
                    });
                }
            },
        ),
        case(
            "AR-CS02",
            "8.2, 8.2.1",
            "pages: every result once, and each request like the first but for the token",
            &["R22", "R24", "R25", "R30", "R31"],
            |stage| {
                let one = |id| entity(Resource, id);
                let script = pages(vec![
                    json!({"page": {"next_token": token(1), "count": 2, "total": 5}, "results": [one("1"), one("2")]}),
                    json!({"page": {"next_token": token(2), "count": 0, "total": 5}, "results": []}),
                    json!({"page": {"next_token": token(3)}, "results": [one("3"), one("4")]}),
                    json!({"page": {"next_token": "", "count": 1}, "results": [one("5")]}),
                ]);
                let Some(played) = stage.play(script, ask(Resource)) else {
                    return;
                };
                if played.got.is_none() {
                    return;
                }
                finds(
                    stage,
                    played.got,
                    &["1", "2", "3", "4", "5"].map(one),
                    "four pages",
                );
                let seen = played.scene.seen();
                stage.check.must(seen.len() == 4, || {
                    format!("{} requests for four pages", seen.len())
                });
                for (at, seen) in seen.iter().enumerate() {
                    let body: Value = serde_json::from_slice(&seen.body).unwrap_or_default();
                    let mut expected = request(Resource);
                    if at > 0 {
                        expected["page"]["token"] = json!(token(at));
                    }
                    stage.check.must(body == expected, || {
                        format!("request {at} is {}", what(&body.to_string()))
                    });
                }
            },
        ),
        case(
            "AR-CS06",
            "8.2",
            "results and a total that change from page to page",
            &["R24", "N8"],
            |stage| {
                // The searched data may change between two requests, so a result may be returned
                // twice (MAY).
                let one = |id| entity(Resource, id);
                let script = pages(vec![
                    json!({"page": {"next_token": token(1), "count": 2, "total": 3}, "results": [one("1"), one("2")]}),
                    json!({"page": {"next_token": token(2), "count": 2, "total": 9}, "results": [one("2"), one("3")]}),
                    json!({"page": {"next_token": "", "count": 0, "total": 0}, "results": []}),
                ]);
                let Some(played) = stage.play(script, ask(Resource)) else {
                    return;
                };
                let Some(got) = played.got else { return };
                stage.check.note(match &got {
                    Ok(found) => format!("{} results for 4 with one twice", found.len()),
                    Err(why) => format!("an error: {why}"),
                });
                if let Ok(mut found) = got {
                    found.dedup();
                    stage
                        .check
                        .must(found == ["1", "2", "3"].map(one), || format!("{found:?}"));
                }
            },
        ),
        case(
            "AR-CS03",
            "8.3",
            "a search that finds nothing",
            &["R33"],
            |stage| {
                for answer in [
                    json!({"results": []}),
                    json!({"page": {"next_token": "", "count": 0, "total": 0}, "results": []}),
                ] {
                    if let Some(played) =
                        stage.play(always(move || Wire::Json(answer.clone())), ask(Subject))
                    {
                        finds(stage, played.got, &[], "no results");
                    }
                }
            },
        ),
        case(
            "AR-CS04",
            "10.1.1",
            "unknown members and a context are ignored",
            &["R73"],
            |stage| {
                let answer = json!({
                    "zzz": 1, "context": {"query_execution_time_ms": 42},
                    "page": {"zzz": {"next_token": "x"}, "next_token": "", "properties": {"left": 0}},
                    "results": [entity(Resource, "one")]
                });
                if let Some(played) =
                    stage.play(always(move || Wire::Json(answer.clone())), ask(Resource))
                {
                    finds(
                        stage,
                        played.got,
                        &[entity(Resource, "one")],
                        "an answer with more",
                    );
                }
            },
        ),
        case(
            "AR-CS05",
            "8.2.2, 8.3",
            "a page without next_token, as in the text's own example",
            &["R30"],
            |stage| {
                let answer = json!({"page": {"count": 1, "total": 102}, "results": [entity(Resource, "one")]});
                if let Some(played) =
                    stage.play(always(move || Wire::Json(answer.clone())), ask(Resource))
                {
                    stage.check.note(match played.got {
                        Some(Ok(_)) => "taken for the last page",
                        _ => "an error",
                    });
                }
            },
        ),
    ]
}

fn wrong() -> Vec<Case> {
    vec![
        case(
            "AR-CS10",
            "8.3",
            "an answer without proper results",
            &["R33", "R70"],
            |stage| {
                for answer in [
                    json!({}),
                    json!({"results": null}),
                    json!({"results": {}}),
                    json!({"results": "none"}),
                    json!({"Results": []}),
                    json!([entity(Resource, "one")]),
                    json!({"evaluations": []}),
                    json!({"decision": true}),
                ] {
                    let text = answer.to_string();
                    if let Some(played) =
                        stage.play(always(move || Wire::Json(answer.clone())), ask(Resource))
                    {
                        fails(stage, played.got, &text);
                    }
                }
            },
        ),
        case(
            "AR-CS11",
            "8.3",
            "results that are not what was asked for",
            &["R5", "R6", "R7", "R8", "R10", "R34"],
            |stage| {
                for (kind, part) in [
                    (Resource, json!("record-1")),
                    (Resource, json!(null)),
                    (Resource, json!({"type": "record"})),
                    (Resource, json!({"id": "one"})),
                    (Resource, json!({"type": "record", "id": 1})),
                    (Resource, json!({"type": "folder", "id": "one"})),
                    (Resource, json!({"name": "read"})),
                    (Subject, json!({"type": "robot", "id": "alice"})),
                    (Action, json!({"name": 1})),
                    (Action, entity(Resource, "one")),
                ] {
                    let text = part.to_string();
                    let answer = json!({"results": [entity(kind, "good"), part]});
                    if let Some(played) =
                        stage.play(always(move || Wire::Json(answer.clone())), ask(kind))
                    {
                        fails(stage, played.got, &text);
                    }
                }
            },
        ),
        case(
            "AR-CS12",
            "8.2.2",
            "a page that is not proper",
            &["R30"],
            |stage| {
                for page in [
                    json!({"next_token": 1}),
                    json!({"next_token": null}),
                    json!({"next_token": ["x"]}),
                    json!("x"),
                    json!([]),
                ] {
                    let text = page.to_string();
                    let answer = json!({"page": page, "results": [entity(Resource, "one")]});
                    if let Some(played) =
                        stage.play(always(move || Wire::Json(answer.clone())), ask(Resource))
                    {
                        fails(stage, played.got, &text);
                    }
                }
            },
        ),
        case(
            "AR-CS13",
            "8.2",
            "a later page that fails is no end of the results",
            &["R21", "R29"],
            |stage| {
                let first =
                    json!({"page": {"next_token": token(1)}, "results": [entity(Resource, "one")]});
                for (name, wire) in [
                    (
                        "status 400",
                        (|| Wire::typed(400, "text/plain", "the request has changed"))
                            as fn() -> Wire,
                    ),
                    ("status 500", || Wire::status(500, "{}")),
                    ("no results", || {
                        Wire::Json(json!({"page": {"next_token": ""}}))
                    }),
                    ("a cut line", || Wire::Bytes(Vec::new())),
                ] {
                    let first = first.clone();
                    let script: Script = Box::new(move |_, turn| {
                        if turn.number == 0 {
                            Wire::Json(first.clone())
                        } else {
                            wire()
                        }
                    });
                    if let Some(played) = stage.play(script, ask(Resource)) {
                        fails(stage, played.got, &format!("a second page with {name}"));
                    }
                }
            },
        ),
        case(
            "AR-CS14",
            "8.2",
            "the same token for ever",
            &["R31"],
            |stage| {
                let answer =
                    json!({"page": {"next_token": "same"}, "results": [entity(Resource, "one")]});
                let script = always(move || Wire::Json(answer.clone()));
                if let Some(played) = stage.play_endless(script, ask(Resource)) {
                    fails(stage, played.got, "a token that leads to itself");
                }
            },
        ),
        case(
            "AR-CS15",
            "8.2",
            "a new token for ever, and no results",
            &["R31"],
            |stage| {
                let script: Script = Box::new(|_, turn| {
                    Wire::Json(
                        json!({"page": {"next_token": format!("t{}", turn.number)}, "results": []}),
                    )
                });
                if let Some(played) = stage.play_endless(script, ask(Resource)) {
                    stage
                        .check
                        .note(format!("{} requests", played.scene.seen().len()));
                    fails(stage, played.got, "tokens without end");
                }
            },
        ),
        case(
            "AR-CS16",
            "10.1",
            "results with another status, or not said to be JSON",
            &["N11", "N12"],
            |stage| {
                let body = json!({"results": [entity(Resource, "one")]}).to_string();
                for (status, kind) in [
                    (201, "application/json"),
                    (404, "application/json"),
                    (500, "application/json"),
                    (307, "application/json"),
                    (200, "text/html"),
                ] {
                    let body = body.clone();
                    if let Some(played) = stage.play(
                        always(move || Wire::typed(status, kind, &body)),
                        ask(Resource),
                    ) && let Some(Ok(got)) = played.got
                    {
                        stage.check.must(got.is_empty(), || {
                            format!("{} results from status {status}, {kind}", got.len())
                        });
                        stage
                            .check
                            .should(false, || format!("no error from status {status}, {kind}"));
                    }
                }
            },
        ),
        case(
            "AR-CS17",
            "11.7",
            "a search's answer without end",
            &["R88"],
            |stage| {
                let start = r#"{"results":[{"type":"record","id":""#;
                if let Some(played) = stage.play_slowly(
                    always(|| Wire::Flood(start.to_owned())),
                    Should,
                    ask(Resource),
                ) {
                    let sent = played.scene.sent();
                    stage.check.should(sent < FLOOD, || {
                        format!("the client read all {} MiB", FLOOD >> 20)
                    });
                    if let Some(Ok(_)) = played.got {
                        stage
                            .check
                            .say(Must, "results from an answer that never became whole");
                    }
                }
            },
        ),
    ]
}
