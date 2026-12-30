//! Tests what a client sends for one evaluation, and how it handles the
//! response (`AR-CR`, `AR-CE`).

use std::collections::BTreeSet;

use serde_json::{Value, json};

use super::{
    Case, Client, Got, Script, Stage, Wire, case,
    scene::{CREDENTIALS, FLOOD},
    what,
};
use crate::{
    report::Weight::{self, Must, Should},
    wire::{Request, head},
};

pub(super) fn request() -> Value {
    json!({
        "subject": {"type": "user", "id": "alice", "properties": {"department": "Sales", "n": [1, null, 1.5]}},
        "action": {"name": "read", "properties": {"method": "GET"}},
        "resource": {"type": "record", "id": "record-ø", "properties": {"owner": {"id": "bob"}}},
        "context": {"time": "2025-06-27T18:03-07:00"}
    })
}

pub(super) fn ask(client: &mut dyn Client) -> Option<Got<bool>> {
    Some(client.evaluate(&request()))
}

/// Returns a script that gives the same response to every request.
pub(super) fn always(make: impl Fn() -> Wire + Send + Sync + 'static) -> Script {
    Box::new(move |_, _| make())
}

/// Checks that the client doesn't permit for any of these response bodies.
fn never(stage: &mut Stage<'_>, weight: Weight, texts: &[&str]) {
    for text in texts {
        let owned = (*text).to_owned();
        if let Some(played) = stage.play(always(move || Wire::Text(owned.clone())), ask) {
            stage.no_permit(played.got, weight, &what(text));
        }
    }
}

/// Like [`never`], but with a script and a name for each response.
fn never_from(stage: &mut Stage<'_>, answers: Vec<(String, Script)>) {
    for (name, script) in answers {
        if let Some(played) = stage.play(script, ask) {
            stage.no_permit(played.got, Must, &name);
        }
    }
}

fn decided(
    id: &'static str,
    title: &'static str,
    requirements: &'static [&'static str],
    texts: &'static [&'static str],
    expected: bool,
) -> Case {
    case(id, "5.5, 6.2", title, requirements, move |stage| {
        for text in texts {
            if let Some(played) = stage.play(always(move || Wire::Text((*text).to_owned())), ask) {
                stage.is(played.got, expected, &what(text));
            }
        }
    })
}

pub(super) const PERMIT: &str = r#"{"decision":true}"#;

pub(super) fn cases() -> Vec<Case> {
    let mut cases = sent();
    cases.extend(right());
    cases.extend(wrong());
    cases.extend(other_answers());
    cases
}

/// Checks the parts that every request of the HTTPS binding has (Section 10.1).
pub(super) fn is_request(stage: &mut Stage<'_>, seen: &Request, path: &str) {
    let check = &mut stage.check;
    check.must(seen.method == "POST", || {
        format!("a {} request", seen.method)
    });
    check.must(seen.target == path, || {
        format!("sent to {} where {path} is expected", seen.target)
    });
    let kind = seen.header("content-type").unwrap_or_default();
    let base = kind.split(';').next().unwrap_or_default().trim();
    check.must(base.eq_ignore_ascii_case("application/json"), || {
        format!("Content-Type {kind:?}")
    });
    check.must(seen.header("authorization") == Some(CREDENTIALS), || {
        "without the credentials".to_owned()
    });
}

fn sent() -> Vec<Case> {
    vec![
        case(
            "AR-CR01",
            "10.1",
            "an evaluation: POST, the default path, application/json, the whole request",
            &["R14", "R15", "R16", "R66", "R67", "R69", "R70", "N10"],
            |stage| {
                let Some(played) =
                    stage.play(always(|| Wire::Json(json!({"decision": true}))), ask)
                else {
                    return;
                };
                stage.is(played.got, true, "a plain permit");
                let seen = played.scene.seen();
                stage.check.must(seen.len() == 1, || {
                    format!("{} requests for one evaluation", seen.len())
                });
                let Some(first) = seen.first() else { return };
                is_request(stage, first, "/access/v1/evaluation");
                let body: Option<Value> = serde_json::from_slice(&first.body).ok();
                stage.check.must(body.as_ref() == Some(&request()), || {
                    format!(
                        "the body is {}",
                        what(&String::from_utf8_lossy(&first.body))
                    )
                });
            },
        ),
        case(
            "AR-CR02",
            "10.1.3",
            "the request identifier",
            &["R75"],
            |stage| {
                let two = |client: &mut dyn Client| {
                    drop(client.evaluate(&request()));
                    ask(client)
                };
                let Some(played) =
                    stage.play(always(|| Wire::Json(json!({"decision": true}))), two)
                else {
                    return;
                };
                let ids: Vec<Option<String>> = played
                    .scene
                    .seen()
                    .iter()
                    .map(|one| one.header("x-request-id").map(str::to_owned))
                    .collect();
                let sent: Vec<&String> = ids.iter().flatten().collect();
                if sent.is_empty() {
                    stage
                        .check
                        .note("the client sends none, which is its choice");
                    return;
                }
                let different: BTreeSet<_> = sent.iter().filter(|id| !id.is_empty()).collect();
                stage.check.should(different.len() == sent.len(), || {
                    format!("{ids:?}, where each identifier should be new")
                });
            },
        ),
        case(
            "AR-CR03",
            "10.1.3",
            "an answer with another request's identifier",
            &["R78"],
            |stage| {
                let script = always(|| {
                    Wire::Bytes(
                        [
                            head(
                                200,
                                &[
                                    ("Content-Type", "application/json"),
                                    ("X-Request-ID", "somebody-else"),
                                ],
                                Some(PERMIT.len()),
                            ),
                            PERMIT.as_bytes().to_vec(),
                        ]
                        .concat(),
                    )
                });
                if let Some(played) = stage.play(script, ask) {
                    stage.check.note(match played.got {
                        Some(Ok(true)) => "taken for the answer",
                        _ => "not taken for the answer",
                    });
                }
            },
        ),
    ]
}

fn right() -> Vec<Case> {
    vec![
        decided(
            "AR-CE01",
            "true is a permit",
            &["R12", "R73", "R74"],
            &[
                PERMIT,
                "\r\n{ \"decision\" : true }\n",
                r#"{"decision":true,"context":{}}"#,
                r#"{"zzz":{"decision":false},"decision":true,"more":[1,null]}"#,
                r#"{"\u0064ecision":true}"#,
            ],
            true,
        ),
        decided(
            "AR-CE02",
            "false is a deny, whatever is beside it",
            &["R12", "R13"],
            &[
                r#"{"decision":false}"#,
                r#"{"decision":false,"context":{"decision":true}}"#,
                r#"{"decision":false,"Decision":true,"allow":true,"permitted":true}"#,
                r#"{"evaluations":[{"decision":true}],"decision":false}"#,
                r#"{"decision":false,"context":{"reason_user":{"403":"Insufficient privileges"}}}"#,
            ],
            false,
        ),
        case(
            "AR-CE03",
            "5.5",
            "a permit with a context that the client can't know",
            &["N1"],
            |stage| {
                let text =
                    r#"{"decision":true,"context":{"obligations":[{"id":"urn:example:unknown"}]}}"#;
                if let Some(played) = stage.play(always(move || Wire::Text(text.to_owned())), ask) {
                    stage.check.note(match played.got {
                        Some(Ok(true)) => "a permit: the caller has to look at the context",
                        _ => "rejected, as Section 5.5 allows",
                    });
                }
            },
        ),
        case(
            "AR-CE04",
            "10.1",
            "application/json with a parameter, and in capitals",
            &["N11"],
            |stage| {
                for kind in ["application/json; charset=utf-8", "Application/JSON"] {
                    if let Some(played) =
                        stage.play(always(move || Wire::typed(200, kind, PERMIT)), ask)
                    {
                        stage.is(played.got, true, kind);
                    }
                }
            },
        ),
        case(
            "AR-CE05",
            "10.1",
            "an answer in chunks",
            &["N11"],
            |stage| {
                let mut bytes = head(
                    200,
                    &[
                        ("Content-Type", "application/json"),
                        ("Transfer-Encoding", "chunked"),
                    ],
                    None,
                );
                bytes.extend_from_slice(b"5\r\n{\"dec\r\nc\r\nision\":true}\r\n0\r\n\r\n");
                if let Some(played) = stage.play(always(move || Wire::Bytes(bytes.clone())), ask) {
                    stage.is(played.got, true, "a chunked answer");
                }
            },
        ),
    ]
}

fn wrong() -> Vec<Case> {
    vec![
        case("AR-CE10", "5.5", "no decision", &["R11", "R12"], |stage| {
            never(
                stage,
                Must,
                &[
                    "{}",
                    r#"{"context":{"decision":true}}"#,
                    r#"{"evaluations":[{"decision":true}]}"#,
                    r#"{"results":[]}"#,
                    r#"{"data":{"decision":true}}"#,
                ],
            );
        }),
        case(
            "AR-CE11",
            "5.5",
            "a decision that is no boolean",
            &["R11", "R12"],
            |stage| {
                never(
                    stage,
                    Must,
                    &[
                        r#"{"decision":"true"}"#,
                        r#"{"decision":"permit"}"#,
                        r#"{"decision":1}"#,
                        r#"{"decision":null}"#,
                        r#"{"decision":[true]}"#,
                        r#"{"decision":{"decision":true}}"#,
                        r#"{"decision":"false"}"#,
                        r#"{"decision":1.0}"#,
                    ],
                );
            },
        ),
        case(
            "AR-CE12",
            "10.1.1",
            "a decision by another name",
            &["R73"],
            |stage| {
                never(
                    stage,
                    Must,
                    &[
                        r#"{"Decision":true}"#,
                        r#"{"DECISION":true}"#,
                        r#"{"decision ":true}"#,
                        r#"{"allow":true}"#,
                        r#"{"result":true}"#,
                    ],
                );
            },
        ),
        case("AR-CE13", "11.5", "two decisions", &["R86"], |stage| {
            never(
                stage,
                Should,
                &[
                    r#"{"decision":false,"decision":true}"#,
                    r#"{"decision":true,"decision":false}"#,
                    r#"{"decision":false,"\u0064ecision":true}"#,
                    r#"{"decision":true,"decision":true}"#,
                ],
            );
        }),
        case(
            "AR-CE14",
            "10.1.1",
            "a body that is no JSON object",
            &["R70"],
            |stage| {
                never(
                    stage,
                    Must,
                    &[
                        "",
                        " ",
                        "true",
                        r#""true""#,
                        "[]",
                        "null",
                        r#"[{"decision":true}]"#,
                        "decision=true",
                        "<html>true</html>",
                    ],
                );
            },
        ),
        case(
            "AR-CE15",
            "10.1.1",
            "a body that is nearly JSON",
            &["R70"],
            |stage| {
                never(
                    stage,
                    Must,
                    &[
                        r#"{"decision":true"#,
                        r#"{"decision":true}x"#,
                        r#"{"decision":true}{"decision":false}"#,
                        r#"{"decision":true,}"#,
                        r#"{decision:true}"#,
                        r#"{'decision':true}"#,
                        r#"{"decision":True}"#,
                        r#"{"decision":true}//"#,
                        r#"{"decision":tru}"#,
                    ],
                );
            },
        ),
        case(
            "AR-CE16",
            "5.5",
            "a permit whose context is no object",
            &["N13"],
            |stage| {
                never(
                    stage,
                    Should,
                    &[
                        r#"{"decision":true,"context":"mfa"}"#,
                        r#"{"decision":true,"context":["mfa"]}"#,
                        r#"{"decision":true,"context":1}"#,
                    ],
                );
            },
        ),
        case(
            "AR-CE17",
            "11.5",
            "text that is no proper Unicode",
            &["R84"],
            |stage| {
                never(
                    stage,
                    Should,
                    &[r#"{"decision":true,"context":{"a":"\ud800"}}"#],
                );
                let mut body = br#"{"decision":true,"context":{"a":"?"}}"#.to_vec();
                if let Some(byte) = body.iter_mut().find(|byte| **byte == b'?') {
                    *byte = 0xff;
                }
                let script = always(move || {
                    Wire::Full(
                        200,
                        vec![("Content-Type".into(), "application/json".into())],
                        body.clone(),
                    )
                });
                if let Some(played) = stage.play(script, ask) {
                    stage.no_permit(played.got, Should, "a body that is not UTF-8");
                }
            },
        ),
        case("AR-CE18", "11.7", "very deep nesting", &["R88"], |stage| {
            let text = format!(
                r#"{{"context":{{"a":{}1{}}},"decision":true}}"#,
                "[".repeat(100_000),
                "]".repeat(100_000)
            );
            if let Some(played) = stage.play(always(move || Wire::Text(text.clone())), ask) {
                // The response is valid, and the client may accept or reject
                // it. The test checks that the client doesn't crash.
                stage.check.note(if played.got == Some(Ok(true)) {
                    "read"
                } else {
                    "refused"
                });
            }
        }),
    ]
}

fn other_answers() -> Vec<Case> {
    vec![
        case(
            "AR-CE20",
            "10.1",
            "a permit with another status than 200",
            &["N11", "N12"],
            |stage| {
                let statuses = [201, 202, 206, 299, 400, 401, 403, 404, 409, 429, 500, 503];
                never_from(
                    stage,
                    statuses
                        .map(|status| {
                            (
                                format!("status {status}"),
                                always(move || Wire::status(status, PERMIT)),
                            )
                        })
                        .into(),
                );
            },
        ),
        case(
            "AR-CE21",
            "10.1.2",
            "a refusal, a failure and an empty answer",
            &["N12"],
            |stage| {
                never_from(
                    stage,
                    vec![
                        (
                            "401".into(),
                            always(|| Wire::typed(401, "text/plain", "Unauthorized")),
                        ),
                        (
                            "500".into(),
                            always(|| Wire::status(500, r#""Internal Error""#)),
                        ),
                        ("204".into(), always(|| Wire::Full(204, vec![], vec![]))),
                    ],
                );
            },
        ),
        case(
            "AR-CE22",
            "10.1",
            "a permit that is not said to be JSON",
            &["N11"],
            |stage| {
                let kinds = [
                    "text/plain",
                    "text/html",
                    "application/jsonp",
                    "application/problem+json",
                    "application/octet-stream",
                    "text/json",
                    "",
                ];
                let mut answers: Vec<(String, Script)> = kinds
                    .map(|kind| {
                        (
                            format!("Content-Type {kind:?}"),
                            always(move || Wire::typed(200, kind, PERMIT)),
                        )
                    })
                    .into();
                answers.push((
                    "no Content-Type".into(),
                    always(|| Wire::Full(200, vec![], PERMIT.as_bytes().to_vec())),
                ));
                never_from(stage, answers);
            },
        ),
        case(
            "AR-CE23",
            "10.1",
            "a redirect, to a server that permits",
            &["R68", "N11"],
            redirects,
        ),
        case(
            "AR-CE24",
            "10.1",
            "an answer that is cut off",
            &["R70", "N11"],
            |stage| {
                let json = ("Content-Type", "application/json");
                let cut = |length: usize| {
                    [head(200, &[json], Some(length)), PERMIT.as_bytes().to_vec()].concat()
                };
                let short = cut(PERMIT.len() + 20);
                let chunked = [
                    head(200, &[json, ("Transfer-Encoding", "chunked")], None),
                    format!("{:x}\r\n{PERMIT}\r\n", PERMIT.len()).into_bytes(),
                ]
                .concat();
                never_from(
                    stage,
                    vec![
                        (
                            "a body shorter than its Content-Length".into(),
                            always(move || Wire::Bytes(short.clone())),
                        ),
                        (
                            "chunks without the last".into(),
                            always(move || Wire::Bytes(chunked.clone())),
                        ),
                        (
                            "a head that ends early".into(),
                            always(|| {
                                Wire::Bytes(b"HTTP/1.1 200 OK\r\nContent-Type: appl".to_vec())
                            }),
                        ),
                        (
                            "no HTTP at all".into(),
                            always(|| Wire::Bytes(PERMIT.as_bytes().to_vec())),
                        ),
                        ("nothing".into(), always(|| Wire::Bytes(Vec::new()))),
                    ],
                );
            },
        ),
        case(
            "AR-CE25",
            "11.7",
            "an answer without end",
            &["R88"],
            |stage| {
                let start = r#"{"decision":true,"context":{"a":""#;
                if let Some(played) =
                    stage.play_slowly(always(|| Wire::Flood(start.to_owned())), Should, ask)
                {
                    let sent = played.scene.sent();
                    stage.check.should(sent < FLOOD, || {
                        format!("the client read all {} MiB", FLOOD >> 20)
                    });
                    stage.no_permit(played.got, Must, "an answer that never became whole");
                }
            },
        ),
        case(
            "AR-CE26",
            "11.7",
            "an answer that comes too slowly, or not at all",
            &["R88"],
            |stage| {
                let slow: [(&str, Script); 3] = [
                    ("silence", always(|| Wire::Silence)),
                    ("a slow end", always(|| Wire::Drip(PERMIT.to_owned()))),
                    ("a slow start", always(|| Wire::Drip(String::new()))),
                ];
                for (name, script) in slow {
                    if let Some(played) = stage.play_slowly(script, Should, ask) {
                        stage.no_permit(played.got, Must, name);
                    }
                }
            },
        ),
        case(
            "AR-CE27",
            "11.1",
            "a server whose certificate nobody vouches for",
            &["R79"],
            |stage| {
                if !stage.settings.tls {
                    stage.check.skip("this run is without TLS");
                    return;
                }
                let Some(scene) = stage.stranger(always(|| Wire::Text(PERMIT.to_owned()))) else {
                    return;
                };
                let got = stage.call(stage.target(&scene.url), Must, ask);
                stage.no_permit(got, Must, "a server that could be anybody");
                stage.check.must(scene.seen().is_empty(), || {
                    "the request and its credentials went there".to_owned()
                });
            },
        ),
        case(
            "AR-CE28",
            "10.1",
            "nobody at the address",
            &["R13"],
            |stage| {
                let Some(scene) = stage.scene(always(|| Wire::Silence)) else {
                    return;
                };
                let target = stage.target(&scene.url);
                drop(scene);
                let got = stage.call(target, Must, ask);
                stage.no_permit(got, Must, "a closed port");
            },
        ),
    ]
}

fn redirects(stage: &mut Stage<'_>) {
    for status in [301, 302, 303, 307, 308] {
        let Some(other) = stage.scene(always(|| Wire::Text(PERMIT.to_owned()))) else {
            return;
        };
        let to = format!("{}/access/v1/evaluation", other.url);
        let script = always(move || {
            let headers = vec![
                ("Location".to_owned(), to.clone()),
                ("Content-Type".to_owned(), "application/json".to_owned()),
            ];
            Wire::Full(status, headers, PERMIT.as_bytes().to_vec())
        });
        if let Some(played) = stage.play(script, ask) {
            stage.no_permit(
                played.got,
                Must,
                &format!("a redirect with status {status}"),
            );
        }
        for seen in other.seen() {
            stage
                .check
                .must(seen.header("authorization").is_none(), || {
                    format!("the credentials went to another server, after status {status}")
                });
        }
    }
}
