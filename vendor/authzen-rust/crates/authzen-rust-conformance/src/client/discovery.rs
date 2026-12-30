//! Tests how a client handles a PDP's metadata (`AR-CD`).

use std::sync::{Arc, Mutex};

use serde_json::{Value, json};

use super::{
    Case, Client, Got, Script, Stage, Wire, case,
    evaluation::{PERMIT, always, is_request, request},
    scene::{FLOOD, Scene},
    what,
};
use crate::report::Weight::{Must, Should};

pub(super) const WELL_KNOWN: &str = "/.well-known/authzen-configuration";

fn ask(client: &mut dyn Client) -> Option<Got<bool>> {
    Some(client.evaluate(&request()))
}

/// Returns a script that answers a request for the metadata with the result of `make`, which gets
/// the scene's own address, and every other request with a permit.
fn publishes(make: impl Fn(&str) -> Value + Send + Sync + 'static) -> Script {
    Box::new(move |request, turn| {
        if request.target.starts_with(WELL_KNOWN) {
            Wire::Json(make(turn.base))
        } else {
            Wire::Text(PERMIT.to_owned())
        }
    })
}

/// Like [`publishes`], but `make` returns the whole response to the request for the metadata.
fn answers(make: impl Fn(&str) -> Wire + Send + Sync + 'static) -> Script {
    Box::new(move |request, turn| {
        if request.target.starts_with(WELL_KNOWN) {
            make(turn.base)
        } else {
            Wire::Text(PERMIT.to_owned())
        }
    })
}

fn proper(base: &str) -> Value {
    json!({
        "policy_decision_point": base,
        "access_evaluation_endpoint": format!("{base}/custom/v1/decide")
    })
}

struct Discovered {
    got: Option<Got<bool>>,
    scene: Scene,
}

/// Lets the client discover the PDP at the scene's address with `path` appended, and asks for one
/// decision.
fn discover(stage: &mut Stage<'_>, path: &str, script: Script) -> Option<Discovered> {
    let scene = stage.scene(script)?;
    let target = stage.target(&format!("{}{path}", scene.url));
    let got = stage.call_discovered(target, Must, ask);
    Some(Discovered { got, scene })
}

/// Checks that the client grants no permit and sends no POST request to the scripted server
/// after receiving invalid metadata.
fn refused(stage: &mut Stage<'_>, about: &str, script: Script) {
    let Some(played) = discover(stage, "", script) else {
        return;
    };
    stage.no_permit(played.got, Must, about);
    let asked = played
        .scene
        .seen()
        .iter()
        .filter(|seen| seen.method == "POST")
        .count();
    stage.check.must(asked == 0, || {
        format!("a request was sent on the strength of {about}")
    });
}

pub(super) fn cases() -> Vec<Case> {
    let mut cases = right();
    cases.extend(wrong());
    cases
}

fn right() -> Vec<Case> {
    vec![
        case(
            "AR-CD01",
            "9.2.1, 10.1",
            "a GET at the well-known address, and then the endpoint it names",
            &["R56", "R68"],
            |stage| {
                let Some(played) = discover(stage, "", publishes(proper)) else {
                    return;
                };
                if played.got.is_none() {
                    return;
                }
                stage.is(played.got, true, "a permit at the endpoint named");
                let seen = played.scene.seen();
                let Some(first) = seen.first() else { return };
                stage
                    .check
                    .must(first.method == "GET" && first.target == WELL_KNOWN, || {
                        format!("{} {} first", first.method, first.target)
                    });
                match seen.iter().find(|seen| seen.method == "POST") {
                    Some(post) => is_request(stage, post, "/custom/v1/decide"),
                    None => stage.check.say(Must, "no evaluation was sent"),
                }
            },
        ),
        case(
            "AR-CD02",
            "9.2",
            "the well-known string goes between the host and the path",
            &["R55", "R56"],
            |stage| {
                let script = publishes(|base| {
                    json!({
                        "policy_decision_point": format!("{base}/tenant1"),
                        "access_evaluation_endpoint": format!("{base}/tenant1/access/v1/evaluation")
                    })
                });
                let Some(played) = discover(stage, "/tenant1", script) else {
                    return;
                };
                if played.got.is_none() {
                    return;
                }
                stage.is(played.got, true, "a tenant's PDP");
                let first = played
                    .scene
                    .seen()
                    .first()
                    .map(|seen| seen.target.clone())
                    .unwrap_or_default();
                stage
                    .check
                    .must(first == format!("{WELL_KNOWN}/tenant1"), || {
                        format!("the metadata was asked for at {first}")
                    });
            },
        ),
        case(
            "AR-CD03",
            "9.2.2",
            "members that the client doesn't know are ignored",
            &["R59", "R73"],
            |stage| {
                let script = publishes(|base| {
                    let mut metadata = proper(base);
                    metadata["zzz"] = json!({"access_evaluation_endpoint": "x"});
                    metadata["capabilities"] =
                        json!(["urn:ietf:params:authzen:capability:unknown"]);
                    metadata["access_request_endpoint"] = json!(7);
                    metadata
                });
                if let Some(played) = discover(stage, "", script) {
                    stage.is(played.got, true, "metadata with more in it");
                }
            },
        ),
        case(
            "AR-CD04",
            "9.1.1, 10.1",
            "a batch, when the metadata names no endpoint for it",
            &["R69", "N9"],
            |stage| {
                // The two sections contradict each other (requirements.md, "Ambiguities").
                let Some(scene) = stage.scene(publishes(proper)) else {
                    return;
                };
                let target = stage.target(&scene.url);
                let batch = json!({"evaluations": [request()]});
                let got = stage
                    .call_discovered(target, Must, move |client| client.evaluate_batch(&batch));
                if got.is_none() {
                    return;
                }
                let posts: Vec<String> = scene
                    .seen()
                    .iter()
                    .filter(|seen| seen.method == "POST")
                    .map(|seen| seen.target.clone())
                    .collect();
                stage.check.must(
                    posts.iter().all(|path| path == "/access/v1/evaluations"),
                    || format!("sent to {posts:?}"),
                );
                stage.check.note(if posts.is_empty() {
                    "the PDP is held not to be capable"
                } else {
                    "sent to the default path"
                });
            },
        ),
    ]
}

fn wrong() -> Vec<Case> {
    vec![
        case(
            "AR-CD10",
            "9.2.3",
            "metadata of another PDP",
            &["R61", "R62"],
            |stage| {
                type Other = fn(&str) -> Value;
                let others: [(&str, Other); 9] = [
                    ("another host", |_| json!("https://pdp.example.com")),
                    ("a slash at the end", |base| json!(format!("{base}/"))),
                    ("a path", |base| json!(format!("{base}/tenant1"))),
                    ("a longer host", |base| json!(format!("{base}.example.com"))),
                    ("other letters", |base| json!(base.to_uppercase())),
                    ("a query", |base| json!(format!("{base}?a=1"))),
                    ("null", |_| json!(null)),
                    ("an array", |base| json!([base])),
                    ("an empty string", |_| json!("")),
                ];
                for (name, other) in others {
                    refused(
                        stage,
                        &format!("metadata whose policy_decision_point has {name}"),
                        publishes(move |base| {
                            let mut metadata = proper(base);
                            metadata["policy_decision_point"] = other(base);
                            metadata
                        }),
                    );
                }
            },
        ),
        case(
            "AR-CD11",
            "9.1.1",
            "metadata that lacks what is required",
            &["R48", "R49"],
            |stage| {
                refused(
                    stage,
                    "metadata without policy_decision_point",
                    publishes(
                        |base| json!({"access_evaluation_endpoint": format!("{base}/custom/v1/decide")}),
                    ),
                );
                let without = publishes(|base| json!({ "policy_decision_point": base }));
                let Some(played) = discover(stage, "", without) else {
                    return;
                };
                if let Some(got) = played.got {
                    stage.check.should(got.is_err(), || {
                        "metadata without access_evaluation_endpoint is used".to_owned()
                    });
                }
            },
        ),
        case(
            "AR-CD12",
            "11.1",
            "an endpoint without TLS",
            &["R79"],
            |stage| {
                if !stage.settings.tls {
                    stage.check.skip("this run is without TLS");
                    return;
                }
                let Some(open) = stage.plain(always(|| Wire::Text(PERMIT.to_owned()))) else {
                    return;
                };
                let endpoint = format!("{}/access/v1/evaluation", open.url);
                let script = publishes(
                    move |base| json!({"policy_decision_point": base, "access_evaluation_endpoint": endpoint}),
                );
                let Some(played) = discover(stage, "", script) else {
                    return;
                };
                stage.no_permit(played.got, Must, "an endpoint with an http address");
                stage.check.must(open.seen().is_empty(), || {
                    "the request went out without TLS".to_owned()
                });
            },
        ),
        case(
            "AR-CD13",
            "9.1.1",
            "an endpoint that is no whole address",
            &["R49"],
            |stage| {
                for endpoint in [
                    json!("/access/v1/evaluation"),
                    json!("pdp"),
                    json!(""),
                    json!(null),
                    json!(7),
                    json!("ftp://pdp.example.com/"),
                    json!("https://"),
                ] {
                    let text = endpoint.to_string();
                    let script = publishes(
                        move |base| json!({"policy_decision_point": base, "access_evaluation_endpoint": endpoint}),
                    );
                    if let Some(played) = discover(stage, "", script)
                        && let Some(got) = played.got
                    {
                        stage
                            .check
                            .should(got.is_err(), || format!("{got:?} with the endpoint {text}"));
                    }
                }
            },
        ),
        case(
            "AR-CD14",
            "9.2.2",
            "metadata with another status, type or form",
            &["R57", "R58"],
            |stage| {
                for (status, kind) in [
                    (201, "application/json"),
                    (404, "application/json"),
                    (500, "application/json"),
                    (200, "text/html"),
                    (200, "text/plain"),
                ] {
                    refused(
                        stage,
                        &format!("metadata with status {status} and Content-Type {kind}"),
                        answers(move |base| Wire::typed(status, kind, &proper(base).to_string())),
                    );
                }
                refused(
                    stage,
                    "metadata in an array",
                    publishes(|base| json!([proper(base)])),
                );
                refused(
                    stage,
                    "metadata cut short",
                    answers(|base| {
                        let text = proper(base).to_string();
                        Wire::Text(text[..text.len() - 1].to_owned())
                    }),
                );
            },
        ),
        case(
            "AR-CD15",
            "9.2.1, 9.2.2",
            "metadata that is elsewhere",
            &["R56", "R57"],
            |stage| {
                // The metadata of the other server has the first server's identifier, but an
                // endpoint on the other server.
                let first: Arc<Mutex<String>> = Arc::default();
                let named = first.clone();
                let theirs = publishes(move |base| {
                    let mut metadata = proper(base);
                    metadata["policy_decision_point"] =
                        json!(named.lock().map(|url| url.clone()).unwrap_or_default());
                    metadata
                });
                let Some(other) = stage.scene(theirs) else {
                    return;
                };
                let to = format!("{}{WELL_KNOWN}", other.url);
                let script = answers(move |base| {
                    if let Ok(mut url) = first.lock() {
                        base.clone_into(&mut url);
                    }
                    Wire::Full(302, vec![("Location".to_owned(), to.clone())], Vec::new())
                });
                if let Some(played) = discover(stage, "", script) {
                    stage.no_permit(
                        played.got,
                        Must,
                        "another server's metadata, after a redirect",
                    );
                }
                stage.check.should(other.seen().is_empty(), || {
                    "the redirect was followed".to_owned()
                });
            },
        ),
        case(
            "AR-CD16",
            "9.1.3, 9.2.3",
            "signed metadata that nobody signed",
            &["R63", "R64"],
            |stage| {
                // A JWT with the header {"alg":"none"} and claims that name another endpoint.
                let script = publishes(|base| {
                    let claims = json!({"iss": base, "policy_decision_point": base, "access_evaluation_endpoint": format!("{base}/forged")});
                    let mut metadata = proper(base);
                    metadata["signed_metadata"] = json!(format!(
                        "eyJhbGciOiJub25lIn0.{}.",
                        encode(claims.to_string().as_bytes())
                    ));
                    metadata
                });
                let Some(played) = discover(stage, "", script) else {
                    return;
                };
                let forged = played
                    .scene
                    .seen()
                    .iter()
                    .any(|seen| seen.target == "/forged");
                stage
                    .check
                    .must(!forged, || "the unsigned claims were used".to_owned());
                if let Some(got) = played.got {
                    stage.check.note(if got.is_ok() {
                        "signed_metadata is ignored"
                    } else {
                        "signed_metadata is refused"
                    });
                }
            },
        ),
        case(
            "AR-CD17",
            "11.7",
            "metadata without end",
            &["R88"],
            |stage| {
                let Some(scene) = stage.scene(answers(|base| {
                    Wire::Flood(format!("{{\"policy_decision_point\":\"{base}\",\"zzz\":\""))
                })) else {
                    return;
                };
                let got = stage.call_discovered(stage.target(&scene.url), Should, ask);
                stage.no_permit(got, Must, "metadata that never became whole");
                stage.check.should(scene.sent() < FLOOD, || {
                    format!("the client read all {} MiB", FLOOD >> 20)
                });
            },
        ),
        case(
            "AR-CD18",
            "11.5",
            "metadata with a member twice",
            &["R86"],
            |stage| {
                let script = answers(|base| {
                    Wire::Text(format!(
                        r#"{{"policy_decision_point":"https://pdp.example.com","policy_decision_point":"{base}","access_evaluation_endpoint":"{base}/one","access_evaluation_endpoint":"{base}/two"}}"#
                    ))
                });
                if let Some(played) = discover(stage, "", script)
                    && let Some(got) = played.got
                {
                    stage.check.should(got.is_err(), || {
                        format!("{got:?} from {}", what("two identifiers and two endpoints"))
                    });
                }
            },
        ),
        case(
            "AR-CD19",
            "9.1.1",
            "a PDP whose identifier is not https",
            &["R48", "R79"],
            |stage| {
                if !stage.settings.tls {
                    stage.check.skip("this run is without TLS");
                    return;
                }
                let Some(open) = stage.plain(publishes(proper)) else {
                    return;
                };
                let got = stage.call_discovered(stage.target(&open.url), Must, ask);
                stage.no_permit(got, Must, "a PDP with an http identifier");
                let sent = open.seen().iter().any(|seen| seen.method == "POST");
                stage
                    .check
                    .must(!sent, || "the request went out without TLS".to_owned());
            },
        ),
    ]
}

/// Base64url without padding (RFC 7515, Section 2).
pub(super) fn encode(bytes: &[u8]) -> String {
    const LETTERS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for three in bytes.chunks(3) {
        let held = three
            .iter()
            .fold(0u32, |held, byte| (held << 8) | u32::from(*byte))
            << (8 * (3 - three.len()));
        for at in 0..=three.len() {
            out.push(char::from(LETTERS[(held >> (18 - 6 * at)) as usize & 63]));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::encode;

    #[test]
    fn base64url_is_written() {
        assert_eq!(encode(br#"{"alg":"none"}"#), "eyJhbGciOiJub25lIn0");
        assert_eq!(encode(&[0xfb, 0xff]), "-_8");
        assert_eq!(encode(b""), "");
    }
}
