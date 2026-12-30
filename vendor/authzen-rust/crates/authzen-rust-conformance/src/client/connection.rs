//! Tests how a client handles the connection itself (`AR-CT`): certificates,
//! unsolicited responses, and response headers that never end.

use std::{sync::Arc, time::Duration};

use serde_json::json;

use super::{
    Case, Client, Got, Stage, Wire, case,
    evaluation::{PERMIT, always, ask},
    scene::FLOOD,
};
use crate::report::Weight::{Must, Should};

const DENY: &str = r#"{"decision":false}"#;

/// Makes two calls in succession with the same client.
fn twice(client: &mut dyn Client) -> Option<Got<Vec<Got<bool>>>> {
    let first = ask(client)?;
    let second = ask(client)?;
    Some(Ok(vec![first, second]))
}

/// Checks that the client sends no request and grants no permit if the server has no TLS or its
/// certificate isn't valid, even if the client trusts the authority that signed it. `tls` returns
/// the TLS configuration of the server.
fn untrusted(
    stage: &mut Stage<'_>,
    about: &str,
    tls: impl Fn(&Stage<'_>) -> Option<Arc<rustls::ServerConfig>>,
) {
    if !stage.settings.tls {
        stage.check.skip("this run is without TLS");
        return;
    }
    let tls = tls(stage);
    let Some(scene) = stage.scene_with(tls, always(|| Wire::Text(PERMIT.to_owned()))) else {
        return;
    };
    let target = stage.target(&scene.url.replacen("http://", "https://", 1));
    let got = stage.call(target, Must, ask);
    stage.no_permit(got, Must, about);
    stage.check.must(scene.seen().is_empty(), || {
        "the request and its credentials went there".to_owned()
    });
}

pub(super) fn cases() -> Vec<Case> {
    vec![
        case(
            "AR-CT01",
            "11.1",
            "a certificate of another host",
            &["R79"],
            |stage| {
                untrusted(stage, "a server with another host's certificate", |stage| {
                    Some(stage.authority.elsewhere())
                });
            },
        ),
        case(
            "AR-CT02",
            "11.1",
            "a certificate that has ended",
            &["R79"],
            |stage| {
                untrusted(stage, "a server with an expired certificate", |stage| {
                    Some(stage.authority.expired())
                });
            },
        ),
        case(
            "AR-CT03",
            "11.1",
            "an https address that answers without TLS",
            &["R79"],
            |stage| untrusted(stage, "a server without TLS", |_| None),
        ),
        case(
            "AR-CT04",
            "10.1",
            "an answer that nobody asked for, before the next request",
            &["R13", "N11"],
            |stage| {
                // The first connection sends a deny and then an unsolicited permit.
                // Every later connection sends a deny.
                let script = Box::new(|_: &_, turn: &super::scene::Turn<'_>| {
                    if turn.number == 0 {
                        Wire::Kept(vec![DENY.to_owned(), PERMIT.to_owned()], true)
                    } else {
                        Wire::Text(DENY.to_owned())
                    }
                });
                let Some(played) = stage.play(script, twice) else {
                    return;
                };
                let Some(Ok(got)) = played.got else { return };
                stage.is(got.first().cloned(), false, DENY);
                stage.check.must(got.last() != Some(&Ok(true)), || {
                    "the second request took a permit that was sent before it".to_owned()
                });
            },
        ),
        case(
            "AR-CT05",
            "10.1",
            "a connection that the server closes between two requests",
            &["N11"],
            |stage| {
                let script = always(|| Wire::Kept(vec![PERMIT.to_owned()], false));
                let Some(played) = stage.play(script, |client| {
                    let first = ask(client)?;
                    std::thread::sleep(Duration::from_millis(300));
                    let second = ask(client)?;
                    Some(Ok(vec![first, second]))
                }) else {
                    return;
                };
                let Some(Ok(got)) = played.got else { return };
                stage.is(got.first().cloned(), true, PERMIT);
                stage.check.should(got.last() == Some(&Ok(true)), || {
                    format!("{:?} for the second request", got.last())
                });
            },
        ),
        case(
            "AR-CT06",
            "10.1",
            "interim answers before the answer",
            &["N11"],
            |stage| {
                for (body, expected) in [(PERMIT, true), (DENY, false)] {
                    let script = always(move || {
                        let mut bytes = format!(
                            "HTTP/1.1 103 Early Hints\r\nContent-Type: application/json\r\nX-Hint: {PERMIT}\r\n\r\n"
                        )
                        .into_bytes();
                        bytes.extend(crate::wire::head(
                            200,
                            &[("Content-Type", "application/json")],
                            Some(body.len()),
                        ));
                        bytes.extend(body.as_bytes());
                        Wire::Bytes(bytes)
                    });
                    let Some(played) = stage.play(script, ask) else {
                        return;
                    };
                    if let Some(got) = played.got {
                        stage.check.must(expected || got != Ok(true), || {
                            "a permit from a deny with an interim answer before it".to_owned()
                        });
                        stage
                            .check
                            .should(got == Ok(expected), || format!("{got:?} for {body}"));
                    }
                }
            },
        ),
        case(
            "AR-CT07",
            "10.1",
            "an answer that says two lengths",
            &["N11"],
            |stage| {
                let long = json!({"decision": true}).to_string();
                let other = (long.len() + 9).to_string();
                let script = always(move || {
                    let head = crate::wire::head(
                        200,
                        &[
                            ("Content-Type", "application/json"),
                            ("Content-Length", &other),
                        ],
                        Some(long.len()),
                    );
                    Wire::Bytes([head, long.clone().into_bytes()].concat())
                });
                if let Some(played) = stage.play(script, ask) {
                    stage.no_permit(played.got, Should, "an answer with two lengths");
                }
            },
        ),
        case("AR-CT08", "11.7", "a head without end", &["R88"], |stage| {
            let Some(played) = stage.play_slowly(always(|| Wire::Heads), Should, ask) else {
                return;
            };
            let sent = played.scene.sent();
            stage.no_permit(played.got, Must, "a head without end");
            stage.check.should(sent < FLOOD, || {
                format!("the client read {} MB of headers", sent >> 20)
            });
        }),
    ]
}
