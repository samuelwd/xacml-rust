//! Tests of the client against a PDP that sends wrong responses, fails, or
//! takes too long. The client must report a permit only for a correct one.

mod discovery;
mod request_ids;
mod responses;
mod searches;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use authzen_rust::client::{Client, ClientBuilder, ErrorKind, RequestIdCheck};
use authzen_rust::{
    Action, Decision, EntityType, Evaluation, EvaluationRequest, EvaluationsRequest,
    ParseErrorCode, Resource, ResourceSearchRequest, Semantic, Subject,
};
use serde_json::{Value, json};

use crate::wire::{Reply, SAME_ID, Seen, Wire, ok, respond};

const JSON: (&str, &str) = ("content-type", "application/json");

pub fn ask() -> EvaluationRequest {
    EvaluationRequest::new(
        Subject::new("user", "alice"),
        Action::new("read"),
        Resource::new("document", "1"),
    )
}

pub fn ask_three(semantic: Semantic) -> EvaluationsRequest {
    let items =
        ["1", "2", "3"].map(|id| Evaluation::new().with_resource(Resource::new("document", id)));
    let request = EvaluationsRequest::new(items).with_semantic(semantic);
    request
        .with_subject(Subject::new("user", "alice"))
        .with_action(Action::new("read"))
}

pub fn find() -> ResourceSearchRequest {
    ResourceSearchRequest::new(
        Subject::new("user", "alice"),
        Action::new("read"),
        EntityType::new("document"),
    )
}

pub fn builder(wire: &Wire) -> ClientBuilder {
    Client::builder(&wire.url)
        .allow_http_on_loopback()
        .timeout(Duration::from_secs(5))
}

pub const PERMIT: &str = r#"{"decision":true}"#;

#[tokio::test]
async fn only_a_correct_permit_is_a_permit() {
    let wire = Wire::start(|_| ok(PERMIT)).await;
    let client = builder(&wire).build().unwrap();
    assert!(client.evaluate(&ask()).await.unwrap().is_permit());
    assert!(client.is_unconditional_permit(&ask()).await);

    let wire = Wire::start(|_| ok(r#"{"decision":true,"context":{"obligation":"log"}}"#)).await;
    let client = builder(&wire).build().unwrap();
    assert!(client.evaluate(&ask()).await.unwrap().is_permit());
    assert!(!client.is_unconditional_permit(&ask()).await);

    let wire = Wire::start(|_| ok(r#"{"decision":false}"#)).await;
    assert!(
        !builder(&wire)
            .build()
            .unwrap()
            .is_unconditional_permit(&ask())
            .await
    );
}

#[tokio::test]
async fn a_failed_request_is_sent_once() {
    for reply in [
        Reply::Close(Vec::new()),
        respond(503, &[("retry-after", "0")], ""),
    ] {
        let wire = Wire::start(move |_| reply.clone()).await;
        builder(&wire)
            .build()
            .unwrap()
            .evaluate(&ask())
            .await
            .unwrap_err();
        assert_eq!(wire.seen().len(), 1);
    }
}

#[tokio::test]
async fn the_request_is_what_the_specification_says() {
    let wire = Wire::start(|_| ok(PERMIT)).await;
    let client = builder(&wire)
        .bearer_token("tok-1")
        .header("X-Tenant", "acme")
        .build()
        .unwrap();
    assert!(client.is_unconditional_permit(&ask()).await);
    assert!(
        client
            .with_request_id("id-7")
            .unwrap()
            .is_unconditional_permit(&ask())
            .await
    );
    assert!(client.is_unconditional_permit(&ask()).await);
    let seen = wire.seen();
    let first = &seen[0];
    assert!(
        first
            .head
            .starts_with("POST /access/v1/evaluation HTTP/1.1\r\n")
    );
    assert_eq!(first.header("content-type"), Some("application/json"));
    assert_eq!(first.header("accept"), Some("application/json"));
    assert_eq!(first.header("authorization"), Some("Bearer tok-1"));
    assert_eq!(first.header("x-tenant"), Some("acme"));
    assert_eq!(first.header("accept-encoding"), None);
    let expected = json!({
        "subject": { "type": "user", "id": "alice" },
        "action": { "name": "read" },
        "resource": { "type": "document", "id": "1" }
    });
    assert_eq!(
        serde_json::from_str::<Value>(&first.body).unwrap(),
        expected
    );
    assert_eq!(seen[1].header("x-request-id"), Some("id-7"));
    assert_ne!(first.header("x-request-id"), seen[2].header("x-request-id"));
    // The version and variant digits of a random UUID.
    let id = first.header("x-request-id").unwrap().as_bytes();
    assert_eq!(id[14], b'4');
    assert!(b"89ab".contains(&id[19]));
    // All three requests used one connection.
    assert_eq!(seen[2].connection, 0);
}

/// Some PDPs send an empty context with every permit. A context with a reason
/// isn't empty, so that permit isn't unconditional.
#[tokio::test]
async fn a_permit_with_an_empty_context_is_unconditional() {
    let wire = Wire::start(|seen| {
        let reasoned = seen.body.contains("why");
        let context = if reasoned {
            json!({ "reason": "owner" })
        } else {
            json!({})
        };
        let permit = json!({ "decision": true, "context": context });
        ok(&if seen.path().ends_with("/evaluations") {
            json!({ "evaluations": [{ "decision": false }, permit] }).to_string()
        } else {
            permit.to_string()
        })
    })
    .await;
    let client = builder(&wire).build().unwrap();
    for (action, unconditional) in [("read", true), ("why", false)] {
        let mut one = ask();
        one.action = Action::new(action).into();
        assert_eq!(client.is_unconditional_permit(&one).await, unconditional);
        assert!(client.evaluate(&one).await.unwrap().is_permit());

        // The permit that ends a batch can also have a reason, as the guide
        // explains.
        let mut three = ask_three(Semantic::PermitOnFirstPermit);
        three.action = Some(Action::new(action).into());
        let response = client.evaluate_all(&three).await.unwrap();
        assert_eq!(response.any_unconditional_permit(), unconditional);
        assert!(response.decisions().iter().any(Decision::is_permit));
    }
}

#[tokio::test]
async fn batches_are_read_against_their_request() {
    let answer =
        |n: usize| json!({ "evaluations": vec![json!({ "decision": true }); n] }).to_string();
    for (sent, semantic, permitted) in [
        (3, Semantic::ExecuteAll, Some(true)),
        (2, Semantic::ExecuteAll, None),
        (4, Semantic::ExecuteAll, None),
        (0, Semantic::ExecuteAll, None),
        (2, Semantic::DenyOnFirstDeny, None),
        (1, Semantic::PermitOnFirstPermit, Some(false)),
        (2, Semantic::PermitOnFirstPermit, None),
    ] {
        let wire = Wire::start(move |_| ok(&answer(sent))).await;
        let result = builder(&wire)
            .build()
            .unwrap()
            .evaluate_all(&ask_three(semantic))
            .await;
        assert_eq!(
            result.as_ref().ok().map(|r| r.all_unconditional_permits()),
            permitted,
            "{sent} {semantic:?}"
        );
        if let Err(error) = result {
            let ErrorKind::Response(why) = error.kind() else {
                panic!("{error:?}")
            };
            assert_eq!(
                (why.code(), why.path()),
                (ParseErrorCode::Inconsistent, "evaluations")
            );
        }
    }
    // The client rejects these batches before sending them: an empty batch
    // would get a single decision, another lacks required parts, and the last
    // has an ambiguous `null`.
    let wire = Wire::start(|_| ok(PERMIT)).await;
    let client = builder(&wire).build().unwrap();
    for request in [
        EvaluationsRequest::new(Vec::<Evaluation>::new())
            .with_subject(Subject::new("user", "alice"))
            .with_action(Action::new("read"))
            .with_resource(Resource::new("document", "1")),
        EvaluationsRequest::new([Evaluation::new()]),
        // It isn't clear whether `null` stands for the default context or for
        // no context.
        EvaluationsRequest::from_slice(
            br#"{"subject":{"type":"user","id":"a"},"action":{"name":"read"},"context":{"x":1},
                "resource":{"type":"document","id":"1"},"evaluations":[{"context":null}]}"#,
        )
        .unwrap(),
    ] {
        assert!(matches!(
            client.evaluate_all(&request).await.unwrap_err().kind(),
            ErrorKind::Request(_)
        ));
    }
    assert!(wire.seen().is_empty());
}

#[tokio::test]
async fn tokens_come_fresh_for_each_request_or_nothing_is_sent() {
    let wire = Wire::start(|_| ok(PERMIT)).await;
    let calls = AtomicUsize::new(0);
    let client = builder(&wire).bearer_token_with(move || {
        let call = calls.fetch_add(1, Ordering::SeqCst);
        async move {
            match call {
                0 | 1 => Ok(format!("tok-{call}")),
                2 => Err("the token server is down"),
                _ => Ok("bad\r\ntoken".to_string()),
            }
        }
    });
    let client = client.build().unwrap();
    assert!(
        client.is_unconditional_permit(&ask()).await
            && client.is_unconditional_permit(&ask()).await
    );
    for _ in 0..2 {
        assert_eq!(
            *client.evaluate(&ask()).await.unwrap_err().kind(),
            ErrorKind::Token
        );
    }
    let sent: Vec<_> = wire
        .seen()
        .iter()
        .map(|seen| seen.header("authorization").unwrap().to_string())
        .collect();
    assert_eq!(sent, ["Bearer tok-0", "Bearer tok-1"]);

    let pending = || std::future::pending::<Result<String, std::io::Error>>();
    let client = builder(&wire)
        .bearer_token_with(pending)
        .timeout(Duration::from_millis(50))
        .build()
        .unwrap();
    let started = Instant::now();
    assert_eq!(
        *client.evaluate(&ask()).await.unwrap_err().kind(),
        ErrorKind::Timeout
    );
    assert!(started.elapsed() < Duration::from_secs(2));
}

#[tokio::test]
async fn secrets_are_in_no_output() {
    let wire = Wire::start(|_| respond(403, &[], "denied hunter2-body")).await;
    let builder = builder(&wire)
        .bearer_token("hunter2-token")
        .header("x-api-key", "hunter2-key");
    let mut shown = format!("{builder:?}");
    assert!(shown.contains(&wire.url), "{shown}");
    let client = builder.build().unwrap();
    let error = client.evaluate(&ask()).await.unwrap_err();
    let pages = client.search_pages(find());
    let copy = error.clone();
    assert_eq!(
        (copy.kind(), copy.request_id()),
        (error.kind(), error.request_id())
    );
    shown += &format!("{client:?} {error:?} {error} {copy:?} {pages:?}");
    assert!(!shown.contains("hunter2"), "{shown}");
    assert_eq!(error.message(), Some("denied hunter2-body"));

    let builder = Client::builder("https://user:hunter2@pdp.example.com");
    assert!(!format!("{builder:?}").contains("hunter2"));
    let error = builder.build().unwrap_err();
    assert!(!format!("{error:?} {error}").contains("hunter2"));
    let error = Client::builder("https://pdp.example.com")
        .client_certificate_pem("hunter2")
        .build()
        .unwrap_err();
    assert!(!format!("{error:?} {error}").contains("hunter2"));
    let error = Client::builder("https://pdp.example.com")
        .bearer_token("hunter2\n")
        .build()
        .unwrap_err();
    assert!(!format!("{error:?} {error}").contains("hunter2"));
}

/// Returns one of three pages with one document each. `page.token` is the
/// number of the page.
pub fn pages(seen: &crate::wire::Seen) -> Reply {
    let body: Value = serde_json::from_str(&seen.body).unwrap();
    let page = body["page"]["token"]
        .as_str()
        .unwrap_or("0")
        .parse::<u32>()
        .unwrap();
    let next = if page < 2 {
        (page + 1).to_string()
    } else {
        String::new()
    };
    let results = json!([{ "type": "document", "id": page.to_string() }]);
    ok(&json!({ "page": { "next_token": next }, "results": results }).to_string())
}

/// Returns pages without results, each after 20 ms. There is always a next
/// page.
pub fn slow_pages() -> impl Fn(&Seen) -> Reply {
    let calls = AtomicUsize::new(0);
    move |_| {
        std::thread::sleep(Duration::from_millis(20));
        let next = calls.fetch_add(1, Ordering::SeqCst).to_string();
        ok(&json!({ "page": { "next_token": next }, "results": [] }).to_string())
    }
}
