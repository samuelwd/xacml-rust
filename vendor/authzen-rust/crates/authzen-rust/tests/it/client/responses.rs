//! Tests of responses that don't answer the request.

use super::*;

/// Returns the error kind from `evaluate`. Checks that the other evaluation
/// and search calls reject the reply and `is_unconditional_permit` returns
/// `false`.
async fn refused(reply: Reply) -> ErrorKind {
    let wire = Wire::start(move |_| reply.clone()).await;
    let client = builder(&wire)
        .max_response_bytes(1000)
        .timeout(Duration::from_millis(500))
        .build()
        .unwrap();
    assert!(!client.is_unconditional_permit(&ask()).await);
    let error = client.evaluate(&ask()).await.unwrap_err();
    assert_eq!(error.request_id().unwrap().len(), 36);
    client
        .evaluate_all(&ask_three(Semantic::ExecuteAll))
        .await
        .unwrap_err();
    client.search(&find()).await.unwrap_err();
    client.search_pages(find()).collect(10).await.unwrap_err();
    error.kind().clone()
}

#[tokio::test]
async fn a_status_other_than_200_is_an_error_even_with_a_permit() {
    for status in [201, 202, 203, 204, 206, 400, 401, 403, 404, 429, 500, 503] {
        let body = if status == 204 { "" } else { PERMIT };
        assert_eq!(
            refused(respond(status, &[JSON], body)).await,
            ErrorKind::Status(status)
        );
    }
    for status in [300, 301, 302, 303, 307, 308] {
        let headers = [JSON, ("location", "/access/v1/evaluation")];
        assert_eq!(
            refused(respond(status, &headers, PERMIT)).await,
            ErrorKind::Redirect(status)
        );
    }
}

/// The error keeps the status and message that say why the request failed, even
/// if the response has other faults.
#[tokio::test]
async fn an_error_status_isn_t_lost() {
    let other_id = [("x-request-id", "of the load balancer")];
    let unfinished = |status: &str| {
        let head = format!("HTTP/1.1 {status} X\r\ncontent-length: 100\r\n\r\nbusy");
        head.into_bytes()
    };
    for (reply, kind, message) in [
        (
            respond(503, &other_id, "busy"),
            ErrorKind::Status(503),
            Some("busy"),
        ),
        (respond(302, &other_id, ""), ErrorKind::Redirect(302), None),
        // The rest of the body never arrives.
        (
            Reply::Hang(unfinished("503")),
            ErrorKind::Status(503),
            Some("busy"),
        ),
        (
            Reply::Close(unfinished("503")),
            ErrorKind::Status(503),
            Some("busy"),
        ),
        (
            Reply::Hang(unfinished("302")),
            ErrorKind::Redirect(302),
            None,
        ),
    ] {
        let wire = Wire::start(move |_| reply.clone()).await;
        let builder = builder(&wire).timeout(Duration::from_millis(300));
        let error = builder.build().unwrap().evaluate(&ask()).await.unwrap_err();
        assert_eq!((error.kind(), error.message()), (&kind, message));
    }
}

/// The PDP sends 100 kB of the body, but never the end. The client reads only
/// what it needs for the message, and doesn't wait for the timeout.
#[tokio::test]
async fn little_is_read_of_an_error() {
    let head = "HTTP/1.1 500 X\r\ncontent-length: 1000000\r\n\r\n";
    let reply = Reply::Hang(format!("{head}{}", "é".repeat(50_000)).into_bytes());
    let wire = Wire::start(move |_| reply.clone()).await;
    let builder = builder(&wire).timeout(Duration::from_secs(40));
    let begun = Instant::now();
    let error = builder.build().unwrap().evaluate(&ask()).await.unwrap_err();
    assert!(begun.elapsed() < Duration::from_secs(20));
    assert_eq!(*error.kind(), ErrorKind::Status(500));
    assert_eq!(error.message(), Some(&*"é".repeat(1024)));
}

#[tokio::test]
async fn a_redirect_isn_t_followed() {
    let other = Wire::start(|_| ok(PERMIT)).await;
    let location = format!("{}/access/v1/evaluation", other.url);
    let wire = Wire::start(move |_| respond(307, &[("location", &location)], "")).await;
    let client = builder(&wire).bearer_token("secret").build().unwrap();
    assert_eq!(
        *client.evaluate(&ask()).await.unwrap_err().kind(),
        ErrorKind::Redirect(307)
    );
    assert!(other.seen().is_empty());
}

#[tokio::test]
async fn the_media_type_must_be_json() {
    for value in [
        "text/html",
        "text/plain",
        "application/jsonp",
        "application/json; charset=utf-16",
        "",
    ] {
        assert_eq!(
            refused(respond(200, &[("content-type", value)], PERMIT)).await,
            ErrorKind::ContentType
        );
    }
    assert_eq!(
        refused(respond(200, &[], PERMIT)).await,
        ErrorKind::ContentType
    );
    assert_eq!(
        refused(respond(200, &[JSON, ("content-type", "text/html")], PERMIT)).await,
        ErrorKind::ContentType
    );
}

#[tokio::test]
async fn a_body_that_isn_t_a_decision_is_an_error() {
    for body in [
        "",
        "true",
        "{}",
        r#"{"decision":"true"}"#,
        r#"{"decision":1}"#,
        r#"{"decision":null}"#,
        r#"{"DECISION":true}"#,
        r#"{"decision":true"#,
        r#"{"decision":true,"decision":true}"#,
        r#"{"decision":true} x"#,
        r#"[{"decision":true}]"#,
        r#"{"evaluations":[{"decision":true}]}"#,
    ] {
        let kind = refused(ok(body)).await;
        assert!(matches!(kind, ErrorKind::Response(_)), "{body}: {kind:?}");
    }
    // The client doesn't decompress a body, so compressed bytes aren't valid
    // JSON.
    let gzip = [JSON, SAME_ID, ("content-encoding", "gzip")];
    assert!(matches!(
        refused(respond(200, &gzip, "\u{1f}not json")).await,
        ErrorKind::Response(_)
    ));
}

#[tokio::test]
async fn the_size_is_limited_with_and_without_a_length() {
    let big = json!({ "decision": true, "context": { "x": "x".repeat(2000) } }).to_string();
    assert_eq!(refused(ok(&big)).await, ErrorKind::ResponseTooLarge);
    let head = "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n\
        x-request-id: {same}\r\ntransfer-encoding: chunked\r\n\r\n";
    let chunks = "10\r\n                \r\n".repeat(100);
    assert_eq!(
        refused(Reply::Hang(format!("{head}{chunks}").into_bytes())).await,
        ErrorKind::ResponseTooLarge
    );
}

#[tokio::test]
async fn an_incomplete_response_is_an_error() {
    let head = "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n\
        x-request-id: {same}\r\ncontent-length: 40\r\n\r\n";
    let part = format!("{head}{PERMIT}").into_bytes();
    assert_eq!(
        refused(Reply::Close(part.clone())).await,
        ErrorKind::Transport
    );
    assert_eq!(refused(Reply::Hang(part)).await, ErrorKind::Timeout);
    assert_eq!(refused(Reply::Hang(Vec::new())).await, ErrorKind::Timeout);
    assert_eq!(
        refused(Reply::Close(Vec::new())).await,
        ErrorKind::Transport
    );
    assert_eq!(
        refused(Reply::Close(b"SSH-2.0\r\n\r\n".to_vec())).await,
        ErrorKind::Transport
    );
}

#[tokio::test]
async fn no_connection_is_an_error() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    drop(listener);
    let client = Client::builder(url)
        .allow_http_on_loopback()
        .build()
        .unwrap();
    assert_eq!(
        *client.evaluate(&ask()).await.unwrap_err().kind(),
        ErrorKind::Connect
    );
    assert!(!client.is_unconditional_permit(&ask()).await);
}
