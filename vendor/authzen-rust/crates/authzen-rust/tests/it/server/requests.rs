//! Tests of the requirements for a request: its caller, headers, and body.

use super::*;

#[tokio::test]
async fn malformed_requests_are_400() {
    let service = service();
    let send_text =
        async |path: &str, body: &str| send(&service, request(path, body.to_string())).await;
    for body in [
        "",
        "{",
        "[]",
        "null",
        r#""x""#,
        "{}",
        r#"{"subject":{},"subject":{}}"#,
        "\u{feff}{}",
    ] {
        for path in [ONE, MANY, SUBJECTS, "/access/v1/search/resource"] {
            let (status, answer, _) = send_text(path, body).await;
            assert_eq!(
                (status, &answer["code"]),
                (400, &json!("bad_request")),
                "{path} {body}"
            );
        }
    }
    let duplicate = ask("read")
        .to_string()
        .replace(r#""id":"alice""#, r#""id":"alice","\u0069d":"root""#);
    assert_eq!(send_text(ONE, &duplicate).await.0, 400);
    let too_many = ask_all(&vec!["read"; 101], "execute_all");
    let (status, body, _) = post(&service, MANY, &too_many).await;
    assert_eq!(
        (status, &body["error"]),
        (400, &json!("evaluations has more than 100 items"))
    );
    let mut deep = ask("read");
    deep["context"] = (0..70).fold(json!({}), |inner, _| json!({ "a": inner }));
    assert_eq!(post(&service, ONE, &deep).await.0, 400);
}

#[tokio::test]
async fn the_media_type_must_be_json() {
    let service = service();
    let with = |types: &[&str], encoding: Option<&str>| {
        let mut request = request(ONE, ask("read").to_string());
        request.headers_mut().remove("content-type");
        types.iter().for_each(|value| {
            request
                .headers_mut()
                .append("content-type", value.parse().unwrap());
        });
        if let Some(encoding) = encoding {
            request
                .headers_mut()
                .insert("content-encoding", encoding.parse().unwrap());
        }
        request
    };
    for accepted in [
        "application/json",
        "Application/JSON",
        "application/json; charset=utf-8",
        "application/json; charset=\"utf-8\"",
        "application/json;x=y",
    ] {
        assert_eq!(
            send(&service, with(&[accepted], None)).await.0,
            200,
            "{accepted}"
        );
    }
    assert_eq!(
        send(&service, with(&["application/json"], Some("identity")))
            .await
            .0,
        200
    );
    for refused in [
        &["text/plain"][..],
        &["application/json; charset=utf-16"],
        &["application/jsonp"],
        &["text/json"],
        &[],
        &[""],
    ] {
        assert_eq!(
            send(&service, with(refused, None)).await.0,
            415,
            "{refused:?}"
        );
    }
    assert_eq!(
        send(&service, with(&["application/json", "text/plain"], None))
            .await
            .0,
        415
    );
    assert_eq!(
        send(&service, with(&["application/json"], Some("gzip")))
            .await
            .0,
        415
    );
}

#[tokio::test]
async fn callers_are_authenticated_before_the_body_is_read() {
    let service = PdpService::builder(Toy::default())
        .www_authenticate(r#"Bearer realm="pdp""#)
        .build()
        .unwrap();
    // The body never arrives, so the server must send the 401 without reading
    // it.
    let body = Body::new(Never);
    let unauthenticated = Request::post(ONE)
        .header("content-type", "text/plain")
        .body(body)
        .unwrap();
    let (status, body, response) = send(&service, unauthenticated).await;
    assert_eq!((status, &body["code"]), (401, &json!("unauthorized")));
    assert_eq!(
        response.headers()["www-authenticate"],
        r#"Bearer realm="pdp""#
    );

    let service = self::service();
    for (token, status) in [("forbidden", 403), ("panic", 500), ("slow", 500)] {
        let mut request = request(ONE, ask("read").to_string());
        request
            .headers_mut()
            .insert("authorization", format!("Bearer {token}").parse().unwrap());
        assert_eq!(send(&service, request).await.0, status, "{token}");
    }
}

/// A body whose first byte never arrives.
struct Never;

impl axum::body::HttpBody for Never {
    type Data = axum::body::Bytes;
    type Error = std::io::Error;
    fn poll_frame(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        std::task::Poll::Pending
    }
}

#[tokio::test]
async fn bodies_are_limited_in_size_and_time() {
    let service = limited(|limits| {
        limits.max_body_bytes = 200;
        limits.body_timeout = Duration::from_millis(50);
    });
    let mut body = ask("read");
    let length = body.to_string().len();
    body["x"] = json!("");
    let pad = 200 - body.to_string().len();
    assert!(length < 200);
    body["x"] = json!("x".repeat(pad));
    assert_eq!(post(&service, ONE, &body).await.0, 200);
    body["x"] = json!("x".repeat(pad + 1));
    let (status, answer, _) = post(&service, ONE, &body).await;
    assert_eq!(
        (status, &answer["code"]),
        (413, &json!("content_too_large"))
    );
    assert_eq!(send(&service, request(ONE, Body::new(Never))).await.0, 408);
    assert_eq!(
        send(&service, request(ONE, Body::new(Empty(Instant::now()))))
            .await
            .0,
        408
    );
}

/// A body that always has an empty frame ready. It ends after 5 seconds, so
/// that the test ends even if the server applies no timeout.
struct Empty(Instant);

impl axum::body::HttpBody for Empty {
    type Data = axum::body::Bytes;
    type Error = std::io::Error;
    fn poll_frame(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<std::io::Result<http_body::Frame<axum::body::Bytes>>>> {
        let more = self.0.elapsed() < Duration::from_secs(5);
        std::task::Poll::Ready(more.then(|| Ok(http_body::Frame::data(axum::body::Bytes::new()))))
    }
}

/// `{"":0},` has 7 bytes in JSON, but takes more than 600 bytes in memory as a
/// map.
#[tokio::test]
async fn the_values_in_a_body_are_limited() {
    let service = service();
    // `ask` has 9 values, and the array `x` counts as one more.
    for (maps, status) in [(4_995, 200), (4_996, 400), (37_000, 400)] {
        let mut body = ask("read");
        body["x"] = json!(vec![json!({ "": 0 }); maps]);
        assert!(body.to_string().len() < 262_144);
        let (found, answer, _) = post(&service, ONE, &body).await;
        assert_eq!(found, status, "{maps}: {answer}");
        if status == 400 {
            let error = answer["error"].as_str().unwrap();
            assert!(error.contains("more values than the limit"), "{error}");
        }
    }
    // A large batch with 25 values in each evaluation is accepted.
    let mut body = ask_all(&["read"; 100], "execute_all");
    for item in body["evaluations"].as_array_mut().unwrap() {
        item["context"] = json!({ "a": vec![0; 20] });
    }
    assert_eq!(post(&service, MANY, &body).await.0, 200);
}

/// Section 10.1.3. By default, the client rejects a 200 without the ID.
#[tokio::test]
async fn the_request_id_comes_back_on_every_response() {
    let plain = service();
    let small = limited(|limits| {
        limits.max_body_bytes = 200;
        limits.body_timeout = Duration::from_millis(50);
    });
    let full = limited(|limits| {
        limits.max_concurrent_requests = 1;
        limits.evaluation_timeout = Duration::from_secs(60);
    });
    let searching = limited(|limits| {
        limits.max_concurrent_searches = 1;
        limits.search_timeout = Duration::from_secs(60);
    });
    for (service, path) in [(&full, ONE), (&searching, SUBJECTS)] {
        let (service, body) = (service.clone(), ask("hang"));
        tokio::spawn(async move { post(&service, path, &body).await });
    }
    // Gives the two requests time to take the only place of their service: one
    // for requests, and one for searches.
    tokio::time::sleep(Duration::from_millis(50)).await;
    let bad = PdpService::builder(BadHash).build().unwrap();

    let body = |action: &str| ask(action).to_string();
    let as_caller = |token: &str| {
        let mut request = request(ONE, body("read"));
        let token = format!("Bearer {token}").parse().unwrap();
        request.headers_mut().insert("authorization", token);
        request
    };
    let batch = |actions: &[&str]| request(MANY, ask_all(actions, "execute_all").to_string());
    let mut second_page = ask("read");
    second_page["page"] = json!({ "token": "x" });
    let mut text = request(ONE, body("read"));
    text.headers_mut()
        .insert("content-type", "text/plain".parse().unwrap());
    let mut nobody = request(ONE, body("read"));
    nobody.headers_mut().remove("authorization");
    let with = |method: &str, path: &str| {
        let request = Request::builder().method(method).uri(path);
        request.body(Body::empty()).unwrap()
    };
    const METADATA: &str = "/.well-known/authzen-configuration";

    let mut statuses = Vec::new();
    for (what, status, service, mut request) in [
        ("a decision", 200, &plain, request(ONE, body("read"))),
        ("a denial", 200, &plain, request(ONE, body("other"))),
        (
            "a batch",
            200,
            &plain,
            batch(&["read", "fail", "hang", "panic"]),
        ),
        ("a search", 200, &plain, request(SUBJECTS, body("read"))),
        ("metadata", 200, &plain, with("GET", METADATA)),
        (
            "metadata without its body",
            200,
            &plain,
            with("HEAD", METADATA),
        ),
        ("no JSON", 400, &plain, request(ONE, "{")),
        ("no action", 400, &plain, request(ONE, body(""))),
        (
            "refused by the PDP",
            400,
            &plain,
            request(ONE, body("invalid")),
        ),
        ("a batch refused", 400, &plain, batch(&["read", "invalid"])),
        (
            "another page token",
            400,
            &plain,
            request(SUBJECTS, second_page.to_string()),
        ),
        ("no credentials", 401, &plain, nobody),
        ("forbidden", 403, &plain, as_caller("forbidden")),
        ("no such path", 404, &plain, request("/x", body("read"))),
        (
            "no such API",
            404,
            &plain,
            request("/access/v1/search/action", body("read")),
        ),
        ("another method", 405, &plain, with("GET", ONE)),
        (
            "another method for metadata",
            405,
            &plain,
            with("POST", METADATA),
        ),
        ("a slow body", 408, &small, request(ONE, Body::new(Never))),
        ("a large body", 413, &small, request(ONE, "x".repeat(300))),
        ("another media type", 415, &plain, text),
        ("an error", 500, &plain, request(ONE, body("fail"))),
        ("a panic", 500, &plain, request(ONE, body("panic"))),
        (
            "a panic in validate",
            500,
            &plain,
            request(ONE, body("panic-early")),
        ),
        ("a panic in authenticate", 500, &plain, as_caller("panic")),
        ("a timeout", 500, &plain, request(ONE, body("hang"))),
        ("a timeout of authenticate", 500, &plain, as_caller("slow")),
        (
            "a timeout of a search",
            500,
            &plain,
            request(SUBJECTS, body("hang")),
        ),
        (
            "a result of another type",
            500,
            &plain,
            request(SUBJECTS, body("wrong-type")),
        ),
        ("no place", 503, &full, request(ONE, body("read"))),
        (
            "no place for a search",
            503,
            &searching,
            request(SUBJECTS, body("read")),
        ),
    ] {
        let id = format!("id of {what}");
        request
            .headers_mut()
            .insert("x-request-id", id.parse().unwrap());
        let response = service.clone().call(request).await.unwrap();
        assert_eq!(response.status(), status, "{what}");
        assert_eq!(response.headers()["x-request-id"], id, "{what}");
        assert_eq!(response.headers().get_all("x-request-id").iter().count(), 1);
        statuses.push(status);
    }
    statuses.dedup();
    let all = [200, 400, 401, 403, 404, 405, 408, 413, 415, 500, 503];
    assert_eq!(statuses, all);

    let mut request = request(SUBJECTS, body("read"));
    *request.body_mut() = {
        let mut body = ask("read");
        body["page"] = json!({ "limit": 1 });
        Body::from(body.to_string())
    };
    let headers = request.headers_mut();
    headers.insert("x-request-id", "id-1".parse().unwrap());
    let (status, _, response) = send(&bad, request).await;
    assert_eq!(
        (status, &response.headers()["x-request-id"]),
        (500, &"id-1".parse().unwrap())
    );
}

#[tokio::test]
async fn the_request_id_comes_back_byte_for_byte() {
    // The last ID isn't ASCII, but a header value may contain such bytes.
    for id in ["a b", &"x".repeat(5000), "é"] {
        let mut request = request(ONE, ask("read").to_string());
        let sent = http::HeaderValue::from_bytes(id.as_bytes()).unwrap();
        request.headers_mut().insert("x-request-id", sent);
        let (_, _, response) = send(&service(), request).await;
        assert_eq!(response.headers()["x-request-id"].as_bytes(), id.as_bytes());
    }
    let (_, _, response) = post(&service(), ONE, &ask("read")).await;
    assert!(!response.headers().contains_key("x-request-id"));
}

#[tokio::test]
async fn the_pdp_learns_who_calls() {
    let mut request = request(ONE, ask("whoami").to_string());
    request
        .headers_mut()
        .insert("x-request-id", "id-1".parse().unwrap());
    let (_, body, _) = send(&service(), request).await;
    assert_eq!(body["context"], json!({ "caller": "app", "id": "id-1" }));
}

#[tokio::test]
async fn other_methods_are_405() {
    let service = service();
    for method in [
        Method::GET,
        Method::PUT,
        Method::DELETE,
        Method::OPTIONS,
        Method::HEAD,
    ] {
        let mut request = request(ONE, "");
        *request.method_mut() = method;
        let (status, _, response) = send(&service, request).await;
        assert_eq!(
            (status, &response.headers()["allow"]),
            (405, &http::HeaderValue::from_static("POST"))
        );
    }
    let (status, _, response) =
        send(&service, request("/.well-known/authzen-configuration", "")).await;
    assert_eq!(
        (status, &response.headers()["allow"]),
        (405, &http::HeaderValue::from_static("GET, HEAD"))
    );
}
