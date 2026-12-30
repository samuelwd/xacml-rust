//! Tests of the `X-Request-ID` header in requests and responses.

use super::*;

#[tokio::test]
async fn a_response_needs_the_request_id() {
    let wire = Wire::start(|seen| match seen.path() {
        "/same/access/v1/evaluation" => ok(PERMIT),
        "/none/access/v1/evaluation" => respond(200, &[JSON], PERMIT),
        "/both/access/v1/evaluation" => {
            respond(200, &[JSON, SAME_ID, ("x-request-id", "other")], PERMIT)
        }
        "/failed/access/v1/evaluation" => respond(502, &[], "a proxy"),
        _ => respond(200, &[JSON, ("x-request-id", "other")], PERMIT),
    })
    .await;
    let (none, other) = (ErrorKind::NoRequestId, ErrorKind::OtherRequestId);
    let failed = ErrorKind::Status(502);
    // The results with the default check, with `IfPresent`, and with `Off`.
    for (path, expected) in [
        ("same", [Ok(true), Ok(true), Ok(true)]),
        ("none", [Err(none.clone()), Ok(true), Ok(true)]),
        ("both", [Err(other.clone()), Err(other.clone()), Ok(true)]),
        ("other", [Err(other.clone()), Err(other.clone()), Ok(true)]),
        (
            "failed",
            [Err(failed.clone()), Err(failed.clone()), Err(failed)],
        ),
    ] {
        let builder = || Client::builder(format!("{}/{path}", wire.url)).allow_http_on_loopback();
        let builders = [
            builder(),
            builder().request_id_check(RequestIdCheck::IfPresent),
            builder().request_id_check(RequestIdCheck::Off),
        ];
        for (builder, expected) in builders.into_iter().zip(expected) {
            let answer = builder.build().unwrap().evaluate(&ask()).await;
            let answer = answer.map_err(|error| error.kind().clone());
            assert_eq!(answer.map(|d| d.is_permit()), expected, "{path}");
        }
    }
    // Each error message names the `RequestIdCheck` value that would accept the
    // response.
    assert!(none.to_string().contains("no X-Request-ID"));
    assert!(none.to_string().contains("RequestIdCheck::IfPresent"));
    assert!(other.to_string().contains("another X-Request-ID"));
    assert!(other.to_string().contains("RequestIdCheck::Off"));
}

/// A proxy can mix up its queue of responses, so that each request gets the
/// response to the previous request, which may come from another user.
#[tokio::test]
async fn a_response_to_another_request_is_never_a_permit() {
    for keeps_id in [true, false] {
        let before = Mutex::new(("smuggled".to_string(), true));
        let wire = Wire::start(move |seen| {
            let permit = seen.body.contains("alice");
            let mut before = before.lock().unwrap();
            let id = seen.header("x-request-id").unwrap().to_string();
            let (id, permit) = std::mem::replace(&mut *before, (id, permit));
            let id = ("x-request-id", id.as_str());
            let headers = [JSON, id];
            let body = json!({ "decision": permit }).to_string();
            respond(200, &headers[..1 + usize::from(keeps_id)], &body)
        })
        .await;
        let mut mallory = ask();
        mallory.subject = Subject::new("user", "mallory").into();
        let client = builder(&wire).build().unwrap();
        // In the second round, the client gets the response to the request for
        // alice.
        for _ in 0..2 {
            assert!(!client.is_unconditional_permit(&mallory).await);
            client.evaluate(&ask()).await.unwrap_err();
        }
        // A PEP could try to use one ID for several requests, for example the
        // ID of the web request that it handles. The client sends that ID only
        // with the first request.
        let one = client.with_request_id("id-1").unwrap();
        client.evaluate(&ask()).await.unwrap_err();
        assert!(!one.is_unconditional_permit(&mallory).await);
        one.evaluate(&ask()).await.unwrap_err();
        assert!(!one.is_unconditional_permit(&mallory).await);
    }
}

#[tokio::test]
async fn an_id_of_your_own_is_for_one_request() {
    let wire = Wire::start(|seen| {
        if seen.path().contains("search") {
            pages(seen)
        } else {
            ok(PERMIT)
        }
    })
    .await;
    let client = builder(&wire).build().unwrap();
    let own = client.with_request_id("id-1").unwrap();
    let clone = own.clone();
    assert!(own.is_unconditional_permit(&ask()).await);
    assert!(clone.is_unconditional_permit(&ask()).await);
    assert!(own.is_unconditional_permit(&ask()).await);
    let own = client.with_request_id("id-2").unwrap();
    assert_eq!(own.search_pages(find()).collect(3).await.unwrap().len(), 3);
    let ids: Vec<_> = wire
        .seen()
        .iter()
        .map(|seen| seen.header("x-request-id").unwrap().to_string())
        .collect();
    assert_eq!((&*ids[0], &*ids[3]), ("id-1", "id-2"));
    let mut others = [&ids[1..3], &ids[4..]].concat();
    assert!(others.len() > 2 && others.iter().all(|id| id.len() == 36));
    others.sort();
    others.dedup();
    assert_eq!(others.len(), ids.len() - 2);

    for id in ["", "a b", "a\nb", "é"] {
        assert!(matches!(
            client.with_request_id(id).unwrap_err().kind(),
            ErrorKind::Request(_)
        ));
    }
}
