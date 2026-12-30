//! Tests of searches and their pages.

use super::*;

#[tokio::test]
async fn searches_are_paged_and_bound_to_their_caller() {
    let service = service();
    let search = |token: Option<&str>| {
        let mut body = ask("read");
        body["subject"] = json!({ "type": "user" });
        body["page"] = json!({ "limit": 2 });
        if let Some(token) = token {
            body["page"]["token"] = json!(token);
        }
        body
    };
    let (status, first, _) = post(&service, SUBJECTS, &search(None)).await;
    assert_eq!(status, 200);
    assert_eq!(
        first["results"],
        json!([{ "type": "user", "id": "alice" }, { "type": "user", "id": "bob" }])
    );
    assert_eq!(
        (&first["page"]["count"], &first["page"]["total"]),
        (&json!(2), &json!(3))
    );
    let token = first["page"]["next_token"].as_str().unwrap();
    let (_, second, _) = post(&service, SUBJECTS, &search(Some(token))).await;
    assert_eq!(
        second["results"],
        json!([{ "type": "user", "id": "carol" }])
    );
    assert_eq!(second["page"]["next_token"], "");

    let mut other = request(SUBJECTS, search(Some(token)).to_string());
    other
        .headers_mut()
        .insert("authorization", "Bearer other".parse().unwrap());
    assert_eq!(send(&service, other).await.0, 400);
    // A clone is the same service and accepts the token. Another service has
    // another random key.
    assert_eq!(
        post(&service.clone(), SUBJECTS, &search(Some(token)))
            .await
            .0,
        200
    );
    assert_eq!(
        post(&self::service(), SUBJECTS, &search(Some(token)))
            .await
            .0,
        400
    );
}

/// Section 8.2 with its errata: "PDPs MUST return an error when any entity or
/// parameter has been changed".
#[tokio::test]
async fn a_page_for_a_changed_request_is_an_error() {
    let service = service();
    let mut first = ask("read");
    first["context"] = json!({ "network": "public" });
    first["page"] = json!({ "limit": 1, "properties": { "sort": "id" } });
    let (_, body, _) = post(&service, SUBJECTS, &first).await;
    let mut second = first.clone();
    second["page"]["token"] = body["page"]["next_token"].clone();
    assert_eq!(post(&service, SUBJECTS, &second).await.0, 200);
    for (pointer, value) in [
        ("/subject/type", json!("robot")),
        ("/action/name", json!("write")),
        ("/resource/type", json!("document")),
        ("/resource/id", json!("record-2")),
        ("/context/network", json!("private")),
        ("/context", json!(null)),
        ("/page/properties/sort", json!("name")),
        ("/page/properties", json!(null)),
        ("/page/limit", json!(2)),
        ("/page/limit", json!(null)),
    ] {
        let mut changed = second.clone();
        *changed.pointer_mut(pointer).unwrap() = value;
        let (status, body, _) = post(&service, SUBJECTS, &changed).await;
        assert_eq!(
            (status, &body["code"]),
            (400, &json!("bad_request")),
            "{pointer}"
        );
    }
    // The server ignores the ID of the entity type that is searched for, so the
    // ID may change.
    second["subject"]["id"] = json!("bob");
    assert_eq!(post(&service, SUBJECTS, &second).await.0, 200);
}

/// Section 8.2.2: `next_token` "MUST be an empty string" on the last page.
#[tokio::test]
async fn an_empty_cursor_is_the_end() {
    let (status, body, _) = post(&service(), SUBJECTS, &ask("empty-cursor")).await;
    assert_eq!((status, &body["page"]["next_token"]), (200, &json!("")));
    let [none, empty] =
        [None, Some(String::new())].map(|next| Found::page([Subject::new("user", "alice")], next));
    assert_eq!(none, empty);
}

/// A PEP can then use the same code for the first page and for the next pages.
#[tokio::test]
async fn an_empty_token_asks_for_the_first_page() {
    let mut body = ask("read");
    body["page"] = json!({ "token": "", "limit": 1 });
    let (status, answer, _) = post(&service(), SUBJECTS, &body).await;
    assert_eq!(
        (status, &answer["results"][0]["id"]),
        (200, &json!("alice"))
    );
}

/// Section 8.2.1 with its errata: a page never has more results than `limit`.
#[tokio::test]
async fn a_page_with_more_results_than_the_limit_is_never_sent() {
    let service = service();
    for limit in [0, 1, 2, 3, 100] {
        let mut body = ask("read");
        body["page"] = json!({ "limit": limit });
        let (_, answer, _) = post(&service, SUBJECTS, &body).await;
        assert_eq!(answer["results"].as_array().unwrap().len(), limit.min(3));
        body["action"]["name"] = json!("too-many");
        let (status, answer, _) = post(&service, SUBJECTS, &body).await;
        assert_eq!((status, &answer["code"]), (500, &json!("internal")));
    }
}

#[tokio::test]
async fn instances_with_the_same_key_share_page_tokens() {
    let service = || {
        PdpService::builder(Toy::default())
            .page_token_key([7; 32])
            .build()
            .unwrap()
    };
    let mut body = ask("read");
    body["page"] = json!({ "limit": 1 });
    let (_, first, _) = post(&service(), SUBJECTS, &body).await;
    body["page"]["token"] = first["page"]["next_token"].clone();
    assert_eq!(
        post(&service(), SUBJECTS, &body).await.1["results"][0]["id"],
        "bob"
    );
}

#[tokio::test]
async fn searches_that_can_t_be_answered_say_so() {
    let service = service();
    // `apis` names this search, but the PDP doesn't implement it.
    let (status, body, _) = post(&service, "/access/v1/search/resource", &ask("read")).await;
    assert_eq!((status, &body["code"]), (501, &json!("not_implemented")));
    // `apis` doesn't name this search, so the path doesn't exist.
    assert_eq!(
        post(&service, "/access/v1/search/action", &ask("read"))
            .await
            .0,
        404
    );
    assert_eq!(post(&service, SUBJECTS, &ask("hang")).await.0, 500);
    assert_eq!(post(&service, SUBJECTS, &ask("wrong-type")).await.0, 500);
    assert_eq!(post(&service, SUBJECTS, &ask("empty-id")).await.0, 500);
}

#[tokio::test]
async fn a_page_token_of_another_pdp_with_the_same_key_is_refused() {
    let tenant = |name: &str, identified: bool| {
        let builder = PdpService::builder(Toy::default()).page_token_key([7; 32]);
        let builder = if identified {
            builder.identifier(format!("https://pdp.example.com/{name}"))
        } else {
            builder.base_path(format!("/{name}"))
        };
        builder.build().unwrap()
    };
    for identified in [true, false] {
        let mut body = ask("read");
        body["page"] = json!({ "limit": 1 });
        let (one, two) = ("/one".to_string() + SUBJECTS, "/two".to_string() + SUBJECTS);
        let (_, first, _) = post(&tenant("one", identified), &one, &body).await;
        body["page"]["token"] = first["page"]["next_token"].clone();
        for (name, path, status) in [("one", &one, 200), ("two", &two, 400)] {
            let answer = post(&tenant(name, identified), path, &body).await;
            assert_eq!(answer.0, status, "{name}: {}", answer.1);
        }
    }
}
