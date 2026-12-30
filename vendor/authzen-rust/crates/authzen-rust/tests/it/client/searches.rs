//! Tests of searches and their pages.

use super::*;

#[tokio::test]
async fn all_pages_are_read_with_only_the_token_changed() {
    let wire = Wire::start(pages).await;
    let client = builder(&wire).build().unwrap();
    let found = client
        .search_pages(find().with_limit(1))
        .collect(3)
        .await
        .unwrap();
    assert_eq!(
        found,
        ["0", "1", "2"].map(|id| Resource::new("document", id))
    );
    let mut bodies: Vec<Value> = wire
        .seen()
        .iter()
        .map(|seen| serde_json::from_str(&seen.body).unwrap())
        .collect();
    let tokens: Vec<_> = bodies
        .iter_mut()
        .map(|b| b["page"].as_object_mut().unwrap().remove("token"))
        .collect();
    assert_eq!(tokens, [None, Some(json!("1")), Some(json!("2"))]);
    assert!(bodies.windows(2).all(|pair| pair[0] == pair[1]));

    let too_many = client.search_pages(find()).collect(2).await.unwrap_err();
    assert_eq!(*too_many.kind(), ErrorKind::TooManyResults);
    let too_many = client
        .search_pages(find())
        .with_max_pages(2)
        .collect(10)
        .await
        .unwrap_err();
    assert_eq!(*too_many.kind(), ErrorKind::TooManyResults);
    assert_eq!(
        client
            .search_pages(find())
            .with_max_pages(3)
            .collect(10)
            .await
            .unwrap()
            .len(),
        3
    );
}

/// The PDP always returns a new token but no results, so the limit on results
/// never applies.
#[tokio::test]
async fn a_search_ends_after_a_thousand_pages() {
    let calls = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&calls);
    let wire = Wire::start(move |_| {
        let next = seen.fetch_add(1, Ordering::SeqCst).to_string();
        ok(&json!({ "page": { "next_token": next }, "results": [] }).to_string())
    })
    .await;
    let client = builder(&wire).build().unwrap();
    let error = client.search_pages(find()).collect(1).await.unwrap_err();
    assert_eq!(*error.kind(), ErrorKind::TooManyResults);
    assert_eq!(calls.load(Ordering::SeqCst), 1_000);
}

#[tokio::test]
async fn an_error_isn_t_the_end_of_the_pages() {
    let calls = AtomicUsize::new(0);
    let wire = Wire::start(move |seen| match calls.fetch_add(1, Ordering::SeqCst) {
        1 => respond(500, &[], ""),
        _ => pages(seen),
    })
    .await;
    let mut all = builder(&wire).build().unwrap().search_pages(find());
    assert_eq!(all.next().await.unwrap().unwrap().results[0].id, "0");
    assert_eq!(
        *all.next().await.unwrap_err().kind(),
        ErrorKind::Status(500)
    );
    assert_eq!(all.next().await.unwrap().unwrap().results[0].id, "1");
    assert_eq!(all.next().await.unwrap().unwrap().results[0].id, "2");
    assert!(all.next().await.unwrap().is_none());
    assert!(all.next().await.unwrap().is_none());
}

/// A PDP that stores the position itself may use the same token for all pages.
#[tokio::test]
async fn a_token_may_come_back_with_other_results() {
    let calls = AtomicUsize::new(0);
    let wire = Wire::start(move |_| {
        let call = calls.fetch_add(1, Ordering::SeqCst);
        let next = if call < 3 { "cursor" } else { "" };
        let results = json!([{ "type": "document", "id": call.to_string() }]);
        ok(&json!({ "page": { "next_token": next }, "results": results }).to_string())
    })
    .await;
    let client = builder(&wire).build().unwrap();
    assert_eq!(
        client.search_pages(find()).collect(10).await.unwrap().len(),
        4
    );
}

#[tokio::test]
async fn a_token_that_comes_back_ends_the_search_with_an_error() {
    let wire = Wire::start(|_| ok(r#"{"results":[],"page":{"next_token":"again"}}"#)).await;
    let error = builder(&wire)
        .build()
        .unwrap()
        .search_pages(find())
        .collect(10)
        .await
        .unwrap_err();
    assert!(matches!(error.kind(), ErrorKind::Response(e) if e.path() == "page.next_token"));
    assert_eq!(wire.seen().len(), 2);
}

/// Each page arrives before the timeout, but there is always a next page.
#[tokio::test]
async fn all_pages_together_have_a_time_limit() {
    let wire = Wire::start(slow_pages()).await;
    let client = builder(&wire).build().unwrap();
    let begun = Instant::now();
    let pages = client.search_pages(find());
    let late = pages.with_max_time(Duration::from_millis(300));
    assert_eq!(
        *late.collect(10).await.unwrap_err().kind(),
        ErrorKind::Timeout
    );
    assert!(begun.elapsed() < Duration::from_secs(3));
}
