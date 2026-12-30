//! Tests of the client's settings and of the PDP's metadata.

use super::*;

#[test]
fn settings_that_can_t_work_are_errors() {
    let https = || Client::builder("https://pdp.example.com");
    for refused in [
        Client::builder("http://pdp.example.com"),
        Client::builder("http://127.0.0.1:8080"),
        // `allow_http_on_loopback` allows `http` only for loopback addresses.
        Client::builder("http://pdp.example.com").allow_http_on_loopback(),
        Client::builder("http://127.0.0.1.example.com").allow_http_on_loopback(),
        Client::builder("http://10.0.0.1").allow_http_on_loopback(),
        Client::builder("https://pdp.example.com/?a"),
        Client::builder("https://pdp.example.com/#a"),
        Client::builder("pdp.example.com"),
        Client::builder("file:///etc/passwd"),
        https().header("a b", "x"),
        https().header("x", "a\nb"),
        https().header("X-Request-ID", "x"),
        https().header("content-type", "text/plain"),
        https().header("host", "other"),
        https().header("content-length", "0"),
        https().header("transfer-encoding", "chunked"),
        https().header("connection", "close"),
        https().header("x", "1").header("X", "2"),
        https()
            .header("authorization", "Basic eA==")
            .bearer_token("t"),
        https().bearer_token(""),
        https().add_root_certificates_pem("none"),
        https().client_certificate_pem("none"),
        https().allow_endpoints_at("http://api.example.com"),
    ] {
        let shown = format!("{refused:?}");
        assert!(
            matches!(
                refused.build().unwrap_err().kind(),
                ErrorKind::Configuration(_)
            ),
            "{shown}"
        );
    }
    assert!(
        https()
            .header("authorization", "Basic eA==")
            .build()
            .is_ok()
    );
    assert!(
        Client::builder("http://localhost:1")
            .allow_http_on_loopback()
            .build()
            .is_ok()
    );
    assert!(
        Client::builder("http://[::1]:1/a")
            .allow_http_on_loopback()
            .build()
            .is_ok()
    );
}

/// Starts a PDP with this metadata. `BASE` in the document stands for the PDP's
/// URL.
async fn with_metadata(headers: &'static [(&str, &str)], document: Value) -> Wire {
    Wire::start(move |seen| {
        if !seen.path().starts_with("/.well-known/") {
            return ok(PERMIT);
        }
        let base = format!("http://{}", seen.header("host").unwrap());
        let mut all = vec![JSON];
        all.extend(headers);
        respond(200, &all, &document.to_string().replace("BASE", &base))
    })
    .await
}

#[tokio::test]
async fn discovery_uses_the_endpoints_of_the_metadata() {
    let document = json!({
        "policy_decision_point": "BASE/tenant1",
        "access_evaluation_endpoint": "BASE/v2/decide?x=1",
        "unknown": 1
    });
    let wire = with_metadata(&[("cache-control", "max-age=60")], document).await;
    let builder = Client::builder(format!("{}/tenant1", wire.url)).allow_http_on_loopback();
    let client = builder
        .bearer_token("tok")
        .header("x-api-key", "k")
        .discover()
        .await
        .unwrap();
    assert!(client.is_unconditional_permit(&ask()).await);
    assert_eq!(client.metadata_max_age(), Some(Duration::from_secs(60)));
    assert!(
        client
            .metadata()
            .unwrap()
            .access_evaluations_endpoint
            .is_none()
    );
    let error = client
        .evaluate_all(&ask_three(Semantic::ExecuteAll))
        .await
        .unwrap_err();
    assert_eq!(*error.kind(), ErrorKind::NotOffered);
    assert_eq!(
        *client.search(&find()).await.unwrap_err().kind(),
        ErrorKind::NotOffered
    );
    let seen = wire.seen();
    assert_eq!(seen.len(), 2);
    assert!(
        seen[0]
            .head
            .starts_with("GET /.well-known/authzen-configuration/tenant1 HTTP/1.1\r\n")
    );
    // The metadata is public, so the client sends no credentials for it.
    assert_eq!(
        (seen[0].header("authorization"), seen[0].header("x-api-key")),
        (None, None)
    );
    assert_eq!(seen[1].path(), "/v2/decide?x=1");
    assert_eq!(seen[1].header("authorization"), Some("Bearer tok"));
}

#[tokio::test]
async fn an_endpoint_that_the_metadata_leaves_out_has_a_default_if_asked_for() {
    let document = json!({
        "policy_decision_point": "BASE",
        "access_evaluation_endpoint": "BASE/decide"
    });
    let wire = with_metadata(&[], document).await;
    let client = builder(&wire).assume_default_endpoints();
    let client = client.discover().await.unwrap();
    assert!(client.is_unconditional_permit(&ask()).await);
    client.search(&find()).await.unwrap_err();
    let paths: Vec<_> = wire
        .seen()
        .iter()
        .map(|seen| seen.path().to_string())
        .collect();
    assert_eq!(paths[1..], ["/decide", "/access/v1/search/resource"]);
}

#[tokio::test]
async fn metadata_of_another_pdp_or_origin_is_refused() {
    let with = |name: &str, value: Value| {
        let mut document = json!({
            "policy_decision_point": "BASE", "access_evaluation_endpoint": "BASE/access/v1/evaluation"
        });
        document[name] = value;
        document
    };
    for document in [
        with("policy_decision_point", json!("BASE/")),
        with("policy_decision_point", json!("https://pdp.example.com")),
        with(
            "access_evaluation_endpoint",
            json!("https://attacker.example.com/access/v1/evaluation"),
        ),
        with(
            "access_evaluation_endpoint",
            json!("http://127.0.0.1:1/access/v1/evaluation"),
        ),
        with(
            "access_evaluation_endpoint",
            json!("http://pdp.example.com/access/v1/evaluation"),
        ),
        with("search_subject_endpoint", json!("BASE/x#fragment")),
        with(
            "search_action_endpoint",
            json!("https://attacker.example.com/"),
        ),
        with("signed_metadata", json!("a.b.c")),
    ] {
        let wire = with_metadata(&[], document.clone()).await;
        let error = builder(&wire).discover().await.unwrap_err();
        assert!(
            matches!(error.kind(), ErrorKind::Metadata(_)),
            "{document}: {error:?}"
        );
    }
    let document = with(
        "search_action_endpoint",
        json!("https://api.example.com:8443/actions"),
    );
    let wire = with_metadata(&[], document).await;
    builder(&wire)
        .allow_endpoints_at("https://api.example.com")
        .discover()
        .await
        .unwrap_err();
    builder(&wire)
        .allow_endpoints_at("https://api.example.com:8443")
        .discover()
        .await
        .unwrap();
    let wire = with_metadata(&[], with("signed_metadata", json!("a.b.c"))).await;
    builder(&wire)
        .ignore_signed_metadata()
        .discover()
        .await
        .unwrap();
}

#[tokio::test]
async fn discovery_that_fails_gives_no_client() {
    let good = r#"{"policy_decision_point":"x","policy_decision_point":"x"}"#;
    for reply in [
        respond(404, &[JSON], "{}"),
        respond(302, &[("location", "/")], ""),
        respond(200, &[("content-type", "text/html")], "{}"),
        ok("{}"),
        ok("[]"),
        ok(good),
        ok(&format!(r#"{{"x":"{}"}}"#, "x".repeat(300_000))),
    ] {
        let wire = Wire::start(move |_| reply.clone()).await;
        builder(&wire).discover().await.unwrap_err();
        assert_eq!(wire.seen().len(), 1);
    }
}
