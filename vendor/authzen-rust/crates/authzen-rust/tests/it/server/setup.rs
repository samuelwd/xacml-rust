//! Tests of the server's settings and metadata.

use authzen_rust::{bytes, http_body, serde_json, tower_service};

use super::*;

fn get(path: &str) -> Request<Body> {
    Request::get(path).body(Body::empty()).unwrap()
}

#[tokio::test]
async fn metadata_is_at_the_well_known_path_of_the_identifier() {
    let service = PdpService::builder(Toy::default())
        .identifier("https://pdp.example.com/tenant1")
        .capabilities(["urn:ietf:params:authzen:capability:example"])
        .signed_metadata("a.b.c")
        .metadata_max_age(Duration::from_secs(60))
        .build()
        .unwrap();
    let (status, body, response) =
        send(&service, get("/.well-known/authzen-configuration/tenant1")).await;
    assert_eq!(status, 200);
    assert_eq!(response.headers()["cache-control"], "max-age=60");
    assert_eq!(
        body,
        json!({
            "policy_decision_point": "https://pdp.example.com/tenant1",
            "access_evaluation_endpoint": "https://pdp.example.com/tenant1/access/v1/evaluation",
            "access_evaluations_endpoint": "https://pdp.example.com/tenant1/access/v1/evaluations",
            "search_subject_endpoint": "https://pdp.example.com/tenant1/access/v1/search/subject",
            "search_resource_endpoint": "https://pdp.example.com/tenant1/access/v1/search/resource",
            "capabilities": ["urn:ietf:params:authzen:capability:example"],
            "signed_metadata": "a.b.c"
        })
    );
    assert_eq!(
        post(&service, "/tenant1/access/v1/evaluation", &ask("read"))
            .await
            .0,
        200
    );
    for path in [
        "/.well-known/authzen-configuration",
        "/.well-known/authzen-configuration/tenant2",
        ONE,
    ] {
        assert_eq!(send(&service, get(path)).await.0, 404, "{path}");
    }

    let stripped = PdpService::builder(Toy::default())
        .identifier("https://pdp.example.com/tenant1")
        .base_path("");
    let stripped = stripped.build().unwrap();
    assert_eq!(post(&stripped, ONE, &ask("read")).await.0, 200);
    assert_eq!(
        send(&stripped, get("/.well-known/authzen-configuration/tenant1"))
            .await
            .0,
        200
    );
    // Without an identifier, the server publishes no metadata.
    let without = PdpService::builder(Toy::default()).build().unwrap();
    assert_eq!(
        send(&without, get("/.well-known/authzen-configuration"))
            .await
            .0,
        404
    );
}

#[test]
fn settings_that_can_t_work_are_errors() {
    let builder = || PdpService::builder(Toy::default());
    assert!(
        builder()
            .identifier("http://pdp.example.com")
            .build()
            .is_err()
    );
    assert!(builder().identifier("http://127.0.0.1:1").build().is_err());
    assert!(
        builder()
            .identifier("http://127.0.0.1:1")
            .allow_http_on_loopback()
            .build()
            .is_ok()
    );
    assert!(
        builder()
            .identifier("https://pdp.example.com?x")
            .build()
            .is_err()
    );
    assert!(builder().capabilities(["urn:x"]).build().is_err());
    assert!(builder().base_path("x").build().is_err());
    assert!(builder().www_authenticate("a\nb").build().is_err());
    let shown = format!("{:?}", builder().page_token_key([42; 32]).build().unwrap());
    assert!(!shown.contains("42"), "{shown}");
}

#[test]
fn a_limit_that_refuses_everything_is_an_error() {
    let refused = |limits: Limits, name: &str| {
        let error = PdpService::builder(Toy::default()).limits(limits).build();
        let error = error.unwrap_err().to_string();
        assert!(error.contains(name), "{name}: {error}");
    };
    macro_rules! zero {
        ($zero:expr, $($name:ident)+) => {$({
            let mut limits = Limits::default();
            limits.$name = $zero;
            refused(limits, stringify!($name));
        })+};
    }
    zero!(0, max_body_bytes max_depth);
    zero!(0, max_values max_evaluations concurrent_evaluations page_size max_page_size);
    zero!(0, max_concurrent_requests max_concurrent_searches);
    zero!(Duration::ZERO, authentication_timeout body_timeout evaluation_timeout);
    zero!(Duration::ZERO, evaluations_timeout search_timeout response_timeout);
    // This exceeds the maximum number of permits of a Tokio semaphore.
    zero!(usize::MAX, concurrent_evaluations max_concurrent_requests max_concurrent_searches);
}

/// The server replaces a deadline that the clock can't represent with one in a
/// year.
#[tokio::test]
async fn a_timeout_can_be_longer_than_the_clock() {
    let service = limited(|limits| {
        limits.authentication_timeout = Duration::MAX;
        limits.body_timeout = Duration::MAX;
        limits.evaluation_timeout = Duration::MAX;
        limits.evaluations_timeout = Duration::MAX;
        limits.search_timeout = Duration::MAX;
        limits.response_timeout = Duration::MAX;
    });
    for (path, body) in [
        (ONE, ask("read")),
        (MANY, ask_all(&["read"], "execute_all")),
        (SUBJECTS, ask("read")),
    ] {
        assert_eq!(post(&service, path, &body).await.0, 200, "{path}");
    }
}

#[tokio::test]
async fn a_slash_at_the_end_belongs_to_no_path() {
    let service = PdpService::builder(Toy::default()).base_path("/tenant1/");
    let service = service.build().unwrap();
    for (path, status) in [
        ("/tenant1/access/v1/evaluation", 200),
        ("/tenant1//access/v1/evaluation", 404),
        ("/tenant1/access/v1/evaluation/", 404),
    ] {
        let answer = post(&service, path, &ask("read")).await;
        assert_eq!(answer.0, status, "{path}");
    }
}

/// Section 9.1.1: a missing endpoint tells the PEP that the PDP doesn't support
/// that API.
#[tokio::test]
async fn an_api_that_the_pdp_lacks_isn_t_in_the_metadata() {
    struct Single;
    impl Pdp for Single {
        type Caller = ();
        async fn authenticate(&self, _: &http::request::Parts) -> Result<(), Error> {
            Ok(())
        }
        fn apis(&self) -> &[Api] {
            &[]
        }
        async fn evaluate(&self, _: &Call<()>, _: &EvaluationRequest) -> Result<Decision, Error> {
            Ok(Decision::permit())
        }
    }
    let service = PdpService::builder(Single).identifier("https://pdp.example.com");
    let service = service.build().unwrap();
    let (_, metadata, _) = send(&service, get("/.well-known/authzen-configuration")).await;
    let names: Vec<_> = metadata.as_object().unwrap().keys().collect();
    assert_eq!(
        names,
        ["access_evaluation_endpoint", "policy_decision_point"]
    );
    assert_eq!(post(&service, ONE, &ask("read")).await.0, 200);
    assert_eq!(post(&service, MANY, &ask("read")).await.0, 404);
}

#[test]
fn secrets_are_in_no_output() {
    let builder = || {
        PdpService::builder(Toy::default())
            .page_token_key([42; 32])
            .signed_metadata("hunter2-jwt")
    };
    let shown = format!("{:?}", builder().identifier("https://pdp.example.com/t1"));
    assert!(shown.contains("https://pdp.example.com/t1"), "{shown}");
    let mut all = shown;
    all += &format!(
        "{:?}",
        builder().identifier("https://user:hunter2@pdp.example.com")
    );
    let call = Call::new("hunter2-caller", Instant::now());
    all += &format!("{call:?}");
    assert!(all.contains("Call") && !all.contains("hunter2"), "{all}");
    // The key as decimal or hexadecimal numbers, as text, and in Base64. The
    // time in `Call` also contains digits, so the test can't search for a
    // single 42.
    let all: String = all.to_lowercase().split_whitespace().collect();
    for key in ["42,42", "2a2a", "2a,0x2a", "2a,2a", "****", "kioq"] {
        assert!(!all.contains(key), "{key}: {all}");
    }
}

/// The types in the public API come from the crates that this crate re-exports.
#[test]
fn the_crates_in_the_api_are_re_exported() {
    fn body<B: http_body::Body<Data = bytes::Bytes>>(_: &B) {}
    fn service_of<S: tower_service::Service<authzen_rust::http::Request<Body>>>(_: &S) {}
    body(&authzen_rust::server::Body::default());
    service_of(&service());
    let _: authzen_rust::Properties = serde_json::Map::new();
}
