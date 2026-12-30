//! Tests of the service. They call it directly, as an HTTP server would.

mod batches;
mod places;
mod requests;
mod searches;
mod setup;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use authzen_rust::server::{
    Blocking, BlockingPdp, Call, Error, ErrorCode, EvaluationErrors, Found, Limits, Pdp, PdpService,
};
use authzen_rust::{
    Action, ActionSearchRequest, Api, Decision, EvaluationRequest, Resource, ResourceSearchRequest,
    Subject, SubjectSearchRequest,
};
use axum::body::{Body, to_bytes};
use http::{HeaderMap, Method, Request};
use serde_json::{Value, json};
use tower_service::Service;

/// A PDP that decides by the name of the action. It permits `read`, and some
/// other names make it fail, wait, or panic. It counts the evaluations and the
/// subject searches.
#[derive(Clone, Default)]
pub struct Toy {
    asked: Arc<AtomicUsize>,
}

impl Pdp for Toy {
    type Caller = String;

    async fn authenticate(&self, request: &http::request::Parts) -> Result<String, Error> {
        let header = request
            .headers
            .get("authorization")
            .ok_or_else(Error::unauthorized)?;
        match header.to_str().unwrap_or_default().strip_prefix("Bearer ") {
            Some("panic") => panic!("on purpose"),
            Some("slow") => std::future::pending().await,
            Some("forbidden") => Err(Error::forbidden("not for you")),
            Some(caller) => Ok(caller.to_string()),
            None => Err(Error::unauthorized()),
        }
    }

    fn apis(&self) -> &[Api] {
        &[Api::Evaluations, Api::SubjectSearch, Api::ResourceSearch]
    }

    fn validate(&self, _: &Call<String>, request: &EvaluationRequest) -> Result<(), Error> {
        match request.action.name.as_str() {
            "invalid" => Err(Error::bad_request("no such action")),
            "panic-early" => panic!("on purpose"),
            _ => Ok(()),
        }
    }

    async fn evaluate(
        &self,
        call: &Call<String>,
        request: &EvaluationRequest,
    ) -> Result<Decision, Error> {
        self.asked.fetch_add(1, Ordering::SeqCst);
        match request.action.name.as_str() {
            "read" => Ok(Decision::permit()),
            "whoami" => {
                let who = json!({ "caller": call.caller(), "id": call.request_id() });
                Ok(Decision::permit().with_context(who.as_object().unwrap().clone()))
            }
            "panic" => panic!("on purpose"),
            "hang" => std::future::pending().await,
            "sleep-and-permit" => {
                // This never yields, so the server can't stop it at the
                // deadline.
                std::thread::sleep(call.deadline() - Instant::now() + Duration::from_millis(50));
                Ok(Decision::permit())
            }
            "fail" => {
                Err(Error::internal("the store is down").with_source("password of db-1: hunter2"))
            }
            _ => Ok(Decision::deny()),
        }
    }

    async fn search_subjects(
        &self,
        _: &Call<String>,
        r: &SubjectSearchRequest,
    ) -> Result<Found<Subject>, Error> {
        self.asked.fetch_add(1, Ordering::SeqCst);
        match r.action.name.as_str() {
            "hang" => std::future::pending().await,
            "wrong-type" => Ok(Found::all([Subject::new("robot", "r2")])),
            "empty-id" => Ok(Found::all([Subject::new("user", "")])),
            // Some stores return an empty cursor after the last page.
            "empty-cursor" => Ok(Found::page(
                [Subject::new("user", "alice")],
                Some(String::new()),
            )),
            // The PDP makes the page itself, with one result more than the
            // limit.
            "too-many" => {
                let ids = 0..=r.page.limit.unwrap();
                let found = ids.map(|id| Subject::new("user", id.to_string()));
                Ok(Found::page(found, Some("next".to_string())))
            }
            _ => Ok(Found::all(
                ["carol", "alice", "bob"].map(|id| Subject::new(r.subject.r#type.clone(), id)),
            )),
        }
    }
}

pub type Answer = (u16, Value, http::Response<authzen_rust::server::Body>);

pub async fn send<P: Pdp>(service: &PdpService<P>, request: Request<Body>) -> Answer {
    let response = service.clone().call(request).await.unwrap();
    let body = to_bytes(Body::new(response.clone_body()), usize::MAX)
        .await
        .unwrap();
    assert_eq!(response.headers()["content-type"], "application/json");
    let value: Value = serde_json::from_slice(&body).expect("every body is JSON");
    assert!(value.is_object(), "section 10.1.1: every body is an object");
    (response.status().as_u16(), value, response)
}

trait CloneBody {
    fn clone_body(&self) -> authzen_rust::server::Body;
}

impl CloneBody for http::Response<authzen_rust::server::Body> {
    fn clone_body(&self) -> authzen_rust::server::Body {
        self.body().clone()
    }
}

pub fn request(path: &str, body: impl Into<Body>) -> Request<Body> {
    let request = Request::post(path)
        .header("content-type", "application/json")
        .header("authorization", "Bearer app");
    request.body(body.into()).unwrap()
}

pub async fn post<P: Pdp>(service: &PdpService<P>, path: &str, body: &Value) -> Answer {
    send(service, request(path, body.to_string())).await
}

pub fn service() -> PdpService<Toy> {
    limited(|_| {})
}

pub fn limited(change: impl FnOnce(&mut Limits)) -> PdpService<Toy> {
    let mut limits = Limits::default();
    limits.evaluation_timeout = Duration::from_millis(100);
    limits.authentication_timeout = Duration::from_millis(100);
    limits.search_timeout = Duration::from_millis(100);
    change(&mut limits);
    PdpService::builder(Toy::default())
        .identifier("https://pdp.example.com")
        .limits(limits)
        .build()
        .unwrap()
}

pub fn ask(action: &str) -> Value {
    json!({
        "subject": { "type": "user", "id": "alice" },
        "action": { "name": action },
        "resource": { "type": "record", "id": "record-1" }
    })
}

pub fn ask_all(actions: &[&str], semantic: &str) -> Value {
    let items: Vec<_> = actions
        .iter()
        .map(|name| json!({ "action": { "name": name } }))
        .collect();
    let mut body = ask("unused");
    body["evaluations"] = json!(items);
    body["options"] = json!({ "evaluations_semantic": semantic });
    body
}

pub const ONE: &str = "/access/v1/evaluation";
pub const MANY: &str = "/access/v1/evaluations";
pub const SUBJECTS: &str = "/access/v1/search/subject";

#[tokio::test]
async fn decisions_are_200() {
    let service = service();
    let (status, body, response) = post(&service, ONE, &ask("read")).await;
    assert_eq!((status, body), (200, json!({ "decision": true })));
    assert_eq!(response.headers()["cache-control"], "no-store");
    let (status, body, _) = post(&service, ONE, &ask("write")).await;
    assert_eq!((status, body), (200, json!({ "decision": false })));
    // This endpoint ignores `evaluations`, because it is an unknown member
    // here.
    let (status, body, _) = post(&service, ONE, &ask_all(&["write"], "nonsense")).await;
    assert_eq!((status, body), (200, json!({ "decision": false })));
}

#[tokio::test]
async fn a_failed_pdp_is_500_and_says_little() {
    let service = service();
    for (action, message) in [
        ("panic", "the PDP failed"),
        ("panic-early", "the PDP failed"),
        ("hang", "the PDP didn't answer in time"),
        ("sleep-and-permit", "the PDP didn't answer in time"),
        ("fail", "the store is down"),
    ] {
        let (status, body, response) = post(&service, ONE, &ask(action)).await;
        assert_eq!(
            (status, body),
            (500, json!({ "code": "internal", "error": message })),
            "{action}"
        );
        // The source of the error is only for the program that runs the
        // service.
        let error = response.extensions().get::<Error>().unwrap();
        let source = std::error::Error::source(error).map(|source| source.to_string());
        assert_eq!(
            source.is_some_and(|s| s.contains("hunter2")),
            action == "fail"
        );
    }
    // Later requests aren't affected.
    assert_eq!(post(&service, ONE, &ask("read")).await.0, 200);
}

/// On a runtime with one thread, a PDP that never yields also delays the timer
/// of the deadline.
#[tokio::test(flavor = "current_thread")]
async fn a_late_permit_is_never_used_on_a_single_thread() {
    assert_eq!(post(&service(), ONE, &ask("sleep-and-permit")).await.0, 500);
    let (status, body, _) = post(
        &service(),
        MANY,
        &ask_all(&["sleep-and-permit", "read"], "execute_all"),
    )
    .await;
    assert_eq!(
        (status, &body["evaluations"][0]["decision"]),
        (200, &json!(false))
    );
}

#[tokio::test]
async fn a_validation_error_is_the_answer_to_the_whole_request() {
    let service = service();
    let (status, body, _) = post(&service, ONE, &ask("invalid")).await;
    assert_eq!((status, &body["error"]), (400, &json!("no such action")));
    let (status, body, _) = post(
        &service,
        MANY,
        &ask_all(&["read", "invalid"], "execute_all"),
    )
    .await;
    assert_eq!(
        (status, &body["error"]),
        (400, &json!("evaluations[1]: no such action"))
    );
}

#[tokio::test]
async fn the_status_is_that_of_the_code() {
    struct Refuses(ErrorCode);
    impl Pdp for Refuses {
        type Caller = ();
        async fn authenticate(&self, _: &http::request::Parts) -> Result<(), Error> {
            Err(Error::new(self.0, "no"))
        }
        async fn evaluate(&self, _: &Call<()>, _: &EvaluationRequest) -> Result<Decision, Error> {
            Ok(Decision::permit())
        }
    }
    for code in [
        ErrorCode::Forbidden,
        ErrorCode::TooManyRequests,
        ErrorCode::Unavailable,
        ErrorCode::NotImplemented,
    ] {
        let service = PdpService::builder(Refuses(code)).build().unwrap();
        let (status, body, response) = post(&service, ONE, &ask("read")).await;
        assert_eq!(
            (status, &body["code"]),
            (code.status(), &json!(code.as_str()))
        );
        let headers: &HeaderMap = response.headers();
        assert!(!headers.contains_key("www-authenticate"));
    }
}

/// A PDP whose `Caller` panics when it is hashed. The methods of the PDP
/// themselves never fail.
struct BadHash;

struct BadCaller;

impl std::hash::Hash for BadCaller {
    fn hash<H: std::hash::Hasher>(&self, _: &mut H) {
        panic!("on purpose")
    }
}

impl Pdp for BadHash {
    type Caller = BadCaller;

    async fn authenticate(&self, _: &http::request::Parts) -> Result<BadCaller, Error> {
        Ok(BadCaller)
    }

    fn apis(&self) -> &[Api] {
        &[Api::SubjectSearch]
    }

    async fn evaluate(
        &self,
        _: &Call<BadCaller>,
        _: &EvaluationRequest,
    ) -> Result<Decision, Error> {
        Ok(Decision::permit())
    }

    async fn search_subjects(
        &self,
        _: &Call<BadCaller>,
        _: &SubjectSearchRequest,
    ) -> Result<Found<Subject>, Error> {
        Ok(Found::all(["a", "b"].map(|id| Subject::new("user", id))))
    }
}
