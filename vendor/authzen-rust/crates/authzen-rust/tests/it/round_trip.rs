//! Tests of the client against the server, over HTTP.

use authzen_rust::client::{Client, ErrorKind};
use authzen_rust::server::PdpService;
use authzen_rust::{
    Action, EntityType, Evaluation, EvaluationRequest, EvaluationsRequest, Resource, Semantic,
    Subject, SubjectSearchRequest,
};

use crate::server::Toy;

async fn start() -> Client {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/pdp", listener.local_addr().unwrap());
    let service = PdpService::builder(Toy::default())
        .identifier(&url)
        .allow_http_on_loopback()
        .build()
        .unwrap();
    let app = axum::Router::new().fallback_service(service);
    tokio::spawn(async { axum::serve(listener, app).await.unwrap() });
    let builder = Client::builder(url)
        .allow_http_on_loopback()
        .bearer_token("app");
    builder.discover().await.unwrap()
}

fn ask(action: &str) -> EvaluationRequest {
    EvaluationRequest::new(
        Subject::new("user", "alice"),
        Action::new(action),
        Resource::new("record", "1"),
    )
}

#[tokio::test]
async fn single_decisions() {
    let client = start().await;
    assert!(client.is_unconditional_permit(&ask("read")).await);
    assert!(!client.evaluate(&ask("write")).await.unwrap().is_permit());
    let who = client
        .with_request_id("id-1")
        .unwrap()
        .evaluate(&ask("whoami"))
        .await
        .unwrap();
    assert_eq!(who.context.unwrap()["id"], "id-1");
    for action in ["fail", "panic"] {
        assert_eq!(
            *client.evaluate(&ask(action)).await.unwrap_err().kind(),
            ErrorKind::Status(500)
        );
    }
    let error = client.evaluate(&ask("")).await.unwrap_err();
    assert_eq!(*error.kind(), ErrorKind::Status(400));
    assert_eq!(
        error.message(),
        Some(r#"{"code":"bad_request","error":"action.name must not be empty"}"#)
    );
}

#[tokio::test]
async fn batches() {
    let client = start().await;
    let batch = |actions: &[&str], semantic| {
        let items: Vec<_> = actions
            .iter()
            .map(|name| Evaluation::new().with_action(Action::new(*name)))
            .collect();
        let request = EvaluationsRequest::new(items).with_semantic(semantic);
        request
            .with_subject(Subject::new("user", "alice"))
            .with_resource(Resource::new("record", "1"))
    };
    for (semantic, answered) in [
        (Semantic::ExecuteAll, 3),
        (Semantic::DenyOnFirstDeny, 2),
        (Semantic::PermitOnFirstPermit, 1),
    ] {
        let answer = client
            .evaluate_all(&batch(&["read", "fail", "read"], semantic))
            .await
            .unwrap();
        assert_eq!(answer.decisions().len(), answered);
        assert!(
            answer.is_unconditional_permit(0)
                && !answer.is_unconditional_permit(1)
                && !answer.all_unconditional_permits()
        );
    }
    let all = client
        .evaluate_all(&batch(&["read", "read"], Semantic::DenyOnFirstDeny))
        .await
        .unwrap();
    assert!(all.all_unconditional_permits());
}

#[tokio::test]
async fn searches() {
    let client = start().await;
    let request = SubjectSearchRequest::new(
        EntityType::new("user"),
        Action::new("read"),
        Resource::new("record", "1"),
    );
    let found = client
        .search_pages(request.clone().with_limit(1))
        .collect(10)
        .await
        .unwrap();
    assert_eq!(
        found,
        ["alice", "bob", "carol"].map(|id| Subject::new("user", id))
    );
    // The metadata of the PDP doesn't name this search.
    let actions = authzen_rust::ActionSearchRequest::new(
        Subject::new("user", "alice"),
        Resource::new("record", "1"),
    );
    assert_eq!(
        *client.search(&actions).await.unwrap_err().kind(),
        ErrorKind::NotOffered
    );
    // The PDP returns entities of another type than the request asks for.
    let mut wrong = request;
    wrong.action = Action::new("wrong-type").into();
    assert_eq!(
        *client.search(&wrong).await.unwrap_err().kind(),
        ErrorKind::Status(500)
    );
}
