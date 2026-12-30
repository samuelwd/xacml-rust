//! Sends the requests of the certification scenario to a PDP with the client
//! of authzen-rust, and prints what the client returns.
//!
//! ```text
//! cargo run -p certification-pdp --example ask -- https://pdp.example.com \
//!     [--discover] [--request-id <required|if-present|off>] \
//!     [--ca <certificates in PEM>] [--header <name>=<value>]
//! ```
//!
//! Exits with status 1 if the client returned an error, if the decisions differ
//! from those that the fixture gives, or if a search doesn't return two
//! results.

use std::process::ExitCode;

use authzen_rust::client::{Client, RequestIdCheck};
use authzen_rust::{
    Action, ActionSearchRequest, EntityType, Evaluation, EvaluationRequest, EvaluationsRequest,
    Resource, ResourceSearchRequest, Subject, SubjectSearchRequest,
};

type Failure = Box<dyn std::error::Error>;

async fn client() -> Result<Client, Failure> {
    let mut args = std::env::args().skip(1);
    let identifier = args.next().ok_or("the identifier of the PDP is missing")?;
    let mut builder = Client::builder(identifier).allow_http_on_loopback();
    let mut discover = false;
    while let Some(option) = args.next() {
        if option == "--discover" {
            discover = true;
            continue;
        }
        let value = args.next().ok_or("an option without a value")?;
        builder = match option.as_str() {
            "--request-id" => builder.request_id_check(match value.as_str() {
                "required" => RequestIdCheck::Required,
                "if-present" => RequestIdCheck::IfPresent,
                "off" => RequestIdCheck::Off,
                _ => return Err("--request-id <required|if-present|off>".into()),
            }),
            "--ca" => builder.add_root_certificates_pem(std::fs::read(value)?),
            "--header" => {
                let (name, value) = value.split_once('=').ok_or("--header <name>=<value>")?;
                if name.eq_ignore_ascii_case("authorization") {
                    builder.bearer_token(value.trim_start_matches("Bearer "))
                } else {
                    builder.header(name, value)
                }
            }
            _ => return Err(format!("unknown option {option}").into()),
        };
    }
    Ok(if discover {
        builder.discover().await?
    } else {
        builder.build()?
    })
}

fn request(user: &str, action: Action, record: u8, status: Option<&str>) -> EvaluationRequest {
    let mut resource = Resource::new("record", format!("record-{record}"));
    if let Some(status) = status {
        resource = resource.with_property("status", status);
    }
    EvaluationRequest::new(Subject::new("user", user), action, resource)
}

#[tokio::main]
async fn main() -> Result<ExitCode, Failure> {
    let client = client().await?;
    let mut agrees = true;
    let read = || Action::new("read");
    let write = || Action::new("write");
    let single = [
        (request("alice", read(), 1, None), true),
        (request("alice", write(), 1, None), true),
        (request("bob", write(), 1, None), false),
        (request("alice", write(), 2, Some("archived")), false),
        (request("carol", read(), 1, None), false),
    ];
    for (request, expected) in &single {
        let answer = client.evaluate(request).await;
        agrees &= answer
            .as_ref()
            .is_ok_and(|decision| decision.is_permit() == *expected);
        println!(
            "evaluation {} {} {}, expected {expected}: {answer:?}",
            request.subject.id, request.action.name, request.resource.id
        );
    }

    use authzen_rust::Semantic::{DenyOnFirstDeny, ExecuteAll, PermitOnFirstPermit};
    // The first evaluation uses every default. Each of the others replaces one
    // part.
    let batch = EvaluationsRequest::new([
        Evaluation::new(),
        Evaluation::new().with_action(write()),
        Evaluation::new().with_resource(Resource::new("record", "record-2")),
    ])
    .with_subject(Subject::new("user", "bob"))
    .with_action(read())
    .with_resource(Resource::new("record", "record-1"));
    for (semantic, expected) in [
        (ExecuteAll, &[true, false, true][..]),
        (DenyOnFirstDeny, &[true, false]),
        (PermitOnFirstPermit, &[true]),
    ] {
        let answer = client
            .evaluate_all(&batch.clone().with_semantic(semantic))
            .await;
        agrees &= answer.as_ref().is_ok_and(|answer| {
            answer
                .decisions()
                .iter()
                .map(|d| d.is_permit())
                .eq(expected.iter().copied())
        });
        println!(
            "evaluations {}, expected {expected:?}: {answer:?}",
            semantic.as_str()
        );
    }

    let alice = || Subject::new("user", "alice");
    let record = || Resource::new("record", "record-1");
    let subjects = client
        .search(&SubjectSearchRequest::new(
            EntityType::new("user"),
            read(),
            record(),
        ))
        .await;
    println!("subject search, expected alice and bob: {subjects:?}");
    let resources = client
        .search(&ResourceSearchRequest::new(
            alice(),
            read(),
            EntityType::new("record"),
        ))
        .await;
    println!("resource search, expected record-1 and record-2: {resources:?}");
    let actions = client
        .search(&ActionSearchRequest::new(alice(), record()))
        .await;
    println!("action search, expected read and write: {actions:?}");
    agrees &= subjects.is_ok_and(|page| page.results.len() == 2)
        && resources.is_ok_and(|page| page.results.len() == 2)
        && actions.is_ok_and(|page| page.results.len() == 2);
    Ok(if agrees {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}
