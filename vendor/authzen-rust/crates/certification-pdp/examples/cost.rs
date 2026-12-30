//! Measures the time of calls to `PdpService` and to the types, in one thread and without
//! a network.
//!
//! ```text
//! cargo run --release -p certification-pdp --example cost -- [seconds for each] [rounds]
//! ```
//!
//! Each line shows the median and the 99th percentile in µs. Each of the two is the
//! median of the rounds, with the lowest and highest round in parentheses.

use std::hint::black_box;
use std::time::{Duration, Instant};

use authzen_rust::server::{Call, Error, Found, Pdp, PdpService};
use authzen_rust::{
    Decision, EvaluationRequest, EvaluationsRequest, Resource, ResourceSearchRequest,
};
use http::Request;
use http_body_util::Full;
use hyper::body::Bytes;
use hyper::service::Service;
use hyper_util::service::TowerToHyperService;
use serde_json::{Value, json};

#[allow(dead_code)]
#[path = "../src/fixture.rs"]
mod fixture;

struct Fixture;

impl Pdp for Fixture {
    type Caller = ();

    async fn authenticate(&self, _: &http::request::Parts) -> Result<(), Error> {
        Ok(())
    }

    async fn evaluate(&self, _: &Call<()>, asked: &EvaluationRequest) -> Result<Decision, Error> {
        let permit = fixture::decide(&asked.subject, &asked.action, &asked.resource);
        Ok(Decision::from(permit))
    }

    async fn search_resources(
        &self,
        _: &Call<()>,
        asked: &ResourceSearchRequest,
    ) -> Result<Found<Resource>, Error> {
        let of = &asked.resource;
        let mut found = fixture::resources(&of.r#type, &of.properties);
        found.retain(|resource| fixture::decide(&asked.subject, &asked.action, resource));
        Ok(Found::all(found))
    }

    fn apis(&self) -> &[authzen_rust::Api] {
        use authzen_rust::Api::{Evaluation, Evaluations, ResourceSearch};
        &[Evaluation, Evaluations, ResourceSearch]
    }
}

fn evaluation(n: usize) -> Value {
    let user = ["alice", "bob"][n / 4 % 2];
    let action = ["read", "write"][n / 2 % 2];
    let record = ["record-1", "record-2"][n % 2];
    json!({
        "subject": {"type": "user", "id": user},
        "action": {"name": action},
        "resource": {"type": "record", "id": record},
    })
}

/// Returns the median and the 99th percentile of the times, in µs. The times are in
/// nanoseconds.
fn percentiles(mut times: Vec<u64>) -> [f64; 2] {
    times.sort_unstable();
    [50, 99].map(|p| times[(times.len() - 1) * p / 100] as f64 / 1000.0)
}

fn print(name: &str, rounds: &[[f64; 2]]) {
    let column = |i: usize| {
        let mut values: Vec<_> = rounds.iter().map(|round| round[i]).collect();
        values.sort_by(f64::total_cmp);
        let (low, high) = (values[0], values[values.len() - 1]);
        format!("{:.2} ({low:.2} to {high:.2})", values[values.len() / 2])
    };
    println!("| {name} | {} | {} |", column(0), column(1));
}

fn time(length: Duration, mut call: impl FnMut()) -> [f64; 2] {
    let end = Instant::now() + length;
    let mut times = Vec::new();
    loop {
        let start = Instant::now();
        call();
        let now = Instant::now();
        times.push((now - start).as_nanos() as u64);
        if now > end {
            return percentiles(times);
        }
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let seconds: f64 = args.next().map_or(Ok(1.0), |arg| arg.parse())?;
    let rounds: usize = args.next().map_or(Ok(5), |arg| arg.parse())?;
    if rounds == 0 {
        return Err("at least one round is needed".into());
    }
    let length = Duration::try_from_secs_f64(seconds)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()?;
    let service = TowerToHyperService::new(PdpService::builder(Fixture).build()?);
    let batch: Vec<_> = (0..50).map(evaluation).collect();
    let bodies = [
        ("evaluation", evaluation(0)),
        ("evaluations", json!({ "evaluations": batch })),
        (
            "search/resource",
            json!({
                "subject": {"type": "user", "id": "alice"},
                "action": {"name": "read"},
                "resource": {"type": "record"},
            }),
        ),
    ]
    .map(|(path, body)| (path, Bytes::from(body.to_string())));
    let ask = |path: &str, body: &Bytes| {
        let request = Request::post(format!("/access/v1/{path}"))
            .header("content-type", "application/json")
            .header("x-request-id", "cost")
            .body(Full::new(body.clone()))
            .expect("a valid request");
        let Ok(response) = runtime.block_on(service.call(request));
        response
    };

    let names = [
        "`PdpService`, evaluation",
        "`PdpService`, batch of 50",
        "`PdpService`, resource search",
        "`EvaluationRequest::from_slice`",
        "`EvaluationsRequest::from_slice`, batch of 50",
        "`EvaluationRequest` to JSON",
        "`Decision::from_slice`",
        "The policy alone",
        "Nothing, which is the cost of the clock",
    ];
    let mut results = names.map(|_| Vec::new());
    let asked = EvaluationRequest::from_slice(&bodies[0].1)?;
    for (path, body) in &bodies {
        let response = ask(path, body);
        let (status, bytes) = (response.status(), response.body().to_bytes().len());
        println!(
            "{path}: {} bytes, response {status}, {bytes} bytes",
            body.len()
        );
    }
    let decision = ask("evaluation", &bodies[0].1).body().to_bytes();
    assert_eq!(decision, br#"{"decision":true}"#[..]);
    for _ in 0..rounds {
        let round = [
            time(length, || drop(black_box(ask("evaluation", &bodies[0].1)))),
            time(length, || drop(black_box(ask("evaluations", &bodies[1].1)))),
            time(length, || {
                drop(black_box(ask("search/resource", &bodies[2].1)))
            }),
            time(length, || {
                drop(black_box(EvaluationRequest::from_slice(black_box(
                    &bodies[0].1,
                ))))
            }),
            time(length, || {
                drop(black_box(EvaluationsRequest::from_slice(black_box(
                    &bodies[1].1,
                ))))
            }),
            time(length, || {
                drop(black_box(serde_json::to_vec(black_box(&asked))))
            }),
            time(length, || {
                drop(black_box(Decision::from_slice(black_box(&decision))))
            }),
            time(length, || {
                let asked = black_box(&asked);
                black_box(fixture::decide(
                    &asked.subject,
                    &asked.action,
                    &asked.resource,
                ));
            }),
            time(length, || ()),
        ];
        for (all, one) in results.iter_mut().zip(round) {
            all.push(one);
        }
    }
    println!("\n| Call | Median, µs | 99th percentile, µs |\n|---|---|---|");
    for (name, rounds) in names.iter().zip(&results) {
        print(name, rounds);
    }
    Ok(())
}
