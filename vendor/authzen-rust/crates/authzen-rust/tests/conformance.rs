//! The suite of `authzen-rust-conformance` against the server, the client, and
//! the blocking client. The suite isn't published, so this file isn't in the
//! package (`exclude` in `Cargo.toml`), and the other tests don't need it.

#![cfg(all(feature = "client", feature = "server"))]

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use authzen_rust::client::{Client, ClientBuilder, blocking};
use authzen_rust::server::{Blocking, BlockingPdp, Call, Error, Found, Limits, PdpService};
use authzen_rust::{
    Action, ActionSearchRequest, Api, Decision, EvaluationRequest, EvaluationsRequest,
    EvaluationsResponse, Resource, ResourceSearchRequest, Subject, SubjectSearchRequest,
};
use authzen_rust_conformance::client::{self, Connect, Settings, Target};
use authzen_rust_conformance::report::{Report, Verdict};
use authzen_rust_conformance::server;
use authzen_rust_conformance::table::{Kind, Table};
use authzen_rust_conformance::tls::Authority;
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use rcgen::KeyPair;
use serde::Serialize;
use serde_json::{Value, json};
use tokio::net::{TcpListener, TcpStream};
use tokio::runtime::Runtime;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;

/// Answers from the reference table.
struct Reference {
    table: Table,
    /// Whether searches return one page, with a cursor of the table's.
    own_pages: bool,
}

impl Reference {
    fn find<T>(
        &self,
        kind: Kind,
        request: &impl Serialize,
        read: impl Fn(Value) -> T,
    ) -> Result<Found<T>, Error> {
        let request = serde_json::to_value(request).unwrap();
        if !self.own_pages {
            return Ok(Found::all(
                self.table.search(kind, &request).into_iter().map(read),
            ));
        }
        let page = self.table.search_page(kind, &request);
        let page = page.map_err(|_| Error::internal("a cursor that the table didn't give"))?;
        let next = Some(page.next_token).filter(|token| !token.is_empty());
        let results = page.results.into_iter().map(read);
        Ok(Found::page(results, next).with_total(page.total as u64))
    }
}

fn text(value: &Value, name: &str) -> String {
    value[name].as_str().unwrap().to_string()
}

impl BlockingPdp for Reference {
    type Caller = ();

    fn authenticate(&self, request: &http::request::Parts) -> Result<(), Error> {
        match request.headers.get("authorization").map(|h| h.as_bytes()) {
            Some(b"Bearer reference") => Ok(()),
            _ => Err(Error::unauthorized()),
        }
    }

    fn apis(&self) -> &[Api] {
        Api::ALL
    }

    fn evaluate(&self, _: &Call<()>, request: &EvaluationRequest) -> Result<Decision, Error> {
        let request = serde_json::to_value(request).unwrap();
        let verdict = self.table.decide(&request);
        let verdict = verdict.map_err(|failed| Error::internal(failed.to_string()))?;
        let mut decision = Decision::from(verdict.decision);
        decision.context = verdict.context;
        Ok(decision)
    }

    fn search_subjects(
        &self,
        _: &Call<()>,
        request: &SubjectSearchRequest,
    ) -> Result<Found<Subject>, Error> {
        self.find(Kind::Subject, request, |found| {
            Subject::new(text(&found, "type"), text(&found, "id"))
        })
    }

    fn search_resources(
        &self,
        _: &Call<()>,
        request: &ResourceSearchRequest,
    ) -> Result<Found<Resource>, Error> {
        self.find(Kind::Resource, request, |found| {
            Resource::new(text(&found, "type"), text(&found, "id"))
        })
    }

    fn search_actions(
        &self,
        _: &Call<()>,
        request: &ActionSearchRequest,
    ) -> Result<Found<Action>, Error> {
        self.find(Kind::Action, request, |found| {
            Action::new(text(&found, "name"))
        })
    }
}

struct Tls(TcpListener, TlsAcceptor);

impl axum::serve::Listener for Tls {
    type Io = TlsStream<TcpStream>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, SocketAddr) {
        loop {
            let (stream, address) = self.0.accept().await.unwrap();
            if let Ok(stream) = self.1.accept(stream).await {
                return (stream, address);
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.0.local_addr()
    }
}

/// Fails if a case failed, if one gave a warning that isn't in `warnings`, or
/// if one that isn't in `skipped` wasn't run.
fn check(report: &Report, warnings: &[&str], skipped: &[&str]) {
    println!("{report}");
    let ids = |verdict| {
        let rows = report.having(verdict).map(|row| row.id);
        rows.collect::<Vec<_>>()
    };
    assert!(ids(Verdict::Fail).is_empty(), "{report}");
    let warned = ids(Verdict::Warn);
    assert!(warned.iter().all(|id| warnings.contains(id)), "{report}");
    assert_eq!(ids(Verdict::Skip), skipped, "{report}");
}

fn signature(identifier: &str) -> String {
    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let claims = json!({
        "iss": identifier,
        "policy_decision_point": identifier,
        "access_evaluation_endpoint": format!("{identifier}{}", Api::Evaluation.default_path()),
    });
    jsonwebtoken::encode(
        &Header::new(Algorithm::ES256),
        &claims,
        &EncodingKey::from_ec_pem(key.serialize_pem().as_bytes()).unwrap(),
    )
    .unwrap()
}

fn service(own_pages: bool, identifier: &str, limits: Limits) -> axum::Router {
    let table = Table::reference();
    let service = PdpService::builder(Blocking::new(Reference { table, own_pages }))
        .identifier(identifier)
        .signed_metadata(signature(identifier))
        .limits(limits)
        .build()
        .unwrap();
    axum::Router::new().fallback_service(service)
}

#[test]
fn the_server_passes() {
    let authority = Authority::new().unwrap();
    let runtime = Runtime::new().unwrap();
    let listener = runtime.block_on(TcpListener::bind("127.0.0.1:0")).unwrap();
    let url = format!("https://{}", listener.local_addr().unwrap());
    let app = service(false, &url, Limits::default());
    let listener = Tls(listener, TlsAcceptor::from(authority.server()));
    runtime.spawn(async { axum::serve(listener, app).await.unwrap() });
    let mut settings = server::Settings::new(url);
    settings.authorization = Some("Bearer reference".to_string());
    settings.ca_pem = Some(authority.pem().to_string());
    // It opens a hundred connections, and does so only over HTTP.
    let skipped = ["AR-T11"];
    check(&server::run(&settings).unwrap(), &[], &skipped);
}

/// Without the proxy that terminates TLS, and with searches that return one
/// page.
#[test]
fn the_server_passes_behind_a_proxy() {
    passes_over_http(true, Limits::default());
}

/// Section 8.2: a server may return a part of the results, with a token, to a
/// request without a `page`.
#[test]
fn a_server_with_small_pages_passes() {
    let mut limits = Limits::default();
    limits.page_size = 10;
    passes_over_http(false, limits);
}

fn passes_over_http(own_pages: bool, limits: Limits) {
    let runtime = Runtime::new().unwrap();
    let listener = runtime.block_on(TcpListener::bind("127.0.0.1:0")).unwrap();
    let mut settings = server::Settings::new(format!("http://{}", listener.local_addr().unwrap()));
    let identifier = "https://pdp.example.com";
    let app = service(own_pages, identifier, limits);
    runtime.spawn(async { axum::serve(listener, app).await.unwrap() });
    settings.identifier = Some(identifier.to_string());
    settings.authorization = Some("Bearer reference".to_string());
    check(&server::run(&settings).unwrap(), &[], &[]);
}

fn builder(target: &Target) -> ClientBuilder {
    let token = target.authorization.strip_prefix("Bearer ").unwrap();
    let builder = Client::builder(&target.base_url)
        .bearer_token(token)
        .timeout(target.timeout);
    match &target.ca_pem {
        Some(pem) => builder.only_root_certificates_pem(pem.as_str()),
        None => builder.allow_http_on_loopback(),
    }
}

#[cfg(feature = "signed-metadata")]
fn signed(target: &Target, keys: &Value) -> Option<ClientBuilder> {
    use authzen_rust::client::SignedMetadataKeys;
    let keys = SignedMetadataKeys::from_jwks(&target.base_url, keys.to_string().as_bytes());
    Some(builder(target).signed_metadata_keys(keys.unwrap()))
}

#[cfg(not(feature = "signed-metadata"))]
fn signed(_: &Target, _: &Value) -> Option<ClientBuilder> {
    None
}

fn string(error: impl ToString) -> String {
    error.to_string()
}

fn each(response: &EvaluationsResponse) -> Vec<bool> {
    let decisions = response.decisions().iter();
    decisions.map(Decision::is_unconditional_permit).collect()
}

fn values<T: Serialize>(found: Vec<T>) -> Vec<Value> {
    let value = |entity| serde_json::to_value(entity).unwrap();
    found.into_iter().map(value).collect()
}

/// All results of a search, by a function that is the same for the three
/// types of request.
macro_rules! search {
    ($kind:expr, $request:expr, $all:expr) => {
        match $kind {
            Kind::Subject => SubjectSearchRequest::from_value($request.clone())
                .map_err(string)
                .and_then(|request| $all(request).map(values).map_err(string)),
            Kind::Resource => ResourceSearchRequest::from_value($request.clone())
                .map_err(string)
                .and_then(|request| $all(request).map(values).map_err(string)),
            Kind::Action => ActionSearchRequest::from_value($request.clone())
                .map_err(string)
                .and_then(|request| $all(request).map(values).map_err(string)),
        }
    };
}

type Made = Result<Box<dyn client::Client>, String>;

struct Async;

struct AsyncClient(Runtime, Client);

impl AsyncClient {
    fn made(client: impl AsyncFnOnce() -> Result<Client, authzen_rust::client::Error>) -> Made {
        let runtime = Runtime::new().unwrap();
        let client = runtime.block_on(client()).map_err(string)?;
        Ok(Box::new(AsyncClient(runtime, client)))
    }
}

impl Connect for Async {
    fn connect(&self, target: &Target) -> Made {
        AsyncClient::made(async || builder(target).build())
    }

    fn discover(&self, target: &Target) -> Option<Made> {
        Some(AsyncClient::made(async || builder(target).discover().await))
    }

    fn discover_signed(&self, target: &Target, keys: &Value) -> Option<Made> {
        let builder = signed(target, keys)?;
        Some(AsyncClient::made(async || builder.discover().await))
    }
}

impl client::Client for AsyncClient {
    fn evaluate(&mut self, request: &Value) -> Result<bool, String> {
        let request = EvaluationRequest::from_value(request.clone()).map_err(string)?;
        let decision = self.0.block_on(self.1.evaluate(&request)).map_err(string)?;
        Ok(decision.is_unconditional_permit())
    }

    fn evaluate_batch(&mut self, request: &Value) -> Option<Result<Vec<bool>, String>> {
        let request = EvaluationsRequest::from_value(request.clone()).map_err(string);
        Some(request.and_then(|request| {
            let response = self.0.block_on(self.1.evaluate_all(&request));
            response.map(|response| each(&response)).map_err(string)
        }))
    }

    fn search(&mut self, kind: Kind, request: &Value) -> Option<Result<Vec<Value>, String>> {
        Some(search!(kind, request, |r| {
            self.0.block_on(self.1.search_pages(r).collect(10_000))
        }))
    }
}

struct Sync;

struct SyncClient(blocking::Client);

fn made(client: Result<blocking::Client, authzen_rust::client::Error>) -> Made {
    Ok(Box::new(SyncClient(client.map_err(string)?)))
}

impl Connect for Sync {
    fn connect(&self, target: &Target) -> Made {
        made(blocking::Client::build(builder(target)))
    }

    fn discover(&self, target: &Target) -> Option<Made> {
        Some(made(blocking::Client::discover(builder(target))))
    }

    fn discover_signed(&self, target: &Target, keys: &Value) -> Option<Made> {
        Some(made(blocking::Client::discover(signed(target, keys)?)))
    }
}

impl client::Client for SyncClient {
    fn evaluate(&mut self, request: &Value) -> Result<bool, String> {
        let request = EvaluationRequest::from_value(request.clone()).map_err(string)?;
        let decision = self.0.evaluate(&request).map_err(string)?;
        Ok(decision.is_unconditional_permit())
    }

    fn evaluate_batch(&mut self, request: &Value) -> Option<Result<Vec<bool>, String>> {
        let request = EvaluationsRequest::from_value(request.clone()).map_err(string);
        Some(request.and_then(|request| {
            let response = self.0.evaluate_all(&request);
            response.map(|response| each(&response)).map_err(string)
        }))
    }

    fn search(&mut self, kind: Kind, request: &Value) -> Option<Result<Vec<Value>, String>> {
        Some(search!(kind, request, |r| {
            self.0.search_pages(r).collect(10_000)
        }))
    }
}

/// The cases of signed metadata, which a build without the feature can't run.
#[cfg(feature = "signed-metadata")]
const UNSIGNED: [&str; 0] = [];
#[cfg(not(feature = "signed-metadata"))]
const UNSIGNED: [&str; 8] = [
    "AR-CD20", "AR-CD21", "AR-CD22", "AR-CD23", "AR-CD24", "AR-CD25", "AR-CD26", "AR-CD27",
];

/// The server closes a connection between two requests. The runtime of
/// `AsyncClient` has threads that notice it, but on a busy machine the second
/// request can be on its way before, and the client doesn't send it again.
const RACES: [&str; 1] = ["AR-CT05"];

#[test]
fn the_client_passes() {
    let report = client::run(Arc::new(Async), &Settings::default()).unwrap();
    check(&report, &RACES, &UNSIGNED);
}

/// Without a warning: the thread of the client also runs between two calls.
#[test]
fn the_blocking_client_passes() {
    let report = client::run(Arc::new(Sync), &Settings::default()).unwrap();
    check(&report, &[], &UNSIGNED);
}
