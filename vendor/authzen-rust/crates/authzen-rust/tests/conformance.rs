//! Runs the suite of `authzen-rust-conformance` against the server, the client,
//! and the blocking client. The suite isn't published, so `exclude` in
//! `Cargo.toml` leaves this file out of the package. The other tests don't need
//! the suite.

#![cfg(any(
    all(feature = "client", feature = "server"),
    feature = "server-fips",
    feature = "server-fips-aws-lc"
))]

#[cfg(feature = "client")]
#[path = "conformance/clients.rs"]
mod clients;

use std::io;
use std::net::SocketAddr;

use authzen_rust::server::{Blocking, BlockingPdp, Call, Error, Found, Limits, PdpService};
use authzen_rust::{
    Action, ActionSearchRequest, Api, Decision, EvaluationRequest, Resource, ResourceSearchRequest,
    Subject, SubjectSearchRequest,
};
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

/// A PDP that takes its decisions and results from the reference table.
struct Reference {
    table: Table,
    /// Whether each search returns one page, with a cursor from the table.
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

/// Fails if a case failed, if a case that isn't in `warnings` gave a warning, or
/// if the skipped cases aren't exactly those in `skipped`.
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
    // AR-T11 opens a hundred connections, and runs only over plain HTTP.
    let skipped = ["AR-T11"];
    check(&server::run(&settings).unwrap(), &[], &skipped);
}

/// Runs the suite over plain HTTP, as behind a proxy that terminates TLS, with
/// searches that return one page at a time.
#[test]
fn the_server_passes_behind_a_proxy() {
    passes_over_http(true, Limits::default());
}

/// Section 8.2: a server may return only some of the results, with a token for
/// the next page, even if the request has no `page`.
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
