//! Runs the suite against the client and the blocking client.

use std::sync::Arc;

use authzen_rust::client::{Client, ClientBuilder, blocking};
use authzen_rust::{
    ActionSearchRequest, Decision, EvaluationRequest, EvaluationsRequest, EvaluationsResponse,
    ResourceSearchRequest, SubjectSearchRequest,
};
use authzen_rust_conformance::client::{self, Connect, Settings, Target};
use authzen_rust_conformance::table::Kind;
use serde::Serialize;
use serde_json::Value;
use tokio::runtime::Runtime;

use super::check;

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

/// Parses the request as the type for `$kind`, passes it to `$all`, and returns
/// all results of the search.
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

/// The cases that need the feature `signed-metadata`, and are skipped without it.
#[cfg(feature = "signed-metadata")]
const UNSIGNED: [&str; 0] = [];
#[cfg(not(feature = "signed-metadata"))]
const UNSIGNED: [&str; 8] = [
    "AR-CD20", "AR-CD21", "AR-CD22", "AR-CD23", "AR-CD24", "AR-CD25", "AR-CD26", "AR-CD27",
];

/// Cases whose result can depend on timing. In AR-CT05, the server closes a
/// connection between two requests. The runtime threads of `AsyncClient` usually
/// notice this before the second request. On a busy machine, the client can send
/// that request first, and it doesn't repeat it.
const RACES: [&str; 1] = ["AR-CT05"];

#[test]
fn the_client_passes() {
    let report = client::run(Arc::new(Async), &Settings::default()).unwrap();
    check(&report, &RACES, &UNSIGNED);
}

/// `RACES` isn't needed here: the thread of the blocking client also runs between
/// two calls.
#[test]
fn the_blocking_client_passes() {
    let report = client::run(Arc::new(Sync), &Settings::default()).unwrap();
    check(&report, &[], &UNSIGNED);
}
