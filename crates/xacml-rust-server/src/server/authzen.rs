//! The OpenID AuthZEN Authorization API 1.0, for the policies of `/pdp`.
//!
//! The crate `authzen-rust` has the routes, and reads and writes the messages.
//! Who may ask, how large a request can be, and whose turn it is are the same
//! as for `/pdp`: [`Server::answer_authzen`] sees to that first, and the service
//! learns the result from an extension of the request.

use std::hash::{Hash, Hasher};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use audit_log::RecordId;
use authzen_rust::server::{Call, Error, ErrorCode, EvaluationErrors, Limits, Pdp, PdpService};
use authzen_rust::{Api, Decision, EvaluationRequest, PdpIdentifier, Scheme};
use http_body_util::Full;
use hyper::body::{Bytes, Incoming};
use hyper::header::{CONNECTION, HeaderMap, HeaderName, HeaderValue, RETRY_AFTER};
use hyper::http::request::Parts;
use hyper::{Method, Request, StatusCode};
use serde_json::json;
use tower_service::Service as _;
use xacml_rust::{Outcome, Response, StatusCode as XacmlCode, Text};

use super::{Answer, DECISION_ID, Peer, Server, Who};
use crate::audit::{About, Audit, Record, Room, Unlogged};
use crate::config::Config;
use crate::events::{self, Asker, Decision as Decided, Event};
use crate::load::InUse;
use crate::mapping::{self, Obligations};
use crate::turns;

const REQUEST_ID: HeaderName = HeaderName::from_static("x-request-id");
/// As many as [`xacml_rust::Pdp::respond`] makes for one request.
const MOST_EVALUATIONS: usize = 1000;

pub(crate) struct Authzen {
    service: PdpService<Policies>,
    /// The paths for decisions.
    routes: Vec<String>,
    /// The path of the metadata, if there is an identifier.
    metadata: Option<String>,
}

impl Authzen {
    /// `None` if the settings don't turn it on.
    pub fn new(config: &Config) -> Result<Option<Self>, String> {
        let Some(settings) = &config.authzen else { return Ok(None) };
        let mut limits = Limits::default();
        limits.max_body_bytes = config.request_limits.document_bytes;
        limits.max_depth = config.request_limits.depth;
        limits.max_values = config.request_limits.nodes as usize;
        limits.max_evaluations = MOST_EVALUATIONS;
        // Its other limits are for work that this server has bounded already: a request
        // has a place and a thread before it gets there, and `budget` ends an evaluation.
        limits.max_concurrent_requests = config.connections + config.threads + config.queue;
        limits.evaluation_timeout = Duration::MAX;
        limits.evaluations_timeout = Duration::MAX;
        let mut builder = PdpService::builder(Policies { obligations: settings.obligations }).limits(limits);
        let (mut base, mut metadata) = (String::new(), None);
        if let Some(url) = &settings.identifier {
            let identifier = identifier(url)?;
            base = identifier.path().to_owned();
            metadata = Some(identifier.metadata_path());
            builder = builder.identifier(url).allow_http_on_loopback();
        }
        let service = builder.build().map_err(|error| format!("AuthZEN: {error}"))?;
        let routes = [Api::Evaluation, Api::Evaluations].map(|api| format!("{base}{}", api.default_path()));
        Ok(Some(Authzen { service, routes: routes.into(), metadata }))
    }

    /// Whether a path is one of its own.
    pub fn has(&self, path: &str) -> bool {
        self.metadata.as_deref() == Some(path) || self.routes.iter().any(|route| route == path)
    }
}

/// Reads the setting. An `http` URL is for a server on this machine alone.
pub(crate) fn identifier(url: &str) -> Result<PdpIdentifier, String> {
    PdpIdentifier::new(url, Scheme::HttpOnLoopback).map_err(|error| format!("authzen-identifier: {error}"))
}

/// Gives a response the `X-Request-ID` of its request, if it has none yet
/// (section 10.1.3).
pub(super) fn return_ids(ids: Vec<HeaderValue>, answer: &mut Answer) {
    if !answer.headers().contains_key(REQUEST_ID) {
        for id in ids {
            answer.headers_mut().append(REQUEST_ID, id);
        }
    }
}

pub(super) fn ids(headers: &HeaderMap) -> Vec<HeaderValue> {
    headers.get_all(REQUEST_ID).iter().cloned().collect()
}

/// What the service calls for its decisions.
struct Policies {
    obligations: Obligations,
}

/// A request that has its turn.
struct Turn {
    server: Arc<Server>,
    /// One for all evaluations, so a reload can't split a batch.
    policies: Arc<InUse>,
    asker: Asker,
    id: RecordId,
    /// For the audit log, and the room for what they hold.
    records: Mutex<(Vec<Record>, Room)>,
    /// What is left of `budget` and of `response-bytes`.
    steps_left: AtomicU64,
    bytes_left: AtomicUsize,
    /// Until the last evaluation has ended, also if the client hangs up before.
    _turn: turns::Turn<Who>,
}

/// [`Turn`] as the caller, whom the service knows by who the client is.
#[derive(Clone)]
struct Caller(Arc<Turn>);

impl Hash for Caller {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.0.asker.client.hash(state);
    }
}

type Accepted = Result<Caller, Error>;

impl Pdp for Policies {
    type Caller = Caller;

    async fn authenticate(&self, request: &Parts) -> Accepted {
        let missing = || Err(Error::internal("the request wasn't authenticated"));
        request.extensions.get::<Accepted>().cloned().unwrap_or_else(missing)
    }

    async fn evaluate(&self, call: &Call<Caller>, request: &EvaluationRequest) -> Result<Decision, Error> {
        let (turn, request, obligations) = (Arc::clone(&call.caller().0), request.clone(), self.obligations);
        let work = tokio::task::spawn_blocking(move || turn.evaluate(&request, obligations));
        work.await.unwrap_or_else(|panic| Err(Error::internal("the evaluation failed").with_source(panic)))
    }
}

impl Turn {
    fn evaluate(&self, request: &EvaluationRequest, obligations: Obligations) -> Result<Decision, Error> {
        let start = Instant::now();
        // With nothing left, there's no work for the mapping either.
        let mapped = self.has_steps().then(|| {
            let mut steps = 0;
            let mapped = mapping::request(request, &mut steps);
            self.spend(steps);
            mapped
        });
        let mut about = Vec::new();
        if let Some(audit) = self.server.audit() {
            let xacml = mapped.as_ref().and_then(|mapped| mapped.as_ref().ok());
            about.push(audit.about_evaluation(request, xacml, &mut self.records().1));
        }
        let mut outcome = match mapped {
            Some(Ok(request)) if self.has_steps() => self.decide(request)?,
            // The request is right for AuthZEN, so it gets a decision, and no error.
            Some(Err(error)) => indeterminate(XacmlCode::ProcessingError, error.to_string())?,
            _ => {
                let message = "the evaluations of the request took more steps than the limit";
                indeterminate(XacmlCode::ProcessingError, message)?
            }
        };
        let policies = std::mem::take(&mut outcome.policies);
        let mut decision = mapping::decision(&outcome, obligations).ok().filter(|decision| self.fits(decision));
        if decision.is_none() {
            let message = "the response can't be written, or is over the limit";
            outcome = indeterminate(XacmlCode::ProcessingError, message)?;
            decision = mapping::decision(&outcome, obligations).ok();
        }
        let decision = decision.ok_or_else(|| Error::internal("the decision can't be written"))?;
        let made = Decided {
            id: self.id,
            asker: &self.asker,
            policies_in_use: &self.policies,
            results: std::slice::from_ref(&outcome),
            policies: std::slice::from_ref(&policies),
            about: &about,
            answer: Some(decision.decision),
            duration: start.elapsed(),
        };
        self.server.events.report(&Event::Decided(&made));
        let records = self.server.events.records(&made);
        self.records().0.extend(records);
        Ok(decision)
    }

    fn records(&self) -> std::sync::MutexGuard<'_, (Vec<Record>, Room)> {
        self.records.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The records of all evaluations in their order. Those that failed are among them: the
    /// client got `false` for each.
    fn all_records(&self, errors: Option<&EvaluationErrors>) -> Vec<Record> {
        let mut made = std::mem::take(&mut self.records().0).into_iter();
        let mut errors = errors.into_iter().flat_map(EvaluationErrors::iter).peekable();
        let mut all = Vec::new();
        loop {
            if let Some((_, error)) = errors.next_if(|(at, _)| *at == all.len()) {
                all.extend(self.failed(error));
            } else if let Some(one) = made.next() {
                all.push(one);
            } else {
                return all;
            }
        }
    }

    fn failed(&self, error: &Error) -> Vec<Record> {
        let is_of_client = error.code() == ErrorCode::BadRequest;
        let code = if is_of_client { XacmlCode::SyntaxError } else { XacmlCode::ProcessingError };
        self.server.events.records(&Decided {
            id: self.id,
            asker: &self.asker,
            policies_in_use: &self.policies,
            results: &Response::indeterminate(code, error.message().to_owned()).results,
            policies: &[],
            about: &[About::default()],
            answer: Some(false),
            duration: Duration::ZERO,
        })
    }

    fn decide(&self, mut request: xacml_rust::Request) -> Result<Outcome, Error> {
        request.return_policy_ids = self.server.events.wants_policies();
        match self.policies.pdp.decide(&request) {
            Ok(outcome) => {
                self.spend(outcome.steps);
                Ok(outcome)
            }
            Err(stopped) => {
                self.spend(u64::MAX);
                indeterminate(XacmlCode::ProcessingError, stopped.to_string())
            }
        }
    }

    /// Whether the request may do more work. The last evaluation can take up to `budget`
    /// by itself, so a request has twice that at most, and one mapping.
    fn has_steps(&self) -> bool {
        self.steps_left.load(Relaxed) > 0
    }

    /// Takes steps from what is left. The evaluations run one after the other.
    fn spend(&self, steps: u64) {
        self.steps_left.store(self.steps_left.load(Relaxed).saturating_sub(steps), Relaxed);
    }

    /// Whether there's room in the response. A decision without a context always has.
    fn fits(&self, decision: &Decision) -> bool {
        if decision.context.is_none() {
            return true;
        }
        let Ok(size) = serde_json::to_vec(decision).map(|text| text.len()) else { return false };
        let left = self.bytes_left.load(Relaxed);
        self.bytes_left.store(left.saturating_sub(size), Relaxed);
        size <= left
    }
}

fn indeterminate(code: XacmlCode, message: impl Into<Text>) -> Result<Outcome, Error> {
    Response::indeterminate(code, message).single().map_err(|error| Error::internal(error.to_string()))
}

const UNLOGGED: &str = "the audit log can't take a record";

/// The answer of the service if the audit log can't take the records.
fn unlogged() -> Answer {
    let error = json!({"code": ErrorCode::Unavailable.as_str(), "error": UNLOGGED});
    let mut answer = super::json(StatusCode::SERVICE_UNAVAILABLE, error.to_string());
    answer.headers_mut().insert(RETRY_AFTER, HeaderValue::from_static("1"));
    answer
}

/// The error of the service for an answer that a check of `/pdp` gives.
fn refusal(answer: &Answer) -> Error {
    let (code, message) = match answer.status() {
        StatusCode::UNAUTHORIZED => return Error::unauthorized(),
        StatusCode::BAD_REQUEST => (ErrorCode::BadRequest, "the body can't be read"),
        StatusCode::REQUEST_TIMEOUT => (ErrorCode::RequestTimeout, "the body took too long"),
        StatusCode::PAYLOAD_TOO_LARGE => (ErrorCode::ContentTooLarge, "the request is over the size limit"),
        StatusCode::SERVICE_UNAVAILABLE if answer.extensions().get::<Unlogged>().is_some() => {
            (ErrorCode::Unavailable, UNLOGGED)
        }
        StatusCode::SERVICE_UNAVAILABLE => (ErrorCode::Unavailable, "too many requests are waiting"),
        _ => (ErrorCode::Internal, "an internal error occurred"),
    };
    Error::new(code, message)
}

impl Server {
    /// Answers a request for one of the paths of `authzen`.
    pub(super) async fn answer_authzen(
        self: Arc<Self>,
        authzen: &Authzen,
        peer: &Peer,
        request: Request<Incoming>,
    ) -> Answer {
        let (mut parts, body) = request.into_parts();
        let is_route = authzen.routes.iter().any(|route| route == parts.uri.path());
        let (mut bytes, mut accepted_turn, mut closes) = (Bytes::new(), None, true);
        if is_route && parts.method == Method::POST {
            let accepted = match Arc::clone(&self).accept(peer, &parts.headers, body).await {
                Ok((turn, body)) => {
                    let turn = Arc::new(turn);
                    accepted_turn = Some(Arc::clone(&turn));
                    (bytes, closes) = (body, false);
                    Ok(Caller(turn))
                }
                Err(answer) => {
                    closes = answer.headers().contains_key(CONNECTION);
                    Err(refusal(&answer))
                }
            };
            parts.extensions.insert::<Accepted>(accepted);
        }
        let mut service = authzen.service.clone();
        let Ok(answer) = service.call(Request::from_parts(parts, Full::new(bytes))).await;
        // In one piece, so that hyper has it all and the service's own hold on it ends.
        let mut answer = answer.map(|body| Full::new(body.to_bytes()));
        if let Some(turn) = accepted_turn {
            let records = turn.all_records(answer.extensions().get::<EvaluationErrors>());
            if self.events.hand_over(turn.id, &turn.asker, records).is_err() {
                return unlogged();
            }
            // An error for the whole request has no decision.
            if answer.status() == StatusCode::OK
                && let Ok(id) = HeaderValue::from_str(&turn.id.to_string())
            {
                answer.headers_mut().insert(DECISION_ID, id);
            }
        }
        let headers = answer.headers_mut();
        // As for the paths that ask nobody who they are.
        if closes {
            headers.insert(CONNECTION, HeaderValue::from_static("close"));
        }
        answer
    }

    /// The steps of `/pdp` before a decision. The error is the answer of `/pdp`.
    async fn accept(
        self: Arc<Self>,
        peer: &Peer,
        headers: &HeaderMap,
        body: Incoming,
    ) -> Result<(Turn, Bytes), Answer> {
        let asker = self.authenticate(headers, peer)?;
        let body = self.read_body(body).await?;
        let turn = self.wait_for_turn(asker.client.as_ref(), peer.place.address()).await?;
        let id = events::new_id().ok_or_else(super::internal_error)?;
        let turn = Turn {
            policies: self.files.policies(),
            asker,
            id,
            records: Mutex::new((Vec::new(), self.audit().map_or_else(Room::default, Audit::room))),
            steps_left: AtomicU64::new(self.config.budget),
            bytes_left: AtomicUsize::new(self.config.response_bytes),
            _turn: turn,
            server: self,
        };
        Ok((turn, body.into()))
    }
}
