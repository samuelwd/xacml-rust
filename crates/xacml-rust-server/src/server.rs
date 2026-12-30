//! The state that the listeners share, and the answer to each HTTP request. The state includes
//! the policies in use and the turns for the decision threads.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::time::Instant;

use http_body_util::{BodyExt as _, Full};
use hyper::body::{Body as _, Bytes, Incoming};
use hyper::header::{
    ALLOW, CACHE_CONTROL, CONNECTION, CONTENT_TYPE, HeaderName, HeaderValue, ORIGIN, RETRY_AFTER, TRANSFER_ENCODING,
    WWW_AUTHENTICATE,
};
use hyper::{HeaderMap, Method, Request, Response, StatusCode};

use crate::audit::{Audit, Unlogged};
use crate::auth::{Certified, Client};
use crate::config::Config;
use crate::connections::Place;
use crate::decide::{self, decide};
use crate::events::{self, Asker, Decision, Event, Events, Refusal, Trace};
use crate::fips;
use crate::hosts::Hosts;
use crate::load::{Failure, Files, Loaded};
use crate::loads::Loads;
use crate::media;
use crate::turns::{Busy, Turn, Turns};

pub(crate) mod authzen;

use authzen::Authzen;

/// The listener that a connection belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Side {
    Decisions,
    Admin,
}

/// The client of a connection.
pub(crate) struct Peer {
    pub side: Side,
    /// The client's identity, certificate validity period, and CA version from the TLS handshake,
    /// if the client supplied a certificate.
    pub certificate: Option<Certified>,
    /// `None` for a Unix socket.
    pub address: Option<SocketAddr>,
    pub place: Place,
}

pub(crate) struct Server {
    pub config: Config,
    pub events: Events,
    pub is_stopping: AtomicBool,
    pub files: Files,
    /// The loads of each part that the settings configure.
    pub loads: Vec<Arc<Loads>>,
    hosts: [Hosts; 2],
    /// Locked by a request to reload, so that only one runs at a time.
    reloading: Arc<tokio::sync::Mutex<()>>,
    /// The requests that are being evaluated or wait for a thread.
    turns: Arc<Turns<Who>>,
    /// The maximum number of these requests for one authenticated client.
    most_of_client: usize,
    /// The AuthZEN API, if the settings turn it on.
    authzen: Option<Authzen>,
}

/// The result of a reload.
pub(crate) struct Reloaded {
    pub is_complete: bool,
    /// One line for each part.
    pub text: String,
}

/// The key by which clients take turns: the authenticated client, or the address if there is
/// none.
type Who = (Option<Client>, Option<IpAddr>);

fn who(client: Option<&Client>, address: Option<IpAddr>) -> Who {
    (client.cloned(), address.filter(|_| client.is_none()))
}

/// The header with the ID of the decision, which also appears in the logs.
const DECISION_ID: HeaderName = HeaderName::from_static("decision-id");

type Answer = Response<Full<Bytes>>;

fn answer(status: StatusCode, content_type: &'static str, body: impl Into<Bytes>) -> Answer {
    let mut answer = Response::new(Full::new(body.into()));
    *answer.status_mut() = status;
    answer.headers_mut().insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
    // Required by the REST Profile, section 2.2.2. A decision is only valid at the moment it's
    // made.
    answer.headers_mut().insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    answer
}

/// Returns an answer without a decision.
fn error(status: StatusCode, text: &'static str) -> Answer {
    answer(status, "text/plain; charset=utf-8", text)
}

/// Returns an answer to a request whose body isn't read. The connection must therefore close.
fn refused(status: StatusCode, text: &'static str) -> Answer {
    let mut answer = error(status, text);
    answer.headers_mut().insert(CONNECTION, HeaderValue::from_static("close"));
    answer
}

/// Returns an answer that tells the client to try again.
fn unavailable(text: &'static str) -> Answer {
    let mut answer = error(StatusCode::SERVICE_UNAVAILABLE, text);
    answer.headers_mut().insert(RETRY_AFTER, HeaderValue::from_static("1"));
    answer
}

/// Returns the answer if the audit log can't take a record and the settings require one for every
/// decision.
fn unlogged(why: Unlogged) -> Answer {
    let mut answer = unavailable("The audit log can't take a record. No decision was made.\n");
    // Lets the AuthZEN API recognize this case and return its own error.
    answer.extensions_mut().insert(why);
    answer
}

fn internal_error() -> Answer {
    error(StatusCode::INTERNAL_SERVER_ERROR, "An internal error occurred. No decision was made.\n")
}

fn wrong_method(allowed: &'static str) -> Answer {
    let mut answer = error(StatusCode::METHOD_NOT_ALLOWED, "This method isn't supported here.\n");
    answer.headers_mut().insert(ALLOW, HeaderValue::from_static(allowed));
    answer
}

impl Asker {
    /// The data of a request before its client is authenticated.
    fn of(headers: &HeaderMap, peer: &Peer) -> Self {
        Asker { client: None, address: peer.address, trace: Trace::of(headers) }
    }
}

impl Server {
    /// Returns an error if the settings are invalid.
    pub fn new(config: Config, files: Files, audit: Option<Audit>) -> Result<Self, String> {
        Ok(Server {
            authzen: Authzen::new(&config)?,
            events: Events::new(audit),
            is_stopping: AtomicBool::new(false),
            files,
            loads: Loads::of(&config),
            hosts: [Side::Decisions, Side::Admin].map(|side| Hosts::of(&config, side)),
            reloading: Arc::default(),
            turns: Turns::new(config.threads, config.queue),
            most_of_client: config.share(config.threads + config.queue),
            config,
        })
    }

    /// Loads all parts again, in parallel. A part that fails keeps its previous content.
    pub async fn reload(self: Arc<Self>) -> Reloaded {
        let all: Vec<_> =
            self.loads.iter().map(|loads| tokio::spawn(Arc::clone(&self).load(Arc::clone(loads)))).collect();
        let mut reloaded = Reloaded { is_complete: true, text: String::new() };
        for (loads, running) in self.loads.iter().zip(all) {
            let result = running.await.unwrap_or_else(|_| Err(Failure::internal()));
            let part = loads.part.name();
            reloaded.is_complete &= result.is_ok();
            reloaded.text += &match result {
                Ok(loaded) => format!("{part}: {loaded}\n"),
                Err(failure) => format!("{part}: reload failed, and what was in use stays: {failure}\n"),
            };
        }
        reloaded
    }

    /// Loads one part again, and reports the result.
    pub async fn load(self: Arc<Self>, loads: Arc<Loads>) -> Result<Loaded, Failure> {
        let (part, server) = (loads.part, Arc::clone(&self));
        let load = move || server.files.reload(part, &server.config);
        let report = move |result: &Result<Loaded, Failure>| {
            self.events.report(&match result {
                Ok(loaded) => Event::Loaded(loaded.clone()),
                Err(failure) => Event::LoadFailed(part, failure),
            });
        };
        loads.run(load, report).await
    }

    /// Answers a request to either listener.
    pub async fn answer(self: Arc<Self>, peer: Arc<Peer>, request: Request<Incoming>) -> Answer {
        let is_authzen = peer.side == Side::Decisions
            && self.authzen.as_ref().is_some_and(|authzen| authzen.has(request.uri().path()));
        let ids = if is_authzen { authzen::ids(request.headers()) } else { Vec::new() };
        let mut answer = match (self.check(&peer, &request), &self.authzen) {
            (Err(answer), _) => answer,
            (Ok(()), Some(authzen)) if is_authzen => Arc::clone(&self).answer_authzen(authzen, &peer, request).await,
            (Ok(()), _) => Arc::clone(&self).route(&peer, request).await,
        };
        authzen::return_ids(ids, &mut answer);
        // Asks the client to open a new connection for its next request, so a load balancer
        // can direct that request to another server before this server stops.
        if peer.side == Side::Decisions && self.is_stopping.load(Relaxed) {
            answer.headers_mut().insert(CONNECTION, HeaderValue::from_static("close"));
        }
        self.events.metrics.count_status(answer.status());
        answer
    }

    /// Checks the rules that apply to every path. The error is the answer.
    fn check(&self, peer: &Peer, request: &Request<Incoming>) -> Result<(), Answer> {
        let hosts = &self.hosts[peer.side as usize];
        hosts.check(request.headers(), request.uri()).map_err(|status| match status {
            StatusCode::MISDIRECTED_REQUEST => refused(status, "This server doesn't have the name in Host.\n"),
            _ => refused(status, "The request must have one Host header.\n"),
        })?;
        // Browsers send one of these headers with a request from a web page: `Origin` with each
        // `POST`, and `Sec-Fetch-Site` also with a plain `GET`, such as for an image. No web page
        // is a client of this server.
        let is_of_page = |site: &HeaderValue| !matches!(site.as_bytes(), b"none" | b"same-origin");
        if request.headers().contains_key(ORIGIN) || request.headers().get_all("sec-fetch-site").iter().any(is_of_page)
        {
            return Err(refused(StatusCode::FORBIDDEN, "A web page can't use this server.\n"));
        }
        // Hyper decodes only the last of several codings, such as in `gzip, chunked` (RFC 9112,
        // section 6.1).
        let is_chunked = |coding: &HeaderValue| coding.as_bytes().eq_ignore_ascii_case(b"chunked");
        let mut codings = request.headers().get_all(TRANSFER_ENCODING).iter();
        // Rejects multiple header lines, including two applications of `chunked`, which the
        // same section forbids.
        if !codings.next().is_none_or(is_chunked) || codings.next().is_some() {
            let text = "The only transfer encoding here is chunked. No decision was made.\n";
            return Err(refused(StatusCode::NOT_IMPLEMENTED, text));
        }
        // The certificate may have expired since the handshake, or the client CA may have
        // changed.
        if let Some(certificate) = &peer.certificate
            && !certificate.holds(self.files.access().authority)
        {
            let mut asker = Asker::of(request.headers(), peer);
            asker.client = Some(certificate.client.clone());
            self.events.report(&Event::Refused(Refusal::CertificateEnded(&asker)));
            let text = "The client certificate is no longer valid. Connect again with a new one.\n";
            return Err(refused(StatusCode::UNAUTHORIZED, text));
        }
        Ok(())
    }

    async fn route(self: Arc<Self>, peer: &Peer, request: Request<Incoming>) -> Answer {
        let is_get = matches!(*request.method(), Method::GET | Method::HEAD);
        let is_post = request.method() == Method::POST;
        let mut answer = match (peer.side, request.uri().path()) {
            (Side::Decisions, "/") if is_get => {
                return match self.authenticate(request.headers(), peer) {
                    Ok(_) => entry_point(request.headers()),
                    Err(answer) => answer,
                };
            }
            (Side::Decisions, "/pdp") if is_post => {
                return match self.authenticate(request.headers(), peer) {
                    Ok(asker) => self.decide(asker, peer.place.address(), request).await,
                    Err(answer) => answer,
                };
            }
            (_, "/health/live") if is_get => json(StatusCode::OK, "{\"status\":\"live\"}\n".into()),
            (side, "/health/ready") if is_get => self.readiness(side),
            (Side::Admin, "/metrics") if is_get => {
                let text = self.events.metrics.text() + &self.audit().map_or_else(String::new, Audit::metrics);
                answer(StatusCode::OK, "text/plain; version=0.0.4; charset=utf-8", text)
            }
            (Side::Admin, "/reload") if is_post => self.reload_for(peer).await,
            (_, "/health/live" | "/health/ready") | (Side::Decisions, "/") | (Side::Admin, "/metrics") => {
                wrong_method("GET, HEAD")
            }
            (Side::Decisions, "/pdp") | (Side::Admin, "/reload") => wrong_method("POST"),
            _ => error(StatusCode::NOT_FOUND, "There's nothing at this path.\n"),
        };
        // Clients of these paths aren't authenticated, or use the admin listener, which has few
        // connections. Closing the connection prevents them from keeping it open indefinitely.
        answer.headers_mut().insert(CONNECTION, HeaderValue::from_static("close"));
        answer
    }

    fn audit(&self) -> Option<&Audit> {
        self.events.audit.as_deref()
    }

    /// Returns whether the server is ready. Only the admin listener returns the state of each
    /// part, because a failed load reveals that a new `Deny` may not be in effect yet.
    fn readiness(&self, side: Side) -> Answer {
        let (status, state) = if self.is_stopping.load(Relaxed) {
            (StatusCode::SERVICE_UNAVAILABLE, "stopping")
        } else if self.audit().is_some_and(Audit::is_failed) {
            (StatusCode::SERVICE_UNAVAILABLE, "not_ready")
        } else {
            (StatusCode::OK, "ready")
        };
        let mut text = format!("{{\"status\":\"{state}\"");
        if side == Side::Admin {
            for loads in &self.loads {
                let history = loads.history();
                text += &format!(",\"{}\":{{\"loaded_at\":{}", loads.part.name(), history.loaded_at);
                text += &match history.failed_at {
                    Some(at) => format!(",\"last_reload\":\"failed\",\"last_reload_failed_at\":{at}}}"),
                    None => ",\"last_reload\":\"ok\"}".into(),
                };
            }
        }
        if let Some(audit) = self.audit().filter(|_| side == Side::Admin) {
            let (state, destinations) = audit.health();
            text += &format!(",\"audit_log\":\"{state}\",\"audit_destinations\":{destinations}");
        }
        if fips::ON && side == Side::Admin {
            text += ",\"fips\":true";
        }
        json(status, text + "}\n")
    }

    async fn reload_for(self: Arc<Self>, peer: &Peer) -> Answer {
        let Ok(turn) = Arc::clone(&self.reloading).try_lock_owned() else {
            return error(StatusCode::CONFLICT, "A reload is running. Try again when it's done.\n");
        };
        // Only one HTTP reload request can hold the lock, so at most one connection gets
        // protection from displacement for a running reload.
        peer.place.recognize(None);
        // The task owns the lock, because the reload continues if the client disconnects.
        let work = tokio::spawn(async move {
            let _turn = turn;
            self.reload().await
        });
        let Ok(reloaded) = work.await else { return internal_error() };
        let status = if reloaded.is_complete { StatusCode::OK } else { StatusCode::INTERNAL_SERVER_ERROR };
        answer(status, "text/plain; charset=utf-8", reloaded.text)
    }

    /// Returns the asker of a request, with the client if it's known. If authentication is
    /// required and fails, the error is the answer to the client (REST Profile, section 2.2.2;
    /// RFC 6750, section 3).
    fn authenticate(&self, headers: &HeaderMap, peer: &Peer) -> Result<Asker, Answer> {
        let mut asker = Asker::of(headers, peer);
        let certificate = peer.certificate.as_ref().map(|certificate| &certificate.client);
        let client = match self.files.access().tokens {
            None => Some(certificate.cloned()),
            Some(tokens) => tokens.authenticate(headers, certificate).map(Some),
        };
        if let Some(client) = client {
            peer.place.recognize(client.as_ref());
            asker.client = client;
            return Ok(asker);
        }
        self.events.report(&Event::Refused(Refusal::Unauthenticated(&asker)));
        let mut answer = refused(StatusCode::UNAUTHORIZED, "A valid token is required. No decision was made.\n");
        answer.headers_mut().insert(WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
        Err(answer)
    }

    /// Answers a request to the PDP resource (REST Profile, section 2.2.2).
    async fn decide(self: Arc<Self>, asker: Asker, address: Option<IpAddr>, request: Request<Incoming>) -> Answer {
        let Some(format) = media::of_request(request.headers()) else {
            return error(StatusCode::UNSUPPORTED_MEDIA_TYPE, media::UNSUPPORTED);
        };
        let Some(wanted) = media::of_response(request.headers(), format) else {
            return error(StatusCode::NOT_ACCEPTABLE, media::NOT_ACCEPTABLE);
        };
        let body = match self.read_body(request.into_body()).await {
            Ok(body) => body,
            Err(answer) => return answer,
        };
        let turn = match self.wait_for_turn(asker.client.as_ref(), address).await {
            Ok(turn) => turn,
            Err(answer) => return answer,
        };
        let server = Arc::clone(&self);
        let work = tokio::task::spawn_blocking(move || {
            // The task owns the turn, because the evaluation continues if the client disconnects.
            let _turn = turn;
            let start = Instant::now();
            let in_use = server.files.policies();
            let mut decided = decide(&in_use.pdp, &body, format, server.events.wants_policies(), server.audit());
            let text = decide::body(&mut decided, wanted, server.config.response_bytes).ok()?;
            let id = events::new_id()?;
            // Collects all the data of the decision in one place, before the answer is sent.
            let decision = Decision {
                id,
                asker: &asker,
                policies_in_use: &in_use,
                results: &decided.response.results,
                policies: &decided.policies,
                about: &decided.about,
                answer: None,
                duration: start.elapsed(),
            };
            server.events.report(&Event::Decided(&decision));
            if let Err(error) = server.events.hand_over(id, &asker, server.events.records(&decision)) {
                return Some(unlogged(error));
            }
            let mut answer = answer(decided.status, wanted.content_type(), text);
            answer.headers_mut().insert(DECISION_ID, HeaderValue::from_str(&id.to_string()).ok()?);
            Some(answer)
        });
        // The task fails if it panicked, and returns `None` if the response can't be written or
        // no ID can be made.
        work.await.ok().flatten().unwrap_or_else(internal_error)
    }

    /// Waits until a request can be evaluated. Callers read the body first, so that a slow client
    /// doesn't occupy a place. The error is the answer.
    async fn wait_for_turn(&self, client: Option<&Client>, address: Option<IpAddr>) -> Result<Turn<Who>, Answer> {
        if let Some(audit) = self.audit() {
            audit.ready().map_err(unlogged)?;
        }
        // Unauthenticated clients can only be told apart by address, and that may be the address
        // of a proxy, so they have no limit for each client.
        let most = if client.is_some() { self.most_of_client } else { usize::MAX };
        self.turns.take(who(client, address), most).await.map_err(|busy| {
            self.events.report(&Event::Refused(match (busy, client) {
                (Busy::TooManyOfClient, Some(client)) => Refusal::TooManyOfClient(client),
                _ => Refusal::QueueIsFull,
            }));
            unavailable("Too many requests are waiting. No decision was made.\n")
        })
    }

    /// Copies the body into a contiguous buffer that can grow if the length is unknown.
    /// Keeping each piece from hyper would retain its whole buffer of 8 KB or more, even for
    /// a single byte.
    async fn read_body(&self, mut body: Incoming) -> Result<Vec<u8>, Answer> {
        let most = self.config.request_limits.document_bytes;
        let too_large =
            || refused(StatusCode::PAYLOAD_TOO_LARGE, "The request is over the size limit. No decision was made.\n");
        // The value of `Content-Length`, or 0 if there is none.
        let length = usize::try_from(body.size_hint().lower()).ok().filter(|length| *length <= most);
        let mut whole = Vec::with_capacity(length.ok_or_else(too_large)?);
        let read = async {
            while let Some(frame) = body.frame().await {
                let frame = frame
                    .map_err(|_| refused(StatusCode::BAD_REQUEST, "The body can't be read. No decision was made.\n"))?;
                let Ok(data) = frame.into_data() else { continue };
                if data.len() > most - whole.len() {
                    return Err(too_large());
                }
                whole.extend_from_slice(&data);
            }
            Ok(whole)
        };
        tokio::time::timeout(self.config.body_timeout, read).await.unwrap_or_else(|_| {
            Err(refused(StatusCode::REQUEST_TIMEOUT, "The body took too long. No decision was made.\n"))
        })
    }
}

fn json(status: StatusCode, text: String) -> Answer {
    answer(status, "application/json", text)
}

/// Returns the home document (REST Profile, sections 2.2.1 and 2.3.2), in the XML of the
/// profile's example or in JSON.
fn entry_point(headers: &HeaderMap) -> Answer {
    const XML: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
        <resources xmlns=\"urn:ietf:params:xml:ns:homedoc\">\n  \
        <resource rel=\"http://docs.oasis-open.org/xacml/ns/relation/pdp\">\n    \
        <link href=\"/pdp\"/>\n  </resource>\n</resources>\n";
    const JSON: &str = "{\"resources\":{\"http://docs.oasis-open.org/xacml/ns/relation/pdp\":{\"href\":\"/pdp\"}}}\n";
    let best = |names: &[&str]| names.iter().map(|name| media::quality(headers, name)).max().unwrap_or(0);
    let xml = best(&["application/home+xml", "application/xml", "text/xml"]);
    let as_json = best(&["application/home+json", "application/json"]);
    match (xml, as_json) {
        (0, 0) => {
            error(StatusCode::NOT_ACCEPTABLE, "The entry point is application/home+xml or application/home+json.\n")
        }
        _ if xml >= as_json => answer(StatusCode::OK, "application/home+xml", XML),
        _ => answer(StatusCode::OK, "application/home+json", JSON),
    }
}

#[cfg(test)]
mod tests;
