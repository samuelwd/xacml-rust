//! What happens in the server, reported in one place: [`Events::report`] gets
//! each event once, with all that is known of it. Behind it are the counters and
//! the operational log, and the audit log. Decisions go to that one by
//! [`Events::hand_over`], as it can ask for no answer.

use std::fmt::{Display, Write as _};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use audit_log::RecordId;
use hyper::HeaderMap;
use tracing::{debug, enabled, error, info, warn};
use xacml_rust::{Outcome, PolicyName};

use crate::audit::{About, Audit, Record, Unlogged};
use crate::auth::Client;
use crate::load::{Failure, InUse, Loaded, Part};
use crate::log::Repeated;
use crate::metrics::Metrics;

pub(crate) enum Event<'t> {
    /// The server listens for `what`.
    Listens {
        what: &'static str,
        at: &'t str,
    },
    /// The files of a part are in use, at the start or after a reload.
    Loaded(Loaded),
    LoadFailed(Part, &'t Failure),
    /// The files are loaded though they still change.
    Restless(Part),
    Refused(Refusal<'t>),
    Decided(&'t Decision<'t>),
    Stops,
    /// The time to stop is over for connections that are still open.
    CutOff {
        connections: usize,
    },
}

/// Why somebody wasn't answered with a decision. A client can cause each at will.
pub(crate) enum Refusal<'t> {
    /// Neither a token that is valid nor a certificate.
    Unauthenticated(&'t Asker),
    /// Its certificate has ended since the handshake, or the client CA has changed.
    CertificateEnded(&'t Asker),
    Handshake(&'t Asker, &'t dyn Display),
    TooManyConnections,
    QueueIsFull,
    /// This client has as many requests in the queue as one may have.
    TooManyOfClient(&'t Client),
}

/// Who sent a request, or tried to.
#[derive(Clone, Default)]
pub(crate) struct Asker {
    /// `None` if the settings ask for no authentication.
    pub client: Option<Client>,
    /// `None` for a Unix socket.
    pub address: Option<SocketAddr>,
    pub trace: Trace,
}

/// The facts of one response with a decision.
pub(crate) struct Decision<'t> {
    pub id: RecordId,
    pub asker: &'t Asker,
    pub policies_in_use: &'t InUse,
    /// The decisions, with their status codes and obligations.
    pub results: &'t [Outcome],
    /// The policies that applied, for each result, if
    /// [`Events::wants_policies`].
    pub policies: &'t [Vec<Arc<PolicyName>>],
    /// What each result is about, if there's an audit log.
    pub about: &'t [About],
    /// What an AuthZEN client got for the one result.
    pub answer: Option<bool>,
    pub duration: Duration,
}

/// What a request says of the work that it's a part of.
#[derive(Clone, Default)]
pub(crate) struct Trace {
    /// `traceparent` (W3C Trace Context, section 3.2).
    pub parent: Option<audit_log::Trace>,
    /// `X-Request-Id`.
    pub request_id: Option<String>,
}

impl Trace {
    /// Leaves out what isn't well-formed, as it comes from the client.
    pub fn of(headers: &HeaderMap) -> Self {
        let text = |name: &str| headers.get(name)?.to_str().ok();
        let request_id = text("x-request-id")
            .filter(|id| (1..=256).contains(&id.len()) && id.bytes().all(|byte| byte.is_ascii_graphic()));
        let parent = text("traceparent").and_then(|value| value.parse().ok());
        Trace { parent, request_id: request_id.map(str::to_owned) }
    }
}

pub(crate) struct Events {
    pub metrics: Metrics,
    pub audit: Option<Arc<Audit>>,
    unauthenticated: Repeated,
    certificates: Repeated,
    handshakes: Repeated,
    connections: Repeated,
    queue: Repeated,
    clients: Repeated,
}

impl Events {
    pub fn new(audit: Option<Audit>) -> Self {
        Events {
            metrics: Metrics::default(),
            audit: audit.map(Arc::new),
            unauthenticated: Repeated::new(),
            certificates: Repeated::new(),
            handshakes: Repeated::new(),
            connections: Repeated::new(),
            queue: Repeated::new(),
            clients: Repeated::new(),
        }
    }

    /// Whether to find the policies that applied to each decision, which takes
    /// some work.
    pub fn wants_policies(&self) -> bool {
        self.audit.is_some() || enabled!(tracing::Level::DEBUG)
    }

    /// The records of a decision for the audit log, if there's one.
    pub fn records(&self, decision: &Decision<'_>) -> Vec<Record> {
        self.audit.as_ref().map_or_else(Vec::new, |audit| audit.records(decision))
    }

    /// Gives the audit log the records of an answer, before it's sent. After an error,
    /// the client must get no decision.
    pub fn hand_over(&self, id: RecordId, asker: &Asker, records: Vec<Record>) -> Result<(), Unlogged> {
        self.audit.as_ref().map_or(Ok(()), |audit| audit.hand_over(id, asker, records))
    }

    pub fn report(&self, event: &Event<'_>) {
        self.metrics.count(event);
        if let Some(audit) = &self.audit {
            audit.report(event);
        }
        match event {
            Event::Listens { what, at } => info!(address = %at, "listening for {what}"),
            Event::Loaded(Loaded { part: Part::Policies, count, references, .. }) => {
                info!(roots = count, references, "policies loaded");
            }
            Event::Loaded(loaded) => info!("{}: {loaded}", loaded.part.name()),
            Event::LoadFailed(part, failure) => {
                error!(part = part.name(), reason = %failure, "reload failed, and what was in use stays");
            }
            Event::Restless(part) => {
                warn!(part = part.name(), "the files keep changing, and are loaded as they are now");
            }
            Event::Refused(refusal) => self.refused(refusal),
            Event::Decided(decision) => decided(decision),
            Event::Stops => info!("stopping"),
            Event::CutOff { connections } => warn!(connections, "open connections are closed"),
        }
    }

    fn refused(&self, refusal: &Refusal<'_>) {
        match refusal {
            Refusal::Unauthenticated(_) => {
                self.unauthenticated.log(|left_out| warn!(left_out, "a client without a valid token was refused"));
            }
            Refusal::CertificateEnded(asker) => {
                let client = asker.client.as_ref().map(tracing::field::display);
                self.certificates.log(|left_out| {
                    warn!(left_out, client, "a client was refused: its certificate expired, or client-ca changed");
                });
            }
            Refusal::Handshake(_, reason) => {
                self.handshakes.log(|left_out| warn!(left_out, %reason, "a TLS handshake failed"));
            }
            Refusal::TooManyConnections => {
                self.connections.log(|left_out| warn!(left_out, "too many connections are open, so one was closed"));
            }
            Refusal::TooManyOfClient(client) => {
                self.clients.log(|left_out| {
                    warn!(left_out, %client, "a client has its share of the queue, so a request got status 503");
                });
            }
            Refusal::QueueIsFull => {
                self.queue.log(|left_out| warn!(left_out, "the queue is full, so a request got status 503"));
            }
        }
    }
}

/// Only at the level `debug`: a line for each request is for an audit log.
fn decided(decision: &Decision<'_>) {
    if !enabled!(tracing::Level::DEBUG) {
        return;
    }
    let decisions = decision.results.iter().map(|result| {
        let status = result.status.code.uri();
        format!("{} {}", result.decision.name(), status.rsplit(':').next().unwrap_or(status))
    });
    let mut policies: Vec<&PolicyName> = decision.policies.iter().flatten().map(|name| &**name).collect();
    policies.sort_by_key(|name| (&*name.id, &*name.version));
    policies.dedup_by_key(|name| (&*name.id, &*name.version));
    debug!(
        decision_id = %decision.id,
        client = decision.asker.client.as_ref().map(tracing::field::display),
        decisions = first(decisions),
        authzen_decision = decision.answer,
        policies = first(policies.iter().map(|name| format!("{} {}", name.id, name.version))),
        trace_id = decision.asker.trace.parent.map(|parent| parent.trace_id()),
        request_id = decision.asker.trace.request_id,
        duration_us = decision.duration.as_micros() as u64,
        "decision"
    );
}

/// The first ten in a list, as a request can ask for 1,000 decisions.
fn first(mut all: impl Iterator<Item = String>) -> String {
    let mut text = all.by_ref().take(10).collect::<Vec<_>>().join(", ");
    match all.count() {
        0 => {}
        more => {
            let _ = write!(text, ", and {more} more");
        }
    }
    text
}

/// A new ID for a decision: a UUID of random bits (RFC 9562, section 5.4).
pub(crate) fn new_id() -> Option<RecordId> {
    let mut bytes = [0; 16];
    aws_lc_rs::rand::fill(&mut bytes).ok()?;
    bytes[6] = bytes[6] & 0x0f | 0x40;
    bytes[8] = bytes[8] & 0x3f | 0x80;
    Some(RecordId::from_bytes(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// They go into both logs, so each has its form and its length.
    #[test]
    fn what_a_client_says_of_its_request_has_a_form() {
        let of = |name: &'static str, value: &str| {
            let mut headers = HeaderMap::new();
            headers.insert(name, hyper::header::HeaderValue::from_bytes(value.as_bytes()).unwrap());
            Trace::of(&headers)
        };
        let id = |value: &str| of("x-request-id", value).request_id;
        let longest = "a".repeat(256);
        for good in ["a", "!~", longest.as_str()] {
            assert_eq!(id(good).as_deref(), Some(good));
        }
        for wrong in ["", "a b", "a\tb", "\u{e9}", format!("{longest}a").as_str()] {
            assert_eq!(id(wrong), None, "{wrong:?}");
        }
        let parent = |value: &str| of("traceparent", value).parent.map(|parent| parent.trace_id());
        let trace = "0af7651916cd43dd8448eb211c80319c";
        assert_eq!(parent(&format!("00-{trace}-b7ad6b7169203331-01")).as_deref(), Some(trace));
        for wrong in [
            format!("00-{trace}"),
            format!("00-{trace}-b7ad6b7169203331-01-a"),
            format!("ff-{trace}-b7ad6b7169203331-01"),
        ] {
            assert_eq!(parent(&wrong), None, "{wrong}");
        }
    }
}
