//! Reports what happens in the server from one place: [`Events::report`] gets each
//! event once, with all its data, and passes it to the counters, the operational log,
//! and the audit log. The audit records of decisions go through [`Events::hand_over`]
//! instead, because it can require that the client gets no decision.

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
    /// The program is a FIPS build, and contains the FIPS module.
    Fips,
    /// The server listens for requests of the kind `what`.
    Listens {
        what: &'static str,
        at: &'t str,
    },
    /// The files of a part are in use, at the start or after a reload.
    Loaded(Loaded),
    LoadFailed(Part, &'t Failure),
    /// The files are loaded although they keep changing.
    Restless(Part),
    Refused(Refusal<'t>),
    Decided(&'t Decision<'t>),
    Stops,
    /// The time to stop is over, and connections are still open.
    CutOff {
        connections: usize,
    },
}

/// Why a client got no decision. A client can cause each of these as often as it
/// likes.
pub(crate) enum Refusal<'t> {
    /// Authentication failed. An invalid `Authorization` header is refused even if the
    /// client has a certificate.
    Unauthenticated(&'t Asker),
    /// The certificate has expired since the handshake, or the client CA has changed.
    CertificateEnded(&'t Asker),
    Handshake(&'t Asker, &'t dyn Display),
    TooManyConnections,
    QueueIsFull,
    /// The client already has the maximum number of requests for one client.
    TooManyOfClient(&'t Client),
}

/// The sender of a request, or of an attempt to connect.
#[derive(Clone, Default)]
pub(crate) struct Asker {
    /// The authenticated client. `None` before authentication, or if the settings
    /// require none.
    pub client: Option<Client>,
    /// `None` for a Unix socket.
    pub address: Option<SocketAddr>,
    pub trace: Trace,
}

/// The data of one response with a decision.
pub(crate) struct Decision<'t> {
    pub id: RecordId,
    pub asker: &'t Asker,
    pub policies_in_use: &'t InUse,
    /// The decisions, with their status codes and obligations.
    pub results: &'t [Outcome],
    /// The policies that applied to each result, if [`Events::wants_policies`] is
    /// true.
    pub policies: &'t [Vec<Arc<PolicyName>>],
    /// The data about each result for the audit log, if there is one.
    pub about: &'t [About],
    /// The decision prepared for an AuthZEN evaluation. `None` for XACML.
    /// Audit failure can still prevent delivery to the client.
    pub answer: Option<bool>,
    pub duration: Duration,
}

/// The identifiers that link a request to the larger operation that it belongs to.
#[derive(Clone, Default)]
pub(crate) struct Trace {
    /// `traceparent` (W3C Trace Context, section 3.2).
    pub parent: Option<audit_log::Trace>,
    /// `X-Request-Id`.
    pub request_id: Option<String>,
}

impl Trace {
    /// Reads the headers. Values that aren't well-formed are left out, because they
    /// come from the client.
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

    /// Returns whether to collect the policies that applied to each decision. That
    /// takes some work.
    pub fn wants_policies(&self) -> bool {
        self.audit.is_some() || enabled!(tracing::Level::DEBUG)
    }

    /// Returns the records of a decision for the audit log. Empty if there is no audit
    /// log.
    pub fn records(&self, decision: &Decision<'_>) -> Vec<Record> {
        self.audit.as_ref().map_or_else(Vec::new, |audit| audit.records(decision))
    }

    /// Hands the records of an answer to the audit log, before the answer is sent.
    /// After an error, the client must get no decision.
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
            Event::Fips => info!("all cryptography uses AWS-LC's FIPS module"),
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

/// Logs a decision at the level `debug` only. A record of every request belongs in the
/// audit log.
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

/// Joins the first ten items, and counts the rest. A request can ask for 1,000
/// decisions.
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

/// Returns a random UUID for a decision (RFC 9562, section 5.4), or `None`
/// if random bytes are unavailable.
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

    /// Both logs contain these values, so their characters and length are limited.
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
