//! Counters, written in the text format of Prometheus.

use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

use hyper::StatusCode;
use xacml_rust::Decision;

use crate::events::{Event, Refusal};
use crate::load::Part;

/// Every status that this server's own code can answer with.
const STATUSES: [u16; 15] = [200, 400, 401, 403, 404, 405, 406, 408, 409, 413, 415, 421, 500, 501, 503];
const DECISIONS: [Decision; 4] = [Decision::Permit, Decision::Deny, Decision::NotApplicable, Decision::Indeterminate];

#[derive(Default)]
pub(crate) struct Metrics {
    statuses: [AtomicU64; STATUSES.len()],
    decisions: [AtomicU64; DECISIONS.len()],
    refused_connections: AtomicU64,
    failed_handshakes: AtomicU64,
    failed_loads: [AtomicU64; Part::ALL.len()],
    /// 1 if the last load failed, so that the server may use older content than
    /// the files have. Otherwise, 0.
    last_load_failed: [AtomicU64; Part::ALL.len()],
}

impl Metrics {
    pub fn count_status(&self, status: StatusCode) {
        if let Some(at) = STATUSES.iter().position(|one| *one == status.as_u16()) {
            self.statuses[at].fetch_add(1, Relaxed);
        }
    }

    pub fn count(&self, event: &Event<'_>) {
        let add = |counter: &AtomicU64| {
            counter.fetch_add(1, Relaxed);
        };
        match event {
            Event::Refused(Refusal::TooManyConnections) => add(&self.refused_connections),
            Event::Refused(Refusal::Handshake(..)) => add(&self.failed_handshakes),
            // The number of a part is its index in `Part::ALL`.
            Event::LoadFailed(part, _) => {
                add(&self.failed_loads[*part as usize]);
                self.last_load_failed[*part as usize].store(1, Relaxed);
            }
            Event::Loaded(loaded) => self.last_load_failed[loaded.part as usize].store(0, Relaxed),
            Event::Decided(decision) => {
                for (kind, counter) in DECISIONS.iter().zip(&self.decisions) {
                    let of_kind = decision.results.iter().filter(|result| result.decision == *kind);
                    counter.fetch_add(of_kind.count() as u64, Relaxed);
                }
            }
            // These events are counted by their HTTP status or not at all.
            _ => {}
        }
    }

    pub fn text(&self) -> String {
        let mut text = String::from("# TYPE xacml_decisions_total counter\n");
        for (decision, counter) in DECISIONS.iter().zip(&self.decisions) {
            let (name, count) = (decision.name(), counter.load(Relaxed));
            let _ = writeln!(text, "xacml_decisions_total{{decision=\"{name}\"}} {count}");
        }
        text.push_str("# TYPE xacml_http_responses_total counter\n");
        for (status, counter) in STATUSES.iter().zip(&self.statuses) {
            let _ = writeln!(text, "xacml_http_responses_total{{code=\"{status}\"}} {}", counter.load(Relaxed));
        }
        for (name, kind, counter) in [
            ("xacml_refused_connections_total", "counter", &self.refused_connections),
            ("xacml_failed_tls_handshakes_total", "counter", &self.failed_handshakes),
        ] {
            let _ = writeln!(text, "# TYPE {name} {kind}\n{name} {}", counter.load(Relaxed));
        }
        for (name, kind, counters) in [
            ("xacml_failed_loads_total", "counter", &self.failed_loads),
            ("xacml_last_load_failed", "gauge", &self.last_load_failed),
        ] {
            let _ = writeln!(text, "# TYPE {name} {kind}");
            for (part, counter) in Part::ALL.iter().zip(counters) {
                let _ = writeln!(text, "{name}{{part=\"{}\"}} {}", part.name(), counter.load(Relaxed));
            }
        }
        text
    }
}
