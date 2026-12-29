//! The audit log: what of the server's events becomes a record, and who gets it.
//!
//! The crate `audit-log` makes the records and writes them, on its own threads. What is
//! here runs where a decision is made: it copies what a record needs and hands it over,
//! without waiting for anything.

mod config;

use std::collections::HashSet;
use std::fmt::{self, Write as _};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, UNIX_EPOCH};

use audit_log::{
    AuditLog, CALLER_REFUSED, Catalog, Category, DECIDED, Decision, DestinationStatus, Document, Effect, Event,
    EventType, Field, LOADED, Logger, Outcome, Party, RecordId, STARTED, STOPPED, Service, Severity,
    decision_server_events,
};
use authzen_rust::EvaluationRequest;
use serde_json::{Value as Json, json};
use xacml_rust::{Attribute, Decision as Kind, IndividualRequest, Value, category};

use crate::auth::Client;
use crate::config::Config;
use crate::events::{self, Asker, Refusal, new_id};
use crate::load::{Failure, FailureKind, Loaded, Part};
use crate::log::Repeated;
use crate::mapping::{ACTION_ID, RESOURCE_ID, SUBJECT_ID};

pub(crate) use config::{Attribute as Chosen, Settings};

/// Records of a batch were left out.
const OMITTED: &str = "access.records.omit";
/// Tokens or certificates were loaded, or not.
const FILES_LOADED: &str = "server.files.load";
/// After so many records of a batch, it's seen again whether there's room for more.
const STRIDE: usize = 32;
/// How often the state of the destinations is looked at.
const EVERY: Duration = Duration::from_secs(5);
/// The log has at least so long to write what waits when the server stops.
const LEAST_TO_END: Duration = Duration::from_secs(5);

/// The types of all events of the server.
fn catalog() -> Result<Catalog, String> {
    let mut types = decision_server_events();
    for one in types.iter_mut().filter(|one| one.name() == DECIDED) {
        *one = one.clone().field(Field::text("revision", 256)).field(Field::text("error", 4096).private());
    }
    types.push(
        EventType::new(OMITTED, "Decision records left out")
            .category(Category::Access)
            .severity(Severity::Low)
            .field(Field::text("decision_id", 256))
            .field(Field::integer("records")),
    );
    types.push(EventType::new(FILES_LOADED, "Files loaded").category(Category::Update).field(Field::text("part", 64)));
    Catalog::new(types).map_err(|error| format!("the audit log: {error}"))
}

/// Which of the private fields can be in a record. The others aren't copied.
#[derive(Clone, Copy)]
struct Wants {
    subject: bool,
    action: bool,
    resource: bool,
    input: bool,
    error: bool,
}

/// A log that takes records, as the rest of the server sees it.
pub(crate) struct Audit {
    logger: Logger,
    /// Whether a destination stops the server when it's full.
    stops: bool,
    /// How many events can wait before they're records.
    queue: u64,
    /// The same for each destination, `None` for one with a spool.
    lines: Vec<(bool, Option<u64>)>,
    wants: Wants,
    chosen: Vec<Chosen>,
    /// A longer text is cut by the log, which says so.
    longest_text: usize,
    /// The bytes of chosen attributes for all records of one answer.
    most_input: usize,
    /// The bytes that the records of a batch copy at most. The state of the log has no bytes.
    most_of_batch: usize,
    omitted: AtomicU64,
    unlogged: AtomicU64,
}

/// The log of the server, which ends after everything else.
pub(crate) struct Running {
    log: AuditLog,
    end: Duration,
}

/// A record for the log, and the bytes that were copied for it.
pub(crate) struct Record {
    event: Event,
    size: usize,
}

/// The log keeps so many policies, reasons, and obligations of a decision.
const MOST_OF_A_LIST: usize = 32;

/// The log can't take a record, and the settings ask for no decision then.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Unlogged;

/// Opens the log of the settings, if they have one.
pub(crate) fn start(settings: Settings, config: &Config) -> Result<(Audit, Running), String> {
    let line = |line: &config::Line| (line.stops, line.queue.map(|queue| queue as u64));
    let lines: Vec<_> = settings.lines.iter().map(line).collect();
    let wants = |place| settings.wants(place);
    let wants = Wants {
        subject: wants("/decision/subject"),
        action: wants("/decision/action"),
        resource: wants("/decision/resource"),
        input: wants("/decision/input") && !settings.attributes.is_empty(),
        error: wants("/details/error"),
    };
    let (queue, chosen) = (settings.queue as u64, settings.attributes.clone());
    let longest_text = settings.text_bytes;
    // The smallest queue counts: that of the log, or of a destination.
    let queue_bytes = settings.lines.iter().filter_map(|line| line.bytes).fold(settings.queue_bytes, usize::min);
    let instance = new_id().ok_or("there are no random numbers")?.to_string();
    let service = Service::new("xacml-rust-server", env!("CARGO_PKG_VERSION"));
    let log = settings.start(service, catalog()?, instance).map_err(|error| {
        // The crate names its own function there.
        format!("the audit log: {error}").replace("name a file with `ca_file`", "set ca")
    })?;
    let audit = Audit {
        logger: log.logger(),
        stops: lines.iter().any(|(stops, _)| *stops),
        queue,
        lines,
        wants,
        chosen,
        longest_text,
        most_input: queue_bytes / 8,
        most_of_batch: queue_bytes / 4,
        omitted: AtomicU64::new(0),
        unlogged: AtomicU64::new(0),
    };
    let started = Event::new(STARTED).detail("version", env!("CARGO_PKG_VERSION"));
    audit.give(started.detail("settings", names(&config.given)));
    Ok((audit, Running { log, end: config.shutdown_timeout.max(LEAST_TO_END) }))
}

/// The names of settings. The log cuts a long text, so those that open the server to
/// others or change what is permitted come first.
fn names(given: &[&str]) -> String {
    const FIRST: [&str; 9] = [
        "insecure-listen",
        "insecure-admin-listen",
        "client-ca",
        "tokens",
        "allowed-host",
        "authzen-obligations",
        "current-time",
        "combine",
        "audit-config",
    ];
    let (mut first, others): (Vec<&str>, Vec<&str>) = given.iter().partition(|name| FIRST.contains(name));
    first.extend(others);
    first.join(" ")
}

impl Running {
    /// Writes what waits, and says what is lost. Nothing else may run any more.
    pub fn end(self) {
        // The last record, if there's room for it.
        let _ = self.log.logger().record(Event::new(STOPPED));
        let left = self.log.shutdown(self.end);
        for end in &left.checkpoints {
            tracing::info!(destination = end.destination, checkpoint = %end.checkpoint, "end of the audit log");
        }
        if left.spooled > 0 {
            tracing::info!(records = left.spooled, "audit records wait in the spool for the next start");
        }
        if left.records > 0 {
            tracing::warn!(records = left.records, "audit records are lost, as they weren't written in time");
        }
        if left.untold > 0 {
            tracing::warn!(
                count = left.untold,
                "audit records were dropped, or a file of the audit log was changed, and no record says so"
            );
        }
    }
}

/// Whom and what a decision is about. A text that the settings don't want is empty.
#[derive(Default, Clone, PartialEq, Eq)]
pub(crate) struct About {
    subject: Option<(String, String)>,
    action: Option<String>,
    resource: Option<(String, String)>,
    input: Vec<Copied>,
    /// There was no room for the input, or it isn't wanted.
    lacks_input: bool,
}

/// An attribute with its values as text. A SIEM's index has one type for a field, and
/// it would refuse the record whose value has another.
#[derive(Clone, Eq, Hash)]
#[expect(clippy::derived_hash_with_manual_eq, reason = "it compares the same members, and counts")]
struct Copied {
    category: String,
    id: String,
    values: Vec<String>,
}

impl PartialEq for Copied {
    fn eq(&self, other: &Self) -> bool {
        work::add(1);
        self.id == other.id && self.category == other.category && self.values == other.values
    }
}

struct Input(Vec<Copied>);

impl Document for Input {
    fn to_json(&self) -> Json {
        let one = |one: &Copied| json!({"category": one.category, "id": one.id, "values": one.values});
        self.0.iter().map(one).collect()
    }

    fn size(&self) -> usize {
        self.0.iter().map(Copied::size).sum()
    }
}

impl Copied {
    fn size(&self) -> usize {
        work::add(self.values.len());
        let values = self.values.iter().map(|value| size_of::<String>() + value.len());
        size_of::<Self>() + self.category.len() + self.id.len() + values.sum::<usize>()
    }
}

/// Counts for the tests how many values were copied or measured, and how many attributes
/// compared. A request can have a million, and 1,000 results.
mod work {
    #[cfg(test)]
    thread_local! {
        pub(super) static DONE: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    #[cfg(not(test))]
    pub(super) fn add(_: usize) {}

    #[cfg(test)]
    pub(super) fn add(values: usize) {
        DONE.set(DONE.get() + values);
    }
}

/// Keeps what is in the other list too. Each can have 10,000, so none is compared with all.
fn keep_common(common: &mut Vec<Copied>, other: &[Copied]) {
    if common != other {
        let other: HashSet<&Copied> = other.iter().collect();
        common.retain(|one| other.contains(one));
    }
}

/// Takes the start of a text, and stops whoever writes more.
struct Start {
    text: String,
    most: usize,
}

impl fmt::Write for Start {
    fn write_str(&mut self, more: &str) -> fmt::Result {
        let fits = more.floor_char_boundary(self.most - self.text.len());
        self.text.push_str(&more[..fits]);
        if fits < more.len() { Err(fmt::Error) } else { Ok(()) }
    }
}

/// The bytes that are left for the chosen attributes of one answer. Once some don't fit,
/// there are none, so that the results after that don't try again.
#[derive(Default)]
pub(crate) struct Room(usize);

impl Audit {
    pub fn room(&self) -> Room {
        Room(self.most_input)
    }

    /// What the log would cut is cut here, so that it isn't copied or kept until then.
    fn short(&self, text: &dyn fmt::Display) -> String {
        // The log sees that it's too long, and says that it was cut.
        let mut start = Start { text: String::new(), most: self.longest_text.saturating_add(4) };
        // An error only says that there was more.
        let _ = write!(start, "{text}");
        start.text
    }

    fn value(&self, value: &Value) -> String {
        work::add(1);
        match value {
            // It would be written as a whole, once for each result.
            Value::Base64Binary(bytes) if bytes.len() > self.longest_text => {
                let start = &bytes[..bytes.len().min(self.longest_text + 8)];
                self.short(&Value::Base64Binary(start.into()))
            }
            other => self.short(other),
        }
    }

    /// Of attributes with their categories.
    fn about<'t>(&self, attributes: impl Iterator<Item = (&'t str, &'t Attribute)>, room: &mut Room) -> About {
        let Wants { subject, action, resource, input, .. } = self.wants;
        let mut about = About::default();
        // One with several values, or that is there twice, doesn't say who it is.
        let (mut subjects, mut actions, mut resources) = (Vec::new(), Vec::new(), Vec::new());
        for (category, attribute) in attributes {
            // What isn't wanted is named by the log as left out, without its value.
            about.lacks_input |= !input;
            let values = attribute.values();
            let own = match &*attribute.id {
                SUBJECT_ID if category == category::SUBJECT => Some(&mut subjects),
                ACTION_ID if category == category::ACTION => Some(&mut actions),
                RESOURCE_ID if category == category::RESOURCE => Some(&mut resources),
                _ => None,
            };
            if let Some(own) = own {
                own.extend(values.iter().take(2));
            }
            if !input || !self.chosen.iter().any(|one| one.category == category && one.id == *attribute.id) {
                continue;
            }
            // The others are still looked at for the subject, the action, and the resource.
            if about.lacks_input {
                continue;
            }
            let mut copied = Copied { category: category.into(), id: attribute.id.to_string(), values: Vec::new() };
            let mut size = copied.size();
            for value in values {
                if size > room.0 {
                    break;
                }
                let text = self.value(value);
                size += size_of::<String>() + text.len();
                copied.values.push(text);
            }
            if size > room.0 {
                room.0 = 0;
                about.lacks_input = true;
                about.input.clear();
                continue;
            }
            room.0 -= size;
            about.input.push(copied);
        }
        let only = |found: &[&Value], is_wanted: bool| match found {
            [one] if is_wanted => Some(self.value(one)),
            [_] => Some(String::new()),
            _ => None,
        };
        about.subject = only(&subjects, subject).map(|id| ("subject".into(), id));
        about.action = only(&actions, action);
        about.resource = only(&resources, resource).map(|id| ("resource".into(), id));
        about
    }

    /// Of all the requests that a result is for: what is the same in each.
    pub fn about_all(&self, requests: &[IndividualRequest<'_>], room: &mut Room) -> About {
        let mut all = requests.iter().map(|request| self.about(request.attributes(), room));
        let mut common = all.next().unwrap_or_default();
        for other in all {
            if common.subject != other.subject {
                common.subject = None;
            }
            if common.action != other.action {
                common.action = None;
            }
            if common.resource != other.resource {
                common.resource = None;
            }
            keep_common(&mut common.input, &other.input);
            common.lacks_input |= other.lacks_input;
        }
        common
    }

    /// Of a request that wasn't evaluated to its end.
    pub fn about_request(&self, request: &xacml_rust::Request, room: &mut Room) -> About {
        let groups = request.groups.iter();
        let attributes =
            groups.flat_map(|group| group.attributes.iter().map(|attribute| (group.category.as_str(), attribute)));
        self.about(attributes, room)
    }

    /// Of an AuthZEN request, and the XACML request made of it if there's one.
    pub fn about_evaluation(
        &self,
        asked: &EvaluationRequest,
        mapped: Option<&xacml_rust::Request>,
        room: &mut Room,
    ) -> About {
        let mut about = match mapped {
            Some(request) if self.wants.input => self.about_request(request, room),
            _ => About { lacks_input: true, ..About::default() },
        };
        let text = |text: &str, is_wanted: bool| if is_wanted { self.short(&text) } else { String::new() };
        let party = |kind: &str, id: &str, is_wanted: bool| Some((text(kind, is_wanted), text(id, is_wanted)));
        about.subject = party(&asked.subject.r#type, &asked.subject.id, self.wants.subject);
        about.action = Some(text(&asked.action.name, self.wants.action));
        about.resource = party(&asked.resource.r#type, &asked.resource.id, self.wants.resource);
        about
    }

    /// The record of each result of a decision.
    pub fn records(&self, decision: &events::Decision<'_>) -> Vec<Record> {
        let id = decision.id.to_string();
        let one = |(at, result): (usize, &xacml_rust::Outcome)| {
            let mut one = Decision::new(match result.decision {
                Kind::Permit => Effect::Permit,
                Kind::Deny => Effect::Deny,
                Kind::NotApplicable => Effect::NotApplicable,
                _ => Effect::Indeterminate,
            })
            .steps(result.steps);
            if let [_] = decision.results {
                one = one.duration(decision.duration);
            }
            if let Some(root) = &decision.policies_in_use.root {
                one = one.path(Arc::clone(root));
            }
            let mut size = size_of::<Event>();
            for name in decision.policies.get(at).into_iter().flatten().take(MOST_OF_A_LIST + 1) {
                size += name.id.len() + size_of::<String>() * 2;
                one = one.policy(name.id.to_string(), Some(name.version.to_string().into()));
            }
            if result.status.code != xacml_rust::StatusCode::Ok {
                let code = result.status.code.uri();
                one = one.reason(code.strip_prefix("urn:oasis:names:tc:xacml:1.0:status:").unwrap_or(code).to_owned());
            }
            if decision.answer == Some(false) && result.decision == Kind::Permit {
                one = one.reason("obligations");
            }
            for duty in result.obligations.iter().take(MOST_OF_A_LIST + 1) {
                size += duty.id.len() + size_of::<String>();
                one = one.obligation(duty.id.to_string());
            }
            if let Some(about) = decision.about.get(at) {
                size += about.size();
                one = about.put(one);
            }
            let mut event = decision.asker.name(Event::decision(one), true);
            event = event.detail("decision_id", id.as_str()).detail("revision", &*decision.policies_in_use.revision);
            if let Some(answer) = decision.answer {
                event = event.detail("answer", answer);
            }
            if !result.advice.is_empty() {
                let ids = result.advice.iter().map(|duty| Json::from(duty.id.as_str()));
                size += result.advice.iter().map(|duty| duty.id.len() + size_of::<Json>()).sum::<usize>();
                event = event.detail("advice", ids.collect::<Vec<_>>());
            }
            if !result.status.message.is_empty() {
                let is_wanted = self.wants.error;
                let message = if is_wanted { self.short(&result.status.message) } else { String::new() };
                size += message.len();
                event = event.detail("error", message);
            }
            Record { event, size }
        };
        decision.results.iter().enumerate().map(one).collect()
    }

    /// Hands over the records of an answer. After an error, the client gets no decision.
    pub fn hand_over(&self, id: RecordId, asker: &Asker, records: Vec<Record>) -> Result<(), Unlogged> {
        let all = records.len();
        let mut copied = 0;
        for (at, Record { event: mut record, size }) in records.into_iter().enumerate() {
            copied += size;
            if all == 1 {
                record = record.id(id);
            } else {
                // A batch takes only half of a queue, and leaves the rest for others.
                if copied > self.most_of_batch || (at % STRIDE == 0 && !self.has_half()) {
                    if self.stops {
                        return Err(self.unlogged());
                    }
                    self.omitted.fetch_add((all - at) as u64, Relaxed);
                    let omitted = Event::new(OMITTED).outcome(Outcome::Failure).reason("queue_half_full");
                    let omitted = omitted.detail("decision_id", id.to_string()).detail("records", all - at);
                    self.give(asker.name(omitted, true));
                    return Ok(());
                }
                record = record.detail("index", at);
            }
            if self.logger.record(record).is_err() {
                if self.stops {
                    return Err(self.unlogged());
                }
                // The log has ended by itself, which its state says.
                self.omitted.fetch_add(1, Relaxed);
            }
        }
        Ok(())
    }

    fn unlogged(&self) -> Unlogged {
        self.unlogged.fetch_add(1, Relaxed);
        Unlogged
    }

    /// Whether a batch may go on: less than half waits in the queue of the log, and in that of
    /// each destination that stops the server. Without such a destination, one with room is
    /// enough, or a receiver that is down would cost the others the records too.
    fn has_half(&self) -> bool {
        let status = self.logger.status();
        let mut lines = self.lines.iter().zip(&status.destinations);
        let has_half = |queue: &Option<u64>, line: &DestinationStatus| {
            // What waits in the log is on its way to each of them.
            queue.is_none_or(|queue| status.waiting + line.waiting < queue.div_ceil(2))
        };
        status.waiting < self.queue.div_ceil(2)
            && match self.stops {
                true => lines.all(|((stops, queue), line)| !stops || has_half(queue, line)),
                false => lines.any(|((_, queue), line)| has_half(queue, line)),
            }
    }

    /// Asked before the work for a decision that couldn't be recorded.
    pub fn ready(&self) -> Result<(), Unlogged> {
        if self.is_failed() { Err(self.unlogged()) } else { Ok(()) }
    }

    /// Whether the settings ask for no decision now.
    pub fn is_failed(&self) -> bool {
        self.stops && self.logger.ready().is_err()
    }

    /// An event beside the decisions. One that finds no room is counted by the log.
    fn give(&self, event: Event) {
        let _ = self.logger.record(event);
    }

    /// The record of an event that isn't a decision, if it has one.
    pub fn report(&self, event: &events::Event<'_>) {
        match event {
            events::Event::Loaded(Loaded { part: Part::Policies, count, references, revision }) => {
                let loaded = Event::new(LOADED).detail("source", "files").detail("policies", count + references);
                self.give(loaded.detail("revision", revision.as_deref().unwrap_or_default()));
            }
            events::Event::Loaded(loaded) => {
                self.give(Event::new(FILES_LOADED).detail("part", loaded.part.name()));
            }
            events::Event::LoadFailed(part, failure) => self.give(failed(*part, failure)),
            events::Event::Refused(refusal) => {
                let (reason, asker) = match refusal {
                    Refusal::Unauthenticated(asker) => ("unauthenticated", asker),
                    Refusal::CertificateEnded(asker) => ("certificate_ended", asker),
                    Refusal::Handshake(asker, _) => ("handshake", asker),
                    // Many can come of a server that has too much to do. The metrics have them.
                    Refusal::TooManyConnections | Refusal::QueueIsFull | Refusal::TooManyOfClient(_) => return,
                };
                // Without the port and what else differs, so that equal ones are counted.
                let refused = Event::new(CALLER_REFUSED).outcome(Outcome::Failure).reason(reason).repeats();
                self.give(asker.name(refused, false));
            }
            _ => {}
        }
    }

    /// The state in the text of the metrics.
    pub fn metrics(&self) -> String {
        let status = self.logger.status();
        let mut text = String::from("# TYPE xacml_audit_events_total counter\n");
        for (result, count) in [("accepted", status.accepted), ("dropped", status.dropped), ("refused", status.refused)]
        {
            let _ = writeln!(text, "xacml_audit_events_total{{result=\"{result}\"}} {count}");
        }
        for (name, counter) in
            [("xacml_audit_omitted_records_total", &self.omitted), ("xacml_unlogged_decisions_total", &self.unlogged)]
        {
            let _ = writeln!(text, "# TYPE {name} counter\n{name} {}", counter.load(Relaxed));
        }
        text.push_str("# TYPE xacml_audit_records_total counter\n");
        for one in &status.destinations {
            let results =
                [("sent", one.sent), ("dropped", one.dropped), ("refused", one.refused), ("skipped", one.skipped)];
            for (result, count) in results {
                let name = label(&one.name);
                let _ =
                    writeln!(text, "xacml_audit_records_total{{destination=\"{name}\",result=\"{result}\"}} {count}");
            }
        }
        type Read = fn(&DestinationStatus) -> u64;
        let gauges: [(&str, Read); 3] = [
            ("xacml_audit_waiting_records", |one| one.waiting),
            ("xacml_audit_oldest_record_seconds", |one| one.oldest.unwrap_or_default().as_secs()),
            ("xacml_audit_failing", |one| one.failing.into()),
        ];
        for (name, value) in gauges {
            let _ = writeln!(text, "# TYPE {name} gauge");
            for one in &status.destinations {
                let _ = writeln!(text, "{name}{{destination=\"{}\"}} {}", label(&one.name), value(one));
            }
        }
        text
    }

    /// The state for the health of the admin listener.
    pub fn health(&self) -> (&'static str, Json) {
        let one = |one: DestinationStatus| {
            let mut state = json!({"failing": one.failing});
            if let Some(last) = one.trouble {
                state["last_error"] = code(&format!("{:?}", last.kind)).into();
                let at = last.time.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
                state["last_error_at"] = at.into();
            }
            (one.name, state)
        };
        let state = if self.is_failed() { "failed" } else { "ok" };
        (state, Json::Object(self.logger.status().destinations.into_iter().map(one).collect()))
    }

    /// Writes a line to the operational log for each change of a destination.
    pub async fn watch(self: Arc<Self>) {
        let mut before = self.logger.status().destinations;
        let mut drops = vec![false; before.len()];
        let refusals: Vec<Repeated> = before.iter().map(|_| Repeated::new()).collect();
        loop {
            tokio::time::sleep(EVERY).await;
            let now = self.logger.status().destinations;
            for (((old, new), dropping), refusals) in before.iter().zip(&now).zip(&mut drops).zip(&refusals) {
                let (destination, last) = (&new.name, new.trouble.map(|last| last.kind.to_string()));
                match (old.failing, new.failing) {
                    (false, true) => tracing::warn!(destination, reason = last, "the audit log can't write"),
                    (true, false) => tracing::info!(destination, "the audit log writes again"),
                    _ => {}
                }
                if new.refused > old.refused {
                    refusals.log(|_| {
                        tracing::warn!(destination, records = new.refused, "the receiver refused audit records");
                    });
                }
                let has_dropped = new.dropped > old.dropped;
                if has_dropped && !*dropping {
                    tracing::warn!(destination, records = new.dropped, "audit records are dropped");
                } else if *dropping && !has_dropped {
                    tracing::warn!(destination, records = new.dropped, "audit records were dropped until now");
                }
                *dropping = has_dropped;
            }
            before = now;
        }
    }
}

impl About {
    fn size(&self) -> usize {
        let party = |party: &Option<(String, String)>| party.as_ref().map_or(0, |(kind, id)| kind.len() + id.len());
        party(&self.subject)
            + party(&self.resource)
            + self.action.as_ref().map_or(0, String::len)
            + self.input.iter().map(Copied::size).sum::<usize>()
    }

    fn put(&self, mut decision: Decision) -> Decision {
        // The log keeps an input until it writes the record, and only if it may.
        static NOTHING: OnceLock<Arc<dyn Document>> = OnceLock::new();
        if let Some((kind, id)) = &self.subject {
            decision = decision.subject(Party::new(kind.clone(), id.clone()));
        }
        if let Some(action) = &self.action {
            decision = decision.action(action.clone());
        }
        if let Some((kind, id)) = &self.resource {
            decision = decision.resource(Party::new(kind.clone(), id.clone()));
        }
        if self.lacks_input {
            let nothing = NOTHING.get_or_init(|| Arc::new(Input(Vec::new())));
            decision = decision.input(Arc::clone(nothing)).erased("/decision/input");
        } else if !self.input.is_empty() {
            decision = decision.input(Arc::new(Input(self.input.clone())));
        }
        decision
    }
}

impl Asker {
    /// Says in an event who asked, and from where.
    fn name(&self, mut event: Event, with_port: bool) -> Event {
        if let Some(client) = &self.client {
            event = event.actor(match client {
                Client::Certificate(subject) => Party::new("certificate", Arc::clone(subject)),
                Client::Token(name) => Party::new("token", Arc::clone(name)),
            });
        }
        let canonical = |address: SocketAddr| SocketAddr::new(address.ip().to_canonical(), address.port());
        event = event.address(match self.address.map(canonical) {
            None => String::from("unix"),
            Some(address) if with_port => address.to_string(),
            Some(address) => address.ip().to_string(),
        });
        if let Some(id) = &self.trace.request_id {
            event = event.request_id(id.clone());
        }
        event.trace(self.trace.parent)
    }
}

fn failed(part: Part, failure: &Failure) -> Event {
    let event = match part {
        Part::Policies => Event::new(LOADED).detail("source", "files"),
        other => Event::new(FILES_LOADED).detail("part", other.name()),
    };
    event.outcome(Outcome::Failure).reason(match failure.kind {
        FailureKind::Unreadable => "unreadable",
        FailureKind::Invalid => "invalid",
        FailureKind::Timeout => "timeout",
        FailureKind::Internal => "internal",
    })
}

/// A load that failed before there was a server.
pub(crate) fn report_failed_start(audit: Option<&Audit>, part: Part, failure: &Failure) {
    if let Some(audit) = audit {
        audit.give(failed(part, failure));
    }
}

/// The value of a label, as the format of Prometheus wants it.
fn label(name: &str) -> String {
    name.replace('\\', "\\\\").replace('"', "\\\"")
}

/// `spool_full` for `SpoolFull`.
fn code(name: &str) -> String {
    let mut code = String::with_capacity(name.len() + 2);
    for one in name.chars() {
        if one.is_ascii_uppercase() && !code.is_empty() {
            code.push('_');
        }
        code.push(one.to_ascii_lowercase());
    }
    code
}

#[cfg(test)]
mod tests;
