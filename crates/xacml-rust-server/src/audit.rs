//! The audit log: which server events become records, and which destinations receive them.
//!
//! The crate `audit-log` makes and writes records on its own threads. Decision processing copies
//! the data for each record and queues the event without waiting for a write. This module also
//! handles startup, shutdown, and monitoring.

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

/// The type of the event for records of a batch that were left out.
const OMITTED: &str = "access.records.omit";
/// The type of the event for tokens or certificates that were loaded, or failed to load.
const FILES_LOADED: &str = "server.files.load";
/// The number of records of a batch between two checks for room in the queues.
const STRIDE: usize = 32;
/// How often [`Audit::watch`] checks the state of the destinations.
const EVERY: Duration = Duration::from_secs(5);
/// The minimum time for the log to write waiting records when the server stops.
const LEAST_TO_END: Duration = Duration::from_secs(5);

/// Returns the types of all events that the server records.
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

/// Which private fields the settings allow in a record. Other private fields aren't copied.
#[derive(Clone, Copy)]
struct Wants {
    subject: bool,
    action: bool,
    resource: bool,
    input: bool,
    error: bool,
}

/// The part of the audit log that the rest of the server uses to record events.
pub(crate) struct Audit {
    logger: Logger,
    /// Whether the server stops making decisions when a destination is full.
    stops: bool,
    /// The size of the log's own queue: how many events can wait before they become records.
    queue: u64,
    /// For each destination, whether it stops decisions when it's full, and the size of its queue.
    /// The size is `None` for a destination with a spool.
    lines: Vec<(bool, Option<u64>)>,
    wants: Wants,
    chosen: Vec<Chosen>,
    /// The limit for the bytes of a text. The log cuts a longer text and marks the cut.
    longest_text: usize,
    /// The maximum bytes of chosen attributes for all records of one answer.
    most_input: usize,
    /// The maximum bytes, as estimated, that the records of a batch hand to the log. A separate
    /// limit is needed because the log's status counts records, not bytes.
    most_of_batch: usize,
    omitted: AtomicU64,
    unlogged: AtomicU64,
}

/// The open log. It must end after everything else in the server.
pub(crate) struct Running {
    log: AuditLog,
    end: Duration,
}

/// An event for the log and its estimated size in bytes for the batch limit.
pub(crate) struct Record {
    event: Event,
    size: usize,
}

/// The number of policies, reasons, and obligations that the log keeps for a decision.
const MOST_OF_A_LIST: usize = 32;

/// The error if the log can't take a record and the settings require a record for every decision.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Unlogged;

/// Opens the log with these settings.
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
    // The smallest queue sets the limits: the log's own, or a destination's.
    let queue_bytes = settings.lines.iter().filter_map(|line| line.bytes).fold(settings.queue_bytes, usize::min);
    let instance = new_id().ok_or("there are no random numbers")?.to_string();
    let service = Service::new("xacml-rust-server", env!("CARGO_PKG_VERSION"));
    let log = settings.start(service, catalog()?, instance).map_err(|error| {
        // The crate's message names a function of its API. Replace it with the setting.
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

/// Joins the names of settings. The log cuts a long text, so the settings that open the server to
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
    /// Writes the waiting records, and logs how many are lost. Everything else that uses the log
    /// must have ended before.
    pub fn end(self) {
        // The last record. It's left out if there's no room.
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

/// The subject, action, resource, and chosen attributes of a decision. A text that the settings
/// don't allow in a record is empty.
#[derive(Default, Clone, PartialEq, Eq)]
pub(crate) struct About {
    subject: Option<(String, String)>,
    action: Option<String>,
    resource: Option<(String, String)>,
    input: Vec<Copied>,
    /// Whether the input is missing from the record: the settings don't allow the input, it
    /// doesn't fit, or there is no XACML request.
    lacks_input: bool,
}

/// An attribute with its values as text. The index of a SIEM has one type for each field, and
/// would refuse a record with a value of another type.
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

/// Counts, for the tests, the values that were copied or measured and the attributes that were
/// compared. The tests hold these counts down because a request can have a million values and
/// 1,000 results.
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

/// Removes the attributes that aren't in the other list. Each list can have 10,000 attributes, so
/// a hash set replaces a comparison of every pair.
fn keep_common(common: &mut Vec<Copied>, other: &[Copied]) {
    if common != other {
        let other: HashSet<&Copied> = other.iter().collect();
        common.retain(|one| other.contains(one));
    }
}

/// Keeps the start of a text, up to `most` bytes. Writing more returns an error, which stops the
/// formatting.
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

/// The bytes that are left for the chosen attributes of one answer. When an attribute doesn't fit,
/// the room becomes 0, so that later results don't copy attributes in vain.
#[derive(Default)]
pub(crate) struct Room(usize);

impl Audit {
    pub fn room(&self) -> Room {
        Room(self.most_input)
    }

    /// Cuts a text slightly above the log's limit, so that the rest isn't copied or kept in
    /// memory.
    fn short(&self, text: &dyn fmt::Display) -> String {
        // The extra bytes make the text longer than the limit, so the log still marks it as cut.
        let mut start = Start { text: String::new(), most: self.longest_text.saturating_add(4) };
        // An error here only means that the text was cut.
        let _ = write!(start, "{text}");
        start.text
    }

    fn value(&self, value: &Value) -> String {
        work::add(1);
        match value {
            // Formatting would encode all the bytes, once for each result, before the cut.
            Value::Base64Binary(bytes) if bytes.len() > self.longest_text => {
                let start = &bytes[..bytes.len().min(self.longest_text + 8)];
                self.short(&Value::Base64Binary(start.into()))
            }
            other => self.short(other),
        }
    }

    /// Collects the data for a record from attributes and their categories.
    fn about<'t>(&self, attributes: impl Iterator<Item = (&'t str, &'t Attribute)>, room: &mut Room) -> About {
        let Wants { subject, action, resource, input, .. } = self.wants;
        let mut about = About::default();
        // An ID attribute with several values, or one that occurs twice, doesn't identify the
        // party.
        let (mut subjects, mut actions, mut resources) = (Vec::new(), Vec::new(), Vec::new());
        for (category, attribute) in attributes {
            // If the settings don't allow the input, the record only says that the input was left
            // out.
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
            // The input is already incomplete. Later attributes only matter for the subject,
            // action, and resource.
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

    /// Collects the data for a result that covers several requests: only what is the same in all
    /// of them.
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

    /// Collects the data for a request whose evaluation didn't finish.
    pub fn about_request(&self, request: &xacml_rust::Request, room: &mut Room) -> About {
        let groups = request.groups.iter();
        let attributes =
            groups.flat_map(|group| group.attributes.iter().map(|attribute| (group.category.as_str(), attribute)));
        self.about(attributes, room)
    }

    /// Collects the data for an AuthZEN request, and for the XACML request made from it, if there
    /// is one.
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

    /// Makes a record for each result of a decision.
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

    /// Hands the records of an answer to the log. After an error, the client must get no decision.
    pub fn hand_over(&self, id: RecordId, asker: &Asker, records: Vec<Record>) -> Result<(), Unlogged> {
        let all = records.len();
        let mut copied = 0;
        for (at, Record { event: mut record, size }) in records.into_iter().enumerate() {
            copied += size;
            if all == 1 {
                record = record.id(id);
            } else {
                // A batch must leave room for the records of other requests. The queues are checked
                // before every `STRIDE`th record, and the bytes before each record.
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
                // The log has ended by itself. Its status reports that.
                self.omitted.fetch_add(1, Relaxed);
            }
        }
        Ok(())
    }

    fn unlogged(&self) -> Unlogged {
        self.unlogged.fetch_add(1, Relaxed);
        Unlogged
    }

    /// Returns whether a batch may continue: the log's queue is less than half full, and so is the
    /// queue of each destination that stops decisions. Events that wait in the log count toward
    /// each queue. A destination with a spool always has room. If no destination stops decisions,
    /// one destination with room is enough. Otherwise, a receiver that is down would also cost the
    /// other destinations their records.
    fn has_half(&self) -> bool {
        let status = self.logger.status();
        let mut lines = self.lines.iter().zip(&status.destinations);
        let has_half = |queue: &Option<u64>, line: &DestinationStatus| {
            // Records that wait in the log will still go to every destination.
            queue.is_none_or(|queue| status.waiting + line.waiting < queue.div_ceil(2))
        };
        status.waiting < self.queue.div_ceil(2)
            && match self.stops {
                true => lines.all(|((stops, queue), line)| !stops || has_half(queue, line)),
                false => lines.any(|((_, queue), line)| has_half(queue, line)),
            }
    }

    /// Returns an error if the settings require a record for every decision and the log can't take
    /// one now. Callers check this before the evaluation. Recording can still fail after it.
    pub fn ready(&self) -> Result<(), Unlogged> {
        if self.is_failed() { Err(self.unlogged()) } else { Ok(()) }
    }

    /// Returns whether the settings forbid decisions now, because the log can't take a record.
    pub fn is_failed(&self) -> bool {
        self.stops && self.logger.ready().is_err()
    }

    /// Records an event that isn't a decision. If there's no room, the log only counts the event,
    /// as refused if a destination stops decisions, and otherwise as dropped.
    fn give(&self, event: Event) {
        let _ = self.logger.record(event);
    }

    /// Records an event that isn't a decision, if events of this type have a record.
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
                    // An overloaded server can refuse many of these, so only the metrics count
                    // them.
                    Refusal::TooManyConnections | Refusal::QueueIsFull | Refusal::TooManyOfClient(_) => return,
                };
                // Leaves out the port and other details that differ between attempts, so that the
                // log can count equal refusals in one record.
                let refused = Event::new(CALLER_REFUSED).outcome(Outcome::Failure).reason(reason).repeats();
                self.give(asker.name(refused, false));
            }
            _ => {}
        }
    }

    /// Returns the state of the log in the text format of the metrics.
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

    /// Returns the state of the log for the health response of the admin listener.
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

    /// Checks the destinations regularly, and writes a line to the operational log when one starts
    /// or stops failing or dropping records. Also reports records that a receiver refused, at a
    /// limited rate.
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
        // The log keeps an input until it writes the record, and writes the input only if the
        // settings allow it.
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
    /// Adds the client, its address, and the request ID to an event.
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

/// Records a load that failed before the server started.
pub(crate) fn report_failed_start(audit: Option<&Audit>, part: Part, failure: &Failure) {
    if let Some(audit) = audit {
        audit.give(failed(part, failure));
    }
}

/// Escapes a label value for the Prometheus text format.
fn label(name: &str) -> String {
    name.replace('\\', "\\\\").replace('"', "\\\"")
}

/// Converts a variant name to snake case: `SpoolFull` becomes `spool_full`.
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
