//! A record: an event after the privacy settings and limits were applied.

use std::collections::BTreeMap;
#[cfg(feature = "decision")]
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::time::SystemTime;

use serde_json::{Map, Value, json};

use crate::catalog::{Catalog, EventType, FieldKind, own};
use crate::event::Party;
use crate::json::{self, Charset};
use crate::primitives::Unready;
use crate::privacy::{Intake, Limits, Privacy, indexes, up_to};
use crate::{Category, Event, RecordId, Severity, Text, Trace, time};

/// The service that writes the records.
///
/// ```
/// use audit_log::Service;
///
/// let service = Service::new("payments-pdp", env!("CARGO_PKG_VERSION")).label("region", "eu-1");
/// ```
#[derive(Debug, Clone)]
pub struct Service {
    pub(crate) name: String,
    pub(crate) version: String,
    pub(crate) vendor: String,
    pub(crate) instance: Option<String>,
    pub(crate) host: String,
    pub(crate) labels: BTreeMap<String, String>,
}

impl Service {
    /// Returns the name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns the host name.
    #[must_use]
    pub fn hostname(&self) -> &str {
        &self.host
    }

    /// Creates a service with its name and version. The host name is the system's or, if that can't
    /// be read, the value of `HOSTNAME`. Without either, it's empty.
    pub fn new(name: impl Into<String>, version: impl Into<String>) -> Self {
        let host = std::fs::read_to_string("/proc/sys/kernel/hostname").ok();
        let host = host
            .or_else(|| std::env::var("HOSTNAME").ok())
            .unwrap_or_default();
        let (name, version, host) = (bounded(name), bounded(version), bounded(host.trim()));
        Service {
            vendor: name.clone(),
            name,
            version,
            instance: None,
            host,
            labels: BTreeMap::new(),
        }
    }

    /// Sets the ID that distinguishes this instance from others that run the same service, for
    /// example the name of a pod.
    #[must_use]
    pub fn instance(mut self, instance: impl Into<String>) -> Self {
        self.instance = Some(bounded(instance));
        self
    }

    /// Sets the vendor that CEF, LEEF, and OCSF name beside the product. The default is the name
    /// of the service.
    #[must_use]
    pub fn vendor(mut self, vendor: impl Into<String>) -> Self {
        self.vendor = bounded(vendor);
        self
    }

    /// Sets the host name.
    #[must_use]
    pub fn host(mut self, host: impl Into<String>) -> Self {
        self.host = bounded(host);
        self
    }

    /// Adds a label to every record. A service has at most 16 labels, and further ones are
    /// ignored.
    #[must_use]
    pub fn label(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        if self.labels.len() < 16 {
            self.labels.insert(bounded(name), bounded(value));
        }
        self
    }
}

fn bounded(text: impl Into<String>) -> String {
    let mut text = text.into();
    text.truncate(text.floor_char_boundary(LONGEST_ID));
    text
}

/// The longest ID, name, or code, in bytes.
const LONGEST_ID: usize = 256;
const LONGEST_REASON: usize = 512;

/// The content of an event, after the privacy settings and limits were applied to it. A
/// [`Format`](crate::Format) gets only this and the [`Service`].
#[derive(Debug, Clone)]
pub struct Record {
    pub(crate) id: RecordId,
    pub(crate) time: SystemTime,
    pub(crate) kind: Text,
    pub(crate) title: Text,
    pub(crate) category: Category,
    pub(crate) severity: Severity,
    pub(crate) trace: Option<Trace>,
    /// The record's members, in the order in which they're written.
    pub(crate) fields: Vec<(&'static str, Value)>,
}

impl Record {
    /// Returns a member of the record's JSON form by its path, for example `["actor", "id"]`.
    pub(crate) fn get(&self, path: &[&str]) -> Option<&Value> {
        let (first, rest) = path.split_first()?;
        let top = self
            .fields
            .iter()
            .find(|(name, _)| name == first)
            .map(|(_, value)| value)?;
        rest.iter().try_fold(top, |value, name| value.get(name))
    }

    pub(crate) fn text(&self, path: &[&str]) -> Option<&str> {
        self.get(path)?.as_str()
    }

    /// Appends the record in the crate's JSON format, without a line break.
    pub(crate) fn write_json(&self, out: &mut Vec<u8>, charset: Charset) {
        json::object(
            out,
            self.fields.iter().map(|(name, value)| (*name, value)),
            charset,
        );
    }
}

/// Makes records from events.
pub(crate) struct Recorder {
    pub service: Service,
    service_value: Value,
    catalog: Catalog,
    pub privacy: Privacy,
    limits: Limits,
    indexes: Vec<String>,
    longest: usize,
    /// The error of the FIPS module, if a value in a record couldn't be hashed because of it.
    pub unhashed: Option<Unready>,
    scratch: Vec<u8>,
    #[cfg(feature = "decision")]
    wants_input: bool,
    #[cfg(feature = "decision")]
    wants_result: bool,
}

/// Creates an object from members, and leaves out those without a value.
fn members<const N: usize>(list: [(&str, Option<Value>); N]) -> Value {
    Value::Object(
        list.into_iter()
            .filter_map(|(name, value)| Some((name.to_owned(), value?)))
            .collect(),
    )
}

fn text(text: &Text) -> Value {
    Value::String(text.as_str().to_owned())
}

fn party(party: &Party) -> Value {
    members([
        ("kind", Some(text(&party.kind))),
        ("id", Some(text(&party.id))),
        ("name", party.name.as_ref().map(text)),
    ])
}

impl Recorder {
    pub fn new(
        service: Service,
        catalog: Catalog,
        privacy: Privacy,
        limits: Limits,
        longest: usize,
    ) -> Self {
        let service_value = members([
            ("name", Some(service.name.as_str().into())),
            ("version", Some(service.version.as_str().into())),
            ("instance", service.instance.as_deref().map(Value::from)),
            (
                "host",
                Some(service.host.as_str())
                    .filter(|host| !host.is_empty())
                    .map(Value::from),
            ),
            (
                "labels",
                (!service.labels.is_empty()).then(|| json!(service.labels)),
            ),
        ]);
        Recorder {
            service_value,
            #[cfg(feature = "decision")]
            wants_input: privacy.wants(&["decision", "input"]),
            #[cfg(feature = "decision")]
            wants_result: privacy.wants(&["decision", "result"]),
            service,
            catalog,
            privacy,
            limits,
            indexes: indexes(limits),
            longest,
            unhashed: None,
            scratch: Vec::new(),
        }
    }

    /// Returns the record of an event. For an event whose type isn't in the catalog, returns a
    /// record of the type `audit_log.type.refuse`, without the event's content.
    pub fn record(&mut self, event: &Event, id: RecordId, time: SystemTime) -> Record {
        if let Some(kind) = self.catalog.get(event.kind.as_str()).cloned() {
            return self.build(event, &kind, id, time);
        }
        let name = up_to(event.kind.as_str(), 64);
        let told = Event::new(own::UNDECLARED).detail("undeclared_type", name);
        // The catalog always contains the crate's own types, so the fallback isn't used in
        // practice.
        let kind = self.catalog.get(own::UNDECLARED).cloned();
        let kind = kind.unwrap_or_else(|| {
            let kind = EventType::new(own::UNDECLARED, "Audit event of an undeclared type");
            kind.severity(Severity::Medium).into()
        });
        self.build(&told, &kind, id, time)
    }

    fn build(&mut self, event: &Event, kind: &EventType, id: RecordId, time: SystemTime) -> Record {
        let mut intake = Intake::new(&self.privacy, self.limits, &self.indexes);
        let mut fields: Vec<(&'static str, Value)> = Vec::with_capacity(20);
        fields.push(("v", 1.into()));
        fields.push(("time", time::rfc3339(time).into()));
        fields.push(("id", id.to_string().into()));
        fields.push(("type", kind.name().into()));
        fields.push(("outcome", event.outcome.as_str().into()));
        fields.push(("severity", kind.severity.as_str().into()));
        fields.push(("service", self.service_value.clone()));
        for place in &event.over {
            intake.cut.add((*place).to_owned());
        }
        let open = [
            ("actor", event.actor.as_ref().map(party), LONGEST_ID),
            ("address", event.address.as_ref().map(text), LONGEST_ID),
            (
                "targets",
                (!event.targets.is_empty())
                    .then(|| Value::Array(event.targets.iter().map(party).collect())),
                LONGEST_ID,
            ),
            ("reason", event.reason.as_ref().map(text), LONGEST_REASON),
            ("request_id", event.request.as_ref().map(text), LONGEST_ID),
        ];
        for (name, value, longest) in open {
            if let Some(value) =
                value.and_then(|value| intake.take(&mut vec![name], &value, false, longest))
            {
                fields.push((name, value));
            }
        }
        if let Some(trace) = &event.trace {
            fields.push(("trace_id", trace.trace_id().into()));
            fields.push(("span_id", trace.span_id().into()));
            fields.push(("trace_flags", trace.flags().into()));
        }
        if event.count > 1 {
            fields.push(("count", event.count.into()));
        }
        let (details, undeclared) = details(event, kind, &mut intake);
        if !details.is_empty() {
            fields.push(("details", Value::Object(details)));
        }
        #[cfg(feature = "decision")]
        if let Some(decision) = &event.decision {
            fields.push((
                "decision",
                decision_value(
                    decision,
                    &mut intake,
                    self.wants_input,
                    self.wants_result,
                    self.limits.text,
                ),
            ));
        }
        let unhashed = intake.unhashed;
        let notes = [
            ("withheld", intake.withheld),
            ("masked", intake.masked),
            ("cut", intake.cut),
        ];
        for (name, notes) in notes {
            fields.extend(notes.into_value().map(|value| (name, value)));
        }
        if !undeclared.is_empty() {
            fields.push(("undeclared", undeclared.into()));
        }
        let mut record = Record {
            id,
            time,
            kind: kind.name.clone(),
            title: kind.title.clone(),
            category: kind.category,
            severity: kind.severity,
            trace: event.trace,
            fields,
        };
        let (mut scratch, longest) = (std::mem::take(&mut self.scratch), self.longest);
        record.shorten(longest, |record| {
            scratch.clear();
            record.write_json(&mut scratch, Charset::Utf8);
            scratch.len()
        });
        self.scratch = scratch;
        if unhashed.is_some() {
            self.unhashed = unhashed;
        }
        record
    }
}

impl Record {
    /// Removes members, in the order of `steps`, until `length` returns at most `longest` or no
    /// step is left, and names the removed members in `cut`. Flags and integers in `details` are
    /// removed last. They're short, and the detail `answer` says whether access was given.
    pub(crate) fn shorten(&mut self, longest: usize, mut length: impl FnMut(&Record) -> usize) {
        let steps: [&[&str]; 24] = [
            &["decision", "input"],
            &["decision", "result"],
            &["details", TEXTS],
            &["targets"],
            &["masked"],
            &["cut"],
            &["withheld"],
            &["undeclared"],
            &["decision", "policies"],
            &["decision", "obligations"],
            &["decision", "reasons"],
            &["decision", "revisions"],
            &["service", "labels"],
            &["reason"],
            &["request_id"],
            &["decision", "resource"],
            &["decision", "action"],
            &["decision", "path"],
            &["decision", "subject"],
            &["address"],
            &["actor"],
            &["service", "instance"],
            &["service", "version"],
            &["details"],
        ];
        let mut removed: Vec<Value> = Vec::new();
        for step in steps {
            if length(self) <= longest {
                return;
            }
            let found = match step {
                [top, TEXTS] => {
                    let object = self.fields.iter_mut().find(|(name, _)| name == top);
                    let object = object.and_then(|(_, value)| value.as_object_mut());
                    object.is_some_and(|members| {
                        let before = members.len();
                        members.retain(|_, value| value.is_boolean() || value.is_number());
                        members.len() < before
                    })
                }
                [top, inner] => {
                    let object = self.fields.iter_mut().find(|(name, _)| name == top);
                    object
                        .and_then(|(_, value)| value.as_object_mut()?.remove(*inner))
                        .is_some()
                }
                [top] => {
                    let before = self.fields.len();
                    self.fields.retain(|(name, _)| name != top);
                    self.fields.len() < before
                }
                _ => false,
            };
            if !found {
                continue;
            }
            let place = step.strip_suffix(&[TEXTS]).unwrap_or(step);
            let place = Value::from(crate::path::pointer(place));
            if removed.contains(&place) {
                continue;
            }
            removed.push(place);
            match self.fields.iter_mut().find(|(name, _)| *name == "cut") {
                Some((_, Value::Array(places))) => places.extend(removed.last().cloned()),
                // There's no `cut` list, or a step has just removed it. In both cases, writes all
                // places that were removed so far.
                _ => self.fields.push(("cut", Value::Array(removed.clone()))),
            }
        }
        // Calls `length` for the final state, because it also renders the record into the
        // caller's buffer.
        length(self);
    }
}

/// The step in [`Record::shorten`] that removes the texts and lists of an object.
const TEXTS: &str = "*";

fn details(
    event: &Event,
    kind: &EventType,
    intake: &mut Intake<'_>,
) -> (Map<String, Value>, Vec<String>) {
    let (mut taken, mut undeclared) = (Map::new(), Vec::new());
    for (name, value) in &event.details {
        let name = name.as_str();
        let Some(field) = kind.find(name).filter(|field| field.takes(value)) else {
            undeclared.push(up_to(name, 64).to_owned());
            continue;
        };
        let longest = match field.kind {
            FieldKind::Text { longest } | FieldKind::Texts { longest, .. } => longest,
            FieldKind::Integer | FieldKind::Flag => 0,
        };
        let shortened = match (field.kind, value) {
            (FieldKind::Texts { most, .. }, Value::Array(items)) if items.len() > most => {
                intake.cut.add(format!("/details/{name}"));
                Some(Value::Array(items[..most].to_vec()))
            }
            _ => None,
        };
        let value = shortened.as_ref().unwrap_or(value);
        if let Some(value) = intake.take(&mut vec!["details", name], value, field.private, longest)
        {
            taken.insert(name.to_owned(), value);
        }
    }
    (taken, undeclared)
}

#[cfg(feature = "decision")]
fn decision_value(
    decision: &crate::Decision,
    intake: &mut Intake<'_>,
    wants_input: bool,
    wants_result: bool,
    longest: usize,
) -> Value {
    let list = |texts: &[Text]| {
        (!texts.is_empty()).then(|| Value::Array(texts.iter().map(text).collect()))
    };
    let policies = decision.policies.iter().map(|(id, version)| {
        members([
            ("id", Some(text(id))),
            ("version", version.as_ref().map(text)),
        ])
    });
    let policies: Vec<Value> = policies.collect();
    let revisions: Map<String, Value> = decision
        .revisions
        .iter()
        .map(|(name, revision)| (up_to(name.as_str(), 256).to_owned(), text(revision)))
        .collect();
    let shown = [
        ("path", decision.path.as_ref().map(text)),
        (
            "policies",
            (!policies.is_empty()).then_some(Value::Array(policies)),
        ),
        (
            "revisions",
            (!revisions.is_empty()).then_some(Value::Object(revisions)),
        ),
        ("reasons", list(&decision.reasons)),
        ("obligations", list(&decision.obligations)),
    ];
    let private = [
        ("subject", decision.subject.as_ref().map(party)),
        ("action", decision.action.as_ref().map(text)),
        ("resource", decision.resource.as_ref().map(party)),
    ];
    for place in &decision.over {
        intake.cut.add((*place).to_owned());
    }
    let (erased, masked) = (&decision.erased, &decision.masked);
    intake.note_removed(&erased.0, erased.1, false);
    intake.note_removed(&masked.0, masked.1, true);
    let mut taken = Map::new();
    taken.insert("effect".to_owned(), decision.effect.as_str().into());
    // Each member is taken by itself, because a mask or hash for `/decision` replaces the value
    // that it's applied to with a text, and the effect stays in any case.
    for (name, value) in shown {
        let Some(value) = value else { continue };
        if let Some(value) = intake.take(&mut vec!["decision", name], &value, false, LONGEST_ID) {
            taken.insert(name.to_owned(), value);
        }
    }
    let mut add = |name: &'static str, value: &Value, longest: usize| {
        if let Some(value) = intake.take(&mut vec!["decision", name], value, true, longest) {
            taken.insert(name.to_owned(), value);
        }
    };
    for (name, value) in private {
        if let Some(value) = value {
            add(name, &value, LONGEST_ID);
        }
    }
    let documents = [
        ("input", &decision.input, wants_input),
        ("result", &decision.result, wants_result),
    ];
    let mut failed = Vec::new();
    for (name, document, wanted) in documents {
        match document {
            // `to_json` is the application's code. If it panics, only this document is left out,
            // and the log goes on.
            Some(document) if wanted => {
                match catch_unwind(AssertUnwindSafe(|| document.to_json())) {
                    Ok(document) => add(name, &document, longest),
                    Err(_) => failed.push(format!("/decision/{name}")),
                }
            }
            Some(_) => add(name, &Value::Null, 0),
            None => {}
        }
    }
    for place in failed {
        intake.cut.add(place);
    }
    if let Some(duration) = decision.duration {
        let nanos = u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX);
        taken.insert("duration_ns".to_owned(), nanos.into());
    }
    if let Some(steps) = decision.steps {
        taken.insert("steps".to_owned(), steps.into());
    }
    Value::Object(taken)
}
