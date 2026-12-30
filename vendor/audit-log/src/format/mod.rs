//! The formats in which a record can be written.

#[cfg(feature = "cef")]
mod cef;
#[cfg(feature = "ecs")]
mod ecs;
#[cfg(feature = "leef")]
mod leef;
#[cfg(feature = "ocsf")]
mod ocsf;
#[cfg(feature = "decision")]
mod opa;

use serde_json::Value;

use crate::json::{self, Charset};
use crate::record::{Record, Service};

/// The format in which a destination gets the records.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum Format {
    /// The crate's own JSON. See
    /// [The record](https://github.com/samuelwd/audit-log-rust/blob/main/docs/audit-log.md#the-record).
    #[default]
    Json,
    /// OPA's [decision log event](https://www.openpolicyagent.org/docs/management-decision-logs#decision-log-service-api).
    /// It only has decisions, so other events are left out.
    #[cfg(feature = "decision")]
    Opa,
    /// The event as OPA writes it to its console, with the additional members `level`, `msg`,
    /// `time`, and `type`. It only has decisions, so other events are left out.
    #[cfg(feature = "decision")]
    OpaConsole,
    /// [OCSF](https://schema.ocsf.io/1.10.0) 1.10.0.
    #[cfg(feature = "ocsf")]
    Ocsf,
    /// The [Elastic Common Schema](https://www.elastic.co/docs/reference/ecs) 9.6.0.
    #[cfg(feature = "ecs")]
    Ecs,
    /// ArcSight's Common Event Format, version 0, which Microsoft Sentinel also accepts.
    #[cfg(feature = "cef")]
    Cef,
    /// IBM QRadar's Log Event Extended Format 2.0.
    #[cfg(feature = "leef")]
    Leef,
}

impl Format {
    /// Returns whether the format has a form for events that aren't decisions.
    pub(crate) fn has_events(self) -> bool {
        #[cfg(feature = "decision")]
        return !matches!(self, Format::Opa | Format::OpaConsole);
        #[cfg(not(feature = "decision"))]
        true
    }

    /// Appends a record on one line, without a line break. Returns `false` if the format has no
    /// form for the record.
    pub(crate) fn write(
        self,
        record: &Record,
        service: &Service,
        charset: Charset,
        out: &mut Vec<u8>,
    ) -> bool {
        // Only some formats use the service.
        let _ = service;
        match self {
            Format::Json => {
                record.write_json(out, charset);
                true
            }
            #[cfg(feature = "decision")]
            Format::Opa | Format::OpaConsole => {
                opa::event(record, service, self == Format::OpaConsole).is_some_and(|event| {
                    json::write(out, &event, charset);
                    true
                })
            }
            #[cfg(feature = "ocsf")]
            Format::Ocsf => {
                json::write(out, &ocsf::event(record, service), charset);
                true
            }
            #[cfg(feature = "ecs")]
            Format::Ecs => {
                json::write(out, &ecs::event(record, service), charset);
                true
            }
            #[cfg(feature = "cef")]
            Format::Cef => {
                cef::line(record, service, out);
                true
            }
            #[cfg(feature = "leef")]
            Format::Leef => {
                leef::line(record, service, out);
                true
            }
        }
    }

    /// Returns whether each line in this format is a JSON object.
    #[cfg(feature = "http")]
    pub(crate) fn is_json(self) -> bool {
        !matches!(self.name(), "cef" | "leef")
    }

    /// Returns the name that a spool stores for this format.
    #[cfg(feature = "forward")]
    pub(crate) fn name(self) -> &'static str {
        match self {
            Format::Json => "json",
            #[cfg(feature = "decision")]
            Format::Opa => "opa",
            #[cfg(feature = "decision")]
            Format::OpaConsole => "opa-console",
            #[cfg(feature = "ocsf")]
            Format::Ocsf => "ocsf",
            #[cfg(feature = "ecs")]
            Format::Ecs => "ecs",
            #[cfg(feature = "cef")]
            Format::Cef => "cef",
            #[cfg(feature = "leef")]
            Format::Leef => "leef",
        }
    }
}

/// A builder for a JSON object that leaves out members without a value.
#[cfg(any(feature = "decision", feature = "ocsf", feature = "ecs"))]
#[derive(Default)]
struct Object(serde_json::Map<String, Value>);

#[cfg(any(feature = "decision", feature = "ocsf", feature = "ecs"))]
impl Object {
    fn set(mut self, name: &str, value: impl Into<Value>) -> Self {
        self.0.insert(name.to_owned(), value.into());
        self
    }

    fn set_some<T: Into<Value>>(self, name: &str, value: Option<T>) -> Self {
        match value {
            Some(value) => self.set(name, value),
            None => self,
        }
    }

    /// Sets an object, unless the object is empty.
    fn set_object(self, name: &str, value: Object) -> Self {
        if value.0.is_empty() {
            self
        } else {
            self.set(name, value.0)
        }
    }
}

/// Returns the ID of a party. If the privacy settings mask or hash the whole party, returns the
/// text that replaced the party.
#[cfg(any(
    feature = "decision",
    feature = "ocsf",
    feature = "ecs",
    feature = "cef",
    feature = "leef"
))]
fn id_of(party: &Value) -> Option<&Value> {
    if party.is_string() {
        Some(party)
    } else {
        party.get("id")
    }
}

/// Returns the IP address and the port, if any, in `address`. Returns `None` if `address` isn't an
/// IP address.
#[cfg(any(feature = "ocsf", feature = "ecs", feature = "cef", feature = "leef"))]
fn ip(address: &str) -> Option<(String, Option<u16>)> {
    if let Ok(socket) = address.parse::<std::net::SocketAddr>() {
        return Some((socket.ip().to_string(), Some(socket.port())));
    }
    address
        .parse::<std::net::IpAddr>()
        .ok()
        .map(|ip| (ip.to_string(), None))
}

/// Passes the characters of a text to `push`, for the formats that aren't JSON. Control characters
/// and other misleading characters are written as `U+XXXX`.
#[cfg(any(feature = "cef", feature = "leef"))]
fn harmless(text: &str, mut push: impl FnMut(char)) {
    for c in text.chars() {
        if c.is_control() || json::misleads(c) {
            for escape in format!("U+{:04X}", u32::from(c)).chars() {
                push(escape);
            }
        } else {
            push(c);
        }
    }
}

/// Returns whether access was given, for a decision or an event of
/// [`Category::Access`](crate::Category::Access). If a decision's record has the detail `answer`,
/// that detail is used instead of the effect, because it's what the caller was told. A permit that
/// was answered with `false` is therefore a refusal.
#[cfg(any(feature = "ocsf", feature = "ecs", feature = "cef", feature = "leef"))]
fn allowed(record: &Record) -> Option<bool> {
    let effect = record.text(&["decision", "effect"]);
    if let (Some(_), Some(answer)) = (effect, record.get(&["details", "answer"])) {
        // A masked answer isn't a Boolean, so the result is unknown.
        return answer.as_bool();
    }
    match effect {
        Some("permit") => Some(true),
        Some("deny" | "not_applicable" | "indeterminate" | "undefined") => Some(false),
        Some(_) => None,
        None if record.category == crate::Category::Access => match record.text(&["outcome"]) {
            Some("success") => Some(true),
            Some("failure") => Some(false),
            _ => None,
        },
        None => None,
    }
}

/// Returns a value as text. A text stays as it is. The texts, numbers, Booleans, and nulls of an
/// array are joined with commas, unless one of them contains a comma or begins with `[` or `{`.
/// Other arrays, and objects, are written as JSON.
#[cfg(any(feature = "ecs", feature = "cef", feature = "leef"))]
fn flat(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        Value::Array(items) => joined(items.iter().map(simple)).unwrap_or_else(|| in_json(value)),
        Value::Object(_) => in_json(value),
        other => other.to_string(),
    }
}

#[cfg(any(feature = "ecs", feature = "cef", feature = "leef"))]
fn in_json(value: &Value) -> String {
    let mut out = Vec::new();
    json::write(&mut out, value, Charset::Utf8);
    String::from_utf8(out).unwrap_or_default()
}

/// Returns the text of a value, or `None` for an array or an object.
#[cfg(any(feature = "ecs", feature = "cef", feature = "leef"))]
fn simple(value: &Value) -> Option<String> {
    match value {
        Value::Array(_) | Value::Object(_) => None,
        other => Some(flat(other)),
    }
}

/// Joins texts with commas. Returns `None` if a text is missing, contains a comma, or begins with
/// `[` or `{`.
#[cfg(any(feature = "ecs", feature = "cef", feature = "leef"))]
fn joined(texts: impl Iterator<Item = Option<String>>) -> Option<String> {
    let texts = texts.collect::<Option<Vec<String>>>()?;
    let clear = |text: &String| !text.contains(',') && !text.starts_with(['[', '{']);
    texts.iter().all(clear).then(|| texts.join(","))
}

/// Returns the policies, joined with commas: `id version` for each, or `id` if there's no version.
/// Returns the list as JSON if that text would be ambiguous.
#[cfg(any(feature = "cef", feature = "leef"))]
fn policies(record: &Record) -> Option<String> {
    let list = record.get(&["decision", "policies"])?;
    let one = |policy: &Value| {
        let id = policy.get("id")?.as_str().filter(|id| !id.contains(' '))?;
        Some(match policy.get("version") {
            Some(version) => format!("{id} {}", version.as_str()?),
            None => id.to_owned(),
        })
    };
    let texts = joined(list.as_array().into_iter().flatten().map(one));
    Some(texts.unwrap_or_else(|| in_json(list)))
}

/// Returns `kind/id` for a party, or the party as JSON if it wouldn't be clear where the ID begins.
#[cfg(any(feature = "cef", feature = "leef"))]
fn party(value: &Value) -> String {
    kind_and_id(value).unwrap_or_else(|| flat(value))
}

#[cfg(any(feature = "cef", feature = "leef"))]
fn kind_and_id(party: &Value) -> Option<String> {
    let kind = party.get("kind")?.as_str()?;
    if kind.contains('/') || kind.starts_with(['[', '{']) {
        return None;
    }
    Some(format!("{kind}/{}", party.get("id")?.as_str()?))
}

/// Returns what the action was applied to, and all targets. The former is a decision's resource, or
/// the only target. If it's the only target, the target isn't returned again.
#[cfg(any(feature = "cef", feature = "leef"))]
fn done_to(record: &Record) -> (Option<String>, Option<String>) {
    let resource = record.get(&["decision", "resource"]);
    let targets = record.get(&["targets"]);
    match (resource, targets) {
        (None, Some(Value::Array(one))) if one.len() == 1 => (one.first().map(party), None),
        (resource, targets) => {
            let all = |list: &Value| {
                let texts = joined(list.as_array()?.iter().map(kind_and_id));
                Some(texts.unwrap_or_else(|| in_json(list)))
            };
            let targets = targets.map(|list| all(list).unwrap_or_else(|| flat(list)));
            (resource.map(party), targets)
        }
    }
}

/// Returns the user. For a decision, that's only the subject: the caller isn't the user, and if the
/// subject is withheld, there's no user. For other events, it's the actor.
#[cfg(any(feature = "cef", feature = "leef"))]
fn user(record: &Record) -> Option<&Value> {
    match record.get(&["decision"]) {
        Some(decision) => decision.get("subject"),
        None => record.get(&["actor"]),
    }
}

/// The record's lists of values that are missing or were changed.
#[cfg(any(feature = "decision", feature = "cef", feature = "leef"))]
const NOTES: [&str; 4] = ["withheld", "masked", "cut", "undeclared"];

/// Returns the lists in [`NOTES`] as JSON, in at most `longest` bytes. `fields` are the fields of
/// the format that were cut, which are added to `cut`. If the lists are too long, removes places
/// and gives their number in `more`.
#[cfg(any(feature = "cef", feature = "leef"))]
fn left_out(record: &Record, fields: &[String], longest: usize) -> Option<String> {
    let mut lists = serde_json::Map::new();
    for name in NOTES {
        let places = record.get(&[name]).and_then(Value::as_array);
        let mut places = places.cloned().unwrap_or_default();
        if name == "cut" {
            places.extend(fields.iter().map(|field| Value::from(field.as_str())));
        }
        if !places.is_empty() {
            lists.insert(name.to_owned(), places.into());
        }
    }
    if lists.is_empty() {
        return None;
    }
    let mut more = 0_u64;
    loop {
        let text = in_json(&Value::Object(lists.clone()));
        if text.len() <= longest {
            return Some(text);
        }
        // Removes the last place of the longest list.
        let list = lists
            .values_mut()
            .filter_map(Value::as_array_mut)
            .max_by_key(|list| list.len());
        if list.and_then(Vec::pop).is_none() {
            return Some(text);
        }
        more += 1;
        lists.insert("more".to_owned(), more.into());
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::time::{Duration, UNIX_EPOCH};

    #[cfg(any(feature = "cef", feature = "leef"))]
    use serde_json::json;

    use super::*;
    use crate::privacy::Limits;
    use crate::record::Recorder;
    use crate::{Catalog, Event, Party, Privacy, RecordId};

    pub(crate) const LIMITS: Limits = Limits {
        text: 1024,
        items: 256,
        depth: 16,
        values: 10_000,
    };

    pub(crate) fn recorder(privacy: Privacy) -> Recorder {
        let catalog = Catalog::new([
            crate::EventType::new("policy.set.load", "Policies loaded")
                .category(crate::Category::Update)
                .field(crate::Field::text("revision", 64))
                .field(crate::Field::integer("policies")),
            crate::EventType::new("user.note.add", "Note | added"),
            crate::EventType::new("server.process.start", "Server started")
                .category(crate::Category::Start),
            crate::EventType::new("access.caller.refuse", "Caller refused")
                .category(crate::Category::Access),
        ])
        .unwrap();
        #[cfg(feature = "decision")]
        let catalog = catalog
            .with([crate::EventType::new(crate::DECIDED, "Access decided")
                .category(crate::Category::Access)])
            .unwrap();
        let service = Service::new("pdp", "1.2.3")
            .host("host-1")
            .instance("pod-7")
            .label("region", "eu-1");
        Recorder::new(
            service,
            catalog.complete().unwrap(),
            privacy,
            LIMITS,
            65_536,
        )
    }

    pub(crate) fn record(privacy: Privacy, event: &Event) -> (Record, Service) {
        let mut recorder = recorder(privacy);
        let record = recorder.record(
            event,
            id(),
            UNIX_EPOCH + Duration::from_millis(1_798_126_245_123),
        );
        (record, recorder.service)
    }

    pub(crate) fn id() -> RecordId {
        RecordId::from_bytes([0x11; 16])
    }

    pub(crate) fn render(format: Format, privacy: Privacy, event: &Event) -> String {
        let (record, service) = record(privacy, event);
        let mut out = Vec::new();
        assert!(format.write(&record, &service, Charset::Utf8, &mut out));
        String::from_utf8(out).unwrap()
    }

    /// Returns an event with the given text in every place that takes a text.
    pub(crate) fn hostile(text: &str) -> Event {
        let text = || text.to_owned();
        Event::new("policy.set.load")
            .actor(Party::new(text(), text()).name(text()))
            .address(text())
            .target(Party::new(text(), text()).name(text()))
            .reason(text())
            .request_id(text())
            .detail("revision", text())
            .detail("policies", 3)
    }

    #[test]
    fn own_form() {
        let event = hostile("a").trace(
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
                .parse()
                .ok(),
        );
        assert_eq!(
            render(Format::Json, Privacy::new(), &event),
            r#"{"v":1,"time":"2026-12-24T15:30:45.123000Z","id":"11111111-1111-1111-1111-111111111111","type":"policy.set.load","outcome":"success","severity":"info","service":{"host":"host-1","instance":"pod-7","labels":{"region":"eu-1"},"name":"pdp","version":"1.2.3"},"actor":{"id":"a","kind":"a","name":"a"},"address":"a","targets":[{"id":"a","kind":"a","name":"a"}],"reason":"a","request_id":"a","trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","span_id":"00f067aa0ba902b7","trace_flags":1,"details":{"policies":3,"revision":"a"}}"#
        );
    }

    #[test]
    fn a_line_stays_a_line() {
        let text = "x\r\ny\u{85}\u{2028}|a=b\\ \t\"]\u{1b}\0 CEF:0|\u{feff}<13>1 -";
        for format in all() {
            let line = render(format, Privacy::new(), &hostile(text));
            let odd: Vec<char> = line
                .chars()
                .filter(|c| (c.is_control() && *c != '\t') || json::misleads(*c))
                .collect();
            assert!(odd.is_empty(), "{format:?}: {odd:?} in {line}");
        }
    }

    pub(crate) fn all() -> Vec<Format> {
        vec![
            Format::Json,
            #[cfg(feature = "ocsf")]
            Format::Ocsf,
            #[cfg(feature = "ecs")]
            Format::Ecs,
            #[cfg(feature = "cef")]
            Format::Cef,
            #[cfg(feature = "leef")]
            Format::Leef,
        ]
    }

    /// Returns an event for each form that the formats have. Each event has a caller, an address, a
    /// failed outcome, and a reason.
    fn one_of_each() -> Vec<Event> {
        let full = |event: Event| {
            event
                .actor(Party::new("caller-kind", "caller-id").name("caller-name"))
                .address("192.0.2.7")
                .outcome(crate::Outcome::Failure)
                .reason("event-reason")
        };
        vec![
            full(Event::new("policy.set.load")),
            full(Event::new("user.note.add")),
            full(Event::new("server.process.start")),
            full(Event::new("access.caller.refuse")),
            #[cfg(feature = "decision")]
            full(Event::decision(crate::Decision::new(crate::Effect::Deny))),
        ]
    }

    /// Returns the formats to test with the event, and whether the event is a decision.
    /// [`Format::Opa`] only has a form for decisions.
    fn forms(event: &Event) -> (Vec<Format>, bool) {
        let decided = render(Format::Json, Privacy::new(), event).contains(r#""decision":{"#);
        #[cfg(feature = "decision")]
        if decided {
            return ([all(), vec![Format::Opa]].concat(), decided);
        }
        (all(), decided)
    }

    #[test]
    fn who_called_from_where_and_how_it_ended() {
        for event in one_of_each() {
            let (formats, decided) = forms(&event);
            for format in formats {
                let line = render(format, Privacy::new(), &event);
                let mut wanted = vec!["caller-kind", "caller-id", "192.0.2.7", "event-reason"];
                let short = format!("{format:?}");
                // CEF and LEEF have no field for the caller's name in a decision, as the table of
                // formats in the documentation says.
                if !(decided && ["Cef", "Leef"].contains(&short.as_str())) {
                    wanted.push("caller-name");
                }
                for text in wanted {
                    assert!(line.contains(text), "{format:?}: no {text} in {line}");
                }
                let line = line.to_lowercase();
                assert!(line.contains("failure"), "{format:?}: {line}");
            }
        }
    }

    #[test]
    fn a_caller_that_is_masked_as_a_whole() {
        for event in one_of_each() {
            for format in forms(&event).0 {
                let rules = Privacy::new().mask("/actor").unwrap();
                let line = render(format, rules, &event);
                assert!(line.contains("[masked]"), "{format:?}: {line}");
            }
        }
    }

    #[cfg(feature = "decision")]
    #[test]
    fn a_subject_that_is_hashed_as_a_whole() {
        let subject = Party::new("user", "alice").name("Alice");
        let event = Event::decision(crate::Decision::new(crate::Effect::Deny).subject(subject));
        for format in forms(&event).0 {
            let rules = Privacy::new().hash("/decision/subject").unwrap();
            let line = render(
                format,
                rules.hash_key(crate::HashKey::new(&[7; 32]).unwrap()),
                &event,
            );
            let found = match format {
                #[cfg(feature = "ocsf")]
                Format::Ocsf => line.contains(r#""user":{"uid":"hmac-sha256:"#),
                #[cfg(feature = "ecs")]
                Format::Ecs => line.contains(r#""user":{"id":"hmac-sha256:"#),
                #[cfg(feature = "cef")]
                Format::Cef => line.contains(" suid=hmac-sha256:"),
                #[cfg(feature = "leef")]
                Format::Leef => line.contains("\tusrName=hmac-sha256:"),
                _ => line.contains("hmac-sha256:"),
            };
            assert!(found, "{format:?}: {line}");
        }
    }

    #[test]
    fn an_undeclared_type_or_detail() {
        let line = render(
            Format::Json,
            Privacy::new(),
            &Event::new("policy.set.unknown").reason("x"),
        );
        assert!(
            line.contains(r#""type":"audit_log.type.refuse""#)
                && line.contains("policy.set.unknown"),
            "{line}"
        );
        assert!(!line.contains("reason"));
        let event = Event::new("policy.set.load")
            .detail("revision", 7)
            .detail("other", "value")
            .detail("policies", 1);
        let line = render(Format::Json, Privacy::new(), &event);
        assert!(
            line.contains(r#""details":{"policies":1},"undeclared":["revision","other"]"#),
            "{line}"
        );
        assert!(!line.contains("value"));
    }

    #[cfg(any(feature = "cef", feature = "leef"))]
    #[test]
    fn a_list_can_be_told_from_its_elements() {
        for (value, text) in [
            (json!(["a", 1, true]), "a,1,true"),
            (json!(["a,b"]), r#"["a,b"]"#),
            (json!(["a", "b"]), "a,b"),
            (json!([r#"["a","b"]"#]), r#"["[\"a\",\"b\"]"]"#),
            (json!(["a", ["b"]]), r#"["a",["b"]]"#),
            (json!(["[1]"]), r#"["[1]"]"#),
            (json!(["{}", "a"]), r#"["{}","a"]"#),
            (json!("a,b"), "a,b"),
        ] {
            assert_eq!(flat(&value), text);
        }
        assert_eq!(party(&json!({"kind": "user", "id": "a/b,c"})), "user/a/b,c");
        assert_eq!(
            party(&json!({"kind": "user/a", "id": "b"})),
            r#"{"id":"b","kind":"user/a"}"#
        );
        let targets = |parties: &[(&'static str, &'static str)]| {
            let event = parties
                .iter()
                .fold(Event::new("policy.set.load"), |event, (kind, id)| {
                    event.target(Party::new(*kind, *id))
                });
            done_to(&record(Privacy::new(), &event).0)
        };
        assert_eq!(targets(&[]), (None, None));
        assert_eq!(targets(&[("a", "b,c")]), (Some("a/b,c".into()), None));
        assert_eq!(targets(&[("a", "b"), ("c", "d")]).1.unwrap(), "a/b,c/d");
        assert_eq!(
            targets(&[("a", "b,c/d"), ("e", "f")]).1.unwrap(),
            r#"[{"id":"b,c/d","kind":"a"},{"id":"f","kind":"e"}]"#
        );
    }

    #[cfg(any(feature = "cef", feature = "leef"))]
    #[test]
    fn the_list_of_what_is_missing_has_a_bound() {
        let rules = Privacy::new().mask("/reason").unwrap();
        let event = Event::new("policy.set.load").reason("a").detail("other", 1);
        let (mut record, _) = record(rules, &event);
        assert_eq!(
            left_out(&record, &["msg".to_owned()], 1000).unwrap(),
            r#"{"cut":["msg"],"masked":["/reason"],"undeclared":["other"]}"#
        );
        let places: Vec<String> = (0..40)
            .map(|n| format!("/{}{n}", "x".repeat(100)))
            .collect();
        record.fields.push(("withheld", json!(places)));
        let text = left_out(&record, &[], 1000).unwrap();
        let lists: Value = serde_json::from_str(&text).unwrap();
        let kept = lists["withheld"].as_array().unwrap().len();
        assert!(text.len() <= 1000 && kept >= 7, "{text}");
        assert_eq!(lists["more"], 40 - kept);
    }
}
