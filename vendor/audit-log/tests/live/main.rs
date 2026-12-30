//! Tests with real receivers, which `run.sh` starts in containers: Elasticsearch, the
//! OpenTelemetry Collector, rsyslog, syslog-ng, and the OCSF project's own server, which
//! validates events.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use audit_log::{
    AuditLog, CALLER_REFUSED, Catalog, Category, DATA_CHANGED, Decision, Destination, Effect,
    Elasticsearch, Endpoint, Event, EventType, Field, Format, LOADED, Outcome, POLICY_CHANGED,
    POLICY_DELETED, Party, Privacy, Refused, STARTED, STOPPED, Service, Severity, Syslog,
    decision_server_events,
};
use serde_json::{Value, json};

const LONG: Duration = Duration::from_secs(60);
/// A text with characters that a receiver could misinterpret.
const HOSTILE: &str =
    "a\r\n17 <2>1 - - - - - - |=\\\"]\u{0}\u{2028}\u{202e}é 日本 💥 %msg% ${MSG} {{x}}";

fn setting(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("{name} isn't set: use tests/live/run.sh"))
}

fn builder() -> audit_log::Builder {
    let mut kinds = decision_server_events();
    for (name, category) in [
        ("test.thing.create", Category::Create),
        ("test.thing.read", Category::Read),
        ("test.thing.other", Category::Other),
    ] {
        let kind = EventType::new(name, "Something happened")
            .category(category)
            .severity(Severity::High);
        kinds.push(
            kind.field(Field::text("note", 1024))
                .field(Field::integer("size"))
                .field(Field::flag("ok")),
        );
    }
    let rules = ["input", "result", "subject", "action", "resource"];
    let rules = rules.iter().fold(Privacy::new(), |rules, name| {
        rules.allow(&format!("/decision/{name}")).unwrap()
    });
    let service = Service::new("live", "1.2.3")
        .instance("pod-1")
        .host("node-1")
        .label("region", "eu-1");
    AuditLog::builder(service)
        .catalog(Catalog::new(kinds).unwrap())
        .privacy(rules)
}

/// Returns the events to send. Each one comes twice: with an actor, a target, a request
/// ID, and a trace, and with an address that isn't valid.
fn events() -> Vec<Event> {
    let mut events = Vec::new();
    for effect in [
        Effect::Permit,
        Effect::Deny,
        Effect::NotApplicable,
        Effect::Indeterminate,
    ] {
        let decision = Decision::new(effect)
            .path("app/authz/allow")
            .policy("payments", Some("2".into()));
        let decision = decision
            .subject(Party::new("user", "alice").name(HOSTILE))
            .action("read")
            .steps(12);
        let decision = decision
            .resource(Party::new("account", "42"))
            .reason("no-rule")
            .obligation("log");
        let decision = decision
            .duration(Duration::from_nanos(1234))
            .revision("main", "r1");
        let input = json!({"a": [1, 2.5, null, true, {"b": HOSTILE}], "user.name": "x", "": {}});
        events.push(Event::decision(
            decision
                .input(Arc::new(input))
                .result(Arc::new(json!({"allow": false}))),
        ));
        events.push(Event::decision(Decision::new(effect)));
    }
    for kind in [
        STARTED,
        STOPPED,
        LOADED,
        POLICY_CHANGED,
        POLICY_DELETED,
        DATA_CHANGED,
        CALLER_REFUSED,
        "test.thing.create",
        "test.thing.read",
        "test.thing.other",
        "test.thing.undeclared",
    ] {
        events.push(Event::new(kind));
        events.push(Event::new(kind).outcome(Outcome::Failure).reason(HOSTILE));
    }
    let details = |event: Event| {
        event
            .detail("note", HOSTILE)
            .detail("size", 7)
            .detail("ok", true)
    };
    events.push(details(Event::new("test.thing.create")));
    let trace = || {
        "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
            .parse()
            .ok()
    };
    let full = |event: Event| {
        let event = event
            .actor(Party::new("certificate", "app-1").name(HOSTILE))
            .address("192.0.2.1:4711");
        event
            .target(Party::new("thing", HOSTILE))
            .request_id(HOSTILE)
            .trace(trace())
    };
    let bare = std::mem::take(&mut events);
    for event in bare {
        events.push(full(event.clone()));
        events.push(event.address("not an address"));
    }
    events
}

#[derive(Clone, Default)]
struct Lines(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Lines {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Lines {
    fn read(&self) -> Vec<Value> {
        let text = String::from_utf8(self.0.lock().unwrap().clone()).unwrap();
        text.lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }
}

/// Records an event. The type of some test events isn't in the catalog, so `Undeclared`
/// is accepted.
fn give(log: &AuditLog, event: Event) {
    match log.logger().record(event) {
        Ok(_) | Err(Refused::Undeclared) => {}
        Err(refused) => panic!("{refused}"),
    }
}

/// Gives every event to a destination, and returns the records in the crate's own format.
fn send(to: Destination) -> Vec<Value> {
    let own = Lines::default();
    let log = builder()
        .to(to.name("live"))
        .to(Destination::writer(own.clone()))
        .start()
        .unwrap();
    for event in events() {
        give(&log, event);
    }
    let end = Instant::now() + LONG;
    let count = events().len() as u64;
    while log.status().destinations[0].sent < count {
        assert!(Instant::now() < end, "{:?}", log.status());
        std::thread::sleep(Duration::from_millis(50));
    }
    let state = &log.status().destinations[0];
    assert_eq!(
        (state.refused, state.dropped, state.skipped, state.trouble),
        (0, 0, 0, None)
    );
    log.shutdown(LONG);
    own.read()
}

fn ids(records: &[Value], place: &str) -> Vec<String> {
    let mut ids: Vec<String> = records
        .iter()
        .map(|record| record.pointer(place).unwrap().as_str().unwrap().to_owned())
        .collect();
    ids.sort();
    ids
}

fn get(url: &str) -> Value {
    let text = ureq::get(url)
        .call()
        .unwrap()
        .body_mut()
        .read_to_string()
        .unwrap();
    serde_json::from_str(&text).unwrap()
}

#[test]
#[ignore = "needs run.sh"]
fn elasticsearch_stores_every_document_once() {
    let url = setting("AUDIT_LOG_ELASTICSEARCH");
    let stream = format!("logs-audit_log.live-{}", std::process::id());
    let to = || {
        Destination::elasticsearch(
            Elasticsearch::new(Endpoint::new(url.clone())).data_stream(stream.clone()),
        )
    };
    let own = send(to());
    let found = |query: &str| {
        ureq::post(format!("{url}/{stream}/_refresh"))
            .send_empty()
            .unwrap();
        get(&format!("{url}/{stream}/_search?size=1000&{query}"))["hits"]["hits"]
            .as_array()
            .unwrap()
            .clone()
    };
    let documents = found("");
    assert_eq!(ids(&documents, "/_source/event/id"), ids(&own, "/id"));
    // A document's ID begins with the record's ID.
    let begins = |document: &Value| {
        let id = document["_source"]["event"]["id"].as_str().unwrap();
        document["_id"].as_str().unwrap().starts_with(id)
    };
    assert!(documents.iter().all(begins));
    // Elasticsearch didn't leave any field out of the index because of its value's form.
    let ignored = found("q=_exists_:_ignored");
    assert!(ignored.is_empty(), "{}", ignored[0]);
    // The query depends on the types of the fields.
    assert!(!found("q=event.outcome:failure+AND+client.ip:%22192.0.2.0/24%22").is_empty());

    // The same record causes a conflict when it's sent again, and is stored once.
    let id = "11111111-2222-8333-8444-555555555555";
    let bytes: Vec<u8> = (0..16)
        .map(|at| u8::from_str_radix(&id.replace('-', "")[at * 2..at * 2 + 2], 16).unwrap())
        .collect();
    let id_of = audit_log::RecordId::from_bytes(bytes.try_into().unwrap());
    let log = builder().to(to().batch(1, 1)).start().unwrap();
    let time = std::time::SystemTime::now();
    let event = || Event::new(STARTED).id(id_of).at(time);
    for _ in 0..3 {
        log.logger().record(event()).unwrap();
    }
    // A different record with the same ID is stored too.
    log.logger().record(event().reason("another")).unwrap();
    log.shutdown(LONG);
    assert_eq!(found(&format!("q=event.id:%22{id}%22")).len(), 2);
}

/// Returns the lines that a receiver wrote to a file, once at least `count` of them are
/// JSON. Skips the others, such as an incomplete last line.
fn received(file: &str, count: usize) -> Vec<Value> {
    let path = PathBuf::from(setting("AUDIT_LOG_FOLDER")).join(file);
    let end = Instant::now() + LONG;
    loop {
        let text = std::fs::read_to_string(&path).unwrap_or_default();
        let lines: Vec<Value> = text
            .lines()
            .filter_map(|line| serde_json::from_str(line).ok())
            .collect();
        if lines.len() >= count {
            return lines;
        }
        assert!(
            Instant::now() < end,
            "{} of {count} lines in {file}",
            lines.len()
        );
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// Converts an OTLP value to plain JSON.
fn plain(value: &Value) -> Value {
    let (kind, value) = value
        .as_object()
        .and_then(|value| value.iter().next())
        .unwrap_or((const { &String::new() }, &Value::Null));
    match kind.as_str() {
        "intValue" => value.as_str().unwrap().parse::<i64>().unwrap().into(),
        "arrayValue" => value["values"]
            .as_array()
            .into_iter()
            .flatten()
            .map(plain)
            .collect(),
        "kvlistValue" => {
            let pairs = value["values"].as_array().into_iter().flatten();
            pairs
                .map(|pair| {
                    (
                        // The Collector's JSON leaves out empty members.
                        pair["key"].as_str().unwrap_or_default().to_owned(),
                        plain(&pair["value"]),
                    )
                })
                .collect()
        }
        _ => value.clone(),
    }
}

#[test]
#[ignore = "needs run.sh"]
fn the_collector_gets_every_record_whole() {
    let own = send(Destination::otlp(Endpoint::new(setting(
        "AUDIT_LOG_COLLECTOR",
    ))));
    let end = Instant::now() + LONG;
    let mut bodies = Vec::new();
    while bodies.len() < own.len() {
        assert!(Instant::now() < end, "{} of {}", bodies.len(), own.len());
        bodies.clear();
        for request in received("collector.json", 1) {
            for resource in request["resourceLogs"].as_array().unwrap() {
                for scope in resource["scopeLogs"].as_array().unwrap() {
                    for record in scope["logRecords"].as_array().unwrap() {
                        let body = plain(&record["body"]);
                        assert_eq!(record["eventName"], body["type"]);
                        assert_eq!(
                            record["traceId"].as_str().unwrap_or_default(),
                            body["trace_id"].as_str().unwrap_or_default()
                        );
                        bodies.push(body);
                    }
                }
            }
        }
    }
    let by_id = |records: &mut Vec<Value>| {
        records.sort_by_key(|record| record["id"].as_str().unwrap().to_owned())
    };
    let mut own = own;
    by_id(&mut own);
    by_id(&mut bodies);
    for (own, body) in own.iter().zip(&bodies) {
        assert_eq!(own, body);
    }
    assert_eq!(own.len(), bodies.len());
}

fn syslog(address: &str, file: &str) {
    let folder = PathBuf::from(setting("AUDIT_LOG_FOLDER"));
    let to = || {
        Syslog::tls(setting(address))
            .ca_file(folder.join("ca.pem"))
            .app_name("app-1")
            .hostname("host-1")
    };
    let own = send(Destination::syslog(to()));
    let messages = received(file, own.len());
    assert_eq!(messages.len(), own.len());
    for (own, message) in own.iter().zip(&messages) {
        let record: Value =
            serde_json::from_str(message["message"].as_str().unwrap().trim_start()).unwrap();
        assert_eq!(record, *own);
        assert_eq!(
            (&message["host"], &message["app"]),
            (&json!("host-1"), &json!("app-1"))
        );
        assert_eq!(
            message["type"].as_str().unwrap(),
            &own["type"].as_str().unwrap()[..own["type"].as_str().unwrap().len().min(32)]
        );
        let severity = match own["severity"].as_str().unwrap() {
            "info" => 6,
            "low" => 5,
            "medium" => 4,
            _ => 3,
        };
        assert_eq!(
            message["priority"].as_str().unwrap(),
            (13 * 8 + severity).to_string()
        );
    }
    for format in [Format::Cef, Format::Leef, Format::Ecs, Format::Ocsf] {
        let before = received(file, 0).len();
        send(Destination::syslog(to()).format(format));
        assert_eq!(
            received(file, before + own.len()).len(),
            before + own.len(),
            "{format:?}"
        );
    }

    // The receivers have their default limits. A record that would exceed them is still
    // one message, and lists what was cut.
    let before = received(file, 0).len();
    let long = "é<13>1 - - - - - - ".repeat(50);
    let input = json!({"list": vec![long; 60]});
    for format in [Format::Json, Format::Ecs, Format::Ocsf] {
        let log = builder()
            .to(Destination::syslog(to()).format(format))
            .start()
            .unwrap();
        for _ in 0..2 {
            let decision = Decision::new(Effect::Deny).input(Arc::new(input.clone()));
            give(&log, Event::decision(decision));
        }
        assert_eq!(log.shutdown(LONG).records, 0);
    }
    let messages = received(file, before + 6);
    assert_eq!(messages.len(), before + 6);
    for message in &messages[before..] {
        let text = message["message"].as_str().unwrap().trim_start();
        let record: Value = serde_json::from_str(text).unwrap();
        assert!(record.to_string().contains("/decision/input"), "{text}");
    }
}

#[test]
#[ignore = "needs run.sh"]
fn rsyslog_reads_every_message() {
    syslog("AUDIT_LOG_RSYSLOG", "rsyslog.json");
}

#[test]
#[ignore = "needs run.sh"]
fn syslog_ng_reads_every_message() {
    syslog("AUDIT_LOG_SYSLOG_NG", "syslog-ng.json");
}

#[test]
#[ignore = "needs run.sh"]
fn ocsf_server_finds_no_error() {
    let url = format!("{}/api/v2/validate", setting("AUDIT_LOG_OCSF"));
    let lines = Lines::default();
    let log = builder()
        .to(Destination::writer(lines.clone()).format(Format::Ocsf))
        .start()
        .unwrap();
    for event in events() {
        give(&log, event);
    }
    log.shutdown(LONG);
    let mut warnings = std::collections::BTreeSet::new();
    let events = lines.read();
    for event in &events {
        let answer = ureq::post(&url)
            .header("content-type", "application/json")
            .send(event.to_string());
        let text = answer.unwrap().body_mut().read_to_string().unwrap();
        let answer: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(answer["error_count"], 0, "{answer:#}\n{event:#}");
        for warning in answer["warnings"].as_array().into_iter().flatten() {
            warnings.insert(format!("{} {}", event["class_uid"], warning["message"]));
        }
    }
    println!("{} events, warnings: {warnings:#?}", events.len());
    assert!(warnings.is_empty());
}
