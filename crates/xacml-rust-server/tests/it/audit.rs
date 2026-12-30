//! Tests the audit log: the content of records, and the answers to clients when there's no room
//! for a record.

use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};
use xacml_rust::category;

use crate::support::{
    Answer, JSON, Server, exchange, folder as new_folder, folder_with, message, permits, policy, run, until,
    with_string,
};

const TOKEN: &str = "0123456789abcdef0123456789abcdef";
const SUBJECT_ID: &str = "urn:oasis:names:tc:xacml:1.0:subject:subject-id";
const RESOURCE_ID: &str = "urn:oasis:names:tc:xacml:1.0:resource:resource-id";
const ACTION_ID: &str = "urn:oasis:names:tc:xacml:1.0:action:action-id";
const NAME_OF_TOKEN: &str = "Bearer 0123456789abcdef0123456789abcdef";

/// Writes settings with a file as the destination. Returns the paths of the settings and of the
/// log.
fn settings(more: &Value) -> (String, PathBuf) {
    let folder = new_folder();
    let log = folder.join("audit.log");
    let mut settings = json!({"destinations": [{"type": "file", "path": log}]});
    for (name, value) in more.as_object().expect("an object") {
        settings[name] = value.clone();
    }
    let file = folder.join("audit.json");
    std::fs::write(&file, settings.to_string()).expect("a file");
    (file.to_str().expect("a name").into(), log)
}

/// Waits until the log has `count` records of a type, and returns all records of that type.
fn records(log: &Path, kind: &str, count: usize) -> Vec<Value> {
    until(kind, || {
        let text = std::fs::read_to_string(log).ok()?;
        let whole = text.rsplit_once('\n').map_or("", |(whole, _)| whole);
        let all: Vec<Value> = whole.lines().map(|line| serde_json::from_str(line).expect("JSON")).collect();
        // Every detail must be one that the server has declared.
        assert!(all.iter().all(|record| record.get("undeclared").is_none()), "{text}");
        let of_kind: Vec<Value> = all.into_iter().filter(|record| record["type"] == kind).collect();
        (of_kind.len() >= count).then_some(of_kind)
    })
}

fn decided(log: &Path, count: usize) -> Vec<Value> {
    records(log, "access.request.decide", count)
}

/// Returns one request that asks for a decision about each subject, all for the same resource.
fn asks(subjects: &[&str]) -> Value {
    let subject = |id: &&str| {
        json!({"Attribute": [
            {"AttributeId": SUBJECT_ID, "Value": id}, {"AttributeId": "team", "Value": ["red", "blue"]},
        ]})
    };
    json!({"Request": {
        "AccessSubject": subjects.iter().map(subject).collect::<Vec<_>>(),
        "Resource": [{"Attribute": [{"AttributeId": RESOURCE_ID, "Value": "door"}]}],
        "Action": [{"Attribute": [{"AttributeId": ACTION_ID, "Value": "open"}]}],
    }})
}

fn decide(server: &Server, request: &Value) -> Answer {
    server.post(&[("Content-Type", JSON)], request.to_string().as_bytes())
}

fn post(server: &Server, path: &str, headers: &[(&str, &str)], body: &Value) -> Answer {
    let headers = [headers, &[("Content-Type", "application/json")]].concat();
    exchange(&mut server.connect(), &message("POST", path, &headers, body.to_string().as_bytes())).expect("an answer")
}

fn evaluation(subject: &str) -> Value {
    json!({
        "subject": {"type": "user", "id": subject, "properties": {"team": ["red"]}},
        "action": {"name": "open"},
        "resource": {"type": "door", "id": "door-1"},
    })
}

/// Returns a policy that permits, with an obligation and an advice.
fn permits_with_duties() -> String {
    let duty = |kind: &str, id: &str, on: &str| {
        format!("<{kind}Expressions><{kind}Expression {kind}Id=\"{id}\" {on}=\"Permit\"/></{kind}Expressions>")
    };
    policy("duties", "Permit", "").replace(
        "</Policy>",
        &(duty("Obligation", "log-it", "FulfillOn") + &duty("Advice", "tell-them", "AppliesTo") + "</Policy>"),
    )
}

#[test]
fn a_decision_is_recorded_with_who_asked_and_why() {
    let folder = folder_with(&permits_with_duties());
    let tokens = new_folder().join("tokens");
    std::fs::write(&tokens, format!("shop {TOKEN}")).expect("a file");
    let (config, log) = settings(&json!({"labels": {"environment": "test"}}));
    let arguments = ["--audit-config", &config, "--tokens", tokens.to_str().expect("a name")];
    let mut server = Server::start(&folder, &arguments);
    let trace = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
    let headers = [
        ("Content-Type", JSON),
        ("Authorization", NAME_OF_TOKEN),
        ("Traceparent", trace),
        ("X-Request-Id", "request-1"),
    ];
    let answer = server.post(&headers, asks(&["alice"]).to_string().as_bytes());
    let id = answer.header("decision-id").expect("an ID");
    // The ID is a random UUID: version 4, with the variant of RFC 9562.
    assert_eq!((id.len(), &id[14..15]), (36, "4"), "{id}");
    assert!(matches!(id.as_bytes()[19], b'8' | b'9' | b'a' | b'b'), "{id}");
    let record = &decided(&log, 1)[0];
    assert_eq!(record["id"], id);
    assert_eq!(record["actor"], json!({"kind": "token", "id": "shop"}), "{record}");
    assert!(record["address"].as_str().expect("an address").starts_with("127.0.0.1:"), "{record}");
    assert_eq!(record["request_id"], "request-1", "{record}");
    assert!(record.to_string().contains("4bf92f3577b34da6a3ce929d0e0e4736"), "{record}");
    let decision = &record["decision"];
    assert_eq!((&decision["effect"], &decision["path"]), (&json!("permit"), &json!("duties")), "{record}");
    assert_eq!(decision["policies"][0]["id"], "duties", "{record}");
    assert_eq!(decision["obligations"], json!(["log-it"]), "{record}");
    assert!(decision["duration_ns"].as_u64() > Some(0) && decision["steps"].as_u64() > Some(0), "{record}");
    let details = &record["details"];
    assert_eq!((&details["decision_id"], &details["advice"]), (&json!(id), &json!(["tell-them"])), "{record}");
    assert!(details.get("index").is_none() && details.get("answer").is_none(), "{record}");
    let revision = details["revision"].as_str().expect("a revision").to_owned();
    assert!(revision.starts_with("sha256:") && revision.len() == 71, "{record}");
    // The record leaves out values that the settings don't include, and lists the omissions.
    let left_out = ["/decision/subject", "/decision/action", "/decision/resource", "/decision/input"];
    let withheld = record["withheld"].as_array().expect("a list");
    assert!(withheld.len() == 4 && left_out.iter().all(|place| withheld.contains(&json!(place))), "{record}");
    assert!(!record.to_string().contains("alice") && !record.to_string().contains("red"), "{record}");

    let started = &records(&log, "server.process.start", 1)[0];
    assert_eq!(started["details"]["settings"], "audit-config tokens admin-listen listen policies", "{started}");
    let loaded = &records(&log, "policy.set.load", 1)[0];
    assert_eq!(loaded["details"], json!({"source": "files", "policies": 1, "revision": revision}), "{loaded}");
    assert_eq!(records(&log, "server.files.load", 1)[0]["details"], json!({"part": "tokens"}));
    server.signal("TERM");
    assert!(server.end().success());
    let text = std::fs::read_to_string(&log).expect("the log");
    let last: Value = serde_json::from_str(text.lines().last().expect("a line")).expect("JSON");
    assert_eq!(last["type"], "server.process.stop");
    assert!(!text.contains(TOKEN), "{text}");
}

/// The revision depends on the contents of the policies, not on the names of the files.
#[test]
fn a_load_is_recorded_with_the_revision_or_the_kind_of_failure() {
    let folder = folder_with(&permits());
    let (config, log) = settings(&json!({}));
    let server = Server::start(&folder, &["--audit-config", &config]);
    let root = folder.join("root.xml");
    std::fs::write(&root, "<secret-policy/>").expect("a file");
    assert_eq!(server.reload().status, 500);
    let failed = &records(&log, "policy.set.load", 2)[1];
    assert_eq!((&failed["outcome"], &failed["reason"]), (&json!("failure"), &json!("invalid")), "{failed}");
    assert!(!failed.to_string().contains("secret"), "{failed}");
    std::fs::write(&root, policy("other", "Deny", "")).expect("a file");
    assert_eq!(server.reload().status, 200);
    std::fs::rename(&root, folder.join("renamed.xml")).expect("another name");
    std::fs::write(folder.join("renamed.xml"), permits()).expect("a file");
    assert_eq!(server.reload().status, 200);
    let loads = records(&log, "policy.set.load", 4);
    let revision = |at: usize| loads[at]["details"]["revision"].as_str().expect("a revision");
    assert_ne!(revision(0), revision(2));
    assert_eq!(revision(0), revision(3));
    // The record of a decision has the revision of the policies that made it.
    decide(&server, &asks(&["alice"]));
    let record = &decided(&log, 1)[0];
    assert_eq!(record["details"]["revision"], revision(3));
    assert_eq!(record["decision"]["path"], "permits");
}

/// A configured combination has no policy ID of its own, even with a single root. The audit
/// record omits the decision path but still lists the policies that contributed.
#[test]
fn a_combination_has_no_path_and_authzen_names_its_policies() {
    let folder = folder_with(&permits());
    for (more, path) in
        [(&["--authzen"][..], json!("permits")), (&["--authzen", "--combine", "deny-overrides"], Value::Null)]
    {
        let (config, log) = settings(&json!({}));
        let server = Server::start(&folder, &[more, &["--audit-config", &config]].concat());
        decide(&server, &asks(&["alice"]));
        post(&server, "/access/v1/evaluation", &[], &evaluation("alice"));
        for record in decided(&log, 2) {
            assert_eq!(record["decision"]["path"], path, "{record}");
            assert_eq!(record["decision"]["policies"][0]["id"], "permits", "{record}");
        }
    }
}

/// As in a container image without CA certificates.
#[test]
fn a_receiver_needs_certificates_to_trust() {
    let (folder, empty) = (folder_with(&permits()), new_folder());
    let variables = [("SSL_CERT_FILE", "/none"), ("SSL_CERT_DIR", empty.to_str().expect("a name"))];
    for destination in [
        json!({"type": "opa", "url": "https://siem.invalid"}),
        json!({"type": "syslog", "address": "tls://siem.invalid:6514"}),
    ] {
        let (config, _) = settings(&json!({"destinations": [destination]}));
        let output = run(&["--policies", folder.to_str().expect("a name"), "--audit-config", &config], &variables);
        let log = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "{log}");
        assert!(log.contains("the system has no CA certificates that can be read: set ca"), "{log}");
    }
}

#[test]
fn a_start_that_fails_is_recorded() {
    let folder = folder_with("<nothing/>");
    let (config, log) = settings(&json!({}));
    let name = folder.to_str().expect("a name");
    let output = run(&["--policies", name, "--listen", "127.0.0.1:0", "--audit-config", &config], &[]);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(records(&log, "policy.set.load", 1)[0]["reason"], "invalid");
    records(&log, "server.process.stop", 1);
}

#[test]
fn only_what_the_settings_name_is_written() {
    let folder = folder_with(&permits());
    let (config, log) = settings(&json!({
        "include": ["/decision/subject", "/decision/action", "/decision/resource"],
        "attributes": [{"category": category::SUBJECT, "id": "team"}],
    }));
    let server = Server::start(&folder, &["--authzen", "--audit-config", &config]);
    decide(&server, &asks(&["alice"]));
    let decision = &decided(&log, 1)[0]["decision"];
    assert_eq!(decision["subject"], json!({"kind": "subject", "id": "alice"}), "{decision}");
    assert_eq!((&decision["action"], &decision["resource"]["id"]), (&json!("open"), &json!("door")), "{decision}");
    assert!(decided(&log, 1)[0].get("withheld").is_none(), "{decision}");
    let team = json!([{"category": category::SUBJECT, "id": "team", "values": ["red", "blue"]}]);
    assert_eq!(decision["input"], team, "{decision}");

    post(&server, "/access/v1/evaluation", &[], &evaluation("bob"));
    let decision = &decided(&log, 2)[1]["decision"];
    assert_eq!(decision["subject"], json!({"kind": "user", "id": "bob"}), "{decision}");
    assert_eq!(decision["resource"], json!({"kind": "door", "id": "door-1"}), "{decision}");
    assert_eq!(decision["input"][0]["values"], json!(["red"]), "{decision}");
}

/// With several requests, the record of each result has its own data. The record of a combined
/// decision has only what the requests share.
#[test]
fn each_result_of_a_request_has_a_record() {
    let folder = folder_with(&permits());
    let include = json!({
        "include": ["/decision/subject", "/decision/resource"],
        "attributes": [{"category": category::SUBJECT, "id": SUBJECT_ID}, {"category": category::SUBJECT, "id": "team"}],
    });
    let (config, log) = settings(&include);
    let server = Server::start(&folder, &["--audit-config", &config]);
    let mut request = asks(&["alice", "bob", "carol"]);
    let answer = decide(&server, &request);
    let id = answer.header("decision-id").expect("an ID");
    let several = decided(&log, 3);
    for (at, subject) in ["alice", "bob", "carol"].into_iter().enumerate() {
        let record = &several[at];
        assert_eq!(record["decision"]["subject"]["id"], subject, "{record}");
        assert_eq!(record["details"]["index"], at, "{record}");
        assert_eq!(record["details"]["decision_id"], id, "{record}");
        assert_ne!(record["id"], id, "{record}");
        assert!(record["decision"].get("duration_ns").is_none_or(Value::is_null), "{record}");
    }
    request["Request"]["CombinedDecision"] = true.into();
    let answer = decide(&server, &request);
    let combined = &decided(&log, 4)[3];
    assert_eq!(combined["id"], answer.header("decision-id").expect("an ID"));
    let decision = &combined["decision"];
    assert_eq!(decision["resource"]["id"], "door", "{combined}");
    assert!(decision.get("subject").is_none_or(Value::is_null), "{combined}");
    // The team is the same in all requests.
    assert_eq!(decision["input"].as_array().map(Vec::len), Some(1), "{combined}");
    assert_eq!(decision["input"][0]["id"], "team", "{combined}");
}

#[test]
fn a_request_that_cannot_be_read_is_recorded_without_its_text() {
    let folder = folder_with(&permits());
    let (config, log) = settings(&json!({}));
    let server = Server::start(&folder, &["--audit-config", &config]);
    assert_eq!(server.decide("<secret/>").status, 400);
    let record = &decided(&log, 1)[0];
    assert_eq!(record["decision"]["effect"], "indeterminate", "{record}");
    assert_eq!((&record["outcome"], &record["decision"]["reasons"]), (&json!("failure"), &json!(["syntax-error"])));
    assert!(!record.to_string().contains("secret"), "{record}");
    assert_eq!(record["withheld"], json!(["/details/error"]), "{record}");
}

#[test]
fn a_batch_of_authzen_has_a_record_for_each_answer() {
    let folder = folder_with(&permits_with_duties());
    let (config, log) = settings(&json!({}));
    let server = Server::start(&folder, &["--authzen", "--audit-config", &config]);
    let item = |subject: &str| json!({"subject": {"type": "user", "id": subject}});
    let batch = json!({
        "action": {"name": "open"},
        "resource": {"type": "door", "id": "1"},
        "context": {"network": "public"},
        // The second evaluation is invalid, but still gets an answer and a record of its own.
        "evaluations": [item("a"), {"subject": {"type": "user", "id": "b"}, "context": null}, item("c")],
    });
    let answer = post(&server, "/access/v1/evaluations", &[], &batch);
    assert_eq!(answer.body.matches("\"decision\":false").count(), 3, "{answer:?}");
    let records = decided(&log, 3);
    for (at, record) in records.iter().enumerate() {
        assert_eq!(
            (&record["details"]["index"], &record["details"]["answer"]),
            (&json!(at), &json!(false)),
            "{record}"
        );
        assert_eq!(record["details"]["decision_id"], answer.header("decision-id").expect("an ID"));
    }
    // A permit whose obligation the client doesn't enforce is answered with false.
    for at in [0, 2] {
        let decision = &records[at]["decision"];
        assert_eq!((&decision["effect"], &decision["reasons"]), (&json!("permit"), &json!(["obligations"])));
    }
    assert_eq!(records[1]["decision"]["effect"], "indeterminate", "{}", records[1]);
    // For a request with a single decision, the record has the ID of the decision.
    let answer = post(&server, "/access/v1/evaluation", &[], &evaluation("a"));
    let record = &decided(&log, 4)[3];
    assert_eq!(record["id"], answer.header("decision-id").expect("an ID"));
    assert!(record["details"].get("index").is_none(), "{record}");
    // An invalid request gets no decision, so it has no record.
    let wrong = post(&server, "/access/v1/evaluation", &[], &json!({}));
    assert_eq!((wrong.status, wrong.header("decision-id")), (400, None));
    post(&server, "/access/v1/evaluation", &[], &evaluation("b"));
    assert_eq!(decided(&log, 5).len(), 5);
}

/// Clients can cause frequent refusals, so the server groups matching refusals into records
/// that include a count.
#[test]
fn refused_callers_are_counted() {
    let folder = folder_with(&permits());
    let tokens = new_folder().join("tokens");
    std::fs::write(&tokens, format!("shop {TOKEN}")).expect("a file");
    let (config, log) = settings(&json!({}));
    let arguments = ["--audit-config", &config, "--tokens", tokens.to_str().expect("a name")];
    let mut server = Server::start(&folder, &arguments);
    for _ in 0..20 {
        assert_eq!(server.decide("<x/>").status, 401);
    }
    server.signal("TERM");
    assert!(server.end().success());
    let refused = records(&log, "access.caller.refuse", 1);
    assert!(refused.len() <= 3, "{refused:?}");
    assert!(refused.iter().all(|record| record["reason"] == "unauthenticated" && record["address"] == "127.0.0.1"));
    let count: u64 = refused.iter().map(|record| record["count"].as_u64().unwrap_or(1)).sum();
    assert_eq!(count, 20, "{refused:?}");
}

/// A receiver that accepts connections, but doesn't answer until `go_on` is called.
struct Receiver {
    address: String,
    listener: Option<TcpListener>,
    text: Arc<Mutex<String>>,
}

impl Receiver {
    fn new() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
        let address = format!("http://{}/records", listener.local_addr().expect("an address"));
        Receiver { address, listener: Some(listener), text: Arc::default() }
    }

    fn go_on(&mut self) {
        let (listener, text) = (self.listener.take().expect("it waits"), Arc::clone(&self.text));
        std::thread::spawn(move || {
            for stream in listener.incoming().map_while(Result::ok) {
                let text = Arc::clone(&text);
                std::thread::spawn(move || {
                    let mut stream = BufReader::new(stream);
                    loop {
                        let mut length = 0;
                        loop {
                            let mut line = String::new();
                            if stream.read_line(&mut line).unwrap_or(0) == 0 {
                                return;
                            }
                            let line = line.to_lowercase();
                            if let Some(value) = line.strip_prefix("content-length:") {
                                length = value.trim().parse().expect("a number");
                            } else if line == "\r\n" {
                                break;
                            }
                        }
                        let mut body = vec![0; length];
                        stream.read_exact(&mut body).expect("a body");
                        text.lock().expect("the text").push_str(&String::from_utf8(body).expect("text"));
                        stream.get_mut().write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n").expect("a client");
                    }
                });
            }
        });
    }

    fn destination(&self, on_full: &str) -> Value {
        json!({
            "type": "http", "url": self.address, "lines": true, "on_full": on_full,
            "queue_records": 200, "batch_records": 1, "timeout_seconds": 3600,
        })
    }
}

/// The receiver answers, so `stop` doesn't stop decisions. Only the warning and the metric report
/// the refused records.
#[test]
fn records_that_a_receiver_refuses_are_told() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
    let address = format!("http://{}", listener.local_addr().expect("an address"));
    std::thread::spawn(move || {
        for mut stream in listener.incoming().map_while(Result::ok) {
            let mut read = [0; 1 << 16];
            let _ = stream.read(&mut read);
            let _ = stream.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        }
    });
    let destination = json!({"type": "http", "url": address, "lines": true, "on_full": "stop", "batch_records": 1});
    let (config, _) = settings(&json!({"destinations": [destination]}));
    let server = Server::start(&folder_with(&permits()), &["--audit-config", &config]);
    let refused = "xacml_audit_records_total{destination=\"http\",result=\"refused\"}";
    for _ in 0..5 {
        assert_eq!(server.decide(&with_string("a", false)).status, 200);
    }
    server.wait_for_log("the receiver refused audit records");
    until("each is counted", || (server.metric(refused) >= 5).then_some(()));
    assert_eq!(server.log().matches("the receiver refused").count(), 1);
}

/// A few large records take as much memory as many small ones, so a batch is also limited by
/// bytes.
#[test]
fn a_batch_takes_a_quarter_of_the_bytes() {
    let duties: Vec<String> = (0..30).map(|at| format!("urn:example:{at}:{}", "d".repeat(200))).collect();
    let expressions: String =
        duties.iter().map(|id| format!("<ObligationExpression ObligationId=\"{id}\" FulfillOn=\"Permit\"/>")).collect();
    let whole = format!("<ObligationExpressions>{expressions}</ObligationExpressions></Policy>");
    let folder = folder_with(&policy("duties", "Permit", "").replace("</Policy>", &whole));
    let (config, log) = settings(&json!({"queue_bytes": 1 << 20}));
    let server = Server::start(&folder, &["--authzen", "--audit-config", &config]);
    // A batch may copy 256 KiB of the 1 MiB, and each record has more than 6 KB.
    post(&server, "/access/v1/evaluations", &[], &batch(100));
    let told = &records(&log, "access.records.omit", 1)[0];
    let omitted = told["details"]["records"].as_u64().expect("a number");
    assert!((60..80).contains(&omitted), "{told}");
    assert_eq!(decided(&log, 1).len() as u64 + omitted, 100);
    assert_eq!(server.metric("xacml_audit_omitted_records_total"), omitted);
}

fn health(server: &Server) -> (u16, Value) {
    let answer = server.ask(server.admin, "GET", "/health/ready", &[]);
    (answer.status, serde_json::from_str(&answer.body).expect("JSON"))
}

fn batch(count: usize) -> Value {
    json!({
        "action": {"name": "open"},
        "resource": {"type": "door", "id": "1"},
        "evaluations": (0..count).map(|at| json!({"subject": {"type": "user", "id": at.to_string()}})).collect::<Vec<_>>(),
    })
}

/// With `stop`, the server withholds decisions if the audit log can't accept their records.
#[test]
fn without_room_there_is_no_decision_if_the_settings_say_so() {
    let mut receiver = Receiver::new();
    let folder = folder_with(&permits());
    let (config, _) = settings(&json!({"destinations": [receiver.destination("stop")]}));
    let server = Server::start(&folder, &["--authzen", "--audit-config", &config]);
    assert_eq!(health(&server).0, 200);
    // The server checks the queue before every 32nd record of a batch. If the queue is half full by
    // then, the batch fails, and returns none of its decisions.
    let many = post(&server, "/access/v1/evaluations", &[], &batch(400));
    assert_eq!((many.status, many.header("retry-after")), (503, Some("1")), "{many:?}");
    assert!(!many.body.contains("decision") && many.header("decision-id").is_none(), "{many:?}");
    assert!(many.body.starts_with("{\"code\":"), "{many:?}");
    let subjects: Vec<String> = (0..400).map(|at| at.to_string()).collect();
    let several = asks(&subjects.iter().map(String::as_str).collect::<Vec<_>>());
    let answer = decide(&server, &several);
    assert_eq!(answer.status, 503, "{answer:?}");
    // The other half of the queue is left for other requests.
    let one = asks(&["alice"]);
    assert_eq!(decide(&server, &one).status, 200);
    let refused = until("a full log", || {
        let answer = decide(&server, &one);
        (answer.status != 200).then_some(answer)
    });
    assert_eq!((refused.status, refused.header("retry-after")), (503, Some("1")), "{refused:?}");
    assert!(refused.body.contains("No decision was made") && refused.header("decision-id").is_none(), "{refused:?}");
    let single = post(&server, "/access/v1/evaluation", &[], &evaluation("a"));
    assert_eq!(single.status, 503, "{single:?}");
    assert!(!single.body.contains("\"decision\"") && single.body.contains("the audit log"), "{single:?}");
    // The server is live but not ready. A restart wouldn't bring back the receiver, and would lose
    // the waiting records.
    let admin = server.admin.to_string();
    for (what, code) in [("live", 0), ("ready", 1)] {
        let check = run(&["--health-check", what, "--admin-listen", &admin], &[]);
        assert_eq!(check.status.code(), Some(code), "{check:?}");
    }
    let (status, state) = health(&server);
    assert_eq!((status, &state["audit_log"]), (503, &json!("failed")), "{state}");
    // Once the audit log reports that it's full, the server refuses new requests before
    // evaluating them.
    let permits = || server.metric("xacml_decisions_total{decision=\"Permit\"}");
    let before = permits();
    assert_eq!(decide(&server, &one).status, 503);
    assert_eq!(permits(), before);
    let of_decisions = server.ask(server.address, "GET", "/health/ready", &[]);
    assert_eq!((of_decisions.status, of_decisions.body.as_str()), (503, "{\"status\":\"not_ready\"}\n"));
    assert!(server.metric("xacml_unlogged_decisions_total") >= 4);
    assert!(server.metric("xacml_audit_waiting_records{destination=\"http\"}") > 0);
    // The server makes decisions again once there's room.
    receiver.go_on();
    until("room again", || (decide(&server, &one).status == 200).then_some(()));
    // The last decision may have taken the only free place, so the server may not be ready yet.
    until("the server is ready again", || (health(&server).0 == 200).then_some(()));
}

#[test]
fn a_batch_takes_half_of_the_queue_and_says_what_is_left_out() {
    let mut receiver = Receiver::new();
    let folder = folder_with(&permits());
    let (config, _) = settings(&json!({"destinations": [receiver.destination("drop")]}));
    let server = Server::start(&folder, &["--authzen", "--audit-config", &config]);
    let answer = post(&server, "/access/v1/evaluations", &[], &batch(400));
    assert_eq!(answer.body.matches("\"decision\":true").count(), 400, "{answer:?}");
    let omitted = server.metric("xacml_audit_omitted_records_total");
    assert!((200..400).contains(&omitted), "{omitted}");
    // There must still be room for other requests.
    let id = post(&server, "/access/v1/evaluation", &[], &evaluation("bob")).header("decision-id").map(str::to_owned);
    receiver.go_on();
    let text = until("the records", || {
        let text = receiver.text.lock().expect("the text").clone();
        text.contains(id.as_deref().expect("an ID")).then_some(text)
    });
    let all: Vec<Value> = text.lines().map(|line| serde_json::from_str(line).expect("JSON")).collect();
    let told = all.iter().find(|record| record["type"] == "access.records.omit").expect("a record");
    assert_eq!(told["details"]["records"], omitted, "{told}");
    assert_eq!(told["details"]["decision_id"], answer.header("decision-id").expect("an ID"));
    let written = all.iter().filter(|record| record["details"].get("index").is_some()).count();
    assert_eq!(written as u64 + omitted, 400);
    assert_eq!(server.metric("xacml_audit_records_total{destination=\"http\",result=\"dropped\"}"), 0);
}

/// Only the operational log can report these records, because an audit record about the loss would
/// find no room either.
#[test]
fn records_that_are_lost_at_the_end_are_in_the_log() {
    let receiver = Receiver::new();
    let folder = folder_with(&permits());
    let (config, _) = settings(&json!({"destinations": [receiver.destination("drop")]}));
    let mut server = Server::start(&folder, &["--audit-config", &config]);
    let one = asks(&["alice"]);
    until("a record that is dropped", || {
        assert_eq!(decide(&server, &one).status, 200);
        (server.metric("xacml_audit_records_total{destination=\"http\",result=\"dropped\"}") > 1).then_some(())
    });
    server.signal("TERM");
    assert!(server.end().success());
    server.wait_for_log("audit records are lost, as they weren't written in time");
    server.wait_for_log("audit records were dropped");
}

/// The record about a changed file must be the first record of the new run.
#[test]
fn a_file_that_was_changed_between_two_runs_is_told_first() {
    let folder = folder_with(&permits());
    let log = new_folder().join("audit.log");
    let (config, _) = settings(&json!({"destinations": [{"type": "file", "path": log, "chain": true}]}));
    let run = || {
        let mut server = Server::start(&folder, &["--audit-config", &config]);
        server.signal("TERM");
        assert!(server.end().success());
        server.log()
    };
    assert!(!run().contains("audit records"));
    let before = std::fs::read_to_string(&log).expect("the log");
    let (cut, _) = before.trim_end().rsplit_once('\n').expect("two lines");
    std::fs::write(&log, format!("{cut}\n")).expect("a file");
    run();
    let text = std::fs::read_to_string(&log).expect("the log");
    let new: Value = serde_json::from_str(text[cut.len() + 1..].lines().next().expect("a line")).expect("JSON");
    assert_eq!(new["type"], "audit_log.file.recover", "{new}");
}

/// Otherwise, a receiver that is down would also cost the file its records.
#[test]
fn a_destination_with_room_gets_the_whole_batch() {
    let receiver = Receiver::new();
    let folder = folder_with(&permits());
    let log = new_folder().join("audit.log");
    let file = json!({"type": "file", "path": log});
    let (config, _) = settings(&json!({"destinations": [receiver.destination("drop"), file]}));
    let server = Server::start(&folder, &["--authzen", "--audit-config", &config]);
    post(&server, "/access/v1/evaluations", &[], &batch(400));
    assert_eq!(decided(&log, 400).len(), 400);
    assert_eq!(server.metric("xacml_audit_omitted_records_total"), 0);
    let (status, state) = health(&server);
    assert_eq!((status, &state["audit_log"]), (200, &json!("ok")), "{state}");
    assert_eq!(state["audit_destinations"]["file"], json!({"failing": false}), "{state}");
}

#[test]
fn the_options_write_to_standard_output() {
    let folder = folder_with(&permits());
    let name = folder.to_str().expect("a name");
    let attribute = format!("{} team", category::SUBJECT);
    for (more, code) in [
        (&["--audit-log", "xml"][..], 2),
        (&["--audit-include", "/decision/subject"], 2),
        (&["--audit-attribute", &attribute], 2),
        (&["--audit-log", "json", "--audit-attribute", "team"], 2),
        (&["--audit-log", "json", "--audit-include", "decision"], 2),
        (&["--audit-log", "json", "--audit-config", "/none"], 2),
        (&["--audit-config", "/none"], 1),
        (&["--audit-log", "json"], 1),
    ] {
        // The server can't listen on this address, so it also ends if the settings are valid.
        let output = run(&[&["--policies", name, "--listen", "192.0.2.1:1", "--insecure-listen"], more].concat(), &[]);
        assert_eq!(output.status.code(), Some(code), "{more:?}: {}", String::from_utf8_lossy(&output.stderr));
    }
    let variables = [
        ("XACML_SERVER_AUDIT_LOG", "json"),
        ("XACML_SERVER_AUDIT_ATTRIBUTE", &*format!("{attribute},{} {SUBJECT_ID}", category::SUBJECT)),
    ];
    let output = run(&["--policies", name, "--listen", "192.0.2.1:1", "--insecure-listen"], &variables);
    let text = String::from_utf8(output.stdout).expect("text");
    let first: Value = serde_json::from_str(text.lines().next().expect("a line")).expect("JSON");
    assert_eq!(first["type"], "server.process.start", "{text}");
    assert!(text.lines().any(|line| line.contains("policy.set.load")), "{text}");
}

/// The values of one request must not use up the memory for the records of other requests.
#[test]
fn values_that_are_too_large_are_left_out_and_named() {
    let folder = folder_with(&permits());
    let more = json!({"attributes": [{"category": category::SUBJECT, "id": "team"}], "queue_bytes": 65536});
    let (config, log) = settings(&more);
    let server = Server::start(&folder, &["--audit-config", &config]);
    let mut request = asks(&["alice"]);
    let values: Vec<String> = (0..200).map(|at| format!("{at}{}", "x".repeat(100))).collect();
    request["Request"]["AccessSubject"][0]["Attribute"][1]["Value"] = json!(values);
    assert_eq!(decide(&server, &request).status, 200);
    let record = &decided(&log, 1)[0];
    assert!(record["decision"].get("input").is_none_or(|input| *input == json!([])), "{record}");
    assert!(record["withheld"].to_string().contains("/decision/input"), "{record}");
}
