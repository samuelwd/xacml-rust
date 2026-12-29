//! What goes over HTTP, and what happens when the receiver is slow, dead, or wrong.

use std::fs;
use std::sync::Mutex;
use std::time::Duration;

use audit_log::{AuditLog, Destination, Endpoint, Service, StartError, Trouble};
use serde_json::Value;

use crate::common::{Folder, LONG, builder, catalog, event, records, wait};
use crate::server::{Certificates, Http, Reply, Request, ok};

/// Short waits, and all that is there in one batch.
pub fn quick(destination: Destination) -> Destination {
    let short = Duration::from_millis(2);
    destination
        .linger(Duration::from_millis(100))
        .retry(short, short * 4)
}

pub fn start(destination: Destination) -> AuditLog {
    start_as_it_is(quick(destination))
}

/// All of so many records go in one batch, however slowly they come.
pub fn start_batch(destination: Destination, records: usize) -> AuditLog {
    start_as_it_is(quick(destination).batch(records, 1 << 20).linger(LONG))
}

fn start_as_it_is(destination: Destination) -> AuditLog {
    let service = Service::new("doors", "1.2.3")
        .host("node-1")
        .instance("pod-7")
        .label("region", "eu-1");
    AuditLog::builder(service)
        .catalog(catalog())
        .to(destination)
        .start()
        .unwrap()
}

pub fn give(log: &AuditLog, count: i64) {
    for number in 0..count {
        log.logger().record(event(number)).unwrap();
    }
}

pub fn numbers<'v>(records: impl IntoIterator<Item = &'v Value>) -> Vec<i64> {
    records
        .into_iter()
        .map(|record| record["details"]["number"].as_i64().unwrap())
        .collect()
}

fn array(request: &Request) -> Vec<i64> {
    numbers(request.json().as_array().unwrap())
}

#[test]
fn records_as_an_array_and_as_lines() {
    let server = Http::new(None, |_, _| ok(""));
    let endpoint =
        || Endpoint::new(format!("{}/in?source=a", server.url("http"))).header("x-tenant", "t1");
    let log = start_batch(Destination::http(endpoint()), 3);
    give(&log, 3);
    assert_eq!(log.shutdown(LONG).records, 0);
    let request = server.seen().remove(0);
    assert_eq!(
        (request.path.as_str(), array(&request)),
        ("/in?source=a", vec![0, 1, 2])
    );
    assert_eq!(request.header("content-type"), Some("application/json"));
    assert_eq!(
        (
            request.header("x-tenant"),
            request.header("content-encoding")
        ),
        (Some("t1"), None)
    );

    let log = start_batch(Destination::http_lines(endpoint().gzip(true)), 2);
    give(&log, 2);
    log.shutdown(LONG);
    let request = server.seen().remove(1);
    let lines: Vec<Value> = request
        .body
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(numbers(&lines), [0, 1]);
    assert_eq!(request.header("content-type"), Some("application/x-ndjson"));
}

#[cfg(feature = "decision")]
#[test]
fn a_decision_log_service_of_opa_gets_the_same_request() {
    use audit_log::{Catalog, Decision, Effect, Event, decision_server_events};
    let recorded: Value =
        serde_json::from_str(include_str!("../fixtures/opa/uploads.json")).unwrap();
    let server = Http::new(None, |_, _| Reply::Status(204, "", String::new()));
    let log = AuditLog::builder(Service::new("pdp", "1"))
        .catalog(Catalog::new(decision_server_events()).unwrap())
        .to(quick(Destination::opa(Endpoint::new(format!(
            "{}/base",
            server.url("http")
        )))))
        .start()
        .unwrap();
    log.logger()
        .record(Event::decision(
            Decision::new(Effect::Permit).path("app/authz/allow"),
        ))
        .unwrap();
    log.shutdown(LONG);
    let (ours, opa) = (server.seen().remove(0), &recorded[0]);
    assert_eq!(ours.path, opa["path"].as_str().unwrap());
    for name in ["content-type", "content-encoding"] {
        assert_eq!(ours.header(name), opa["headers"][name].as_str(), "{name}");
    }
    let event = &ours.json()[0];
    assert_eq!(
        (&event["path"], &event["result"]),
        (&"app/authz/allow".into(), &true.into())
    );
}

#[test]
fn every_answer_that_is_no_success() {
    let other = Http::new(None, |_, _| ok(""));
    let location: &'static str = format!("location: {}/\r\n", other.url("http")).leak();
    let cases = [
        (
            Reply::Status(302, location, String::new()),
            Trouble::Redirect,
        ),
        (
            Reply::Status(401, "", "secret text".to_owned()),
            Trouble::Unauthorized,
        ),
        (Reply::Status(404, "", String::new()), Trouble::Settings),
        (
            Reply::Status(429, "retry-after: 0\r\n", String::new()),
            Trouble::Busy,
        ),
        (Reply::Status(503, "", String::new()), Trouble::Busy),
        (Reply::Status(500, "", String::new()), Trouble::Busy),
        (Reply::Break, Trouble::Connect),
        (Reply::Hang, Trouble::Timeout),
        (Reply::Raw("SMTP ready\r\n\r\n"), Trouble::Answer),
        (
            Reply::Raw("HTTP/1.1 200 OK\r\ncontent-length: 10\r\n\r\nabc"),
            Trouble::Answer,
        ),
    ];
    for (index, (reply, expected)) in cases.into_iter().enumerate() {
        let mut reply = Some(reply);
        let server = Http::new(None, move |_, _| reply.take().unwrap_or_else(|| ok("")));
        let mut destination = Destination::http(Endpoint::new(server.url("http")));
        if expected == Trouble::Timeout {
            destination = destination.timeout(Duration::from_millis(1500));
        }
        let log = start_batch(destination, 2);
        give(&log, 2);
        wait("both", || log.status().destinations[0].sent == 2);
        let status = log.status().destinations.remove(0);
        assert_eq!(
            status.trouble.map(|trouble| trouble.kind),
            Some(expected),
            "case {index}"
        );
        assert_eq!((status.refused, status.failing), (0, false));
        let seen = server.seen();
        assert_eq!(
            (seen.len(), array(&seen[1])),
            (2, vec![0, 1]),
            "case {index}"
        );
        log.shutdown(LONG);
    }
    assert!(other.seen().is_empty(), "it followed a redirect");
}

#[test]
fn a_record_that_a_filter_blocks_holds_up_no_other() {
    // A web application firewall or a proxy in front of the receiver, over one record alone.
    for status in [302, 403, 404, 500, 502, 503, 507, 520, 0] {
        let server = Http::new(None, move |_, request| {
            if !request.body.contains("<script>") {
                ok("")
            } else if status == 0 {
                Reply::Break
            } else {
                Reply::Status(status, "", String::new())
            }
        });
        let folder = Folder::new();
        let destination = Destination::http(Endpoint::new(server.url("http")));
        let log = start(
            destination
                .linger(Duration::ZERO)
                .refused_records(folder.path("refused"), 1 << 20),
        );
        let bad = event(0).request_id("<script>alert(1)</script>");
        log.logger().record(bad).unwrap();
        let mut given = 0;
        wait("the refusal", || {
            give(&log, 1);
            given += 1;
            log.status().destinations[0].refused == 1
        });
        assert_eq!(log.shutdown(LONG).records, 0);
        assert_eq!(records(&folder.path("refused")).len(), 1);
        let good = server
            .seen()
            .into_iter()
            .filter(|seen| !seen.body.contains("<script>"));
        let taken: usize = good.map(|request| array(&request).len()).sum();
        assert_eq!(taken, given, "status {status}");
    }
}

#[test]
fn as_long_as_retry_after_says() {
    let server = Http::new(None, |number, _| match number {
        0 => Reply::Status(429, "retry-after: 1\r\n", String::new()),
        _ => ok(""),
    });
    let log = start(Destination::http(Endpoint::new(server.url("http"))));
    let begun = std::time::Instant::now();
    give(&log, 1);
    wait("delivery", || log.status().destinations[0].sent == 1);
    assert!(begun.elapsed() >= Duration::from_secs(1));
    log.shutdown(LONG);
}

#[test]
fn a_batch_that_is_too_large_or_has_a_bad_record() {
    let server = Http::new(None, |_, request| match array(request) {
        numbers if numbers.contains(&5) => Reply::Status(400, "", String::new()),
        numbers if numbers.len() > 4 => Reply::Status(413, "", String::new()),
        _ => ok(""),
    });
    let folder = Folder::new();
    let refused = folder.path("refused.jsonl");
    let log = start(
        Destination::http(Endpoint::new(server.url("http"))).refused_records(&refused, 1 << 20),
    );
    give(&log, 20);
    assert_eq!(log.shutdown(LONG).records, 0);
    let taken: Vec<_> = server
        .seen()
        .iter()
        .map(array)
        .filter(|all| all.len() <= 4 && !all.contains(&5))
        .collect();
    let expected: Vec<_> = (0..20).filter(|number| *number != 5).collect();
    assert_eq!(taken.concat(), expected);
    assert_eq!(records(&refused).len(), 1);
}

#[test]
fn a_receiver_that_is_not_there() {
    let log = start(Destination::http(Endpoint::new("http://127.0.0.1:1/")));
    give(&log, 3);
    wait("the failure", || log.status().destinations[0].failing);
    assert_eq!(
        log.status().destinations[0].trouble.unwrap().kind,
        Trouble::Connect
    );
    assert_eq!(log.shutdown(Duration::from_millis(300)).records, 3);
}

/// Keeps everything that the HTTP library writes to `log`.
struct Lines(Mutex<String>);

static LINES: Lines = Lines(Mutex::new(String::new()));

impl log::Log for Lines {
    fn enabled(&self, _: &log::Metadata<'_>) -> bool {
        true
    }

    fn log(&self, record: &log::Record<'_>) {
        *self.0.lock().unwrap() += &format!("{}\n", record.args());
    }

    fn flush(&self) {}
}

#[test]
fn credentials_come_from_files_and_stay_out_of_every_text() {
    log::set_logger(&LINES).unwrap();
    log::set_max_level(log::LevelFilter::Trace);
    let folder = Folder::new();
    let (token, basic) = (folder.path("token"), folder.path("basic"));
    fs::write(&token, "first-t0ken\n").unwrap();
    fs::write(&basic, "user:passw0rd").unwrap();
    let server = Http::new(None, |_, _| ok(""));
    let endpoint = Endpoint::new(format!("{}/in?key=in-the-url", server.url("http")))
        .header_file("x-api-key", &token)
        .basic_file(&basic);
    let text = format!("{endpoint:?}");
    let log = start(Destination::http(endpoint));
    give(&log, 1);
    wait("the first", || log.status().destinations[0].sent == 1);
    fs::write(&token, "second-t0ken").unwrap();
    give(&log, 1);
    wait("the second", || log.status().destinations[0].sent == 2);
    let seen = server.seen();
    assert_eq!(seen[0].path, "/in?key=in-the-url");
    assert_eq!(seen[0].header("x-api-key"), Some("first-t0ken"));
    assert_eq!(seen[1].header("x-api-key"), Some("second-t0ken"));
    assert_eq!(
        seen[0].header("authorization"),
        Some("Basic dXNlcjpwYXNzdzByZA==")
    );

    // One that is gone is told, and the records wait.
    fs::remove_file(&token).unwrap();
    give(&log, 1);
    wait("the failure", || log.status().destinations[0].failing);
    assert_eq!(
        log.status().destinations[0].trouble.unwrap().kind,
        Trouble::Credential
    );
    fs::write(&token, "third-t0ken").unwrap();
    let status = format!("{:?}", log.status());
    log.shutdown(LONG);
    assert_eq!(server.seen()[2].header("x-api-key"), Some("third-t0ken"));

    let lines = LINES.0.lock().unwrap().clone();
    assert!(lines.contains("POST"), "the library wrote nothing");
    // The library writes the bytes that it sends, 16 on a line.
    let bytes: String = lines
        .lines()
        .filter_map(|line| line.get(line.len().checked_sub(16)?..))
        .collect();
    assert!(bytes.contains("user-agent"), "{bytes}");
    for text in [text, status, lines, bytes] {
        for secret in ["t0ken", "passw0rd", "dXNlcjpwYXNzdzByZA", "in-the-url"] {
            assert!(!text.contains(secret), "a credential is in a text");
        }
    }
}

#[test]
fn certificates_are_verified() {
    let own = Certificates::new();
    let strangers = Certificates::new();
    let trouble = |server: &Http, ca: Option<&Certificates>| {
        let mut endpoint = Endpoint::new(server.url("https"));
        if let Some(ca) = ca {
            endpoint = endpoint.ca_file(ca.path("ca.pem"));
        }
        let log = start(Destination::http(endpoint));
        give(&log, 1);
        wait("an end", || {
            log.status().destinations[0].sent == 1 || log.status().destinations[0].failing
        });
        let status = log.status().destinations.remove(0);
        log.shutdown(Duration::from_millis(100));
        status.trouble.map(|trouble| trouble.kind)
    };
    let right = Http::new(Some(own.server("localhost", false)), |_, _| ok(""));
    assert_eq!(trouble(&right, Some(&own)), None);
    assert_eq!(right.seen().len(), 1);
    // Another authority, and another name.
    assert_eq!(trouble(&right, Some(&strangers)), Some(Trouble::Tls));
    let wrong = Http::new(Some(own.server("other.example", false)), |_, _| ok(""));
    assert_eq!(trouble(&wrong, Some(&own)), Some(Trouble::Tls));
    // One that speaks no TLS.
    let plain = Http::new(None, |_, _| ok(""));
    assert!(trouble(&plain, Some(&own)).is_some());
    assert_eq!(
        right.seen().len() + wrong.seen().len() + plain.seen().len(),
        1
    );
}

#[test]
fn a_client_certificate() {
    let certificates = Certificates::new();
    certificates.issue("client", "pdp.example");
    let server = Http::new(Some(certificates.server("localhost", true)), |_, _| ok(""));
    let endpoint = || Endpoint::new(server.url("https")).ca_file(certificates.path("ca.pem"));
    let with = |key: &str| {
        endpoint().client_certificate(
            certificates.path("client.pem"),
            certificates.path(&format!("{key}.key")),
        )
    };
    let log = start(Destination::http(with("client")));
    give(&log, 1);
    wait("delivery", || log.status().destinations[0].sent == 1);
    log.shutdown(LONG);

    let log = start(Destination::http(endpoint()));
    give(&log, 1);
    wait("the refusal", || log.status().destinations[0].failing);
    log.shutdown(Duration::from_millis(100));
    assert_eq!(server.seen().len(), 1);

    // The key of another certificate.
    certificates.issue("other", "other.example");
    let mixed = builder().to(Destination::http(with("other"))).start();
    assert!(matches!(mixed, Err(StartError::Settings(..))), "{mixed:?}");
}

#[test]
fn an_answer_that_comes_byte_by_byte_ends_in_time() {
    use std::io::{Read as _, Write as _};
    let address = crate::server::listen(None, |mut stream| {
        let _ = stream.read(&mut [0; 4096]);
        let _ = stream.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 100000\r\n\r\n");
        while stream.write_all(b"x").is_ok() {
            std::thread::sleep(Duration::from_millis(20));
        }
    });
    let endpoint = Endpoint::new(format!("http://{address}"));
    let log = start(Destination::http(endpoint).timeout(Duration::from_millis(300)));
    give(&log, 1);
    wait("the end", || log.status().destinations[0].trouble.is_some());
    assert_eq!(log.status().destinations[0].sent, 0);
    log.shutdown(Duration::from_millis(100));
}
