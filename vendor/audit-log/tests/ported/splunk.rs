//! Unit tests of Splunk's logging library for Java,
//! <https://github.com/splunk/splunk-library-javalogging>, commit
//! 19a3ea050f0a849365f8eabd54153c885931c016,
//! `src/test/java/HttpEventCollectorUnitTest.java`. Copyright Splunk Inc., Apache License
//! 2.0.
//!
//! The library's three loggers (Log4j, Logback, and Java's own) use the same sender, so
//! each case is only here once. The library's other tests need a running Splunk.

use std::time::Duration;

use audit_log::{AuditLog, Destination, Endpoint, Service, Splunk, Trouble};
use serde_json::{Value, json};

use crate::common::{Folder, LONG, catalog, event, wait};
use crate::server::{Http, Reply, Request, ok};

fn success() -> Reply {
    ok(json!({"text": "Success", "code": 0}))
}

/// Starts a log. The folder has the token file, which is read again before each request, so it must
/// stay as long as the log.
fn start(server: &Http, change: impl FnOnce(Destination) -> Destination) -> (Folder, AuditLog) {
    let folder = Folder::new();
    std::fs::write(folder.path("token"), "TOKEN").unwrap();
    let splunk = Splunk::new(Endpoint::new(server.url("http")), folder.path("token"));
    let short = Duration::from_millis(5);
    let to = Destination::splunk(splunk)
        .linger(Duration::from_millis(50))
        .retry(short, short);
    let log = AuditLog::builder(Service::new("doors", "1"))
        .catalog(catalog())
        .to(change(to))
        .start()
        .unwrap();
    (folder, log)
}

fn events(request: &Request) -> Vec<Value> {
    serde_json::Deserializer::from_str(&request.body)
        .into_iter::<Value>()
        .map(|event| event.unwrap()["event"].clone())
        .collect()
}

fn note(text: &'static str) -> audit_log::Event {
    event(0).detail("note", text)
}

/// `log4j_simple`, `logback_simple`, `java_util_logger_simple`
#[test]
fn simple() {
    let server = Http::new(None, |_, _| success());
    let (_folder, log) = start(&server, |to| to.batch(1, 1));
    log.logger().record(note("hello")).unwrap();
    wait("the event", || log.status().destinations[0].sent == 1);
    let event = events(&server.seen()[0]).remove(0);
    assert_eq!(
        (&event["details"]["note"], &event["severity"]),
        (&json!("hello"), &json!("info"))
    );
}

/// `log4j_simple_with_errorCallback`, `java_util_logger_error_handler`
#[test]
fn error_handler() {
    // Differs: there's no callback. The destination's status has a code for the error,
    // but never the text of the answer.
    let error = json!({"text": "error", "code": 4}).to_string();
    let server = Http::new(None, move |_, _| Reply::Status(403, "", error.clone()));
    let (_folder, log) = start(&server, |to| to);
    log.logger().record(note("hello")).unwrap();
    wait("the error", || log.status().destinations[0].failing);
    assert_eq!(
        log.status().destinations[0].trouble.unwrap().kind,
        Trouble::Unauthorized
    );
    log.shutdown(Duration::from_millis(50));
}

#[test]
fn java_util_logger_resend() {
    let server = Http::new(
        None,
        |number, _| if number == 0 { Reply::Break } else { success() },
    );
    let (_folder, log) = start(&server, |to| to.batch(1, 1));
    log.logger().record(note("hello")).unwrap();
    wait("the event", || log.status().destinations[0].sent == 1);
    let seen = server.seen();
    assert_eq!((seen.len(), events(&seen[0])), (2, events(&seen[1])));
}

#[test]
fn java_util_logger_resend_max_retries() {
    // Differs: the record is sent again until the receiver takes it.
    let server = Http::new(None, |number, _| {
        if number < 10 {
            Reply::Status(503, "", String::new())
        } else {
            success()
        }
    });
    let (_folder, log) = start(&server, |to| to);
    log.logger().record(note("hello")).unwrap();
    wait("the event", || log.status().destinations[0].sent == 1);
    assert_eq!(server.seen().len(), 11);
}

#[test]
fn java_util_logger_batching() {
    let server = Http::new(None, |_, _| success());
    let (_folder, log) = start(&server, |to| to.batch(3, 1 << 20).linger(LONG));
    for text in ["one", "two", "three"] {
        log.logger().record(note(text)).unwrap();
    }
    wait("the batch", || log.status().destinations[0].sent == 3);
    let batch = events(&server.seen()[0]);
    let notes: Vec<_> = batch
        .iter()
        .map(|event| event["details"]["note"].as_str().unwrap())
        .collect();
    assert_eq!(notes, ["one", "two", "three"]);
}

#[test]
fn java_util_logger_batching_default_size() {
    // Differs: the default is 1 MiB instead of 10 KiB.
    let server = Http::new(None, |_, _| success());
    let (_folder, log) = start(&server, |to| to.queue(100_000, 1 << 26));
    let text: &'static str = String::leak("x".repeat(4000));
    for _ in 0..1000 {
        log.logger().record(note(text)).unwrap();
    }
    wait("all", || log.status().destinations[0].sent == 1000);
    assert!(server.seen().len() >= 4);
    assert!(
        server
            .seen()
            .iter()
            .all(|request| events(request).len() <= 270)
    );
}

#[test]
fn java_util_logger_batching_default_interval() {
    // Differs: the default is half a second instead of ten seconds.
    let server = Http::new(None, |_, _| success());
    let folder = Folder::new();
    std::fs::write(folder.path("token"), "TOKEN").unwrap();
    let to = Destination::splunk(Splunk::new(
        Endpoint::new(server.url("http")),
        folder.path("token"),
    ));
    let log = AuditLog::builder(Service::new("doors", "1"))
        .catalog(catalog())
        .to(to)
        .start()
        .unwrap();
    let begun = std::time::Instant::now();
    log.logger().record(note("=|:-)")).unwrap();
    wait("the event", || log.status().destinations[0].sent == 1);
    assert!(begun.elapsed() >= Duration::from_millis(400));
    assert_eq!(events(&server.seen()[0]).len(), 1);
}
