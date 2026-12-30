//! `splunk_output`, with a stand-in that answers as Splunk's documentation describes.

use std::time::Duration;

use audit_log::{AuditLog, Destination, Endpoint, Splunk, Trouble};
use serde_json::{Value, json};

use super::{auditor, builder, markers, numbered, user_create, write};
use crate::common::{Folder, LONG, wait};
use crate::server::{Http, Reply, Request, ok};

const TOKEN: &str = "super-secret-token-abc";

fn splunk(server: &Http, folder: &Folder) -> Destination {
    std::fs::write(folder.path("token"), TOKEN).unwrap();
    let short = Duration::from_millis(5);
    let splunk = Splunk::new(Endpoint::new(server.url("http")), folder.path("token"));
    Destination::splunk(splunk)
        .linger(Duration::from_millis(50))
        .retry(short, short)
}

fn success() -> Reply {
    ok(json!({"text": "Success", "code": 0}))
}

fn code(status: u16, code: u32) -> Reply {
    Reply::Status(
        status,
        "",
        json!({"text": "An error", "code": code}).to_string(),
    )
}

fn envelopes(request: &Request) -> Vec<Value> {
    serde_json::Deserializer::from_str(&request.body)
        .into_iter()
        .map(Result::unwrap)
        .collect()
}

fn give(log: &AuditLog, count: usize) {
    numbered(count)
        .into_iter()
        .for_each(|number| write(&log.logger(), user_create(number)));
}

fn sent(log: &AuditLog, count: u64) {
    wait("the receiver", || {
        log.status().destinations[0].sent == count
    });
}

/// Returns the request that the receiver gets for one event.
fn one() -> Request {
    let (server, folder) = (Http::new(None, |_, _| success()), Folder::new());
    let log = auditor(splunk(&server, &folder));
    give(&log, 1);
    sent(&log, 1);
    server.seen().remove(0)
}

#[test]
fn the_event_endpoint_receives_the_json_envelope() {
    let request = one();
    assert!(request.path.starts_with("/services/collector/event"));
    let envelope = envelopes(&request).remove(0);
    // Differs: the source is the name of the service, and the source type is this
    // crate's default.
    assert_eq!(
        (&envelope["source"], &envelope["host"]),
        (&json!("myapp"), &json!("prod-01"))
    );
    assert_eq!(envelope["event"]["type"], "test.user.create");
    assert!(envelope["sourcetype"].is_string() && envelope["time"].is_number());
}

#[test]
fn concatenated_json_batch_lands_as_separate_indexed_events() {
    let (server, folder) = (Http::new(None, |_, _| success()), Folder::new());
    let log = auditor(splunk(&server, &folder).batch(5, 1 << 20).linger(LONG));
    give(&log, 5);
    sent(&log, 5);
    let events: Vec<Value> = envelopes(&server.seen()[0])
        .into_iter()
        .map(|envelope| envelope["event"].clone())
        .collect();
    assert_eq!(markers(&events), numbered(5));
}

#[test]
fn gzip_compression_is_on_by_default() {
    assert_eq!(one().header("content-encoding"), Some("gzip"));
}

#[test]
fn auth_header_uses_the_splunk_scheme_not_bearer() {
    assert_eq!(
        one().header("authorization"),
        Some("Splunk super-secret-token-abc")
    );
}

#[test]
fn user_agent_header_is_sent_with_every_request() {
    assert!(
        one()
            .header("user-agent")
            .unwrap()
            .starts_with("audit-log/")
    );
}

#[test]
fn hec_retryable_code_retries_with_backoff() {
    for (status, number) in [(503, 9), (500, 8)] {
        let server = Http::new(None, move |request, _| {
            if request < 2 {
                code(status, number)
            } else {
                success()
            }
        });
        let folder = Folder::new();
        let log = auditor(splunk(&server, &folder));
        give(&log, 1);
        sent(&log, 1);
        assert_eq!(server.seen().len(), 3, "{number}");
    }
}

#[test]
fn hec_stop_and_alert_code_stops_the_output() {
    // Differs: the status shows the error, and the request is sent again. After the
    // token or the index is corrected, no restart is needed.
    for (status, number, trouble) in [(403, 4, Trouble::Unauthorized), (400, 7, Trouble::Settings)]
    {
        let server = Http::new(None, move |request, _| {
            if request < 2 {
                code(status, number)
            } else {
                success()
            }
        });
        let folder = Folder::new();
        let log = auditor(splunk(&server, &folder));
        give(&log, 1);
        sent(&log, 1);
        let state = log.status().destinations.remove(0);
        assert_eq!((state.trouble.unwrap().kind, state.refused), (trouble, 0));
    }
}

#[test]
fn hec_code_24_surfaces_as_a_capacity_warning_metric_not_an_error() {
    // Differs: there's no metric for Splunk's queue.
    let (server, folder) = (Http::new(None, |_, _| code(200, 24)), Folder::new());
    let log = auditor(splunk(&server, &folder));
    give(&log, 1);
    sent(&log, 1);
    let state = log.status().destinations.remove(0);
    assert_eq!(
        (server.seen().len(), state.dropped, state.failing),
        (1, 0, false)
    );
}

#[test]
fn http_413_drops_the_batch_and_increments_the_drop_metric() {
    // Differs: the batch is halved until each part fits. Only a record that is too large
    // by itself is refused.
    let server = Http::new(None, |_, request| {
        if envelopes(request).len() > 2 {
            code(413, 0)
        } else {
            success()
        }
    });
    let folder = Folder::new();
    let log = auditor(splunk(&server, &folder));
    give(&log, 8);
    sent(&log, 8);
    assert_eq!(log.status().destinations[0].refused, 0);

    let server = Http::new(None, |_, _| code(413, 0));
    let log = auditor(splunk(&server, &folder));
    give(&log, 1);
    wait("the refusal", || log.status().destinations[0].refused == 1);
}

#[test]
fn https_is_required_unless_allow_insecure_http_is_true() {
    let folder = Folder::new();
    std::fs::write(folder.path("token"), TOKEN).unwrap();
    let splunk = Splunk::new(
        Endpoint::new("http://splunk.test:8088"),
        folder.path("token"),
    );
    assert!(builder().to(Destination::splunk(splunk)).start().is_err());
}

#[test]
fn token_is_never_logged_or_surfaced_in_errors() {
    let (server, folder) = (Http::new(None, |_, _| code(403, 4)), Folder::new());
    let destination = splunk(&server, &folder);
    let shown = format!("{destination:?}");
    let log = auditor(destination);
    give(&log, 1);
    wait("the failure", || log.status().destinations[0].failing);
    assert!(!format!("{shown} {:?}", log.status()).contains("super-secret"));
    log.shutdown(Duration::from_millis(50));
}

#[test]
fn close_flushes_the_remaining_batch_before_returning() {
    let (server, folder) = (Http::new(None, |_, _| success()), Folder::new());
    let log = auditor(splunk(&server, &folder).batch(100, 1 << 20).linger(LONG));
    give(&log, 5);
    assert_eq!(log.shutdown(LONG).records, 0);
    assert_eq!(envelopes(&server.seen()[0]).len(), 5);
}

#[test]
fn ack_mode_best_effort_sends_the_channel_header_on_every_hec_post() {
    // Differs: the channel is a parameter of the URL, which Splunk's documentation also
    // describes. It's always sent, because only Splunk's answer shows whether the token
    // uses acknowledgments.
    let request = one();
    let channel = request.path.split_once("channel=").unwrap().1;
    assert_eq!(
        channel.split('-').map(str::len).collect::<Vec<_>>(),
        [8, 4, 4, 4, 12]
    );
}

/// Returns a server that uses the number of each request as the ID of its
/// acknowledgment.
fn acknowledges(confirmed: impl Fn(usize) -> bool + Send + 'static) -> Http {
    Http::new(None, move |number, request| {
        if request.path.contains("/ack") {
            let asked = request.json()["acks"][0].clone();
            return ok(json!({"acks": {asked.to_string(): confirmed(number)}}));
        }
        ok(json!({"text": "Success", "code": 0, "ackId": number}))
    })
}

#[test]
fn ack_mode_required_blocks_buffer_progress_until_ack_positive() {
    let (server, folder) = (acknowledges(|number| number >= 3), Folder::new());
    let log = auditor(splunk(&server, &folder));
    give(&log, 1);
    wait("the first question", || server.seen().len() >= 2);
    assert_eq!(log.status().destinations[0].sent, 0);
    sent(&log, 1);
}

#[test]
fn ack_mode_required_with_full_buffer_drops_new_events_with_metric() {
    let (server, folder) = (acknowledges(|_| false), Folder::new());
    let log = auditor(splunk(&server, &folder).queue(10, 1 << 20).batch(1, 1));
    give(&log, 200);
    wait("the drops", || log.status().destinations[0].dropped > 0);
    log.shutdown(Duration::from_millis(50));
}
