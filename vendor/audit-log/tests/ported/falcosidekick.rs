//! Bulk requests that Elasticsearch accepts in part, from falcosidekick,
//! <https://github.com/falcosecurity/falcosidekick>, commit
//! 84c0f1da4ef33a2f14f42cc8bf7450297927043d, `internal/outputs/elasticsearch/bulk_test.go`
//! and `output_test.go`. Copyright (C) 2026 The Falco Authors, Apache License 2.0.
//!
//! Not ported: dated indexes, pipelines, and flattened fields, because this crate writes
//! to a data stream; the health check; and basic authentication in addition to an API key.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use audit_log::{AuditLog, Destination, Elasticsearch, Endpoint, Service};
use serde_json::{Value, json};

use crate::common::{LONG, builder, catalog, event, wait};
use crate::server::{Http, Reply, Request, ok};

fn start(server: &Http, records: usize) -> AuditLog {
    let to = Destination::elasticsearch(
        Elasticsearch::new(Endpoint::new(server.url("http"))).data_stream("logs-falco-default"),
    );
    let short = Duration::from_millis(5);
    // A batch is sent once it has all records.
    let to = to.batch(records, 1 << 20).linger(LONG).retry(short, short);
    AuditLog::builder(Service::new("doors", "1"))
        .catalog(catalog())
        .to(to)
        .start()
        .unwrap()
}

fn give(log: &AuditLog, records: usize) {
    (0..records).for_each(|number| assert!(log.logger().record(event(number as i64)).is_ok()));
}

/// Returns the ID and the document of each action.
fn actions(request: &Request) -> Vec<(String, Value)> {
    let lines: Vec<Value> = request
        .body
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let pairs = lines.as_chunks::<2>().0.iter();
    pairs
        .map(|[action, document]| {
            (
                action["create"]["_id"].as_str().unwrap().to_owned(),
                document.clone(),
            )
        })
        .collect()
}

fn created(request: &Request) -> Reply {
    let items = vec![json!({"create": {"status": 201}}); actions(request).len()];
    ok(json!({"errors": false, "items": items}))
}

/// Sends records to a server that gives this answer first. Returns how many records are
/// refused, and the positions of those that are sent again.
fn parse(body: &'static str, records: usize) -> (u64, Vec<usize>) {
    let server = Http::new(None, move |number, request| {
        if number == 0 {
            ok(body)
        } else {
            created(request)
        }
    });
    let log = start(&server, records);
    give(&log, records);
    wait("the end", || {
        let state = &log.status().destinations[0];
        state.sent + state.refused >= records as u64
    });
    let refused = log.status().destinations[0].refused;
    log.shutdown(LONG);
    let seen = server.seen();
    let ids = |request: &Request| {
        actions(request)
            .into_iter()
            .map(|(id, _)| id)
            .collect::<Vec<_>>()
    };
    let first = ids(&seen[0]);
    assert_eq!(first.len(), records);
    let again = seen[1..]
        .iter()
        .flat_map(ids)
        // Leaves out the drop report, which isn't one of the first records.
        .filter_map(|id| first.iter().position(|one| *one == id))
        .collect();
    (refused, again)
}

macro_rules! items {
    ($errors:literal $(, $item:ident)*) => {
        concat!("{\"errors\":", $errors, ",\"items\":[", items!(@list $($item),*), "]}")
    };
    (@list) => { "" };
    (@list $item:ident) => { items!(@$item) };
    (@list $item:ident, $($rest:ident),+) => { concat!(items!(@$item), ",", items!(@list $($rest),+)) };
    (@created) => { r#"{"create":{"status":201}}"# };
    (@conflict) => { r#"{"create":{"status":409,"error":{"type":"version_conflict_engine_exception"}}}"# };
    (@mapping) => { r#"{"create":{"status":400,"error":{"type":"document_parsing_exception"}}}"# };
    (@throttled) => { r#"{"create":{"status":429,"error":{"type":"es_rejected_execution_exception"}}}"# };
    (@server) => { r#"{"create":{"status":503,"error":{"type":"unavailable_shards_exception"}}}"# };
    (@other409) => { r#"{"create":{"status":409,"error":{"type":"other_exception"}}}"# };
    (@no_create) => { r#"{"index":{"status":201}}"# };
}

#[test]
fn parse_bulk_response_accounts_for_every_item() {
    let cases: [(&str, &'static str, usize, u64, &[usize]); 16] = [
        ("all created", items!("false", created, created), 2, 0, &[]),
        (
            "already indexed",
            items!("true", conflict, conflict),
            2,
            0,
            &[],
        ),
        (
            "created and already indexed",
            items!("true", created, conflict),
            2,
            0,
            &[],
        ),
        (
            "mapping failure rejected",
            items!("true", created, mapping, created),
            3,
            1,
            &[],
        ),
        (
            "created, mapping, throttled, existing",
            items!("true", created, mapping, throttled, conflict),
            4,
            1,
            &[2],
        ),
        (
            "throttled retried",
            items!("true", throttled, conflict),
            2,
            0,
            &[0],
        ),
        (
            "server error retried",
            items!("true", created, server),
            2,
            0,
            &[1],
        ),
        (
            "mapping and throttled, nothing delivered",
            items!("true", mapping, throttled),
            2,
            1,
            &[1],
        ),
        (
            "every item rejected fails the batch",
            items!("true", mapping, mapping),
            2,
            2,
            &[],
        ),
        (
            "every item throttled retries the batch",
            items!("true", throttled, throttled),
            2,
            0,
            &[0, 1],
        ),
        (
            "conflict of another type retried",
            items!("true", other409),
            1,
            0,
            &[0],
        ),
        (
            "item without create retried",
            items!("true", created, no_create),
            2,
            0,
            &[1],
        ),
        // Differs: the item says that the document was created.
        (
            "errors flag hidden",
            "{\"items\":[{\"create\":{\"status\":201}}]}",
            1,
            0,
            &[],
        ),
        // Differs in both cases: `errors: false` means that every action succeeded,
        // whatever `items` has.
        ("missing items", "{\"errors\":false}", 1, 0, &[]),
        ("short items", items!("false", created), 2, 0, &[]),
        ("empty body", "", 1, 0, &[0]),
    ];
    for (name, body, records, refused, again) in cases {
        assert_eq!(parse(body, records), (refused, again.to_vec()), "{name}");
    }
    // An additional case: there are fewer items than records, and an action failed.
    assert_eq!(parse(items!("true", created), 2), (0, vec![0, 1]));
}

/// The server creates documents as Elasticsearch does: a second document with the same ID
/// is a conflict.
#[test]
fn send_batch_retry_indexes_each_event_once() {
    let stored: Arc<Mutex<BTreeMap<String, usize>>> = Arc::default();
    let store = Arc::clone(&stored);
    let server = Http::new(None, move |number, request| {
        let one = |(place, (id, _)): (usize, (String, Value))| {
            let mut stored = store.lock().unwrap();
            if number == 0 && place == 1 {
                return json!({"create": {"status": 429, "error": {"type": "es_rejected_execution_exception"}}});
            }
            if stored.contains_key(&id) {
                return json!({"create": {"status": 409, "error": {"type": "version_conflict_engine_exception"}}});
            }
            *stored.entry(id).or_default() += 1;
            json!({"create": {"status": 201}})
        };
        let items: Vec<Value> = actions(request).into_iter().enumerate().map(one).collect();
        // The second answer is lost completely.
        if number == 1 {
            Reply::Break
        } else {
            ok(json!({"errors": true, "items": items}))
        }
    });
    let log = start(&server, 3);
    give(&log, 3);
    wait("the end", || log.status().destinations[0].sent == 3);
    assert_eq!(
        stored.lock().unwrap().values().copied().collect::<Vec<_>>(),
        [1, 1, 1]
    );
}

#[test]
fn send_batch_uses_create_action_and_bulk_body_is_exact_ndjson() {
    let server = Http::new(None, |_, request| created(request));
    let log = start(&server, 3);
    give(&log, 3);
    wait("the end", || log.status().destinations[0].sent == 3);
    let request = server.seen().remove(0);
    let lines: Vec<&str> = request.body.lines().collect();
    assert_eq!((lines.len(), request.body.ends_with('\n')), (6, true));
    for (action, document) in lines
        .as_chunks::<2>()
        .0
        .iter()
        .map(|[action, document]| (action, document))
    {
        let document: Value = serde_json::from_str(document).unwrap();
        // Differs: the ID is followed by a part of the document's hash.
        let start = format!(
            "{{\"create\":{{\"_id\":\"{}-",
            document["event"]["id"].as_str().unwrap()
        );
        assert!(
            action.starts_with(&start) && action.ends_with("\"}}"),
            "{action}"
        );
        assert!(document["@timestamp"].is_string());
    }
    // Differs: the data stream is in the path, not in each action.
    assert!(
        request.path.starts_with("/logs-falco-default/_bulk?"),
        "{}",
        request.path
    );
    assert!(request.path.contains("filter_path="));
}

#[test]
fn send_batch_safe_error_logs() {
    let secret = r#"{"errors":true,"items":[{"create":{"status":429,"error":{"type":"TYPE_SECRET","reason":"REASON_SECRET"}}}]}"#;
    let server = Http::new(None, move |number, request| {
        if number == 0 {
            ok(secret)
        } else {
            created(request)
        }
    });
    let log = start(&server, 1);
    give(&log, 1);
    wait("the end", || log.status().destinations[0].sent == 1);
    assert!(!format!("{:?}", log.status()).contains("SECRET"));
}

#[test]
fn elasticsearch_api_key_validation() {
    let folder = crate::common::Folder::new();
    std::fs::write(folder.path("key"), "k\nX-Injected: 1").unwrap();
    let to =
        Elasticsearch::new(Endpoint::new("http://localhost:1")).api_key_file(folder.path("key"));
    let error = builder()
        .to(Destination::elasticsearch(to))
        .start()
        .unwrap_err()
        .to_string();
    assert!(!error.contains("Injected"), "{error}");
}
