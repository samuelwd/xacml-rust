//! Tests of Elasticsearch, OTLP, and Splunk, with stand-ins that answer as the
//! documentation of each describes.

use std::fs;
use std::time::Duration;

use audit_log::{Destination, Elasticsearch, Endpoint, Format, Splunk, StartError, Trouble};
use serde_json::{Value, json};

use crate::common::{Folder, LONG, builder, records, wait};
use crate::server::{Http, Reply, give, numbers, ok, start, start_batch};

#[test]
fn elasticsearch_takes_each_document_or_not() {
    let server = Http::new(None, |number, request| {
        let actions = request.body.lines().count() / 2;
        let statuses = if number == 0 {
            vec![201, 409, 400, 429, 503]
        } else {
            vec![201; actions]
        };
        let items: Vec<_> = statuses
            .iter()
            .map(|status| json!({"create": {"status": status}}))
            .collect();
        ok(json!({"errors": number == 0, "items": items}))
    });
    let folder = Folder::new();
    fs::write(folder.path("key"), "a2V5OnZhbHVl").unwrap();
    let elastic =
        Elasticsearch::new(Endpoint::new(server.url("http"))).api_key_file(folder.path("key"));
    let destination = Destination::elasticsearch(elastic.data_stream("logs-doors-test"));
    let log = start_batch(
        destination.refused_records(folder.path("refused"), 1 << 20),
        5,
    );
    give(&log, 5);
    wait("the rest", || log.status().destinations[0].sent == 4);
    assert_eq!(log.status().destinations[0].refused, 1);
    log.shutdown(LONG);

    let seen = server.seen();
    assert_eq!(
        seen[0].path,
        "/logs-doors-test/_bulk?filter_path=errors,items.*.status,items.*.error.type"
    );
    assert_eq!(seen[0].header("authorization"), Some("ApiKey a2V5OnZhbHVl"));
    let lines: Vec<Value> = seen[0]
        .body
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let ids: Vec<&str> = lines
        .iter()
        .filter_map(|line| line["create"]["_id"].as_str())
        .collect();
    let id = lines[1]["event"]["id"].as_str().unwrap();
    assert!(ids[0].strip_prefix(id).is_some_and(|hash| hash.len() == 17));
    assert!(lines[1]["@timestamp"].is_string());
    // Only the two documents with the answer "busy" are sent again.
    let again: Vec<Value> = seen[1]
        .body
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(again, lines[6..]);
    let refused = records(&folder.path("refused"));
    assert!(ids[2].starts_with(refused[0]["id"].as_str().unwrap()));
}

#[test]
fn elasticsearch_goes_on_without_a_document_that_always_fails() {
    // After a 503, the document isn't refused, because the part of the index that
    // it belongs to is unavailable.
    for (status, is_refused) in [(500, true), (403, true), (503, false)] {
        let server = Http::new(None, move |_, request| {
            let documents = request.body.lines().skip(1).step_by(2);
            let items: Vec<_> = documents
                .map(|line| {
                    let bad = line.contains("\"number\":3}");
                    json!({"create": {"status": if bad { status } else { 201 }}})
                })
                .collect();
            let errors = items.iter().any(|item| item["create"]["status"] != 201);
            ok(json!({"errors": errors, "items": items}))
        });
        let elastic = Elasticsearch::new(Endpoint::new(server.url("http")));
        let log = start_batch(Destination::elasticsearch(elastic), 5);
        give(&log, 5);
        wait("the others", || log.status().destinations[0].sent == 4);
        for round in 1..=30 {
            for number in 100..105 {
                let event = crate::common::event(number);
                log.logger().record(event).unwrap();
            }
            // Once a document is refused, there's also a drop report.
            wait("the others", || {
                log.status().destinations[0].sent >= 4 + 5 * round
            });
            // This is enough time for the next attempt with the document.
            std::thread::sleep(Duration::from_millis(10));
        }
        let status = log.status().destinations.remove(0);
        assert_eq!(status.refused, u64::from(is_refused), "{status:?}");
        if !is_refused {
            assert_eq!(status.waiting, 1, "{status:?}");
        }
        log.shutdown(Duration::from_millis(100));
    }
}

#[test]
fn an_answer_that_is_too_long_is_not_read() {
    let server = Http::new(None, |_, _| {
        ok(json!({"errors": false, "items": [], "padding": "x".repeat(1 << 20)}))
    });
    let elastic = Elasticsearch::new(Endpoint::new(server.url("http")));
    let log = start(Destination::elasticsearch(elastic));
    give(&log, 1);
    wait("the trouble", || {
        log.status().destinations[0].trouble.is_some()
    });
    let status = log.status().destinations.remove(0);
    let trouble = status.trouble.map(|trouble| trouble.kind);
    assert_eq!((status.sent, trouble), (0, Some(Trouble::Answer)));
    log.shutdown(Duration::from_millis(100));
}

#[test]
fn elasticsearch_keeps_two_records_with_one_id() {
    // A cluster also answers with 409 if a document with the same ID exists.
    let mut there = std::collections::HashSet::new();
    let server = Http::new(None, move |_, request| {
        let lines: Vec<&str> = request.body.lines().collect();
        let items: Vec<_> = lines
            .chunks(2)
            .map(|pair| {
                let action: Value = serde_json::from_str(pair[0]).unwrap();
                let new = there.insert(action["create"]["_id"].to_string());
                json!({"create": {"status": if new { 201 } else { 409 }}})
            })
            .collect();
        let errors = items.iter().any(|item| item["create"]["status"] == 409);
        ok(json!({"errors": errors, "items": items}))
    });
    let elastic = Elasticsearch::new(Endpoint::new(server.url("http")));
    let log = start(Destination::elasticsearch(elastic));
    // The application takes the ID from its caller.
    let id = audit_log::RecordId::from_bytes([7; 16]);
    for number in [1, 2] {
        log.logger()
            .record(crate::common::event(number).id(id))
            .unwrap();
    }
    wait("both", || log.status().destinations[0].sent == 2);
    log.shutdown(LONG);
    let ids: std::collections::HashSet<String> = server
        .seen()
        .iter()
        .flat_map(|request| {
            let lines: Vec<String> = request.body.lines().step_by(2).map(str::to_owned).collect();
            lines
        })
        .collect();
    assert_eq!(ids.len(), 2, "{ids:?}");
}

#[test]
fn a_page_of_a_proxy_is_no_receipt() {
    for body in ["<html>Sign in</html>", "[]", "\"ok\""] {
        let folder = Folder::new();
        let server = Http::new(None, move |number, request| match number {
            0 | 1 => ok(body),
            _ if request.path == "/v1/logs" => ok(""),
            _ => ok(json!({"text": "Success", "code": 0})),
        });
        for destination in [
            Destination::otlp(Endpoint::new(server.url("http"))),
            Destination::splunk(splunk(&server, &folder)),
        ] {
            let before = server.seen().len();
            let log = start(destination);
            give(&log, 1);
            wait("delivery", || log.status().destinations[0].sent == 1);
            log.shutdown(LONG);
            if before == 0 {
                assert_eq!(server.seen().len(), 3, "{body}");
            }
        }
        // Splunk's own answers always say that it took the records.
        let server = Http::new(None, move |number, _| {
            if number == 0 {
                ok(body)
            } else {
                ok(json!({"text": "Success", "code": 0}))
            }
        });
        let log = start(Destination::splunk(splunk(&server, &folder)));
        give(&log, 1);
        wait("delivery", || log.status().destinations[0].sent == 1);
        log.shutdown(LONG);
        assert_eq!(server.seen().len(), 2, "{body}");
    }
}

#[test]
fn elasticsearch_settings_that_cannot_work() {
    let start = |change: fn(Destination) -> Destination, stream: &str| {
        let elastic = Elasticsearch::new(Endpoint::new("http://localhost:1")).data_stream(stream);
        builder()
            .to(change(Destination::elasticsearch(elastic)))
            .start()
    };
    assert!(matches!(
        start(|to| to.format(Format::Json), "logs-a-b"),
        Err(StartError::Settings(..))
    ));
    for stream in ["", "Logs", "../_all", "a/b", "_x", "a,b", "a*"] {
        assert!(
            matches!(start(|to| to, stream), Err(StartError::Settings(..))),
            "{stream}"
        );
    }
}

#[test]
fn otlp_as_the_specification_says() {
    let server = Http::new(None, |number, _| match number {
        0 => ok("{}"),
        _ => ok(json!({"partialSuccess": {"rejectedLogRecords": "1", "errorMessage": "no"}})),
    });
    let log = start_batch(Destination::otlp(Endpoint::new(server.url("http"))), 2);
    let trace = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
        .parse()
        .ok();
    let id = log
        .logger()
        .record(crate::common::event(1 << 40).trace(trace))
        .unwrap();
    give(&log, 1);
    wait("the first", || log.status().destinations[0].sent == 2);
    let request = server.seen().remove(0);
    assert_eq!(
        (request.path.as_str(), request.header("content-type")),
        ("/v1/logs", Some("application/json"))
    );
    let body = request.json();
    let resource = &body["resourceLogs"][0]["resource"]["attributes"];
    let named: Vec<_> = resource
        .as_array()
        .unwrap()
        .iter()
        .map(|pair| pair["key"].as_str().unwrap())
        .collect();
    assert_eq!(
        named,
        [
            "service.name",
            "service.version",
            "service.instance.id",
            "host.name",
            "region"
        ]
    );
    let record = &body["resourceLogs"][0]["scopeLogs"][0]["logRecords"][0];
    assert_eq!(
        (&record["severityNumber"], &record["eventName"]),
        (&json!(9), &json!("door.lock.open"))
    );
    assert_eq!(record["traceId"], "4bf92f3577b34da6a3ce929d0e0e4736");
    assert_eq!(
        (&record["spanId"], &record["flags"]),
        (&json!("00f067aa0ba902b7"), &json!(1))
    );
    assert!(
        record["timeUnixNano"]
            .as_str()
            .unwrap()
            .parse::<u64>()
            .unwrap()
            > 1_700_000_000_000_000_000
    );
    let attribute = json!([{"key": "log.record.uid", "value": {"stringValue": id.to_string()}}]);
    assert_eq!(record["attributes"], attribute);
    let members = record["body"]["kvlistValue"]["values"].as_array().unwrap();
    let details = &members
        .iter()
        .find(|pair| pair["key"] == "details")
        .unwrap()["value"];
    let number = json!({"kvlistValue": {"values": [{"key": "number", "value": {"intValue": "1099511627776"}}]}});
    assert_eq!(*details, number);

    // The receiver rejected a part of the records, without saying which. They aren't
    // sent again, and all of them count as refused.
    give(&log, 2);
    wait("the refusal", || log.status().destinations[0].refused == 2);
    log.shutdown(LONG);
    let seen = server.seen();
    let events = |request: &crate::server::Request| request.body.contains("door.lock.open");
    assert_eq!(seen.iter().filter(|request| events(request)).count(), 2);
    // The records aren't in any file, so a drop report counts them as lost.
    assert!(seen.last().unwrap().body.contains("audit_log.records.drop"));
}

fn splunk(server: &Http, folder: &Folder) -> Splunk {
    fs::write(
        folder.path("token"),
        "00000000-0000-0000-0000-000000000000\n",
    )
    .unwrap();
    Splunk::new(Endpoint::new(server.url("http")), folder.path("token"))
}

/// Returns the events of a request. The sender writes a line break after each.
fn events(body: &str) -> Vec<Value> {
    serde_json::Deserializer::from_str(body)
        .into_iter()
        .map(Result::unwrap)
        .collect()
}

#[test]
fn splunk_with_acknowledgments() {
    let mut asked = 0;
    let server = Http::new(None, move |_, request| {
        if request
            .path
            .starts_with("/services/collector/event?channel=")
        {
            return ok(json!({"text": "Success", "code": 0, "ackId": 7}));
        }
        assert_eq!(request.json(), json!({"acks": [7]}));
        asked += 1;
        ok(json!({"acks": {"7": asked == 3}}))
    });
    let folder = Folder::new();
    let log = start_batch(
        Destination::splunk(splunk(&server, &folder).index("audit")),
        3,
    );
    give(&log, 3);
    wait("the acknowledgment", || {
        log.status().destinations[0].sent == 3
    });
    log.shutdown(LONG);
    let seen = server.seen();
    let sent = seen
        .iter()
        .filter(|request| request.path.contains("/event?"))
        .count();
    assert_eq!((sent, seen.len()), (1, 4), "it was sent again");
    assert_eq!(
        seen[0].header("authorization"),
        Some("Splunk 00000000-0000-0000-0000-000000000000")
    );
    let channel = |path: &str| path.split_once("channel=").unwrap().1.to_owned();
    assert_eq!(channel(&seen[0].path), channel(&seen[1].path));
    let events = events(&seen[0].body);
    assert_eq!(
        numbers(events.iter().map(|event| &event["event"])),
        [0, 1, 2]
    );
    let first = &events[0];
    assert_eq!(
        (&first["host"], &first["source"], &first["index"]),
        (&json!("node-1"), &json!("doors"), &json!("audit"))
    );
    assert!(first["time"].as_f64().unwrap() > 1.7e9);
}

#[test]
fn splunk_without_acknowledgments_and_with_errors() {
    let server = Http::new(None, |number, request| match number {
        0 => Reply::Status(
            403,
            "",
            json!({"text": "Invalid token", "code": 4}).to_string(),
        ),
        1 => Reply::Status(
            400,
            "",
            json!({"text": "Incorrect index", "code": 7}).to_string(),
        ),
        2 => Reply::Status(
            503,
            "",
            json!({"text": "Server is busy", "code": 9}).to_string(),
        ),
        _ if request.body.contains("\"number\":1") => Reply::Status(
            400,
            "",
            json!({"text": "Invalid data format", "code": 6}).to_string(),
        ),
        _ => ok(json!({"text": "Success", "code": 0})),
    });
    let folder = Folder::new();
    let log = start(Destination::splunk(splunk(&server, &folder)));
    give(&log, 3);
    // A third record follows soon, which reports the refused one.
    wait("the rest", || log.status().destinations[0].sent >= 2);
    let status = log.status().destinations.remove(0);
    assert_eq!(
        (status.refused, status.trouble.unwrap().kind),
        (1, Trouble::Refused)
    );
    log.shutdown(LONG);
}

#[cfg(feature = "cef")]
#[test]
fn splunk_gets_a_line_as_a_text() {
    let server = Http::new(None, |_, _| ok(json!({"text": "Success", "code": 0})));
    let folder = Folder::new();
    let settings = splunk(&server, &folder).source_type("cef");
    let log = start(
        Destination::splunk(settings)
            .format(Format::Cef)
            .batch(1, 1),
    );
    give(&log, 1);
    log.shutdown(Duration::from_secs(10));
    let event = events(&server.seen()[0].body).remove(0);
    assert!(
        event["event"]
            .as_str()
            .unwrap()
            .starts_with("CEF:0|doors|doors|1.2.3|door.lock.open|"),
        "{event}"
    );
    assert_eq!(event["sourcetype"], "cef");
}

#[test]
fn a_huge_answer_is_no_receipt() {
    // Small values in the answer take a hundred times their length in memory.
    let members = |bytes: usize| format!("[{}0]", "{\"\":0},".repeat(bytes / 7));
    for bytes in [16 << 20, 60 << 10] {
        let page = members(bytes);
        let server = Http::new(None, move |_, _| ok(page.clone()));
        let endpoint = || Endpoint::new(server.url("http"));
        let folder = Folder::new();
        fs::write(folder.path("token"), "t0ken").unwrap();
        let log = builder()
            .to(Destination::elasticsearch(Elasticsearch::new(endpoint())))
            .to(Destination::otlp(endpoint()))
            .to(Destination::splunk(Splunk::new(
                endpoint(),
                folder.path("token"),
            )))
            .start()
            .unwrap();
        give(&log, 1);
        wait("the failures", || {
            let status = log.status();
            status.destinations.iter().all(|line| {
                line.sent == 0
                    && line
                        .trouble
                        .is_some_and(|trouble| trouble.kind == Trouble::Answer)
            })
        });
        log.shutdown(Duration::ZERO);
    }
}

#[test]
fn an_acknowledgment_id_that_cannot_be_read_confirms_nothing() {
    let ids = [
        json!("x"),
        json!(""),
        json!(-1),
        json!(1.5),
        json!([7]),
        json!(false),
    ];
    let bad = ids.len();
    let server = Http::new(None, move |number, request| {
        if request.path.contains("/ack?") {
            return ok(json!({"acks": {"7": true}}));
        }
        let id = ids.get(number).cloned().unwrap_or_else(|| json!(7));
        ok(json!({"text": "Success", "code": 0, "ackId": id}))
    });
    let folder = Folder::new();
    let log = start(Destination::splunk(splunk(&server, &folder)));
    give(&log, 1);
    wait("the acknowledgment", || {
        log.status().destinations[0].sent == 1
    });
    // Each answer with such an ID made the sender send the record again.
    assert_eq!(server.seen().len(), bad + 2);
    let status = log.status().destinations.remove(0);
    assert_eq!(status.trouble.unwrap().kind, Trouble::Answer);
    log.shutdown(LONG);
}
