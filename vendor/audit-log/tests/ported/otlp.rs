//! The example of the logs signal,
//! <https://github.com/open-telemetry/opentelemetry-proto>, commit
//! 0373fe874d44dc914aff4d7e9bc1e064d4a10a50, `examples/logs.json`. Copyright The
//! OpenTelemetry Authors, Apache License 2.0.

use std::time::Duration;

use audit_log::{
    AuditLog, Catalog, Destination, Endpoint, Event, EventType, Field, Party, Service,
};
use serde_json::Value;

use crate::common::LONG;
use crate::server::{Http, ok};

/// Checks that each member of a request is also in the example, with a value of the same
/// kind, except for the members that are named below.
fn compare(path: &str, ours: &Value, example: &Value) {
    match (ours, example) {
        (Value::Object(ours), Value::Object(theirs)) => {
            for (name, value) in ours {
                let place = format!("{path}/{name}");
                match (name.as_str(), theirs.get(name)) {
                    // An OTLP value can have any kind, whatever kind the example has here.
                    ("value" | "body", Some(_)) => any(&place, value),
                    (_, Some(theirs)) => compare(&place, value, theirs),
                    // The example doesn't have these members. They're in `LogRecord` in
                    // logs.proto: `fixed32 flags = 8`, and `string event_name = 12`.
                    ("flags", None) => assert!(value.is_u64()),
                    ("eventName", None) => assert!(value.is_string()),
                    (_, None) => panic!("{place} isn't in the example"),
                }
            }
        }
        (Value::Array(ours), Value::Array(theirs)) => {
            ours.iter().for_each(|one| compare(path, one, &theirs[0]))
        }
        (Value::String(ours), Value::String(theirs)) => {
            // A time and an ID must have the same number of digits as in the example.
            let digits = |text: &str| text.bytes().all(|byte| byte.is_ascii_hexdigit());
            if digits(theirs) {
                assert!(digits(ours) && ours.len() == theirs.len(), "{path}: {ours}");
            }
        }
        _ => assert_eq!(
            std::mem::discriminant(ours),
            std::mem::discriminant(example),
            "{path}"
        ),
    }
}

/// Checks an OTLP value. The six attributes in the example show the form of each kind.
fn any(path: &str, value: &Value) {
    let members = value.as_object().unwrap();
    let Some((kind, value)) = members.iter().next() else {
        return;
    };
    let fits = match kind.as_str() {
        "stringValue" => value.is_string(),
        "boolValue" => value.is_boolean(),
        // A 64-bit integer is written as a text.
        "intValue" => value
            .as_str()
            .is_some_and(|text| text.parse::<i64>().is_ok()),
        "doubleValue" => value.is_number(),
        "arrayValue" => {
            value["values"]
                .as_array()
                .unwrap()
                .iter()
                .for_each(|value| any(path, value));
            true
        }
        "kvlistValue" => {
            let values = value["values"].as_array().unwrap();
            values
                .iter()
                .for_each(|pair| any(&format!("{path}/{}", pair["key"]), &pair["value"]));
            values.iter().all(|pair| pair["key"].is_string())
        }
        _ => false,
    };
    assert!(fits && members.len() == 1, "{path}: {kind}");
}

#[test]
fn a_request_has_the_form_of_the_example() {
    let example: Value =
        serde_json::from_str(include_str!("../fixtures/ported/otlp-logs.json")).unwrap();
    let server = Http::new(None, |_, _| ok("{}"));
    let kind = EventType::new("test.thing.make", "Thing made").field(Field::text("string", 64));
    let kind = kind
        .field(Field::flag("boolean"))
        .field(Field::integer("int"))
        .field(Field::texts("array", 4, 64));
    let log = AuditLog::builder(
        Service::new("my.service", "1.0.0")
            .host("node-1")
            .label("region", "eu-1"),
    );
    let to = Destination::otlp(Endpoint::new(server.url("http"))).linger(Duration::from_millis(20));
    let log = log
        .catalog(Catalog::new([kind]).unwrap())
        .to(to)
        .start()
        .unwrap();
    let event = Event::new("test.thing.make")
        .detail("string", "some string")
        .detail("boolean", true);
    let event = event
        .detail("int", 10)
        .detail("array", vec!["many", "values"])
        .actor(Party::new("user", "a"));
    // These are the IDs from the example.
    let trace = "00-5b8efff798038103d269b633813fc60c-eee19b7ec3c1b174-01"
        .parse()
        .ok();
    log.logger().record(event.trace(trace)).unwrap();
    log.shutdown(LONG);

    let request = server.seen().remove(0);
    compare("", &request.json(), &example);
    let of = |request: &Value| request["resourceLogs"][0]["scopeLogs"][0]["logRecords"][0].clone();
    let (ours, theirs) = (of(&request.json()), of(&example));
    for name in ["traceId", "spanId"] {
        assert!(
            ours[name]
                .as_str()
                .unwrap()
                .eq_ignore_ascii_case(theirs[name].as_str().unwrap())
        );
    }
    let resource = &request.json()["resourceLogs"][0]["resource"]["attributes"][0];
    assert_eq!(
        *resource,
        example["resourceLogs"][0]["resource"]["attributes"][0]
    );
}
