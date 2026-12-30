//! OTLP logs over HTTP, in JSON. <https://opentelemetry.io/docs/specs/otlp/>

use std::time::{Duration, SystemTime};

use serde_json::{Map, Value, json};

use super::http::{Client, Endpoint};
use crate::{Delivery, Fate, Format, Item, Service, Severity, Transport, Trouble};

pub(crate) struct Sender {
    client: Client,
    format: Format,
    resource: Value,
}

/// Converts a value to an OTLP `AnyValue`.
fn any(value: Value) -> Value {
    match value {
        // An `AnyValue` without a member stands for an empty value.
        Value::Null => json!({}),
        Value::Bool(flag) => json!({"boolValue": flag}),
        Value::Number(number) => match number.as_i64() {
            // Protobuf's JSON form writes 64-bit integers as texts.
            Some(integer) => json!({"intValue": integer.to_string()}),
            None => json!({"doubleValue": number.as_f64()}),
        },
        Value::String(text) => json!({"stringValue": text}),
        Value::Array(values) => {
            json!({"arrayValue": {"values": values.into_iter().map(any).collect::<Vec<_>>()}})
        }
        Value::Object(members) => json!({"kvlistValue": {"values": pairs(members)}}),
    }
}

fn pairs(members: Map<String, Value>) -> Vec<Value> {
    members
        .into_iter()
        .map(|(key, value)| json!({"key": key, "value": any(value)}))
        .collect()
}

fn text(key: &str, value: &str) -> Value {
    json!({"key": key, "value": {"stringValue": value}})
}

fn nanos(time: SystemTime) -> String {
    crate::time::since_epoch(time).as_nanos().to_string()
}

impl Sender {
    pub fn new(endpoint: Endpoint) -> Self {
        Sender {
            client: Client::new(endpoint, true),
            format: Format::Json,
            resource: Value::Null,
        }
    }

    fn log(&self, item: &Item, now: &str) -> Value {
        let (number, name) = match item.severity() {
            Severity::Info => (9, "INFO"),
            Severity::Low => (10, "INFO2"),
            Severity::Medium => (13, "WARN"),
            Severity::High => (17, "ERROR"),
        };
        let structured = if self.format.is_json() {
            serde_json::from_slice(item.bytes()).ok()
        } else {
            None
        };
        let body = structured.map_or_else(
            || json!({"stringValue": String::from_utf8_lossy(item.bytes())}),
            any,
        );
        let mut log = json!({
            "timeUnixNano": nanos(item.time()),
            "observedTimeUnixNano": now,
            "severityNumber": number,
            "severityText": name,
            "eventName": item.kind(),
            // Receivers may drop a second record with the same `log.record.uid`.
            "attributes": [text("log.record.uid", &item.id().to_string())],
            "body": body,
        });
        if let Some(trace) = item.trace() {
            log["traceId"] = trace.trace_id().into();
            log["spanId"] = trace.span_id().into();
            log["flags"] = trace.flags().into();
        }
        log
    }
}

impl Transport for Sender {
    fn prepare(&mut self, service: &Service, format: Format) -> Result<(), String> {
        self.format = format;
        let mut attributes = vec![
            text("service.name", service.name()),
            text("service.version", &service.version),
        ];
        attributes.extend(
            service
                .instance
                .as_deref()
                .map(|instance| text("service.instance.id", instance)),
        );
        if !service.hostname().is_empty() {
            attributes.push(text("host.name", service.hostname()));
        }
        attributes.extend(service.labels.iter().map(|(name, value)| text(name, value)));
        self.resource = json!({"attributes": attributes});
        self.client.prepare()
    }

    fn send(&mut self, items: &[Item], timeout: Duration) -> Delivery {
        let now = nanos(SystemTime::now());
        let logs: Vec<Value> = items.iter().map(|item| self.log(item, &now)).collect();
        let body = json!({"resourceLogs": [{
            "resource": self.resource,
            "scopeLogs": [{
                "scope": {"name": "audit-log", "version": env!("CARGO_PKG_VERSION")},
                "logRecords": logs,
            }],
        }]});
        let answer = match self.client.post(
            "/v1/logs",
            "application/json",
            body.to_string().into_bytes(),
            items.len(),
            timeout,
        ) {
            Ok(answer) => answer,
            Err(delivery) => return delivery,
        };
        if let Some(failure) = answer.failure() {
            return failure;
        }
        // Some receivers send no body. A web page from a proxy isn't an answer from the
        // receiver.
        let answer = match answer.json() {
            Some(answer @ Value::Object(_)) => answer,
            _ if answer.is_empty() => Value::Null,
            _ => return Delivery::Failed(Trouble::Answer),
        };
        // The value is a number, or a text because protobuf writes 64-bit integers that
        // way.
        let rejected = &answer["partialSuccess"]["rejectedLogRecords"];
        let rejected = rejected
            .as_u64()
            .or_else(|| rejected.as_str()?.parse().ok())
            .unwrap_or(0);
        if rejected == 0 {
            return Delivery::Taken;
        }
        // The receiver doesn't say which records it rejected, and OTLP forbids sending
        // them again. All records count as refused, so that the loss of a record is
        // always reported.
        Delivery::Each(vec![Fate::Refused; items.len()])
    }
}
