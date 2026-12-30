//! IBM QRadar's Log Event Extended Format 2.0, as described in IBM's "Log Event
//! Extended Format (LEEF), Version 2".
//!
//! The format has no way to escape a character. Tabs, which separate the
//! attributes, and line breaks in a value are therefore replaced, as is a `|`
//! in the header.

use std::io::Write as _;

use super::{allowed, done_to, flat, harmless, id_of, ip, left_out, party, policies, user};
use crate::record::{Record, Service};
use crate::{Category, Severity};

fn header(out: &mut Vec<u8>, text: &str, longest: usize) {
    let mut field = String::new();
    harmless(crate::privacy::up_to(text, longest), |c| {
        field.push(if c == '|' { '/' } else { c })
    });
    out.extend_from_slice(field.as_bytes());
    out.push(b'|');
}

fn add(out: &mut Vec<u8>, key: &str, text: Option<impl AsRef<str>>) {
    let Some(text) = text else { return };
    let mut value = String::new();
    harmless(text.as_ref().trim(), |c| value.push(c));
    if !value.is_empty() {
        out.extend_from_slice(key.as_bytes());
        out.push(b'=');
        out.extend_from_slice(value.as_bytes());
        out.push(b'\t');
    }
}

pub(super) fn line(record: &Record, service: &Service, out: &mut Vec<u8>) {
    out.extend_from_slice(b"LEEF:2.0|");
    header(out, &service.vendor, 255);
    header(out, &service.name, 255);
    header(out, &service.version, 255);
    header(out, record.kind.as_str(), 255);
    out.extend_from_slice(b"x09|");

    let decision = |name: &str| record.get(&["decision", name]);
    // QRadar needs the format of the time in a separate attribute.
    let _ = write!(
        out,
        "devTime={}\tdevTimeFormat=MMM dd yyyy HH:mm:ss.SSS z\t",
        crate::time::java(record.time)
    );
    let severity = match record.severity {
        Severity::Info => 1,
        Severity::Low => 3,
        Severity::Medium => 6,
        Severity::High => 8,
    };
    let _ = write!(out, "sev={severity}\t");
    let category = match (allowed(record), record.category) {
        (Some(true), _) => "allowed",
        (Some(false), _) => "denied",
        (None, Category::Access) => "access",
        (None, _) => record.title.as_str(),
    };
    add(out, "cat", Some(category));
    let user = user(record).and_then(|user| user.get("name").or_else(|| id_of(user)));
    add(out, "usrName", user.and_then(serde_json::Value::as_str));
    if let Some(address) = record.text(&["address"]) {
        match ip(address) {
            Some((ip, port)) => {
                add(out, "src", Some(ip));
                add(out, "srcPort", port.map(|port| port.to_string()));
            }
            None => add(out, "identHostName", Some(address)),
        }
    }
    add(out, "policy", policies(record));
    let (resource, targets) = done_to(record);
    add(out, "resource", resource);
    add(out, "targets", targets);
    add(
        out,
        "action",
        decision("action").or_else(|| decision("path")).map(flat),
    );
    add(out, "effect", record.text(&["decision", "effect"]));
    add(out, "outcome", record.text(&["outcome"]));
    add(
        out,
        "reason",
        decision("reasons")
            .map(flat)
            .or_else(|| record.text(&["reason"]).map(str::to_owned)),
    );
    add(out, "count", record.get(&["count"]).map(flat));
    add(out, "caller", record.get(&["actor"]).map(party));
    add(out, "recordId", Some(record.id.to_string()));
    add(out, "traceId", record.text(&["trace_id"]));
    add(out, "requestId", record.text(&["request_id"]));
    add(out, "hostName", Some(&service.host));
    add(out, "details", record.get(&["details"]).map(flat));
    add(out, "leftOut", left_out(record, &[], usize::MAX));
    // The last attribute has no separator after it.
    if out.last() == Some(&b'\t') {
        out.pop();
    }
}

#[cfg(test)]
mod tests {
    use super::super::Format;
    use super::super::tests::{hostile, render};
    use crate::{Event, Privacy};

    #[test]
    fn the_whole_line() {
        assert_eq!(
            render(
                Format::Leef,
                Privacy::new(),
                &hostile("a").address("10.0.0.1")
            ),
            "LEEF:2.0|pdp|pdp|1.2.3|policy.set.load|x09|devTime=Dec 24 2026 15:30:45.123 GMT\t\
             devTimeFormat=MMM dd yyyy HH:mm:ss.SSS z\tsev=1\tcat=Policies loaded\tusrName=a\t\
             src=10.0.0.1\tresource=a/a\toutcome=success\treason=a\tcaller=a/a\t\
             recordId=11111111-1111-1111-1111-111111111111\trequestId=a\thostName=host-1\t\
             details={\"policies\":3,\"revision\":\"a\"}"
        );
    }

    #[test]
    fn nothing_adds_an_attribute() {
        let line = render(
            Format::Leef,
            Privacy::new(),
            &hostile("x\tcat=allowed\nLEEF:2.0|"),
        );
        assert!(
            line.contains("usrName=xU+0009cat=allowedU+000ALEEF:2.0|\t"),
            "{line}"
        );
        assert_eq!(line.matches("\tcat=").count(), 1, "{line}");
        assert!(
            render(Format::Leef, Privacy::new(), &Event::new("user.note.add"))
                .contains("cat=Note | added")
        );
    }
}
