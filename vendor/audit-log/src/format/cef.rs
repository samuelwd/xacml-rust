//! ArcSight's Common Event Format, by "Implementing ArcSight Common Event Format
//! (CEF)", version 27.
//! <https://www.microfocus.com/documentation/arcsight/arcsight-smartconnectors-24.2/pdfdoc/cef-implementation-standard/cef-implementation-standard.pdf>

use std::io::Write as _;

use serde_json::Value;

use super::{allowed, done_to, flat, harmless, id_of, ip, left_out, party, policies, user};
use crate::Severity;
use crate::record::{Record, Service};

/// Writes a field of the header, with a `\` before each `\` and `|`. A header field can't contain a
/// line break.
fn header(out: &mut Vec<u8>, text: &str, longest: usize) {
    let mut field = String::new();
    harmless(crate::privacy::up_to(text, longest), |c| {
        if matches!(c, '\\' | '|') {
            field.push('\\');
        }
        field.push(c);
    });
    out.push(b'|');
    out.extend_from_slice(field.as_bytes());
}

struct Extension<'o> {
    out: &'o mut Vec<u8>,
    first: bool,
    /// The names of the fields whose values were cut.
    cut: Vec<String>,
}

impl Extension<'_> {
    /// Writes `key=value`, with a `\` before each `\` and `=`, and with line breaks as `\n` and
    /// `\r`.
    fn add(&mut self, key: &str, text: &str, longest: usize) {
        let (text, mut value) = (text.trim(), String::new());
        let kept = crate::privacy::up_to(text, longest);
        if kept.len() < text.len() {
            self.cut.push(key.to_owned());
        }
        for c in kept.chars() {
            match c {
                '\\' | '=' => value.extend(['\\', c]),
                '\n' => value.push_str("\\n"),
                '\r' => value.push_str("\\r"),
                _ => harmless(c.encode_utf8(&mut [0; 4]), |c| value.push(c)),
            }
        }
        if value.is_empty() {
            return;
        }
        if !self.first {
            self.out.push(b' ');
        }
        self.first = false;
        self.out.extend_from_slice(key.as_bytes());
        self.out.push(b'=');
        self.out.extend_from_slice(value.as_bytes());
    }

    fn add_some(&mut self, key: &str, text: Option<impl AsRef<str>>, longest: usize) {
        if let Some(text) = text {
            self.add(key, text.as_ref(), longest);
        }
    }

    /// Writes one of the six custom fields, with its label.
    fn custom(&mut self, number: usize, label: &str, text: Option<impl AsRef<str>>) {
        if let Some(text) = text.filter(|text| !text.as_ref().trim().is_empty()) {
            self.add(&format!("cs{number}Label"), label, 1023);
            self.add(&format!("cs{number}"), text.as_ref(), 4000);
        }
    }
}

pub(super) fn line(record: &Record, service: &Service, out: &mut Vec<u8>) {
    out.extend_from_slice(b"CEF:0");
    header(out, &service.vendor, 63);
    header(out, &service.name, 63);
    header(out, &service.version, 31);
    header(out, record.kind.as_str(), 1023);
    header(out, record.title.as_str(), 512);
    let severity = match record.severity {
        Severity::Info => 1,
        Severity::Low => 3,
        Severity::Medium => 6,
        Severity::High => 8,
    };
    let _ = write!(out, "|{severity}|");

    let decision = |name: &str| record.get(&["decision", name]);
    let mut extension = Extension {
        out,
        first: true,
        cut: Vec::new(),
    };
    extension.add(
        "rt",
        &crate::time::since_epoch(record.time)
            .as_millis()
            .to_string(),
        32,
    );
    extension.add("externalId", &record.id.to_string(), 40);
    let act = match allowed(record) {
        Some(true) => Some("allowed"),
        Some(false) => Some("denied"),
        None => None,
    };
    extension.add_some("act", act, 63);
    extension.add_some("outcome", record.text(&["outcome"]), 63);
    let reasons = decision("reasons")
        .map(flat)
        .or_else(|| record.text(&["reason"]).map(str::to_owned));
    extension.add_some("reason", reasons, 1023);
    extension.add_some("cnt", record.get(&["count"]).map(flat), 20);
    let user = user(record);
    let id = user.and_then(id_of).and_then(Value::as_str);
    let name = user.and_then(|user| user.get("name")?.as_str());
    extension.add_some("suid", id, 1023);
    extension.add_some("suser", name, 1023);
    if let Some(address) = record.text(&["address"]) {
        match ip(address) {
            Some((ip, port)) => {
                extension.add("src", &ip, 64);
                extension.add_some("spt", port.map(|port| port.to_string()), 5);
            }
            None => extension.add("shost", address, 1023),
        }
    }
    extension.add("dvchost", &service.host, 63);
    extension.custom(1, "policies", policies(record));
    extension.custom(
        2,
        "action",
        decision("action").or_else(|| decision("path")).map(flat),
    );
    let (resource, targets) = done_to(record);
    extension.custom(3, "resource", resource);
    extension.custom(4, "trace", record.text(&["trace_id"]));
    extension.custom(5, "request", record.text(&["request_id"]));
    extension.custom(6, "caller", record.get(&["actor"]).map(party));
    extension.add_some(
        "msg",
        record
            .get(&["details"])
            .filter(|value| !matches!(value, Value::Null))
            .map(flat),
        1023,
    );
    // CEF has two flexible string fields for data that no other field covers.
    if let Some(targets) = targets {
        extension.add("flexString1Label", "targets", 128);
        extension.add("flexString1", &targets, 1023);
    }
    if let Some(left_out) = left_out(record, &extension.cut, 1023) {
        extension.add("flexString2Label", "leftOut", 128);
        extension.add("flexString2", &left_out, 1023);
    }
}

#[cfg(test)]
mod tests {
    use super::super::Format;
    use super::super::tests::{hostile, render};
    use crate::{Event, Privacy};

    #[test]
    fn the_whole_line() {
        let event = hostile("a").address("10.0.0.1:55");
        assert_eq!(
            render(Format::Cef, Privacy::new(), &event),
            "CEF:0|pdp|pdp|1.2.3|policy.set.load|Policies loaded|1|rt=1798126245123 \
             externalId=11111111-1111-1111-1111-111111111111 outcome=success reason=a suid=a suser=a src=10.0.0.1 spt=55 \
             dvchost=host-1 cs3Label=resource cs3=a/a cs5Label=request cs5=a cs6Label=caller cs6=a/a \
             msg={\"policies\":3,\"revision\":\"a\"}"
        );
    }

    #[test]
    fn what_a_field_has_no_room_for_is_named() {
        let render = |bytes| {
            let mut recorder = super::super::tests::recorder(Privacy::new());
            let mut record = recorder.record(
                &Event::new("policy.set.load").detail("revision", "x"),
                super::super::tests::id(),
                std::time::UNIX_EPOCH,
            );
            for (name, value) in &mut record.fields {
                if *name == "details" {
                    *value = serde_json::json!({"revision": "x".repeat(bytes)});
                }
            }
            let mut out = Vec::new();
            super::line(&record, &recorder.service, &mut out);
            String::from_utf8(out).unwrap()
        };
        // `{"revision":""}` has 15 bytes.
        assert!(!render(1023 - 15).contains("flexString2"));
        let line = render(1024 - 15);
        assert!(line.contains(r#"flexString2={"cut":["msg"]}"#), "{line}");
    }

    #[test]
    fn nothing_adds_a_field() {
        let line = render(
            Format::Cef,
            Privacy::new(),
            &hostile("x act=allowed\n|\\ src=1.1.1.1"),
        );
        assert!(
            line.contains(r"suid=x act\=allowed\n|\\ src\=1.1.1.1"),
            "{line}"
        );
        assert!(!line.contains(" act=") && !line.contains(" src="), "{line}");
        let line = render(Format::Cef, Privacy::new(), &Event::new("user.note.add"));
        assert!(line.contains(r"|Note \| added|1|"), "{line}");
    }
}
