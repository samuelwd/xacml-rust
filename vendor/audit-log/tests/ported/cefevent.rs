//! The extension dictionary and the escaping of cefevent,
//! <https://github.com/kamushadenes/cefevent>, commit
//! c85e51dfac47a78544e8e6d78168bfaff4d5c72c, `cefevent/extensions.py` and
//! `cefevent/test_event.py`. Copyright (c) 2016 Kamus Hadenes, MIT License.
//!
//! The checks of MAC addresses and of the custom IPv6 fields aren't ported, because this
//! crate doesn't write such fields.

use audit_log::{Destination, Event, Format, Outcome, Party, Service};
use serde_json::Value;

use crate::common::{Gate, LONG};

fn line(event: Event) -> String {
    let gate = Gate::default();
    let service = Service::new("CEF Product", "1.0")
        .vendor("CEF Vendor")
        .host("node-1");
    let kinds = audit_log::EventType::new("test.event.make", "Test Event")
        .field(audit_log::Field::text("note", 4096));
    let log =
        audit_log::AuditLog::builder(service).catalog(audit_log::Catalog::new([kinds]).unwrap());
    let log = log
        .to(Destination::writer(gate.clone()).format(Format::Cef))
        .start()
        .unwrap();
    log.logger().record(event).unwrap();
    log.shutdown(LONG);
    gate.text().trim_end().to_owned()
}

/// Returns the fields of the extension, parsed as a receiver does it: a key is the word
/// before an unescaped `=`, and its value ends at the next key.
fn extension(line: &str) -> Vec<(String, String)> {
    let text = line.splitn(8, '|').nth(7).unwrap();
    let mut equals = Vec::new();
    let mut escaped = false;
    for (at, c) in text.char_indices() {
        if c == '=' && !escaped {
            equals.push(at);
        }
        escaped = c == '\\' && !escaped;
    }
    let keys: Vec<usize> = equals
        .iter()
        .map(|at| text[..*at].rfind(' ').map_or(0, |space| space + 1))
        .collect();
    let end = |index: usize| keys.get(index + 1).map_or(text.len(), |next| next - 1);
    (0..keys.len())
        .map(|at| {
            (
                text[keys[at]..equals[at]].to_owned(),
                text[equals[at] + 1..end(at)].to_owned(),
            )
        })
        .collect()
}

fn full(text: &str) -> Event {
    let event = Event::new("test.event.make")
        .outcome(Outcome::Failure)
        .reason(text.to_owned())
        .request_id(text.to_owned());
    let party = || Party::new(text.to_owned(), text.to_owned()).name(text.to_owned());
    event
        .actor(party())
        .target(party())
        .address("127.0.0.1:1234")
        .detail("note", text)
}

#[test]
fn load() {
    // Differs: the fields come from the record, so there are more of them.
    let line = line(
        Event::new("test.event.make")
            .address("127.0.0.1:1234")
            .reason("Answer=42"),
    );
    assert!(
        line.starts_with("CEF:0|CEF Vendor|CEF Product|1.0|test.event.make|Test Event|1|"),
        "{line}"
    );
    assert!(
        line.contains(r" reason=Answer\=42 src=127.0.0.1 spt=1234 "),
        "{line}"
    );
}

#[test]
fn every_field_is_in_the_dictionary_and_as_long_as_it_allows() {
    let dictionary: Value =
        serde_json::from_str(include_str!("../fixtures/ported/cef-extensions.json")).unwrap();
    for text in [
        "plain".to_owned(),
        "x".repeat(5000),
        "= \\ | \n".repeat(400),
    ] {
        let line = line(full(&text));
        let fields = extension(&line);
        assert!(fields.len() > 15, "{line}");
        for (key, value) in fields {
            let known = &dictionary["keys"][&key];
            // The dictionary doesn't have `outcome`. ArcSight's document limits it to 63
            // characters.
            if key == "outcome" && known.is_null() {
                assert!(value.len() <= 63);
                continue;
            }
            assert!(known.is_array(), "{key} isn't a field of CEF");
            let written = value
                .replace("\\\\", "\\")
                .replace("\\=", "=")
                .replace("\\n", "\n");
            let longest = known[0].as_u64().unwrap() as usize;
            assert!(
                longest == 0 || written.chars().count() <= longest,
                "{key} is longer than {longest}"
            );
            let kinds = known[1].as_array().unwrap();
            if kinds.iter().any(|kind| kind == "Integer" || kind == "Long") {
                assert!(value.parse::<u64>().is_ok(), "{key}={value}");
            }
        }
    }
}

/// `test_message`, and the values of `test_source_address` and `test_source_port`.
#[test]
fn message_source_address_and_source_port() {
    let of = |event: Event, name: &str| {
        extension(&line(event))
            .into_iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value)
    };
    let from = |address: &'static str| Event::new("test.event.make").address(address);
    assert_eq!(
        of(from("a").reason("test=123456"), "reason").as_deref(),
        Some(r"test\=123456")
    );
    assert_eq!(
        of(from("192.168.67.1"), "src").as_deref(),
        Some("192.168.67.1")
    );
    for invalid in ["192.168.67.500", "INVALID_DATA"] {
        assert_eq!(
            (
                of(from(invalid), "src"),
                of(from(invalid), "shost").as_deref()
            ),
            (None, Some(invalid))
        );
    }
    assert_eq!(
        of(from("192.168.67.1:12345"), "spt").as_deref(),
        Some("12345")
    );
    assert_eq!(of(from("192.168.67.1:123456"), "spt"), None);
}
