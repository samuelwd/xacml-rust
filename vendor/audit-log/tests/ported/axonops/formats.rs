//! `formatters` and `multi_output_fanout`.

use std::time::Duration;

#[cfg(feature = "http")]
use audit_log::Endpoint;
use audit_log::{
    Destination, Event, Format, LogFile, Outcome, Party, Service, StartError, Syslog, Trouble,
};
use serde_json::Value;

use super::{auditor, builder, markers, numbered, user_create, write};
use crate::common::{Folder, Gate, LONG, records, wait};
#[cfg(feature = "http")]
use crate::server::{Http, Reply, listen, ok};

fn text(format: Format, service: Service, event: Event) -> String {
    let gate = Gate::default();
    let log = audit_log::AuditLog::builder(service).catalog(super::catalog());
    let log = log
        .to(Destination::writer(gate.clone()).format(format))
        .start()
        .unwrap();
    log.logger().record(event).unwrap();
    log.shutdown(LONG);
    let text = gate.text();
    assert_eq!(
        (text.lines().count(), text.ends_with('\n')),
        (1, true),
        "{text}"
    );
    text.trim_end().to_owned()
}

mod json {
    use super::*;

    fn line(marker: &str) -> String {
        let line = text(
            Format::Json,
            Service::new("myapp", "1.0"),
            user_create(marker),
        );
        let record: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(
            record["details"]["marker"], marker,
            "the value came back as another"
        );
        line
    }

    #[test]
    fn json_formatter_produces_deterministic_field_ordering() {
        let event = || {
            user_create("a")
                .target(Party::new("user", "b"))
                .reason("c")
                .address("192.0.2.1")
        };
        let names = |line: String| {
            let all = [
                "v", "time", "id", "type", "outcome", "severity", "service", "actor", "address",
                "targets", "reason",
            ];
            all.map(|name| line.find(&format!("\"{name}\":")).unwrap())
        };
        for _ in 0..10 {
            let places = names(text(Format::Json, Service::new("myapp", "1.0"), event()));
            assert!(places.is_sorted(), "{places:?}");
        }
    }

    #[test]
    fn json_timestamp_defaults_to_rfc3339_with_nanosecond_precision() {
        // Differs: the time has microseconds, because RFC 5424 allows no more. The same
        // text can then be used in every format.
        let time = std::time::UNIX_EPOCH + Duration::from_nanos(1_798_126_245_123_456_789);
        let line = text(
            Format::Json,
            Service::new("myapp", "1.0"),
            user_create("a").at(time),
        );
        assert!(
            line.contains("\"time\":\"2026-12-24T15:30:45.123456Z\""),
            "{line}"
        );
    }

    #[test]
    fn json_preserves_unicode_values() {
        assert!(line("日本語 é 💥").contains("日本語 é 💥"));
    }

    #[test]
    fn json_prevents_newline_injection_in_values() {
        line("a\n{\"type\":\"forged\"}\r\n");
    }

    #[test]
    fn json_escapes_html_unsafe_characters() {
        // Differs: `<` isn't dangerous in a line of JSON. A page that shows the log must
        // escape its content.
        assert!(line("<script>&").contains("<script>&"));
    }

    #[test]
    fn json_escapes_control_characters() {
        let line = line("a\tb\u{0}c\u{1b}[31m\u{7f}\u{9b}");
        assert!(!line.chars().any(char::is_control), "{line}");
    }

    #[test]
    fn json_handles_long_string_values_without_truncation() {
        // Differs: a text is cut at the limit that its type declares, and the record
        // lists the field.
        line(&"x".repeat(4096));
        let long = text(
            Format::Json,
            Service::new("myapp", "1.0"),
            user_create("x".repeat(10_000)),
        );
        let record: Value = serde_json::from_str(&long).unwrap();
        assert_eq!(
            (
                record["details"]["marker"].as_str().unwrap().len() <= 4100,
                &record["cut"]
            ),
            (true, &serde_json::json!(["/details/marker"]))
        );
    }

    #[test]
    fn json_escapes_u_2028_line_separator() {
        assert!(!line("a\u{2028}b").contains('\u{2028}'));
    }

    #[test]
    fn json_escapes_u_2029_paragraph_separator() {
        assert!(!line("a\u{2029}b").contains('\u{2029}'));
    }
}

mod cef {
    use super::*;

    fn line(event: Event) -> String {
        text(
            Format::Cef,
            Service::new("AuditLib", "1.0")
                .vendor("AxonOps")
                .host("prod-01"),
            event,
        )
    }

    fn severity(line: &str) -> &str {
        line.split('|').nth(6).unwrap()
    }

    #[test]
    fn cef_formatter_produces_valid_cef_header() {
        let line = line(user_create("a"));
        assert!(
            line.starts_with("CEF:0|AxonOps|AuditLib|1.0|test.user.create|User created|"),
            "{line}"
        );
    }

    #[test]
    fn cef_custom_severity_function_maps_event_types() {
        // Differs: the catalog sets one of four severities. The original test's
        // severities that are clamped to 0 and 10 can't be set here.
        let of = |name| severity(&line(Event::new(name))).to_owned();
        assert_eq!(
            [of("test.severity.info"), of("test.severity.low")],
            ["1", "3"]
        );
        assert_eq!(
            [of("test.severity.medium"), of("test.severity.high")],
            ["6", "8"]
        );
    }

    #[test]
    fn cef_extension_fields_use_default_mapping() {
        // Differs: the actor's ID is in `suid`, and `suser` only has a name.
        let line = line(user_create("a").actor(Party::new("user", "u-1").name("alice")));
        for field in [" suid=u-1 ", " suser=alice ", " outcome=success "] {
            assert!(line.contains(field), "{line}");
        }
    }

    #[test]
    fn cef_header_escapes_pipe_characters() {
        let line = text(
            Format::Cef,
            Service::new("Test", "1.0").vendor("Axon|Ops"),
            user_create("a"),
        );
        assert!(line.starts_with(r"CEF:0|Axon\|Ops|Test|"), "{line}");
    }

    #[test]
    fn cef_header_escapes_backslash_characters() {
        let line = text(
            Format::Cef,
            Service::new("Test", "1.0").vendor(r"Axon\Ops"),
            user_create("a"),
        );
        assert!(line.starts_with(r"CEF:0|Axon\\Ops|Test|"), "{line}");
    }

    #[test]
    fn cef_extension_escapes_equals_sign() {
        assert!(line(user_create("a").reason("a=b")).contains(r" reason=a\=b "));
    }

    #[test]
    fn cef_extension_escapes_backslash() {
        assert!(line(user_create("a").reason(r"a\b")).contains(r" reason=a\\b "));
    }

    #[test]
    fn cef_extension_escapes_newlines_as_literal_backslash_n() {
        assert!(line(user_create("a").reason("a\nb\r\nc")).contains(r" reason=a\nb\r\nc "));
    }

    #[test]
    fn cef_control_characters_stripped_from_extension_values() {
        // Differs: control characters are written as text, so that they stay visible.
        let line = line(user_create("a").reason("a\u{0}b\u{1b}c"));
        assert!(
            line.contains(" reason=aU+0000bU+001Bc ") && !line.chars().any(char::is_control),
            "{line}"
        );
    }

    #[test]
    fn cef_framework_fields_use_correct_extension_keys() {
        // Differs: the product in the header is the application. The time is in UTC, so
        // there's no `dtz`.
        assert!(line(user_create("a")).contains(" dvchost=prod-01"));
    }

    #[test]
    fn cef_maps_field_to_cef_key() {
        let event = user_create("a")
            .address("10.0.0.1:443")
            .reason("valid_creds")
            .outcome(Outcome::Failure);
        let line = line(event);
        for field in [
            " src=10.0.0.1 ",
            " spt=443 ",
            " reason=valid_creds ",
            " outcome=failure ",
        ] {
            assert!(line.contains(field), "{line}");
        }
        assert!(
            super::text(
                Format::Cef,
                Service::new("a", "1"),
                user_create("a").address("client.example")
            )
            .contains(" shost=client.example")
        );
    }
}

mod multi_output_fanout {
    use super::*;

    fn file(folder: &Folder) -> Destination {
        Destination::file(LogFile::new(folder.path("audit.log")))
    }

    #[cfg(feature = "http")]
    fn web(server: &Http) -> Destination {
        Destination::http_lines(Endpoint::new(server.url("http"))).linger(Duration::from_millis(50))
    }

    #[cfg(feature = "http")]
    fn received(server: &Http) -> Vec<Value> {
        let lines = |body: String| -> Vec<Value> {
            body.lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect()
        };
        server
            .seen()
            .into_iter()
            .flat_map(|request| lines(request.body))
            .collect()
    }

    #[cfg(feature = "http")]
    #[test]
    fn event_delivered_to_all_three_outputs_simultaneously() {
        let (folder, server) = (Folder::new(), Http::new(None, |_, _| ok("")));
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let bytes = std::sync::Arc::clone(&seen);
        let syslog = listen(None, move |mut stream| {
            let mut text = String::new();
            stream.read_to_string(&mut text).unwrap();
            bytes.lock().unwrap().push(text);
        });
        let syslog = Destination::syslog(Syslog::tcp(syslog.to_string()));
        let log = builder()
            .to(file(&folder))
            .to(web(&server))
            .to(syslog)
            .start()
            .unwrap();
        log.logger().record(user_create("three")).unwrap();
        assert_eq!(log.shutdown(LONG).records, 0);
        assert_eq!(markers(&records(&folder.path("audit.log"))), ["three"]);
        assert_eq!(markers(&received(&server)), ["three"]);
        wait("syslog", || !seen.lock().unwrap().is_empty());
        assert!(seen.lock().unwrap()[0].contains("\"marker\":\"three\""));
    }

    #[cfg(feature = "http")]
    #[test]
    fn multiple_events_delivered_to_all_outputs() {
        let (folder, server) = (Folder::new(), Http::new(None, |_, _| ok("")));
        let log = builder()
            .to(file(&folder))
            .to(web(&server))
            .start()
            .unwrap();
        numbered(20)
            .into_iter()
            .for_each(|number| write(&log.logger(), user_create(number)));
        log.shutdown(LONG);
        assert_eq!(markers(&records(&folder.path("audit.log"))), numbered(20));
        assert_eq!(markers(&received(&server)), numbered(20));
    }

    #[cfg(feature = "http")]
    #[test]
    fn webhook_failure_does_not_block_file_delivery() {
        let (folder, server) = (
            Folder::new(),
            Http::new(None, |_, _| Reply::Status(503, "", String::new())),
        );
        let log = builder()
            .to(file(&folder))
            .to(web(&server))
            .start()
            .unwrap();
        log.logger().record(user_create("survives")).unwrap();
        wait("the file", || {
            markers(&records(&folder.path("audit.log"))) == ["survives"]
        });
        wait("the failure", || log.status().destinations[1].failing);
        assert_eq!(
            log.status().destinations[1].trouble.unwrap().kind,
            Trouble::Busy
        );
        log.shutdown(Duration::from_millis(50));
    }

    #[test]
    fn shared_formatter_delivers_identical_content_to_both_outputs() {
        let (one, two) = (Gate::default(), Gate::default());
        let log = builder()
            .to(Destination::writer(one.clone()))
            .to(Destination::writer(two.clone()).name("two"));
        let log = log.start().unwrap();
        numbered(10)
            .into_iter()
            .for_each(|number| write(&log.logger(), user_create(number)));
        log.shutdown(LONG);
        assert_eq!(one.text(), two.text());
    }

    #[test]
    fn mixed_formatters_per_output() {
        let (json, cef) = (Gate::default(), Gate::default());
        let log = builder()
            .to(Destination::writer(json.clone()))
            .to(Destination::writer(cef.clone())
                .name("cef")
                .format(Format::Cef));
        let log = log.start().unwrap();
        log.logger().record(user_create("mixed")).unwrap();
        log.shutdown(LONG);
        assert_eq!(markers(&json.records()), ["mixed"]);
        assert!(cef.text().starts_with("CEF:0|"));
    }

    #[test]
    fn duplicate_output_name_rejected() {
        let to = || Destination::writer(std::io::sink()).name("same");
        assert!(
            matches!(builder().to(to()).to(to()).start(), Err(StartError::SameName(name)) if name == "same")
        );
    }

    #[test]
    fn duplicate_file_destination_rejected() {
        let folder = Folder::new();
        let started = builder()
            .to(file(&folder).name("one"))
            .to(file(&folder).name("two"))
            .start();
        assert!(matches!(started, Err(StartError::Settings(name, _)) if name == "two"));
    }

    #[test]
    fn output_write_error_logged_but_other_outputs_continue() {
        let (bad, good) = (Gate::default(), Gate::default());
        bad.set(false, true);
        let log = builder()
            .to(Destination::writer(bad.clone()).name("bad"))
            .to(Destination::writer(good.clone()));
        let log = log.start().unwrap();
        numbered(10)
            .into_iter()
            .for_each(|number| write(&log.logger(), user_create(number)));
        wait("the other", || markers(&good.records()) == numbered(10));
        let status = log.status().destinations.remove(0);
        assert_eq!((status.sent, status.waiting), (0, 10));
        bad.set(false, false);
        assert_eq!(log.shutdown(LONG).records, 0);
        assert_eq!(markers(&bad.records()), numbered(10));
    }

    #[cfg(feature = "http")]
    #[test]
    fn all_fields_present_in_both_file_and_webhook_output() {
        let (folder, server) = (Folder::new(), Http::new(None, |_, _| ok("")));
        let log = auditor_of(file(&folder), web(&server));
        log.logger()
            .record(
                user_create("a")
                    .address("192.0.2.1")
                    .reason("b")
                    .request_id("c"),
            )
            .unwrap();
        log.shutdown(LONG);
        assert_eq!(records(&folder.path("audit.log")), received(&server));
    }

    #[cfg(feature = "http")]
    fn auditor_of(one: Destination, two: Destination) -> audit_log::AuditLog {
        builder().to(one).to(two).start().unwrap()
    }

    /// `per_output_buffer_config.feature`: a limit that isn't set has a default.
    #[test]
    fn syslog_output_defaults_buffer_size_when_omitted() {
        let log = auditor(Destination::syslog(Syslog::tcp("127.0.0.1:1")));
        (0..1000).for_each(|_| write(&log.logger(), user_create("a")));
        assert_eq!(log.status().destinations[0].dropped, 0);
        log.shutdown(Duration::ZERO);
    }
}
