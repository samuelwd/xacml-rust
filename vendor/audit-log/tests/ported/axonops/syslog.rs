//! `syslog_output` and `syslog_severity`, over TCP and TLS. This crate uses numbers
//! instead of facility names: `local0` is 16.

use std::io::{BufReader, Read as _};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use audit_log::{
    AuditLog, Destination, Event, Format, Privacy, Service, StartError, Syslog, Trouble,
};
use serde_json::Value;

use super::{auditor, builder, markers, numbered, user_create, write};
use crate::common::{LONG, wait};
#[cfg(feature = "syslog-tls")]
use crate::server::Certificates;
use crate::server::{Stream, listen};

const NO_TIME: Duration = Duration::from_millis(100);

/// A receiver's messages, which it reads by their lengths.
#[derive(Clone, Default)]
struct Seen(Arc<Mutex<Vec<String>>>);

impl Seen {
    fn read(&self, stream: Box<dyn Stream>) {
        let mut stream = BufReader::new(stream);
        loop {
            let (mut length, mut byte) = (String::new(), [0]);
            while byte[0] != b' ' {
                if stream.read_exact(&mut byte).is_err() {
                    return;
                }
                length.push(char::from(byte[0]));
            }
            let mut message = vec![0; length.trim().parse().unwrap()];
            stream.read_exact(&mut message).unwrap();
            self.0
                .lock()
                .unwrap()
                .push(String::from_utf8(message).unwrap());
        }
    }

    fn all(&self) -> Vec<String> {
        self.0.lock().unwrap().clone()
    }

    fn wait(&self, count: usize) -> Vec<String> {
        wait("syslog", || self.all().len() >= count);
        self.all()
    }
}

fn server() -> (Seen, String) {
    let seen = Seen::default();
    let reader = seen.clone();
    let address = listen(None, move |stream| reader.read(stream));
    (seen, address.to_string())
}

fn quick(syslog: Syslog) -> Destination {
    let short = Duration::from_millis(5);
    Destination::syslog(syslog)
        .linger(Duration::from_millis(50))
        .retry(short, short * 4)
}

/// Sends one event over TCP, and returns the message.
fn message(change: impl FnOnce(Syslog) -> Syslog, event: Event) -> String {
    let (seen, address) = server();
    let log = auditor(quick(change(Syslog::tcp(address))));
    log.logger().record(event).unwrap();
    seen.wait(1).remove(0)
}

/// Returns the fields of the header, and the text.
fn parts(message: &str) -> Vec<&str> {
    message.splitn(8, ' ').collect()
}

fn refused(syslog: Syslog) -> String {
    let started = builder().to(quick(syslog)).start();
    let Err(error @ StartError::Settings(..)) = started else {
        panic!("it started")
    };
    error.to_string()
}

fn give(log: &AuditLog, count: usize) {
    numbered(count)
        .into_iter()
        .for_each(|number| write(&log.logger(), user_create(number)));
}

fn all_markers(messages: &[String]) -> Vec<String> {
    let records: Vec<Value> = messages
        .iter()
        .map(|one| serde_json::from_str(parts(one)[7]).unwrap())
        .collect();
    markers(&records)
}

mod syslog_severity {
    use super::*;

    #[test]
    fn audit_severity_produces_syslog_pri() {
        // Differs: there are four severities instead of eleven. These are the
        // original test's values for the severities 8, 6, 4, and 1 with the same
        // facility.
        for (kind, priority) in [
            ("test.severity.high", 131),
            ("test.severity.medium", 132),
            ("test.severity.low", 133),
            ("test.severity.info", 134),
        ] {
            let message = message(|syslog| syslog.facility(16), Event::new(kind));
            assert!(message.starts_with(&format!("<{priority}>1 ")), "{message}");
        }
    }

    #[test]
    fn different_events_produce_different_syslog_pris() {
        let (seen, address) = server();
        let log = auditor(quick(Syslog::tcp(address)));
        log.logger()
            .record(Event::new("test.severity.high"))
            .unwrap();
        log.logger()
            .record(Event::new("test.severity.low"))
            .unwrap();
        // The default is facility 13, log audit.
        let first: Vec<_> = seen.wait(2).iter().map(|one| one[..5].to_owned()).collect();
        assert_eq!(first, ["<107>", "<109>"].map(|text| text.to_owned()));
    }

    #[test]
    fn syslog_message_has_valid_rfc_5424_structure() {
        let message = message(|syslog| syslog, user_create("a"));
        let parts = parts(&message);
        assert_eq!(
            (parts.len(), parts[0], parts[2], parts[3]),
            (8, "<110>1", "prod-01", "myapp")
        );
        assert_eq!(
            (parts[1].len(), parts[5], parts[6]),
            (27, "test.user.create", "-")
        );
    }

    #[test]
    fn framework_fields_present_in_syslog_json_payload() {
        let message = message(|syslog| syslog, user_create("a"));
        let record: Value = serde_json::from_str(parts(&message)[7]).unwrap();
        for name in ["time", "id", "type", "severity", "outcome", "service"] {
            assert!(!record[name].is_null(), "{name}");
        }
    }

    #[test]
    fn syslog_with_cef_formatter_produces_cef_in_msg_body() {
        let (seen, address) = server();
        let log = auditor(quick(Syslog::tcp(address)).format(Format::Cef));
        give(&log, 1);
        let message = seen.wait(1).remove(0);
        assert!(
            parts(&message)[7].starts_with("CEF:0|myapp|myapp|1.0|"),
            "{message}"
        );
    }

    #[test]
    fn non_excluded_fields_preserved_when_pii_stripped_from_syslog() {
        let (seen, address) = server();
        let log = builder()
            .privacy(Privacy::new().mask("/actor/id").unwrap())
            .to(quick(Syslog::tcp(address)));
        let log = log.start().unwrap();
        log.logger().record(user_create("kept")).unwrap();
        let message = seen.wait(1).remove(0);
        assert!(
            message.contains("kept") && !message.contains("alice"),
            "{message}"
        );
    }
}

mod syslog_output {
    use super::*;

    #[test]
    fn multiple_events_delivered_over_tcp() {
        let (seen, address) = server();
        let log = auditor(quick(Syslog::tcp(address)));
        give(&log, 10);
        assert_eq!(all_markers(&seen.wait(10)), numbered(10));
    }

    #[cfg(feature = "syslog-tls")]
    fn tls(server: Arc<rustls::ServerConfig>) -> (Seen, String) {
        let seen = Seen::default();
        let reader = seen.clone();
        let address = listen(Some(server), move |stream| reader.read(stream));
        (seen, format!("localhost:{}", address.port()))
    }

    #[cfg(feature = "syslog-tls")]
    #[test]
    fn deliver_event_over_tls_with_ca_certificate() {
        let certificates = Certificates::new();
        let (seen, address) = tls(certificates.server("localhost", false));
        let log = auditor(quick(
            Syslog::tls(address).ca_file(certificates.path("ca.pem")),
        ));
        give(&log, 1);
        assert_eq!(all_markers(&seen.wait(1)), ["0"]);
    }

    #[cfg(feature = "syslog-tls")]
    #[test]
    fn deliver_event_over_mtls_with_client_certificate() {
        let certificates = Certificates::new();
        certificates.issue("client", "pdp.example");
        let (seen, address) = tls(certificates.server("localhost", true));
        let with = |syslog: Syslog| syslog.ca_file(certificates.path("ca.pem"));
        let syslog = with(Syslog::tls(address.clone()));
        let log = auditor(quick(syslog.client_certificate(
            certificates.path("client.pem"),
            certificates.path("client.key"),
        )));
        give(&log, 1);
        assert_eq!(all_markers(&seen.wait(1)), ["0"]);
    }

    #[test]
    fn syslog_message_contains_app_name() {
        let message = message(|syslog| syslog.app_name("bdd-audit"), user_create("a"));
        assert_eq!(parts(&message)[3], "bdd-audit");
    }

    #[test]
    fn default_app_name_is_audit() {
        // Differs: the default is the name of the service.
        assert_eq!(
            parts(&message(|syslog| syslog, user_create("a")))[3],
            "myapp"
        );
    }

    #[test]
    fn syslog_message_contains_timestamp() {
        let message = message(|syslog| syslog, user_create("a"));
        let record: Value = serde_json::from_str(parts(&message)[7]).unwrap();
        assert_eq!(record["time"], parts(&message)[1]);
    }

    #[cfg(feature = "syslog-tls")]
    #[test]
    fn invalid_ca_certificate_rejected_at_construction() {
        let certificates = Certificates::new();
        std::fs::write(certificates.path("bad.pem"), "not a certificate").unwrap();
        for file in ["bad.pem", "missing.pem"] {
            refused(Syslog::tls("siem.example:6514").ca_file(certificates.path(file)));
        }
    }

    #[test]
    fn empty_address_is_rejected_with_exact_error() {
        for address in [
            "",
            "siem.example",
            ":514",
            "siem.example:",
            "siem.example:syslog",
        ] {
            assert!(
                refused(Syslog::tcp(address)).contains("<host>:<port>"),
                "{address}"
            );
        }
        #[cfg(feature = "syslog-tls")]
        assert!(refused(Syslog::tls("siem.example")).contains("<host>:<port>"));
    }

    #[test]
    fn invalid_facility_is_rejected_with_exact_error() {
        // Differs: a number above 23, the highest facility, is replaced with 23.
        assert!(message(|syslog| syslog.facility(200), user_create("a")).starts_with("<190>1 "));
    }

    #[test]
    fn valid_facility_names_are_accepted() {
        for facility in [1, 4, 10, 16, 23] {
            let message = message(|syslog| syslog.facility(facility), user_create("a"));
            assert!(
                message.starts_with(&format!("<{}>1 ", u32::from(facility) * 8 + 6)),
                "{message}"
            );
        }
    }

    #[test]
    fn syslog_hostname_from_config_appears_in_rfc_5424_header() {
        let message = message(|syslog| syslog.hostname("siem-host-01"), user_create("a"));
        assert_eq!(parts(&message)[2], "siem-host-01");
    }

    #[test]
    fn syslog_hostname_defaults_to_os_hostname_when_not_configured() {
        let (seen, address) = server();
        let log = AuditLog::builder(Service::new("myapp", "1.0")).catalog(super::super::catalog());
        let log = log.to(quick(Syslog::tcp(address))).start().unwrap();
        log.logger().record(user_create("a")).unwrap();
        let message = seen.wait(1).remove(0);
        let host = std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap();
        assert_eq!(parts(&message)[2], host.trim());
    }

    #[test]
    fn syslog_invalid_hostname_with_space_is_rejected() {
        // Differs: the character is replaced with one that the header allows, because
        // a service shouldn't fail because of its machine's name.
        let message = message(
            |syslog| syslog.hostname("host with space"),
            user_create("a"),
        );
        assert_eq!(parts(&message)[2], "host_with_space");
    }

    #[test]
    fn syslog_hostname_exceeding_255_bytes_is_rejected() {
        // Differs: the name is cut.
        let message = message(|syslog| syslog.hostname("h".repeat(300)), user_create("a"));
        assert_eq!(parts(&message)[2].len(), 255);
    }

    #[test]
    fn syslog_reconnects_after_server_process_restart() {
        let (seen, address) = {
            // The first server ends together with its first connection.
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let address = listener.local_addr().unwrap();
            let seen = Seen::default();
            let reader = seen.clone();
            std::thread::spawn(move || {
                let stream = listener.accept().unwrap().0;
                stream
                    .set_read_timeout(Some(Duration::from_millis(300)))
                    .unwrap();
                drop(listener);
                let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    reader.read(Box::new(stream))
                }));
            });
            (seen, address)
        };
        let log = auditor(quick(Syslog::tcp(address.to_string())));
        log.logger().record(user_create("before")).unwrap();
        seen.wait(1);
        std::thread::sleep(Duration::from_millis(500));
        log.logger().record(user_create("while")).unwrap();
        wait("the failure", || log.status().destinations[0].failing);
        let listener = TcpListener::bind(address).unwrap();
        let reader = seen.clone();
        std::thread::spawn(move || reader.read(Box::new(listener.accept().unwrap().0)));
        // The earlier record may be sent twice, because syslog doesn't confirm that
        // it arrived.
        wait("the rest", || {
            all_markers(&seen.all())
                .last()
                .is_some_and(|last| last == "while")
        });
        assert_eq!(log.shutdown(LONG).records, 0);
    }

    #[test]
    fn a_1000_in_flight_events_survive_a_syslog_restart_without_leak() {
        let seen = Seen::default();
        let (reader, connections) = (seen.clone(), Mutex::new(0));
        let address = listen(None, move |mut stream| {
            let first = {
                let mut connections = connections.lock().unwrap();
                *connections += 1;
                *connections == 1
            };
            if first {
                // The receiver reads a part of a batch, and then closes the
                // connection.
                let _ = stream.read(&mut [0; 4096]);
            } else {
                reader.read(stream);
            }
        });
        let log = auditor(quick(Syslog::tcp(address.to_string())).batch(100, 1 << 20));
        give(&log, 1000);
        wait("all", || {
            // Another record makes the sender check its connection.
            log.logger()
                .record(Event::new("test.severity.info"))
                .unwrap();
            let mut found = all_markers(&seen.all());
            found.sort_unstable();
            found.dedup();
            found.len() == 1000
        });
    }

    #[test]
    fn all_event_fields_present_in_syslog_output() {
        let message = message(
            |syslog| syslog,
            user_create("all").reason("why").request_id("r-1"),
        );
        for text in [
            "\"id\":\"alice\"",
            "\"marker\":\"all\"",
            "\"reason\":\"why\"",
            "\"request_id\":\"r-1\"",
        ] {
            assert!(message.contains(text), "{message}");
        }
    }

    #[test]
    fn syslog_flushes_partial_batch_on_close() {
        let (seen, address) = server();
        let log = auditor(quick(Syslog::tcp(address)).batch(100, 1 << 20).linger(LONG));
        give(&log, 3);
        assert_eq!(log.shutdown(LONG).records, 0);
        assert_eq!(seen.wait(3).len(), 3);
    }

    #[test]
    fn syslog_preserves_rfc_5424_frame_delimiters_across_batch() {
        let (seen, address) = server();
        let log = auditor(quick(Syslog::tcp(address)));
        // These texts could be mistaken for the beginning of another message.
        for text in ["a\n<13>1 b", "é 5 <1>1", "\u{2028}"] {
            log.logger().record(user_create(text)).unwrap();
        }
        assert_eq!(
            all_markers(&seen.wait(3)),
            ["a\n<13>1 b", "é 5 <1>1", "\u{2028}"]
        );
    }

    #[test]
    fn syslog_flushes_oversized_single_event_alone() {
        let (seen, address) = server();
        let log = auditor(quick(Syslog::tcp(address)).batch(100, 1024).linger(LONG));
        log.logger().record(user_create("x".repeat(3000))).unwrap();
        assert!(seen.wait(1)[0].len() > 3000);
    }

    #[cfg(feature = "syslog-tls")]
    fn untrusted(certificates: &Certificates, server: Arc<rustls::ServerConfig>) {
        let (seen, address) = tls(server);
        let log = auditor(quick(
            Syslog::tls(address).ca_file(certificates.path("ca.pem")),
        ));
        give(&log, 1);
        wait("the failure", || log.status().destinations[0].failing);
        assert_eq!(
            log.status().destinations[0].trouble.unwrap().kind,
            Trouble::Tls
        );
        assert_eq!((log.shutdown(NO_TIME).records, seen.all().len()), (1, 0));
    }

    #[cfg(feature = "syslog-tls")]
    #[test]
    fn syslog_tls_rejects_an_expired_server_certificate() {
        let certificates = Certificates::new();
        untrusted(&certificates, certificates.expired("localhost"));
    }

    #[cfg(feature = "syslog-tls")]
    #[test]
    fn syslog_tls_rejects_a_wrong_cn_server_certificate() {
        let certificates = Certificates::new();
        untrusted(&certificates, certificates.server("other.example", false));
    }

    #[cfg(feature = "syslog-tls")]
    #[test]
    fn syslog_new_returns_bounded_under_a_stalled_tls_handshake() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let certificates = Certificates::new();
        let address = format!("localhost:{}", listener.local_addr().unwrap().port());
        let start = Instant::now();
        let stalled = quick(Syslog::tls(address).ca_file(certificates.path("ca.pem")));
        let log = auditor(stalled.timeout(Duration::from_secs(1)));
        give(&log, 1);
        wait("the timeout", || log.status().destinations[0].failing);
        assert_eq!(log.shutdown(NO_TIME).records, 1);
        assert!(start.elapsed() < Duration::from_secs(15));
    }

    #[test]
    fn syslog_rejects_a_dns_unresolvable_destination_promptly() {
        let log = auditor(quick(Syslog::tcp("unresolvable.invalid:514")));
        give(&log, 1);
        wait("the failure", || log.status().destinations[0].failing);
        assert_eq!(
            log.status().destinations[0].trouble.unwrap().kind,
            Trouble::Connect
        );
        log.shutdown(NO_TIME);
    }

    #[test]
    fn max_retries_exceeded_returns_error() {
        // Differs: the number of retries isn't limited, and `ready` shows the failure
        // to the application.
        let log = auditor(
            quick(Syslog::tcp("127.0.0.1:1"))
                .queue(3, 1 << 20)
                .on_full(audit_log::OnFull::Stop),
        );
        let logger = log.logger();
        let taken = (0..10).take_while(|_| logger.record(user_create("a")).is_ok());
        assert!(taken.count() <= 3);
        let unwritable = Err(audit_log::Refused::Unwritable);
        wait("the failure", || logger.ready() == unwritable);
        log.shutdown(NO_TIME);
    }
}
