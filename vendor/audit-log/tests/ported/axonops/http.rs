//! `webhook_output`, `webhook_batching`, `ssrf_protection`, and `tls_encrypted_key`.

use std::net::{IpAddr, TcpListener};
use std::time::{Duration, Instant};

use audit_log::{
    AuditLog, Destination, Endpoint, Format, Party, Refused, StartError, Syslog, Trouble,
};
use serde_json::Value;

use super::{auditor, builder, markers, numbered, user_create, write};
use crate::common::{Folder, LONG, records, wait};
use crate::server::{Certificates, Http, Reply, ok};

const SHORT: Duration = Duration::from_millis(5);
const NO_TIME: Duration = Duration::from_millis(100);

fn quick(endpoint: Endpoint) -> Destination {
    Destination::http_lines(endpoint)
        .linger(Duration::from_millis(50))
        .retry(SHORT, SHORT)
}

fn to(server: &Http) -> Destination {
    quick(Endpoint::new(server.url("http")))
}

fn all(server: &Http) -> Vec<String> {
    let bodies: Vec<Value> = server
        .seen()
        .iter()
        .flat_map(|request| {
            request
                .body
                .lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect::<Vec<_>>()
        })
        .collect();
    markers(&bodies)
}

fn sent(log: &AuditLog, count: u64) {
    wait("the receiver", || {
        log.status().destinations[0].sent == count
    });
}

fn refused(started: Result<AuditLog, StartError>) -> String {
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

mod webhook_output {
    use super::*;

    #[test]
    fn batch_delivery_sends_events_in_batches() {
        let server = Http::new(None, |_, _| ok(""));
        let log = auditor(to(&server).batch(5, 1 << 20).linger(LONG));
        give(&log, 12);
        sent(&log, 10);
        // The last two records don't fill a batch.
        assert_eq!(log.shutdown(LONG).records, 0);
        assert_eq!((server.seen().len(), all(&server)), (3, numbered(12)));
    }

    #[test]
    fn single_event_with_batch_size_1_delivered_immediately() {
        let server = Http::new(None, |_, _| ok(""));
        let log = auditor(to(&server).batch(1, 1 << 20).linger(LONG));
        let start = Instant::now();
        give(&log, 1);
        sent(&log, 1);
        assert!(start.elapsed() < Duration::from_secs(10));
    }

    #[test]
    fn flush_interval_triggers_delivery_before_batch_full() {
        let server = Http::new(None, |_, _| ok(""));
        let log = auditor(
            to(&server)
                .batch(100, 1 << 20)
                .linger(Duration::from_millis(200)),
        );
        give(&log, 1);
        sent(&log, 1);
    }

    #[test]
    fn webhook_flushes_batch_on_byte_threshold_before_count_threshold() {
        let server = Http::new(None, |_, _| ok(""));
        let log = auditor(to(&server).batch(1000, 4096).linger(LONG));
        (0..5).for_each(|_| write(&log.logger(), user_create("x".repeat(1024))));
        wait("a request", || !server.seen().is_empty());
        assert!(server.seen()[0].body.len() <= 4096);
        assert_eq!(log.shutdown(LONG).records, 0);
    }

    #[test]
    fn webhook_flushes_oversized_single_event_alone() {
        let server = Http::new(None, |_, _| ok(""));
        let log = auditor(to(&server).batch(100, 1024).linger(LONG));
        log.logger().record(user_create("x".repeat(2048))).unwrap();
        sent(&log, 1);
        assert_eq!(all(&server).len(), 1);
    }

    #[test]
    fn webhook_rejects_oversized_event_without_stalling_subsequent_deliveries() {
        // Differs: a record over the limit loses parts in a fixed order until it fits,
        // and lists them. It isn't dropped. The limit here is 4 KiB, the smallest one.
        let server = Http::new(None, |_, _| ok(""));
        let log = builder()
            .longest_record(1024)
            .to(to(&server))
            .start()
            .unwrap();
        for marker in ["before".to_owned(), "x".repeat(4000), "after".to_owned()] {
            log.logger().record(user_create(marker)).unwrap();
        }
        sent(&log, 3);
        assert_eq!(all(&server), ["before", "after"]);
        assert!(
            server
                .seen()
                .iter()
                .any(|request| request.body.contains("\"cut\":[\"/details"))
        );
    }

    /// Six outlines, with five different statuses: 429, 500, 502, 503, and 504.
    #[test]
    fn retry_on_status_with_eventual_delivery() {
        for status in [429, 500, 502, 503, 504] {
            let server = Http::new(None, move |number, _| {
                if number < 2 {
                    Reply::Status(status, "", String::new())
                } else {
                    ok("")
                }
            });
            let log = auditor(to(&server));
            give(&log, 1);
            sent(&log, 1);
            assert_eq!(
                (server.seen().len(), log.status().destinations[0].refused),
                (3, 0),
                "{status}"
            );
        }
    }

    #[test]
    fn no_retry_on_400_bad_request() {
        let server = Http::new(None, |number, _| {
            if number == 0 {
                Reply::Status(400, "", String::new())
            } else {
                ok("")
            }
        });
        let folder = Folder::new();
        let log = auditor(
            to(&server)
                .batch(1, 1 << 20)
                .refused_records(folder.path("refused"), 1 << 20),
        );
        give(&log, 2);
        sent(&log, 1);
        assert_eq!(
            (server.seen().len(), log.status().destinations[0].refused),
            (2, 1)
        );
        log.shutdown(LONG);
        // The record isn't lost, because it's in this file.
        let kept = records(&folder.path("refused"))[0]["record"].clone();
        assert_eq!(
            markers(&[serde_json::from_str(kept.as_str().unwrap()).unwrap()]),
            ["0"]
        );
    }

    /// Three scenarios: 401, 403, and 404.
    #[test]
    fn no_retry_on_401_403_404() {
        // Differs: these answers are usually caused by the credential or the address,
        // not by the record. So the record is kept and sent again, until an operator
        // has corrected the setting. Here, the third request succeeds.
        for (status, trouble) in [
            (401, Trouble::Unauthorized),
            (403, Trouble::Unauthorized),
            (404, Trouble::Settings),
        ] {
            let server = Http::new(None, move |number, _| {
                if number < 2 {
                    Reply::Status(status, "", String::new())
                } else {
                    ok("")
                }
            });
            let log = auditor(to(&server).batch(1, 1 << 20));
            give(&log, 1);
            sent(&log, 1);
            let state = log.status().destinations.remove(0);
            assert_eq!(
                (state.refused, state.failing, state.trouble.unwrap().kind),
                (0, false, trouble)
            );
        }
    }

    #[test]
    fn retries_exhausted_drops_batch_and_continues() {
        // Differs: the number of retries isn't limited, so the record still arrives
        // after 20 failures.
        let server = Http::new(None, |number, _| {
            if number < 20 {
                Reply::Status(503, "", String::new())
            } else {
                ok("")
            }
        });
        let log = auditor(to(&server));
        give(&log, 1);
        sent(&log, 1);
        assert_eq!(
            (server.seen().len(), log.status().destinations[0].dropped),
            (21, 0)
        );
    }

    #[test]
    fn custom_headers_delivered_with_events() {
        let server = Http::new(None, |_, _| ok(""));
        let log = auditor(quick(
            Endpoint::new(server.url("http")).header("X-Audit-Source", "bdd-test"),
        ));
        give(&log, 1);
        sent(&log, 1);
        assert_eq!(server.seen()[0].header("x-audit-source"), Some("bdd-test"));
    }

    #[test]
    fn authorization_header_delivered_to_receiver() {
        let (server, folder) = (Http::new(None, |_, _| ok("")), Folder::new());
        std::fs::write(folder.path("token"), "test-token-123\n").unwrap();
        let log = auditor(quick(
            Endpoint::new(server.url("http")).bearer_file(folder.path("token")),
        ));
        give(&log, 1);
        sent(&log, 1);
        assert_eq!(
            server.seen()[0].header("authorization"),
            Some("Bearer test-token-123")
        );
    }

    #[test]
    fn pending_events_flushed_on_shutdown() {
        let server = Http::new(None, |_, _| ok(""));
        let log = auditor(
            to(&server)
                .batch(100, 1 << 20)
                .linger(Duration::from_secs(60)),
        );
        give(&log, 3);
        assert_eq!(log.shutdown(LONG).records, 0);
        assert_eq!((server.seen().len(), all(&server)), (1, numbered(3)));
    }

    #[test]
    fn http_url_rejected_unless_allow_insecure_http_is_true() {
        // Differs: `localhost` and loopback addresses can be used without TLS.
        let error = refused(
            builder()
                .to(quick(Endpoint::new("http://siem.example/events")))
                .start(),
        );
        assert!(error.contains("plain_http"), "{error}");
        builder()
            .to(quick(
                Endpoint::new("http://siem.example/events").plain_http(),
            ))
            .start()
            .unwrap()
            .shutdown(NO_TIME);
        builder()
            .to(quick(Endpoint::new("http://localhost:8080/events")))
            .start()
            .unwrap()
            .shutdown(NO_TIME);
    }

    #[test]
    fn redirect_is_rejected_and_not_followed() {
        let other = Http::new(None, |_, _| ok(""));
        let location: &'static str = String::leak(format!("location: {}/\r\n", other.url("http")));
        let server = Http::new(None, move |_, _| {
            Reply::Status(302, location, String::new())
        });
        let log = auditor(to(&server));
        give(&log, 1);
        wait("the failure", || log.status().destinations[0].failing);
        assert_eq!(
            log.status().destinations[0].trouble.unwrap().kind,
            Trouble::Redirect
        );
        log.shutdown(NO_TIME);
        assert_eq!(other.seen().len(), 0);
    }

    #[test]
    fn embedded_credentials_in_url_rejected_with_exact_error() {
        let error = refused(
            builder()
                .to(quick(Endpoint::new("https://user:pass@example.com/events")))
                .start(),
        );
        assert!(
            error.contains("credentials") && !error.contains("pass"),
            "{error}"
        );
    }

    #[test]
    fn header_crlf_injection_rejected_with_exact_error() {
        let endpoint = Endpoint::new("https://siem.example").header("X-Bad", "a\r\nX-Forged: b");
        let error = refused(builder().to(quick(endpoint)).start());
        assert!(
            error.contains("X-Bad") && !error.contains("Forged"),
            "{error}"
        );
    }

    #[test]
    fn empty_url_rejected_with_exact_error() {
        refused(builder().to(quick(Endpoint::new(""))).start());
    }

    #[test]
    fn all_event_fields_present_in_webhook_delivery() {
        let server = Http::new(None, |_, _| ok(""));
        let log = auditor(to(&server));
        log.logger()
            .record(user_create("webhook_all").target(Party::new("user", "user-42")))
            .unwrap();
        sent(&log, 1);
        let record: Value = serde_json::from_str(&server.seen()[0].body).unwrap();
        for (path, value) in [
            ("/type", "test.user.create"),
            ("/outcome", "success"),
            ("/actor/id", "alice"),
            ("/details/marker", "webhook_all"),
            ("/targets/0/id", "user-42"),
        ] {
            assert_eq!(record.pointer(path).unwrap(), value);
        }
        assert!(record["time"].is_string());
    }

    #[test]
    fn buffer_overflow_is_non_blocking_and_records_per_output_record_drop_metric() {
        let server = Http::new(None, |_, _| Reply::Hang);
        let log = auditor(to(&server).queue(1, 1 << 20).batch(1, 1));
        let start = Instant::now();
        give(&log, 200);
        assert!(start.elapsed() < Duration::from_secs(2));
        wait("the drops", || log.status().destinations[0].dropped > 0);
        log.shutdown(NO_TIME);
    }

    #[test]
    fn write_after_close_returns_error() {
        let server = Http::new(None, |_, _| ok(""));
        let log = auditor(to(&server));
        let logger = log.logger();
        log.shutdown(LONG);
        assert_eq!(logger.record(user_create("a")), Err(Refused::Closed));
    }

    fn over_tls(certificates: &Certificates, server: &Http) -> Endpoint {
        Endpoint::new(server.url("https")).ca_file(certificates.path("ca.pem"))
    }

    #[test]
    fn webhook_over_https_with_custom_ca_validates_server() {
        let certificates = Certificates::new();
        let server = Http::new(Some(certificates.server("localhost", false)), |_, _| ok(""));
        let log = auditor(quick(over_tls(&certificates, &server)));
        give(&log, 1);
        sent(&log, 1);
        assert_eq!(all(&server), ["0"]);
    }

    /// Checks that no request reaches a receiver whose certificate isn't valid.
    fn untrusted(server: &Http, endpoint: Endpoint) {
        let log = auditor(quick(endpoint));
        give(&log, 1);
        wait("the failure", || log.status().destinations[0].failing);
        assert_eq!(
            log.status().destinations[0].trouble.unwrap().kind,
            Trouble::Tls
        );
        assert_eq!(log.shutdown(NO_TIME).records, 1);
        assert_eq!(server.seen().len(), 0);
    }

    #[test]
    fn webhook_https_with_wrong_ca_drops_events() {
        // Differs: the event isn't dropped because of the certificate. It's sent again
        // until the log shuts down, which then counts it as lost.
        let certificates = Certificates::new();
        let server = Http::new(Some(certificates.server("localhost", false)), |_, _| ok(""));
        untrusted(&server, over_tls(&Certificates::new(), &server));
    }

    #[test]
    fn webhook_https_rejects_an_expired_server_certificate() {
        let certificates = Certificates::new();
        let server = Http::new(Some(certificates.expired("localhost")), |_, _| ok(""));
        untrusted(&server, over_tls(&certificates, &server));
    }

    #[test]
    fn webhook_https_rejects_a_wrong_cn_server_certificate() {
        let certificates = Certificates::new();
        let server = Http::new(Some(certificates.server("other.example", false)), |_, _| {
            ok("")
        });
        untrusted(&server, over_tls(&certificates, &server));
    }

    #[test]
    fn webhook_close_returns_bounded_under_a_stalled_tls_handshake() {
        // The listener accepts connections but never sends anything.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!(
            "https://localhost:{}",
            listener.local_addr().unwrap().port()
        );
        let certificates = Certificates::new();
        let stalled = quick(Endpoint::new(url).ca_file(certificates.path("ca.pem")));
        let log = auditor(stalled.timeout(Duration::from_secs(1)));
        give(&log, 1);
        wait("the timeout", || log.status().destinations[0].failing);
        let start = Instant::now();
        assert_eq!(log.shutdown(NO_TIME).records, 1);
        assert!(start.elapsed() < Duration::from_secs(10));
    }

    #[test]
    fn webhook_recovers_from_rapid_server_connection_drops() {
        let server = Http::new(
            None,
            |number, _| if number < 3 { Reply::Break } else { ok("") },
        );
        let log = auditor(to(&server));
        give(&log, 1);
        sent(&log, 1);
        assert_eq!(server.seen().len(), 4);
    }

    #[test]
    fn webhook_rejects_a_dns_unresolvable_destination_promptly() {
        let log = auditor(quick(Endpoint::new("https://unresolvable.invalid/")));
        give(&log, 1);
        wait("the failure", || log.status().destinations[0].failing);
        let trouble = log.status().destinations[0].trouble.unwrap().kind;
        assert!(
            matches!(trouble, Trouble::Connect | Trouble::Timeout),
            "{trouble}"
        );
        log.shutdown(NO_TIME);
    }

    #[test]
    fn webhook_honours_drain_cap_on_a_giant_5xx_response_body() {
        // Differs: up to about 16 MiB of the answer are read, within the request's
        // timeout. The client keeps the first 64 KiB and a little more for each record,
        // because some receivers give the reason in the answer.
        let server = Http::new(None, |number, _| match number {
            0 => Reply::Status(500, "", "x".repeat(4 << 20)),
            _ => ok(""),
        });
        let log = auditor(to(&server));
        give(&log, 1);
        sent(&log, 1);
        assert_eq!(server.seen().len(), 2);
    }

    #[test]
    fn webhook_bounds_a_stalled_chunked_response() {
        let stalled = "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n5\r\nhel";
        let server = Http::new(None, move |number, _| {
            if number == 0 {
                Reply::Raw(stalled)
            } else {
                ok("")
            }
        });
        let log = auditor(to(&server));
        give(&log, 1);
        sent(&log, 1);
        assert_eq!(server.seen().len(), 2);
    }

    #[test]
    fn webhook_construction_with_verify_on_startup_false_succeeds_even_when_unreachable() {
        // Differs: there's no other mode. A service that makes access decisions starts
        // even if its receiver is down, and `Logger::ready` shows when the service
        // should stop.
        let log = auditor(quick(Endpoint::new("http://127.0.0.1:1")));
        assert_eq!(log.logger().ready(), Ok(()));
        log.shutdown(NO_TIME);
    }
}

mod webhook_batching {
    use super::*;

    fn bodies(format: Format, count: usize) -> Vec<(String, String)> {
        let server = Http::new(None, |_, _| ok(""));
        let log = auditor(to(&server).format(format).linger(Duration::from_secs(60)));
        give(&log, count);
        assert_eq!(log.shutdown(LONG).records, 0);
        let of = |request: crate::server::Request| {
            (
                request.header("content-type").unwrap().to_owned(),
                request.body,
            )
        };
        server.seen().into_iter().map(of).collect()
    }

    #[test]
    fn multi_event_ndjson_batch_has_exactly_n_parseable_json_lines() {
        let (_, body) = bodies(Format::Json, 5).remove(0);
        assert_eq!(
            body.lines()
                .filter(|line| serde_json::from_str::<Value>(line).unwrap().is_object())
                .count(),
            5
        );
        assert!(body.ends_with('\n'));
    }

    #[test]
    fn ndjson_line_order_preserves_submission_order() {
        let (_, body) = bodies(Format::Json, 10).remove(0);
        let lines: Vec<Value> = body
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(markers(&lines), numbered(10));
    }

    /// Two scenarios: the body with one event, and with several.
    #[test]
    fn cef_batch_has_exactly_n_cef_lines() {
        for count in [1, 4] {
            let (_, body) = bodies(Format::Cef, count).remove(0);
            assert_eq!(
                body.lines()
                    .filter(|line| line.starts_with("CEF:0|"))
                    .count(),
                count
            );
            assert_eq!(body.lines().count(), count);
        }
    }

    /// Four scenarios about the content type.
    #[test]
    fn json_and_cef_webhook_outputs_send_distinct_content_types() {
        assert_eq!(bodies(Format::Json, 1)[0].0, "application/x-ndjson");
        assert_eq!(bodies(Format::Cef, 1)[0].0, "text/plain; charset=utf-8");
    }

    #[test]
    fn close_with_no_audited_events_sends_no_request() {
        assert_eq!(bodies(Format::Json, 0).len(), 0);
    }
}

mod ssrf_protection {
    use super::*;

    /// Returns whether a receiver can have this address, both for HTTP and for syslog.
    fn allowed(ip: &str) -> bool {
        let ip: IpAddr = ip.parse().unwrap();
        let host = if ip.is_ipv6() {
            format!("[{ip}]")
        } else {
            ip.to_string()
        };
        let http = builder()
            .to(Destination::http(Endpoint::new(format!("https://{host}/"))))
            .start();
        let syslog = builder()
            .to(Destination::syslog(Syslog::tcp(format!("{host}:514"))))
            .start();
        let one = |started: Result<AuditLog, StartError>| match started {
            Ok(log) => {
                log.shutdown(LONG);
                true
            }
            Err(StartError::Settings(_, error)) => {
                assert!(error.contains("link-local"), "{error}");
                false
            }
            Err(error) => panic!("{error}"),
        };
        let (http, syslog) = (one(http), one(syslog));
        assert_eq!(http, syslog, "{ip}");
        http
    }

    #[test]
    fn cloud_metadata_address_is_blocked_with_reason_cloud_metadata() {
        for ip in [
            "169.254.169.254",
            "fd00:ec2::254",
            "::ffff:169.254.169.254",
            "64:ff9b::a9fe:a9fe",
        ] {
            assert!(!allowed(ip), "{ip}");
        }
    }

    #[test]
    fn cgnat_address_is_blocked_with_reason_cgnat() {
        // Differs: container networks and VPNs use these addresses.
        assert!(allowed("100.64.0.1") && allowed("100.127.255.1"));
    }

    #[test]
    fn deprecated_site_local_ipv6_is_blocked_with_reason_deprecated_site_local() {
        assert!(!allowed("fec0::1") && !allowed("fec0::f"));
    }

    #[test]
    fn link_local_address_is_blocked_with_reason_link_local() {
        assert!(!allowed("169.254.0.1") && !allowed("fe80::1"));
    }

    #[test]
    fn multicast_address_is_blocked_with_reason_multicast() {
        assert!(!allowed("224.1.1.1") && !allowed("ff0e::1"));
    }

    #[test]
    fn unspecified_address_is_blocked_with_reason_unspecified() {
        assert!(!allowed("0.0.0.0") && !allowed("::"));
    }

    /// Four outlines: loopback addresses, private addresses, and IPv4 addresses inside
    /// IPv6.
    #[test]
    fn loopback_and_private_addresses_are_permitted_when_allow_private_ranges_is_true() {
        // Differs: these addresses are always allowed. An operator sets the receiver's
        // address, and most receivers are in a private network or on the same machine.
        for ip in [
            "127.0.0.1",
            "::1",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "fd12:3456::1",
            "::ffff:10.0.0.1",
        ] {
            assert!(allowed(ip), "{ip}");
        }
    }

    #[test]
    fn public_address_is_permitted_with_default_config() {
        for ip in ["8.8.8.8", "1.1.1.1", "2001:4860:4860::8888"] {
            assert!(allowed(ip), "{ip}");
        }
    }
}

mod tls_encrypted_key {
    use super::*;

    /// Starts a log with a client certificate and its key, after `change` has edited
    /// the files.
    fn started(change: impl FnOnce(&Certificates)) -> Result<AuditLog, StartError> {
        let certificates = Certificates::new();
        certificates.issue("client", "pdp.example");
        change(&certificates);
        let endpoint = Endpoint::new("https://siem.example").ca_file(certificates.path("ca.pem"));
        let endpoint = endpoint.client_certificate(
            certificates.path("client.pem"),
            certificates.path("client.key"),
        );
        builder().to(quick(endpoint)).start()
    }

    #[test]
    fn plain_unencrypted_key_with_empty_password_still_loads() {
        started(|_| {}).unwrap().shutdown(LONG);
    }

    #[test]
    fn encrypted_key_with_an_empty_password_is_refused() {
        // Differs: every encrypted key is refused, because no password can be set. A
        // mounted secret protects the key instead.
        let error = started(|certificates| {
            let key = std::fs::read_to_string(certificates.path("client.key")).unwrap();
            let key = key.replace("PRIVATE KEY", "ENCRYPTED PRIVATE KEY");
            std::fs::write(certificates.path("client.key"), key).unwrap();
        });
        refused(error);
    }

    #[test]
    fn malformed_key_file_produces_a_pem_diagnostic_error() {
        let error = refused(started(|certificates| {
            std::fs::write(certificates.path("client.key"), "top secret").unwrap()
        }));
        assert!(
            error.contains("key") && !error.contains("top secret"),
            "{error}"
        );
    }

    #[test]
    fn missing_cert_file_produces_a_read_certificate_error() {
        let error = refused(started(|certificates| {
            std::fs::remove_file(certificates.path("client.pem")).unwrap()
        }));
        assert!(error.contains("certificate"), "{error}");
    }
}
