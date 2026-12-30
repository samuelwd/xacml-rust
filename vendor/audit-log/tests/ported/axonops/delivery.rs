//! `async_buffer_shutdown`, `graceful_shutdown`, `output_isolation`,
//! `per_output_buffer_drops`, `sync_delivery`, `stdout_output`, `core_audit`,
//! `metadata_writer`, `metrics`, `event_count_metrics`, and `error_discrimination`.

use std::io::{self, Write};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use audit_log::{
    AuditLog, Delivery, Destination, Event, Item, LogFile, OnFull, Refused, Service, Severity,
    StartError, Syslog, Transport, Trouble,
};

use super::{auditor, builder, markers, numbered, told, user_create, write};
use crate::common::{Folder, Gate, LONG, records, wait};

const NO_TIME: Duration = Duration::from_millis(100);

/// A destination that panics.
struct Panics;

impl Write for Panics {
    fn write(&mut self, _: &[u8]) -> io::Result<usize> {
        panic!("told to panic")
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn file(folder: &Folder, name: &str) -> Destination {
    Destination::file(LogFile::new(folder.path(name))).name(name)
}

mod async_buffer_shutdown {
    use super::*;

    #[test]
    fn file_output_drains_all_buffered_events_on_close() {
        let folder = Folder::new();
        let log = auditor(file(&folder, "audit.log"));
        for number in numbered(500) {
            log.logger().record(user_create(number)).unwrap();
        }
        assert_eq!(log.shutdown(LONG).records, 0);
        assert_eq!(markers(&records(&folder.path("audit.log"))), numbered(500));
    }

    #[test]
    fn concurrent_close_and_audit_does_not_panic() {
        let gate = Gate::default();
        let log = auditor(Destination::writer(gate.clone()));
        let threads: Vec<_> = (0..10)
            .map(|_| {
                let logger = log.logger();
                std::thread::spawn(move || {
                    // Each event is accepted, or refused because the log is closed.
                    let taken = (0..200).map(|_| logger.record(user_create("a")));
                    taken
                        .map(|one| one.map_err(|error| assert_eq!(error, Refused::Closed)))
                        .filter(Result::is_ok)
                        .count()
                })
            })
            .collect();
        let left = log.shutdown(LONG).records;
        let taken: usize = threads
            .into_iter()
            .map(|thread| thread.join().unwrap())
            .sum();
        assert_eq!((left, markers(&gate.records()).len()), (0, taken));
    }

    #[test]
    fn close_with_error_output_does_not_block_file_drain() {
        let (folder, gate) = (Folder::new(), Gate::default());
        gate.set(false, true);
        let log = builder()
            .to(Destination::writer(gate.clone()))
            .to(file(&folder, "audit.log"))
            .start()
            .unwrap();
        for number in numbered(50) {
            log.logger().record(user_create(number)).unwrap();
        }
        // The first destination fails until the file has all records.
        let shutdown = std::thread::spawn(|| log.shutdown(LONG));
        let text = || std::fs::read_to_string(folder.path("audit.log")).unwrap();
        wait("the file", || text().lines().count() == 50);
        assert!(!shutdown.is_finished());
        gate.set(false, false);
        assert_eq!(shutdown.join().unwrap().records, 0);
        assert_eq!(markers(&records(&folder.path("audit.log"))), numbered(50));
    }

    #[test]
    fn shutdown_completes_within_timeout_when_output_write_blocks() {
        let gate = Gate::default();
        gate.set(true, false);
        let log = auditor(Destination::writer(gate.clone()));
        log.logger().record(user_create("a")).unwrap();
        let start = Instant::now();
        assert_eq!(log.shutdown(NO_TIME).records, 1);
        assert!(start.elapsed() < Duration::from_secs(5));
        gate.set(false, false);
    }

    #[test]
    fn synchronous_audit_event_returns_err_closed_after_auditor_is_closed() {
        let log = auditor(Destination::writer(io::sink()));
        let logger = log.logger();
        log.shutdown(LONG);
        assert_eq!(
            logger.record_and_wait(user_create("a"), LONG),
            Err(Refused::Closed)
        );
    }

    #[test]
    fn synchronous_delivery_isolates_a_panicking_output_from_a_healthy_output() {
        let gate = Gate::default();
        let log = builder()
            .to(Destination::writer(Panics).name("bad"))
            .to(Destination::writer(gate.clone()))
            .start();
        let log = log.unwrap();
        for number in numbered(5) {
            log.logger().record(user_create(number)).unwrap();
        }
        wait("the healthy output", || {
            markers(&gate.records()) == numbered(5)
        });
        log.shutdown(NO_TIME);
    }

    #[test]
    fn file_output_with_buffer_size_0_coerces_to_default_capacity() {
        // Differs: the smallest capacity that works is used, which is one record.
        let gate = Gate::default();
        let log = builder()
            .queue(0, 0)
            .to(Destination::writer(gate.clone())
                .queue(0, 0)
                .on_full(OnFull::Stop))
            .start();
        let log = log.unwrap();
        log.logger()
            .record_and_wait(user_create("a"), LONG)
            .unwrap();
        assert_eq!(markers(&gate.records()), ["a"]);
    }

    /// Checks that every accepted record was written, or was counted in a drop
    /// report.
    fn invariant(gate: &Gate, log: AuditLog, taken: u64) {
        let logger = log.logger();
        assert_eq!(log.shutdown(LONG).records, 0);
        let status = logger.status().destinations.remove(0);
        assert_eq!(
            markers(&gate.records()).len() as u64 + status.dropped,
            taken,
            "{status:?}"
        );
        assert_eq!(told(gate), status.dropped);
    }

    #[test]
    fn delivery_accounting_invariant_holds_under_a_mixed_workload() {
        let gate = Gate::default();
        let log = auditor(Destination::writer(gate.clone()));
        let logger = log.logger();
        std::thread::scope(|scope| {
            for _ in 0..4 {
                scope.spawn(|| (0..250).for_each(|_| write(&logger, user_create("a"))));
            }
        });
        invariant(&gate, log, 1000);
    }

    #[test]
    fn delivery_accounting_invariant_holds_when_an_output_write_returns_an_error() {
        // Differs: a record that can't be written is written later, and doesn't count
        // as failed.
        let gate = Gate::default();
        gate.set(false, true);
        let log = auditor(Destination::writer(gate.clone()));
        for _ in 0..100 {
            log.logger().record(user_create("a")).unwrap();
        }
        wait("the failure", || log.status().destinations[0].failing);
        gate.set(false, false);
        invariant(&gate, log, 100);
    }

    #[test]
    fn delivery_accounting_invariant_holds_when_the_async_queue_overflows() {
        let gate = Gate::default();
        gate.set(true, false);
        let log = auditor(Destination::writer(gate.clone()).queue(5, 1 << 20));
        for _ in 0..200 {
            log.logger().record(user_create("a")).unwrap();
        }
        wait("a drop", || {
            log.status().destinations[0].dropped > 0 && log.status().waiting == 0
        });
        gate.set(false, false);
        invariant(&gate, log, 200);
    }
}

mod graceful_shutdown {
    use super::*;

    #[test]
    fn pending_events_are_drained_on_close() {
        let gate = Gate::default();
        let log = auditor(Destination::writer(gate.clone()));
        log.logger().record(user_create("drain")).unwrap();
        assert_eq!(log.shutdown(LONG).records, 0);
        assert_eq!(markers(&gate.records()), ["drain"]);
    }

    #[test]
    fn audit_after_close_returns_err_closed() {
        let log = auditor(Destination::writer(io::sink()));
        let logger = log.logger();
        log.shutdown(LONG);
        assert_eq!(logger.record(user_create("a")), Err(Refused::Closed));
        assert_eq!(logger.ready(), Err(Refused::Closed));
    }

    #[test]
    fn close_with_zero_outputs_completes_successfully() {
        // Differs: a log without a destination doesn't start, because it would be a
        // mistake.
        assert!(matches!(builder().start(), Err(StartError::NoDestination)));
    }

    #[test]
    fn multiple_events_all_drained_before_close_returns() {
        let gate = Gate::default();
        let log = auditor(Destination::writer(gate.clone()));
        for number in numbered(100) {
            log.logger().record(user_create(number)).unwrap();
        }
        log.shutdown(LONG);
        assert_eq!(markers(&gate.records()), numbered(100));
    }

    #[test]
    fn drain_timeout_does_not_hang_indefinitely() {
        let gate = Gate::default();
        gate.set(true, false);
        let log = auditor(Destination::writer(gate.clone()));
        for number in numbered(100) {
            log.logger().record(user_create(number)).unwrap();
        }
        let start = Instant::now();
        assert_eq!(log.shutdown(NO_TIME).records, 100);
        assert!(start.elapsed() < Duration::from_secs(5));
        gate.set(false, false);
    }

    #[test]
    fn close_with_multiple_outputs_closes_all() {
        let folder = Folder::new();
        let names = ["a", "b", "c"];
        let log = names
            .iter()
            .fold(builder(), |builder, name| builder.to(file(&folder, name)))
            .start()
            .unwrap();
        log.logger().record(user_create("a")).unwrap();
        log.shutdown(LONG);
        // The files are closed, because each can be opened again.
        let again = names
            .iter()
            .fold(builder(), |builder, name| builder.to(file(&folder, name)))
            .start();
        again.unwrap().shutdown(LONG);
        for name in names {
            assert_eq!(markers(&records(&folder.path(name))), ["a"]);
        }
    }

    #[test]
    fn per_output_async_buffers_drained_during_close() {
        let folder = Folder::new();
        let log = builder()
            .to(file(&folder, "a"))
            .to(file(&folder, "b"))
            .start()
            .unwrap();
        for number in numbered(200) {
            log.logger().record(user_create(number)).unwrap();
        }
        assert_eq!(log.shutdown(LONG).records, 0);
        for name in ["a", "b"] {
            assert_eq!(markers(&records(&folder.path(name))), numbered(200));
        }
    }
}

mod output_isolation {
    use super::*;

    #[test]
    fn multiple_recording_outputs_each_receive_all_events() {
        let gates = [Gate::default(), Gate::default(), Gate::default()];
        let to = |(number, gate): (usize, &Gate)| {
            Destination::writer(gate.clone()).name(number.to_string())
        };
        let log = gates
            .iter()
            .enumerate()
            .map(to)
            .fold(builder(), |builder, to| builder.to(to))
            .start()
            .unwrap();
        for number in numbered(20) {
            log.logger().record(user_create(number)).unwrap();
        }
        log.shutdown(LONG);
        for gate in gates {
            assert_eq!(markers(&gate.records()), numbered(20));
        }
    }

    #[test]
    fn unreachable_syslog_does_not_block_file_delivery() {
        let folder = Folder::new();
        let syslog = Destination::syslog(Syslog::tcp("127.0.0.1:1"));
        let log = builder()
            .to(syslog)
            .to(file(&folder, "audit.log"))
            .start()
            .unwrap();
        log.logger().record(user_create("isolated")).unwrap();
        wait("the file", || {
            markers(&records(&folder.path("audit.log"))) == ["isolated"]
        });
        wait("the failure", || log.status().destinations[0].failing);
        assert_eq!(
            log.status().destinations[0].trouble.unwrap().kind,
            Trouble::Connect
        );
        log.shutdown(NO_TIME);
    }
}

mod per_output_buffer_drops {
    use super::*;

    #[test]
    fn file_output_drops_events_when_internal_buffer_is_full() {
        let gate = Gate::default();
        gate.set(true, false);
        let log = auditor(Destination::writer(gate.clone()).queue(1, 1 << 20));
        for number in numbered(50) {
            log.logger().record(user_create(number)).unwrap();
        }
        wait("the drops", || {
            log.status().waiting == 0 && log.status().destinations[0].dropped >= 40
        });
        gate.set(false, false);
    }

    #[test]
    fn per_output_drop_does_not_cause_core_output_error() {
        let gate = Gate::default();
        gate.set(true, false);
        let log = auditor(Destination::writer(gate.clone()).queue(1, 1 << 20));
        // No event is refused.
        assert!((0..50).all(|_| log.logger().record(user_create("a")).is_ok()));
        assert_eq!((log.status().refused, log.status().dropped), (0, 0));
        gate.set(false, false);
    }

    #[test]
    fn multiple_outputs_with_different_buffer_sizes_drop_independently() {
        let (small, large) = (Gate::default(), Gate::default());
        small.set(true, false);
        large.set(true, false);
        let log = builder()
            .to(Destination::writer(small.clone())
                .name("small")
                .queue(1, 1 << 20))
            .to(Destination::writer(large.clone())
                .name("large")
                .queue(10_000, 1 << 24))
            .start()
            .unwrap();
        for number in numbered(100) {
            log.logger().record(user_create(number)).unwrap();
        }
        wait("the drops", || {
            log.status().waiting == 0 && log.status().destinations[0].dropped >= 80
        });
        assert_eq!(log.status().destinations[1].dropped, 0);
        small.set(false, false);
        large.set(false, false);
        log.shutdown(LONG);
        assert_eq!(markers(&large.records()), numbered(100));
    }

    #[test]
    fn syslog_output_drops_events_when_internal_buffer_is_full() {
        let log = auditor(
            Destination::syslog(Syslog::tcp("127.0.0.1:1"))
                .queue(1, 1 << 20)
                .batch(1, 1),
        );
        for number in numbered(50) {
            log.logger().record(user_create(number)).unwrap();
        }
        wait("the drops", || log.status().destinations[0].dropped >= 40);
        log.shutdown(NO_TIME);
    }
}

mod sync_delivery {
    use super::*;

    #[test]
    fn audit_event_returns_only_after_every_output_has_received_the_event() {
        // Differs: this only waits for writers like these with `OnFull::Stop`. With
        // `OnFull::Drop`, they can drop the record, so there would be nothing to wait
        // for.
        let gates = [Gate::default(), Gate::default(), Gate::default()];
        let to = |(number, gate): (usize, &Gate)| {
            Destination::writer(gate.clone())
                .name(number.to_string())
                .on_full(OnFull::Stop)
        };
        let log = gates
            .iter()
            .enumerate()
            .map(to)
            .fold(builder(), |builder, to| builder.to(to))
            .start()
            .unwrap();
        for number in 1..=20 {
            log.logger()
                .record_and_wait(user_create("a"), LONG)
                .unwrap();
            assert!(
                gates
                    .iter()
                    .all(|gate| markers(&gate.records()).len() == number)
            );
        }
    }

    #[test]
    fn synchronous_delivery_recovers_a_panicking_output_and_returns_no_error() {
        // Differs: the caller asked for confirmation that the record is written. It
        // isn't, so the caller gets an error. The call returns in time, and the
        // process continues.
        let log = auditor(Destination::writer(Panics).on_full(OnFull::Stop));
        let _ = log
            .logger()
            .record_and_wait(user_create("a"), NO_TIME)
            .unwrap_err();
        wait("the state", || {
            log.logger().ready() == Err(Refused::Unwritable)
        });
        log.shutdown(NO_TIME);
    }

    #[test]
    fn synchronous_delivery_blocks_the_caller_for_the_duration_of_every_output_write() {
        struct Slow;
        impl Write for Slow {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                std::thread::sleep(Duration::from_millis(100));
                Ok(bytes.len())
            }

            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let log = auditor(Destination::writer(Slow).on_full(OnFull::Stop));
        let start = Instant::now();
        log.logger()
            .record_and_wait(user_create("a"), LONG)
            .unwrap();
        assert!(start.elapsed() >= Duration::from_millis(100));
    }

    #[test]
    fn synchronous_delivery_serialises_concurrent_audit_event_calls_without_losses() {
        let gate = Gate::default();
        let log = auditor(Destination::writer(gate.clone()).on_full(OnFull::Stop));
        std::thread::scope(|scope| {
            for _ in 0..10 {
                let logger = log.logger();
                scope.spawn(move || {
                    (0..50).for_each(|_| {
                        assert!(logger.record_and_wait(user_create("a"), LONG).is_ok())
                    })
                });
            }
        });
        assert_eq!(markers(&gate.records()).len(), 500);
    }
}

mod stdout_output {
    use super::*;

    #[test]
    fn new_stdout_writes_emitted_events_to_os_stdout() {
        // The test starts itself as another process, so that it can read the output.
        if std::env::var_os("AUDIT_LOG_STDOUT").is_some() {
            let log = auditor(Destination::stdout());
            log.logger().record(user_create("to-stdout")).unwrap();
            log.shutdown(LONG);
            return;
        }
        let name =
            "axonops::delivery::stdout_output::new_stdout_writes_emitted_events_to_os_stdout";
        let mut command = std::process::Command::new(std::env::current_exe().unwrap());
        let output = command
            .args([name, "--exact", "--nocapture"])
            .env("AUDIT_LOG_STDOUT", "1")
            .output()
            .unwrap();
        let text = String::from_utf8(output.stdout).unwrap();
        let found = text
            .lines()
            .filter_map(|line| line.find("{\"v\":1").map(|at| &line[at..]));
        let found: Vec<serde_json::Value> = found
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(markers(&found), ["to-stdout"], "{text}");
    }

    #[test]
    fn new_writer_writes_emitted_events_to_the_supplied_io_writer() {
        let gate = Gate::default();
        let log = auditor(Destination::writer(gate.clone()));
        log.logger().record(user_create("to-writer")).unwrap();
        log.shutdown(LONG);
        assert_eq!(markers(&gate.records()), ["to-writer"]);
    }

    #[test]
    fn stdout_output_to_a_closed_pipe_surfaces_broken_pipe_error() {
        let (reader, writer) = io::pipe().unwrap();
        drop(reader);
        let log = auditor(Destination::writer(writer));
        log.logger().record(user_create("a")).unwrap();
        wait("the failure", || log.status().destinations[0].failing);
        assert_eq!(
            log.status().destinations[0].trouble.unwrap().kind,
            Trouble::Write
        );
        log.shutdown(NO_TIME);
    }
}

mod core_audit {
    use super::*;

    fn one(event: Event) -> serde_json::Value {
        written(event).1
    }

    /// Returns the result of `record` without the ID, and the first written record.
    fn written(event: Event) -> (Result<(), Refused>, serde_json::Value) {
        let gate = Gate::default();
        let log = auditor(Destination::writer(gate.clone()));
        let taken = log.logger().record(event).map(|_| ());
        log.shutdown(LONG);
        (taken, gate.records().remove(0))
    }

    #[test]
    fn emit_event_with_required_and_optional_fields_complete_payload() {
        let event = user_create("full")
            .detail("size", 42)
            .detail("roles", vec!["admin", "dba"]);
        let event = event
            .target(audit_log::Party::new("user", "user-42"))
            .reason("on request")
            .request_id("req-1");
        let mut record = one(event.address("192.0.2.1"));
        let own = record.as_object_mut().unwrap();
        assert!(own.remove("id").is_some() && own.remove("time").is_some());
        let whole = serde_json::json!({
            "v": 1, "type": "test.user.create", "outcome": "success", "severity": "info",
            "service": {"name": "myapp", "version": "1.0", "host": "prod-01"},
            "actor": {"kind": "user", "id": "alice"}, "address": "192.0.2.1",
            "targets": [{"kind": "user", "id": "user-42"}], "reason": "on request", "request_id": "req-1",
            "details": {"marker": "full", "size": 42, "roles": ["admin", "dba"]},
        });
        assert_eq!(record, whole);
    }

    #[test]
    fn auto_populated_fields_are_always_present_with_correct_values() {
        let before = std::time::SystemTime::now();
        let record = one(Event::new("test.login.refuse"));
        assert_eq!(
            (&record["type"], &record["severity"]),
            (&"test.login.refuse".into(), &"high".into())
        );
        let day = |time: std::time::SystemTime| httpdate::fmt_http_date(time)[5..7].to_owned();
        let time = record["time"].as_str().unwrap();
        assert!(
            [day(before), day(std::time::SystemTime::now())].contains(&time[8..10].to_owned()),
            "{time}"
        );
        assert!(time.ends_with('Z'));
    }

    #[test]
    fn framework_fields_appear_in_json_output() {
        let service = &one(user_create("a"))["service"];
        assert_eq!(
            *service,
            serde_json::json!({"name": "myapp", "version": "1.0", "host": "prod-01"})
        );
    }

    #[test]
    fn unsupported_fields_value_type_rejected_in_strict_mode() {
        // Differs: the event is recorded without the value, and the record lists the
        // field.
        let record = one(user_create("a").detail("size", "large"));
        assert_eq!(
            (record["details"].get("size"), &record["undeclared"]),
            (None, &serde_json::json!(["size"]))
        );
    }

    #[test]
    fn unknown_event_type_returns_error_with_exact_message() {
        // Differs: the log also records the mistake.
        let (taken, record) = written(Event::new("no.such.event").detail("a", "b"));
        assert_eq!(taken, Err(Refused::Undeclared));
        assert_eq!(
            (&record["type"], &record["severity"]),
            (&"audit_log.type.refuse".into(), &"medium".into())
        );
        assert_eq!(
            record["details"],
            serde_json::json!({"undeclared_type": "no.such.event"})
        );
    }

    #[test]
    fn empty_fields_map_accepted_when_event_has_no_required_fields() {
        assert_eq!(one(Event::new("test.user.create")).get("details"), None);
    }

    #[test]
    fn buffer_full_returns_err_queue_full() {
        let gate = Gate::default();
        gate.set(true, false);
        let log = auditor(
            Destination::writer(gate.clone())
                .queue(1, 1 << 20)
                .on_full(OnFull::Stop),
        );
        log.logger().record(user_create("a")).unwrap();
        assert_eq!(log.logger().record(user_create("b")), Err(Refused::Full));
        gate.set(false, false);
    }

    #[test]
    fn omit_empty_true_omits_zero_value_optional_fields() {
        // Differs: there's no other mode. An unknown value is left out, and an empty
        // text that was given is written.
        let record = one(user_create(""));
        assert_eq!(
            (&record["details"]["marker"], record.get("address")),
            (&"".into(), None)
        );
    }
}

/// A transport that stores the type and the severity of each record.
struct Notes(Arc<Mutex<Vec<(String, Severity)>>>);

impl Transport for Notes {
    fn send(&mut self, items: &[Item], _: Duration) -> Delivery {
        self.0.lock().unwrap().extend(
            items
                .iter()
                .map(|item| (item.kind().to_owned(), item.severity())),
        );
        Delivery::Taken
    }
}

mod metadata_writer {
    use super::*;

    #[test]
    fn metadata_writer_output_receives_correct_event_type_and_severity() {
        let seen = Arc::default();
        let log = auditor(Destination::transport(Notes(Arc::clone(&seen))));
        log.logger().record(user_create("a")).unwrap();
        log.logger()
            .record(Event::new("test.login.refuse"))
            .unwrap();
        log.shutdown(LONG);
        let expected = [
            ("test.user.create", Severity::Info),
            ("test.login.refuse", Severity::High),
        ];
        assert_eq!(
            *seen.lock().unwrap(),
            expected.map(|(kind, severity)| (kind.to_owned(), severity))
        );
    }

    #[test]
    fn non_metadata_writer_output_still_receives_events() {
        let gate = Gate::default();
        let notes = Destination::transport(Notes(Arc::default()));
        let log = builder()
            .to(notes)
            .to(Destination::writer(gate.clone()))
            .start()
            .unwrap();
        log.logger().record(user_create("a")).unwrap();
        log.shutdown(LONG);
        assert_eq!(markers(&gate.records()), ["a"]);
    }
}

mod metrics {
    use super::*;

    #[test]
    fn buffer_drop_metric_recorded_when_buffer_full() {
        let gate = Gate::default();
        gate.set(true, false);
        let log = auditor(Destination::writer(gate.clone()).queue(1, 1 << 20));
        (0..20).for_each(|_| write(&log.logger(), user_create("a")));
        wait("the drops", || log.status().destinations[0].dropped > 0);
        gate.set(false, false);
        log.shutdown(LONG);
        // The log also has a record of the drops, with the name of the destination.
        let record = gate
            .records()
            .into_iter()
            .find(|record| record["type"] == "audit_log.records.drop")
            .unwrap();
        assert_eq!(record["details"]["destination"], "writer", "{record}");
    }

    #[test]
    fn output_write_failure_records_pipeline_wide_output_error() {
        let gate = Gate::default();
        gate.set(false, true);
        let log = auditor(Destination::writer(gate.clone()));
        log.logger().record(user_create("a")).unwrap();
        wait("the failure", || log.status().destinations[0].failing);
        gate.set(false, false);
        wait("the recovery", || !log.status().destinations[0].failing);
    }

    /// `event_count_metrics.feature`
    #[test]
    fn record_submitted_called_for_every_audit_event() {
        let log = AuditLog::builder(Service::new("myapp", "1.0")).catalog(super::super::catalog());
        let log = log.to(Destination::writer(io::sink())).start().unwrap();
        (0..5).for_each(|_| write(&log.logger(), user_create("a")));
        // An event whose type isn't declared counts too.
        assert!(log.logger().record(Event::new("no.such.event")).is_err());
        assert_eq!(log.status().accepted, 6);
        wait("the output", || log.status().destinations[0].sent == 6);
    }
}
