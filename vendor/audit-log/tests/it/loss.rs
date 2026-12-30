//! Tests that every loss is reported, and that unwanted content is kept out.

use std::fs;
use std::path::Path;
use std::time::Duration;

use audit_log::{
    AuditLog, Destination, Event, LogFile, OnFull, Party, Privacy, Refused, Sync, rotated_files,
    verify,
};
use serde_json::{Value, json};

use crate::common::{Folder, Gate, LONG, builder, chained, event, log, numbers, records, wait};

/// Returns the sum of a detail in the records of a type.
fn told(records: &[Value], kind: &str, detail: &str) -> i64 {
    records
        .iter()
        .filter(|record| record["type"] == kind)
        .filter_map(|record| record["details"][detail].as_i64())
        .sum()
}

#[test]
fn dropped_records_are_told_when_the_queue_is_full_to_the_end() {
    let gate = Gate::default();
    gate.set(true, false);
    let log = log(Destination::writer(gate.clone()).queue(10, 1 << 20));
    for number in 0..100 {
        log.logger().record(event(number)).unwrap();
    }
    let dropped = || log.status().destinations[0].dropped;
    wait("the drops", || dropped() >= 80);
    // The queue is full when the shutdown begins, and the writer only continues after
    // that.
    let opener = gate.clone();
    let opener = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(500));
        opener.set(false, false);
    });
    log.shutdown(LONG);
    opener.join().unwrap();
    let records = gate.records();
    let written = records
        .iter()
        .filter(|record| record["type"] == "door.lock.open")
        .count() as i64;
    assert_eq!(
        written + told(&records, "audit_log.records.drop", "records"),
        100
    );
}

#[test]
fn a_shutdown_counts_each_lost_record_once() {
    // The shutdown happens while the log's thread makes records from the events, so each
    // is either an event or a record.
    for round in 0..200 {
        let gate = Gate::default();
        gate.set(true, false);
        let log = log(Destination::writer(gate.clone()));
        for number in 0..300 {
            log.logger().record(event(number)).unwrap();
        }
        std::thread::sleep(Duration::from_micros(50 * (round % 40)));
        let left = log.shutdown(Duration::ZERO);
        assert_eq!(left.records, 300, "round {round}");
        gate.set(false, false);
    }
}

#[test]
fn a_shutdown_counts_repeated_events_that_no_record_tells_of() {
    for round in 0..20 {
        let gate = Gate::default();
        gate.set(true, false);
        let log = log(Destination::writer(gate.clone()));
        for _ in 0..5 {
            let event = Event::new("door.lock.refuse").repeats();
            log.logger().record(event).unwrap();
        }
        wait("the count", || log.status().waiting == 0);
        let left = log.shutdown(Duration::ZERO);
        // These are the first event, and either the other events or the record that
        // counts them.
        assert!((2..=5).contains(&left.records), "round {round}: {left:?}");
        gate.set(false, false);
    }
}

#[test]
fn a_shutdown_in_time_leaves_no_repeated_event() {
    let gate = Gate::default();
    let log = log(Destination::writer(gate.clone()));
    for _ in 0..5 {
        let event = Event::new("door.lock.refuse").repeats();
        log.logger().record(event).unwrap();
    }
    let left = log.shutdown(LONG);
    assert_eq!((left.records, left.untold), (0, 0));
    let records = gate.records();
    assert_eq!((records.len(), &records[1]["count"]), (2, &4.into()));
}

#[test]
fn what_a_lost_record_had_to_tell_is_untold() {
    let gate = Gate::default();
    gate.set(true, false);
    let log = log(Destination::writer(gate.clone()).queue(1, 1 << 20));
    for number in 0..100 {
        log.logger().record(event(number)).unwrap();
    }
    wait("the drops", || log.status().destinations[0].dropped >= 98);
    let left = log.shutdown(Duration::from_millis(200));
    gate.set(false, false);
    // These are the waiting events, the dropped events that no report counts, and the
    // drop report if it was made in time.
    let sum = left.records + left.untold;
    assert!((100..=100 + 1).contains(&sum), "{left:?}");
    assert!(left.untold >= 98, "{left:?}");
}

#[test]
fn the_newest_files_are_kept_after_a_clock_went_back() {
    let folder = Folder::new();
    let path = folder.path("audit.log");
    for name in ["audit.log.29990101T000000Z", "audit.log.29990101T000000Z.3"] {
        fs::write(folder.path(name), "{}\n").unwrap();
    }
    let log = log(Destination::file(
        LogFile::new(&path).rotate_at(64 << 10).keep(2),
    ));
    for number in 0..200 {
        log.logger()
            .record(event(number).detail("note", "x".repeat(900)))
            .unwrap();
    }
    log.shutdown(LONG);
    let mut files = rotated_files(&path);
    assert_eq!(files.len(), 2);
    files.push(path);
    let kept: Vec<i64> = files.iter().flat_map(|file| numbers(file)).collect();
    // The newest records are kept, without a gap.
    let first = kept[0];
    assert!(first < 100, "{first}");
    assert_eq!(kept, (first..200).collect::<Vec<_>>());
}

#[test]
fn a_chain_goes_on_after_a_power_failure_right_after_a_rotation() {
    let folder = Folder::new();
    let path = folder.path("audit.log");
    let log = chained(&path);
    for number in 0..10 {
        log.logger().record(event(number)).unwrap();
    }
    log.shutdown(LONG);
    let lines = fs::read_to_string(&path).unwrap();
    // The file was rotated and the new file is empty. `.head` has an old state on the
    // disk, or is empty.
    let second = lines.lines().nth(1).unwrap();
    let hash = second.rsplit('"').nth(1).unwrap();
    let old = format!("{:020}:{hash}\n", 2);
    for head in [old, String::new()] {
        let rotated = folder.path("audit.log.20260101T000000Z");
        fs::write(&rotated, &lines).unwrap();
        fs::write(&path, "").unwrap();
        fs::write(folder.path("audit.log.head"), head).unwrap();
        let log = chained(&path);
        log.logger().record(event(10)).unwrap();
        log.shutdown(LONG);
        let verified = verify(&[rotated, path.clone()], &[]).unwrap().unwrap();
        assert_eq!((verified.first, verified.lines), (1, 11));
    }
}

#[test]
fn a_file_that_somebody_empties_or_removes_is_told() {
    for remove in [false, true] {
        let folder = Folder::new();
        let path = folder.path("audit.log");
        let log = log(Destination::file(LogFile::new(&path).chain()));
        for number in 0..3 {
            log.logger().record(event(number)).unwrap();
        }
        wait("the lines", || log.status().destinations[0].sent == 3);
        let bytes = fs::metadata(&path).unwrap().len();
        if remove {
            fs::remove_file(&path).unwrap();
        } else {
            fs::File::options()
                .write(true)
                .open(&path)
                .unwrap()
                .set_len(0)
                .unwrap();
        }
        // The report is written without another event.
        let text = || fs::read_to_string(&path).unwrap_or_default();
        wait("the report", || text().ends_with('\n'));
        log.shutdown(LONG);
        let removed = told(&records(&path), "audit_log.file.recover", "removed_bytes");
        assert_eq!(removed, bytes as i64, "removed: {remove}");
        // The chain doesn't show the loss, because it now begins later.
        assert_eq!(verify(&[&path], &[]).unwrap().unwrap().first, 4);
    }
}

#[test]
fn a_file_with_another_name_is_refused() {
    let folder = Folder::new();
    let path = folder.path("audit.log");
    fs::write(folder.path("other"), "").unwrap();
    fs::set_permissions(
        folder.path("other"),
        std::os::unix::fs::PermissionsExt::from_mode(0o600),
    )
    .unwrap();
    fs::hard_link(folder.path("other"), &path).unwrap();
    let start = |path: &Path| builder().to(Destination::file(LogFile::new(path))).start();
    let error = start(&path).unwrap_err().to_string();
    assert!(error.contains("hard link"), "{error}");
    fs::remove_file(&path).unwrap();
    start(&path).unwrap().shutdown(LONG);
}

#[test]
fn a_repeated_event_that_a_caller_waits_for_is_written_at_once() {
    let folder = Folder::new();
    let path = folder.path("audit.log");
    let log = log(Destination::file(LogFile::new(&path).sync(Sync::Always)).on_full(OnFull::Stop));
    for _ in 0..3 {
        let waited = log
            .logger()
            .record_and_wait(Event::new("door.lock.refuse").repeats(), LONG / 6);
        assert!(waited.is_ok(), "{waited:?}");
    }
    assert_eq!(records(&path).len(), 3);
}

#[test]
fn what_waits_is_bounded_in_bytes_too() {
    let gate = Gate::default();
    gate.set(true, false);
    let destination = Destination::writer(gate.clone())
        .queue(10_000, 100_000)
        .on_full(OnFull::Stop);
    let log = log(destination);
    let mut refused = None;
    for number in 0..5_000 {
        let taken = log
            .logger()
            .record(event(number).detail("note", "x".repeat(4000)));
        if let Err(error) = taken {
            refused = Some(error);
            break;
        }
        if number % 50 == 0 {
            // The queue can also get the events that the log's thread hasn't seen yet.
            std::thread::sleep(Duration::from_millis(20));
        }
    }
    assert_eq!(refused, Some(Refused::Full));
    let waiting = log.status().destinations[0].waiting;
    assert!((20..1000).contains(&waiting), "{waiting}");
    gate.set(false, false);
    log.shutdown(LONG);
}

#[test]
fn the_longest_times_do_not_overflow() {
    let log = log(Destination::writer(std::io::sink())
        .on_full(OnFull::Stop)
        .name("sink"));
    log.logger()
        .record_and_wait(event(1), Duration::MAX)
        .unwrap();
    assert_eq!(log.shutdown(Duration::MAX).records, 0);
}

fn one(log: AuditLog, gate: &Gate, event: Event) -> Value {
    log.logger().record(event).unwrap();
    log.shutdown(LONG);
    gate.records().remove(0)
}

#[test]
fn what_is_left_out_for_its_number_is_in_cut() {
    let gate = Gate::default();
    let mut event = Event::new("door.lock.open");
    for number in 0..40 {
        event = event
            .target(Party::new("door", format!("d{number}")))
            .detail("number", number);
    }
    let log = log(Destination::writer(gate.clone()));
    let record = one(log, &gate, event);
    assert_eq!(record["targets"].as_array().unwrap().len(), 16);
    assert_eq!(record["cut"], json!(["/targets", "/details"]));
}

#[test]
fn a_record_is_no_longer_than_the_limit_whatever_is_in_it() {
    // Each of these characters takes six bytes in JSON.
    let long = || "\u{1}".repeat(4000);
    let gate = Gate::default();
    let mut service = audit_log::Service::new(long(), long())
        .instance(long())
        .host(long())
        .vendor(long());
    for number in 0..16 {
        service = service.label(format!("{number}{}", long()), long());
    }
    let mut event = Event::new("door.lock.open")
        .actor(Party::new(long(), long()).name(long()))
        .address(long())
        .reason(long())
        .request_id(long())
        .detail("note", long());
    for _ in 0..16 {
        event = event.target(Party::new(long(), long()).name(long()));
    }
    let log = AuditLog::builder(service)
        .catalog(crate::common::catalog())
        .longest_record(4096)
        .to(Destination::writer(gate.clone()))
        .start()
        .unwrap();
    let record = one(log, &gate, event);
    assert!(gate.text().len() <= 4097, "{}", gate.text().len());
    assert_eq!(record["type"], "door.lock.open");
    assert!(record["service"]["name"].is_string());
    assert!(
        record["cut"]
            .as_array()
            .unwrap()
            .contains(&json!("/details"))
    );
}

#[test]
fn a_path_that_changes_nothing_is_refused() {
    let start = |privacy: Privacy| {
        builder()
            .privacy(privacy)
            .to(Destination::writer(std::io::sink()))
            .start()
    };
    for path in [
        "/trace_id",
        "/service/host",
        "/service",
        "/time",
        "/decision/effect",
        "/decision/duration_ns",
        "/decision/subject/ids",
        "/decision/inputs",
        "/actor/email",
        "/actor/id/x",
        "/Actor",
        "/targets/first",
        "/details/nmber",
        "/details/number/0",
        "/adress",
        "/",
    ] {
        let error = start(Privacy::new().mask(path).unwrap()).unwrap_err();
        assert!(error.to_string().contains(path), "{error}");
        assert!(
            start(Privacy::new().allow(path).unwrap()).is_err(),
            "{path}"
        );
    }
    for path in [
        "/actor",
        "/actor/id",
        "/address",
        "/reason",
        "/request_id",
        "/targets",
        "/targets/0/id",
        "/targets/*/name",
        "/details",
        "/details/note",
        "/details/*",
        "/decision",
        "/decision/path",
        "/decision/action",
        "/decision/subject/id",
        "/decision/resource/kind",
        "/decision/policies/*/id",
        "/decision/reasons/0",
        "/decision/obligations/*",
        "/decision/revisions/main",
        "/decision/input/a/b/*/c",
        "/decision/result/0",
        "/*/id",
    ] {
        assert!(start(Privacy::new().mask(path).unwrap()).is_ok(), "{path}");
    }
}

#[test]
fn debug_output_shows_no_values() {
    let party = Party::new("user", "alice").name("Alice");
    let text = audit_log::Text::from("alice");
    let event = Event::new("door.lock.open").actor(party.clone());
    let shown = format!("{party:?} {text:?} {event:?}").to_lowercase();
    assert!(!shown.contains("alice"), "{shown}");
}

#[cfg(feature = "decision")]
mod decisions {
    use std::sync::Arc;

    use audit_log::{Decision, Document, Effect, decision_server_events};

    use super::*;

    struct Panics;

    impl Document for Panics {
        fn to_json(&self) -> Value {
            panic!("told to panic")
        }

        fn size(&self) -> usize {
            1
        }
    }

    fn server(gate: &Gate) -> AuditLog {
        AuditLog::builder(audit_log::Service::new("pdp", "1"))
            .catalog(audit_log::Catalog::new(decision_server_events()).unwrap())
            .privacy(Privacy::new().allow("/decision/input").unwrap())
            .to(Destination::writer(gate.clone()).on_full(OnFull::Stop))
            .start()
            .unwrap()
    }

    #[test]
    fn a_document_that_panics_does_not_end_the_log() {
        let gate = Gate::default();
        let log = server(&gate);
        let logger = log.logger();
        let decision = Decision::new(Effect::Permit)
            .input(Arc::new(Panics))
            .steps(7);
        let short = LONG / 6;
        logger
            .record_and_wait(Event::decision(decision), short)
            .unwrap();
        let decision = Decision::new(Effect::Deny).input(Arc::new(json!({"a": 1})));
        logger
            .record_and_wait(Event::decision(decision), short)
            .unwrap();
        log.shutdown(LONG);
        let records = gate.records();
        assert_eq!(
            records[0]["decision"],
            json!({"effect": "permit", "steps": 7})
        );
        assert_eq!(records[0]["cut"], json!(["/decision/input"]));
        assert_eq!(records[1]["decision"]["input"], json!({"a": 1}));
    }

    #[test]
    fn a_log_whose_thread_ended_takes_nothing_more() {
        // The log's thread drops the document at a point where it doesn't expect a panic.
        struct Bomb;
        impl Document for Bomb {
            fn to_json(&self) -> Value {
                Value::Null
            }
            fn size(&self) -> usize {
                1
            }
        }
        impl Drop for Bomb {
            fn drop(&mut self) {
                panic!("told to panic")
            }
        }
        let gate = Gate::default();
        let log = server(&gate);
        let logger = log.logger();
        let _ = logger.record(Event::decision(
            Decision::new(Effect::Permit).input(Arc::new(Bomb)),
        ));
        wait("the end of the thread", || logger.ready().is_err());
        assert!(log.status().destinations[0].failing);
        let decided = Event::decision(Decision::new(Effect::Permit));
        assert!(logger.record(decided).is_err());
        log.shutdown(Duration::from_millis(100));
    }

    #[test]
    fn a_decision_without_its_catalog_is_an_error() {
        let gate = Gate::default();
        let log = log(Destination::writer(gate.clone()).on_full(OnFull::Stop));
        let decided = Event::decision(Decision::new(Effect::Permit));
        assert!(log.logger().record(decided.clone()).is_err());
        assert!(log.logger().record_and_wait(decided, LONG).is_err());
    }

    #[test]
    fn more_policies_than_a_record_has_are_in_cut() {
        let gate = Gate::default();
        let mut decision = Decision::new(Effect::Permit);
        for number in 0..33 {
            decision = decision
                .policy(format!("p{number}"), None)
                .revision(format!("r{number}"), "1")
                .reason(format!("c{number}"))
                .obligation(format!("o{number}"));
        }
        let record = one(server(&gate), &gate, Event::decision(decision));
        let lists = ["policies", "revisions", "reasons", "obligations"];
        assert_eq!(
            record["cut"],
            json!(lists.map(|list| format!("/decision/{list}")))
        );
        assert_eq!(record["decision"]["policies"].as_array().unwrap().len(), 32);
    }
}
