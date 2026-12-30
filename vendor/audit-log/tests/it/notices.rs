//! Tests of the records in which the log reports dropped events and counts repeated
//! ones.

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use audit_log::{Destination, Event, LogFile, Outcome, Party};
use serde_json::Value;

use crate::common::{Folder, Gate, LONG, builder, event, log, records, wait};

#[cfg(feature = "decision")]
fn decisions() -> audit_log::Builder {
    let types = audit_log::decision_server_events();
    builder().catalog(audit_log::Catalog::new(types).unwrap())
}

/// Returns the destinations and the counts in the drop reports.
fn told(records: &[Value]) -> Vec<(String, u64)> {
    let own = |record: &&Value| record["type"] == "audit_log.records.drop";
    let told = |record: &Value| {
        let details = &record["details"];
        let name = details["destination"].as_str().unwrap().to_owned();
        (name, details["records"].as_u64().unwrap())
    };
    records.iter().filter(own).map(told).collect()
}

fn sum(told: &[(String, u64)], destination: &str) -> u64 {
    let of = |told: &&(String, u64)| told.0 == destination;
    told.iter().filter(of).map(|(_, records)| records).sum()
}

/// A writer that is so slow that its queue has no room during a flood.
struct Slow(Gate);

impl std::io::Write for Slow {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        std::thread::sleep(Duration::from_millis(100));
        self.0.write(bytes)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.0.flush()
    }
}

#[test]
fn a_flood_does_not_hide_that_records_were_dropped() {
    let gate = Gate::default();
    let log = log(Destination::writer(Slow(gate.clone())).queue(16, 1 << 20));
    let over = AtomicBool::new(false);
    std::thread::scope(|scope| {
        for _ in 0..2 {
            scope.spawn(|| {
                let logger = log.logger();
                while !over.load(Ordering::Relaxed) {
                    let _ = logger.record(event(1));
                }
            });
        }
        let begun = Instant::now();
        while told(&gate.records()).is_empty() && begun.elapsed() < LONG {
            std::thread::sleep(Duration::from_millis(100));
        }
        let found = told(&gate.records());
        over.store(true, Ordering::Relaxed);
        assert!(!found.is_empty(), "nothing was told during the flood");
    });
    let status = log.status();
    let left = log.shutdown(LONG);
    assert_eq!((left.records, left.untold), (0, 0));
    let dropped = status.dropped + status.destinations[0].dropped;
    assert!(sum(&told(&gate.records()), "writer") >= dropped);
}

#[test]
fn the_others_are_told_what_one_lost() {
    let folder = Folder::new();
    let gate = Gate::default();
    gate.set(true, false);
    let log = builder()
        .to(Destination::writer(gate.clone()).queue(3, 1 << 20))
        .to(Destination::file(LogFile::new(folder.path("a"))))
        .start()
        .unwrap();
    for number in 0..500 {
        log.logger().record(event(number)).unwrap();
    }
    // The destination that lost the records is blocked, so the other one gets the
    // report.
    let path = folder.path("a");
    // The log can be in the middle of a line, so this doesn't parse the file yet.
    wait("the notice", || {
        std::fs::read_to_string(&path)
            .unwrap()
            .contains("audit_log.records.drop")
    });
    let found = || told(&records(&path));
    wait("the drops", || {
        let status = log.status();
        status.waiting == 0 && status.destinations[1].waiting == 0
    });
    let dropped = log.status().destinations[0].dropped;
    gate.set(false, false);
    log.shutdown(LONG);
    // Each lost record is counted once, under the name of the destination that lost
    // it.
    assert_eq!(sum(&found(), "writer"), dropped);
    assert_eq!(sum(&found(), "file"), 0);
}

#[cfg(feature = "decision")]
#[test]
fn another_one_tells_what_a_format_without_events_lost() {
    use audit_log::{Decision, Effect, Format};
    let folder = Folder::new();
    let gate = Gate::default();
    gate.set(true, false);
    let opa = Destination::writer(gate.clone()).format(Format::Opa);
    let log = decisions()
        .to(opa.queue(3, 1 << 20).name("opa"))
        .to(Destination::file(LogFile::new(folder.path("a"))))
        .start()
        .unwrap();
    for _ in 0..100 {
        let event = Event::decision(Decision::new(Effect::Permit));
        log.logger().record(event).unwrap();
    }
    let dropped = || log.status().destinations[0].dropped;
    wait("the drops", || log.status().waiting == 0);
    let dropped = dropped();
    assert!(dropped >= 90, "{dropped}");
    gate.set(false, false);
    let left = log.shutdown(LONG);
    assert_eq!((left.records, left.untold), (0, 0));
    assert_eq!(sum(&told(&records(&folder.path("a"))), "opa"), dropped);
}

#[test]
fn only_equal_events_are_counted_together() {
    let gate = Gate::default();
    let log = log(Destination::writer(gate.clone()));
    let refuse = |change: &dyn Fn(Event) -> Event| {
        let event = Event::new("door.lock.refuse")
            .actor(Party::new("user", "eve"))
            .reason("no key")
            .outcome(Outcome::Failure)
            .repeats();
        log.logger().record(change(event)).unwrap();
    };
    for _ in 0..3 {
        refuse(&|event| event);
        // Another request ID doesn't make it a different event.
        refuse(&|event| event.request_id("another"));
    }
    // Each of these changes makes it a different event.
    let changes: [&dyn Fn(Event) -> Event; 12] = [
        &|event| event.outcome(Outcome::Success),
        &|event| event.target(Party::new("door", "vault")),
        &|event| event.target(Party::new("door", "vault").name("Vault")),
        &|event| event.target(Party::new("doorv", "ault")),
        &|event| {
            let event = event.target(Party::new("door", "vault"));
            event.target(Party::new("door", "attic"))
        },
        &|event| event.actor(Party::new("user", "eve\0no key")),
        &|event| event.actor(Party::new("user", "eve").name("Eve")),
        &|event| event.address("192.0.2.1"),
        &|event| event.reason("a wrong key"),
        &|event| event.detail("undeclared", 1),
        &|event| event.detail("undeclared", 2),
        &|event| event.detail("undeclared", "2"),
    ];
    for change in changes {
        refuse(change);
    }
    log.shutdown(LONG);
    let written = gate.records();
    // Thirteen records are the first of their kind, and one counts the five
    // repetitions.
    assert_eq!(written.len(), 14, "{written:#?}");
    let counts: Vec<_> = written.iter().map(|record| &record["count"]).collect();
    assert_eq!(counts.iter().filter(|count| **count == 5).count(), 1);
}

#[cfg(feature = "decision")]
#[test]
fn decisions_are_never_counted_together() {
    use audit_log::{Decision, Effect};
    let gate = Gate::default();
    let log = decisions().to(Destination::writer(gate.clone()));
    let log = log.start().unwrap();
    for effect in [Effect::Deny, Effect::Deny, Effect::Permit] {
        let event = Event::decision(Decision::new(effect)).repeats();
        log.logger().record(event).unwrap();
    }
    log.shutdown(LONG);
    assert_eq!(gate.records().len(), 3);
}

#[test]
fn many_names_do_not_hide_what_succeeded() {
    let gate = Gate::default();
    let log = log(Destination::writer(gate.clone()));
    let come = |name: String, outcome| {
        let event = Event::new("door.lock.refuse")
            .actor(Party::new("user", name))
            .outcome(outcome)
            .repeats();
        log.logger().record(event).unwrap();
    };
    for number in 0..2000 {
        come(format!("eve-{number}"), Outcome::Failure);
    }
    for name in ["mallory", "trudy", "oscar"] {
        come(name.to_owned(), Outcome::Success);
    }
    log.shutdown(LONG);
    let written = gate.records();
    assert!(written.len() < 1100, "{}", written.len());
    let of = |record: &&Value| record["outcome"] == "success";
    let ids = written.iter().filter(of);
    let ids: Vec<_> = ids.map(|record| &record["actor"]["id"]).collect();
    assert_eq!(ids, ["mallory", "trudy", "oscar"]);
    let all: u64 = written
        .iter()
        .map(|record| record["count"].as_u64().unwrap_or(1))
        .sum();
    assert_eq!(all, 2003);
}

#[cfg(feature = "forward")]
#[test]
fn a_notice_that_the_receiver_refuses_is_untold_again() {
    let receiver = crate::forward::Receiver::new(|_| audit_log::Delivery::Refused);
    let log = builder().to(receiver.destination()).start().unwrap();
    for number in 0..50 {
        log.logger().record(event(number)).unwrap();
    }
    // The receiver also refuses the drop reports.
    wait("the notice", || log.status().destinations[0].refused > 50);
    let left = log.shutdown(LONG);
    assert_eq!((left.records, left.untold), (0, 50));
}

/// Tests that types outside the catalog, of which there can be any number, take no room once
/// the table of repeated events is full.
#[test]
fn undeclared_types_are_not_counted_when_the_table_is_full() {
    let gate = Gate::default();
    let log = log(Destination::writer(gate.clone()));
    let come = |kind: &'static str, name: String| {
        let event = Event::new(kind)
            .actor(Party::new("user", name))
            .outcome(Outcome::Failure)
            .repeats();
        log.logger().record(event).is_ok()
    };
    for number in 0..1024 {
        assert!(come("door.lock.refuse", format!("eve-{number}")));
    }
    for _ in 0..3 {
        assert!(!come("no.such.type", "eve".to_owned()));
        assert!(come("door.lock.refuse", "mallory".to_owned()));
    }
    log.shutdown(LONG);
    let written = gate.records();
    // Returns the counts in the records of a type, after the first `skipped` of them.
    let counts = |kind: &str, skipped| -> Vec<Option<u64>> {
        let of = |record: &&Value| record["type"] == kind;
        let found = written.iter().filter(of).skip(skipped);
        found.map(|record| record["count"].as_u64()).collect()
    };
    assert_eq!(counts("audit_log.type.refuse", 0), [None; 3]);
    assert_eq!(counts("door.lock.refuse", 1024), [None, Some(2)]);
}
