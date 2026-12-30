use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::{Duration, Instant};

use audit_log::{
    Destination, Event, LogFile, OnFull, Outcome, Party, Refused, StartError, Trouble,
};

use crate::common::{Folder, Gate, LONG, builder, event, log, numbers, wait};

#[test]
fn many_threads_lose_nothing() {
    let folder = Folder::new();
    let path = folder.path("audit.log");
    let file = LogFile::new(&path).chain();
    let log = builder()
        .queue(100_000, 1 << 30)
        .to(Destination::file(file).queue(100_000, 1 << 30))
        .start()
        .unwrap();
    let next = Arc::new(AtomicI64::new(0));
    std::thread::scope(|scope| {
        for _ in 0..8 {
            let (logger, next) = (log.logger(), Arc::clone(&next));
            scope.spawn(move || {
                for _ in 0..2_000 {
                    logger
                        .record(event(next.fetch_add(1, Ordering::Relaxed)))
                        .unwrap();
                }
            });
        }
    });
    assert_eq!(log.shutdown(LONG).records, 0);
    let mut found = numbers(&path);
    found.sort_unstable();
    assert_eq!(found, (0..16_000).collect::<Vec<_>>());
    audit_log::verify(&[path], &[]).unwrap();
}

#[test]
fn a_destination_that_hangs_holds_up_neither_the_caller_nor_the_others() {
    let folder = Folder::new();
    let path = folder.path("audit.log");
    let gate = Gate::default();
    gate.set(true, false);
    let log = builder()
        .to(Destination::writer(gate.clone()).queue(10, 1 << 20))
        .to(Destination::file(LogFile::new(&path)))
        .start()
        .unwrap();
    let start = Instant::now();
    for number in 0..100 {
        log.logger().record(event(number)).unwrap();
    }
    assert!(start.elapsed() < Duration::from_secs(5));
    // The file gets all events, and the report of the dropped ones.
    wait("the file", || log.status().destinations[1].sent >= 100);
    let stuck = log.status().destinations[0].clone();
    assert!(stuck.dropped >= 80 && stuck.waiting >= 10, "{stuck:?}");
    assert!(stuck.oldest.is_some());

    gate.set(false, false);
    log.shutdown(LONG);
    assert_eq!(numbers(&path).len(), 100);
    let records = gate.records();
    let told: i64 = records
        .iter()
        .filter(|record| record["type"] == "audit_log.records.drop")
        .map(|record| record["details"]["records"].as_i64().unwrap())
        .sum();
    let written = records
        .iter()
        .filter(|record| record["type"] == "door.lock.open")
        .count() as i64;
    assert_eq!(told + written, 100);
}

#[test]
fn it_says_stop_before_the_answer() {
    let gate = Gate::default();
    let log = log(Destination::writer(gate.clone())
        .queue(4, 1 << 20)
        .on_full(OnFull::Stop));
    let logger = log.logger();
    logger.record_and_wait(event(0), LONG).unwrap();
    assert_eq!(logger.ready(), Ok(()));

    // The writer hangs, so exactly as many events are accepted as the queue holds.
    gate.set(true, false);
    let taken = (1..100)
        .take_while(|number| logger.record(event(*number)).is_ok())
        .count();
    assert_eq!(taken, 4);
    assert_eq!(logger.ready(), Err(Refused::Full));
    assert_eq!(logger.record(event(-1)), Err(Refused::Full));

    // The writer fails. No event is accepted, and the accepted ones aren't lost.
    gate.set(false, true);
    wait("the failure", || logger.ready() == Err(Refused::Unwritable));
    assert_eq!(
        log.status().destinations[0].trouble.unwrap().kind,
        Trouble::Write
    );
    gate.set(false, false);
    wait("the recovery", || logger.ready() == Ok(()));
    logger.record_and_wait(event(5), LONG).unwrap();
    let found: Vec<_> = gate
        .records()
        .iter()
        .map(|record| record["details"]["number"].as_i64().unwrap())
        .collect();
    assert_eq!(found, [0, 1, 2, 3, 4, 5]);
    assert_eq!(log.status().refused, 2);
    log.shutdown(LONG);
    assert_eq!(logger.record(event(6)), Err(Refused::Closed));
    assert_eq!(logger.ready(), Err(Refused::Closed));
}

#[test]
fn a_late_record_is_told() {
    let gate = Gate::default();
    gate.set(true, false);
    let log = log(Destination::writer(gate.clone()).on_full(OnFull::Stop));
    let waited = log
        .logger()
        .record_and_wait(event(1), Duration::from_millis(50));
    assert_eq!(waited, Err(Refused::Late));
    gate.set(false, false);
}

#[test]
fn lines_stay_whole_through_short_and_failed_writes() {
    let gate = Gate::default();
    // Blocks the writer until the records wait. Later, each write takes at most five
    // bytes, and some writes fail in the middle of a line.
    gate.set(true, false);
    let log = log(Destination::writer(gate.clone()));
    for number in 0..20 {
        log.logger().record(event(number)).unwrap();
    }
    std::thread::sleep(Duration::from_millis(100));
    gate.piece(5);
    wait("all", || {
        gate.set(false, false);
        log.status().destinations[0].sent == 20
    });
    let found: Vec<_> = gate
        .records()
        .iter()
        .map(|record| record["details"]["number"].as_i64().unwrap())
        .collect();
    assert_eq!(found, (0..20).collect::<Vec<_>>());
}

#[test]
fn a_shutdown_ends_in_time_and_counts_what_is_lost() {
    let gate = Gate::default();
    gate.set(true, false);
    let log = log(Destination::writer(gate.clone()));
    for number in 0..7 {
        log.logger().record(event(number)).unwrap();
    }
    let start = Instant::now();
    let left = log.shutdown(Duration::from_millis(200));
    assert!(start.elapsed() < Duration::from_secs(5));
    assert_eq!(left.records, 7);
    gate.set(false, false);
}

#[test]
fn a_flood_of_refusals_is_a_few_records() {
    let gate = Gate::default();
    let log = log(Destination::writer(gate.clone()));
    let refused = |name: String| {
        Event::new("door.lock.refuse")
            .outcome(Outcome::Failure)
            .actor(Party::new("user", name))
            .reason("no key")
            .repeats()
    };
    for number in 0..5_000 {
        log.logger().record(refused("mallory".to_owned())).unwrap();
        // This caller uses a new name each time.
        log.logger()
            .record(refused(format!("sock-{number}")))
            .unwrap();
        if number % 500 == 0 {
            std::thread::sleep(Duration::from_millis(20));
        }
    }
    let dropped = log.status().dropped;
    log.shutdown(LONG);
    let records = gate.records();
    assert!(records.len() < 1100, "{}", records.len());
    let count = |record: &serde_json::Value| record["count"].as_u64().unwrap_or(1);
    let refusals = records
        .iter()
        .filter(|record| record["type"] == "door.lock.refuse");
    assert_eq!(refusals.map(count).sum::<u64>() + dropped, 10_000);
}

#[test]
fn a_destination_that_fails_has_a_reason() {
    for round in 0..300 {
        let gate = Gate::default();
        gate.set(false, true);
        let log = log(Destination::writer(gate.clone()));
        log.logger().record(event(0)).unwrap();
        let start = Instant::now();
        let status = loop {
            let status = log.status().destinations.remove(0);
            if status.failing {
                break status;
            }
            assert!(start.elapsed() < LONG);
        };
        assert!(status.trouble.is_some(), "round {round}");
        log.shutdown(Duration::ZERO);
    }
}

#[test]
fn settings_that_cannot_work() {
    let one = || Destination::writer(std::io::sink());
    assert!(matches!(
        builder().to(one()).to(one()).start(),
        Err(StartError::SameName(_))
    ));
    assert!(builder().to(one()).to(one().name("other")).start().is_ok());
    let hashed = audit_log::Privacy::new().hash("/actor/id").unwrap();
    assert!(matches!(
        builder().privacy(hashed).to(one()).start(),
        Err(StartError::NoHashKey)
    ));
}

#[test]
fn a_path_that_names_no_file_is_refused_before_anything_is_made() {
    let folder = Folder::new();
    let ends = format!("{}/", folder.path("logs").display());
    std::fs::create_dir(&ends).unwrap();
    // The other destination's file isn't created either.
    let other = || Destination::file(LogFile::new(folder.path("a.log")));
    for path in ["", &ends, ".."] {
        let file = Destination::file(LogFile::new(path)).name("second");
        let started = builder().to(other()).to(file).start();
        assert!(matches!(started, Err(StartError::Settings(..))), "{path}");
    }
    #[cfg(feature = "forward")]
    {
        let receiver = || Destination::transport(Nobody).name("second");
        for destination in [
            receiver().spool(audit_log::Spool::new("")),
            receiver().refused_records("", 1000),
            receiver().refused_records(&ends, 1000),
            // Two files with this path would mix their lines.
            receiver().refused_records(folder.path("a.log"), 1000),
        ] {
            let started = builder().to(other()).to(destination).start();
            assert!(matches!(started, Err(StartError::Settings(..))));
        }
    }
    let made: Vec<_> = std::fs::read_dir(folder.path("")).unwrap().collect();
    assert_eq!(made.len(), 1, "{made:?}");
    assert!(std::fs::read_dir(ends).unwrap().next().is_none());
    assert!(!std::path::Path::new(".lock").exists());
}

#[cfg(feature = "forward")]
struct Nobody;

#[cfg(feature = "forward")]
impl audit_log::Transport for Nobody {
    fn send(&mut self, _: &[audit_log::Item], _: Duration) -> audit_log::Delivery {
        audit_log::Delivery::Again(audit_log::Trouble::Connect, None)
    }
}

#[test]
fn an_event_outside_the_catalog_keeps_only_its_type() {
    let gate = Gate::default();
    let log = log(Destination::writer(gate.clone()));
    // The caller gets an error. Otherwise, nobody would notice that a server with the
    // wrong catalog logs no decisions.
    let refused = log
        .logger()
        .record(Event::new("some.thing.else").detail("password", "hunter2"));
    assert!(refused.unwrap_err().to_string().contains("catalog"));
    log.shutdown(LONG);
    assert_eq!(gate.records()[0]["type"], "audit_log.type.refuse");
    assert!(!gate.text().contains("hunter2"));
}
