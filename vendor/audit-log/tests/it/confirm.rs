//! Tests that `record_and_wait` only returns `Ok` if a destination has stored the
//! record.

use std::time::{Duration, Instant};

use audit_log::{
    Delivery, Destination, Event, LogFile, OnFull, RecordId, Refused, Spool, Sync, Trouble,
};

use crate::common::{Folder, Gate, LONG, builder, event, log, records};
use crate::forward::{Receiver, start};

fn dead() -> Receiver {
    Receiver::new(|_| Delivery::Again(Trouble::Connect, None))
}

fn ids(path: &std::path::Path) -> Vec<String> {
    let records = records(path);
    records
        .iter()
        .map(|record| record["id"].as_str().unwrap().to_owned())
        .collect()
}

#[test]
fn a_file_has_the_record_whatever_happens_when_it_is_full() {
    let folder = Folder::new();
    let path = folder.path("audit.log");
    for on_full in [OnFull::Drop, OnFull::Stop] {
        let file = LogFile::new(&path).sync(Sync::Always);
        let log = log(Destination::file(file).on_full(on_full));
        for number in 0..20 {
            let id = log.logger().record_and_wait(event(number), LONG).unwrap();
            assert_eq!(ids(&path).last(), Some(&id.to_string()));
        }
    }
}

#[test]
fn a_spool_has_it_and_a_receiver_that_may_miss_it_holds_nobody_up() {
    let folder = Folder::new();
    let start = Instant::now();
    let log = builder()
        .to(dead().destination().spool(Spool::new(folder.path("spool"))))
        .to(dead().destination().name("second"))
        .to(Destination::file(LogFile::new(folder.path("audit.log"))))
        .start()
        .unwrap();
    log.logger().record_and_wait(event(1), LONG).unwrap();
    assert!(start.elapsed() < LONG);
    let left = log.shutdown(Duration::ZERO);
    assert_eq!(left.spooled, 1);
}

#[test]
fn a_receiver_that_the_application_stops_for_has_to_take_it() {
    let short = Duration::from_millis(50);
    let receiver = dead();
    let log = start(receiver.destination().on_full(OnFull::Stop));
    let waited = log.logger().record_and_wait(event(1), short);
    assert_eq!(waited, Err(Refused::Late));
    receiver.answers(|_| Delivery::Taken);
    crate::common::wait("the receiver", || log.logger().ready().is_ok());
    log.logger().record_and_wait(event(2), LONG).unwrap();
    assert_eq!(receiver.taken(), [1, 2]);
}

#[test]
fn without_a_destination_that_can_say_so_nothing_is_confirmed() {
    let (receiver, gate) = (Receiver::new(|_| Delivery::Taken), Gate::default());
    let log = builder()
        .to(receiver.destination())
        .to(Destination::writer(gate.clone()))
        .start()
        .unwrap();
    let waited = log.logger().record_and_wait(event(1), LONG);
    assert_eq!(waited, Err(Refused::Unconfirmed));
    // The record is written nevertheless.
    assert_eq!(log.shutdown(LONG).records, 0);
    assert_eq!((receiver.taken().len(), gate.records().len()), (1, 1));
}

#[cfg(feature = "decision")]
#[test]
fn an_event_that_the_format_has_no_form_for_is_not_confirmed() {
    use audit_log::Format;
    let folder = Folder::new();
    let path = folder.path("opa.log");
    let log = log(Destination::file(LogFile::new(&path)).format(Format::Opa));
    let waited = log.logger().record_and_wait(event(1), LONG);
    assert_eq!(waited, Err(Refused::Unconfirmed));
    assert!(records(&path).is_empty());
}

#[test]
fn a_record_that_a_full_spool_drops_is_not_confirmed() {
    let folder = Folder::new();
    let spool = Spool::new(folder.path("spool")).size(1 << 20);
    let log = start(dead().destination().spool(spool));
    let wait = |number| {
        let event = event(number).detail("note", "x".repeat(4000));
        log.logger().record_and_wait(event, LONG)
    };
    let kept = (0..500).take_while(|number| wait(*number).is_ok()).count() as u64;
    assert!((100..300).contains(&kept), "{kept} were kept");
    assert_eq!(wait(0), Err(Refused::Dropped));
    assert!(log.logger().record(event(1)).is_ok());
    let status = log.status().destinations.remove(0);
    assert!(status.dropped >= 2, "{status:?}");
}

#[test]
fn a_record_that_finds_the_log_full_is_not_confirmed() {
    let folder = Folder::new();
    let path = folder.path("audit.log");
    let log = builder()
        .queue(1, 1 << 20)
        .to(Destination::file(LogFile::new(&path)))
        .start()
        .unwrap();
    let logger = log.logger();
    let mut kept: Vec<RecordId> = Vec::new();
    let mut dropped = 0;
    for number in 0..200 {
        for _ in 0..20 {
            logger.record(event(number)).unwrap();
        }
        // An event whose type isn't in the catalog is refused, even if there's no
        // room.
        let unknown = logger.record(Event::new("some.thing.else"));
        assert_eq!(unknown, Err(Refused::Undeclared));
        match logger.record_and_wait(event(number), LONG) {
            Ok(id) => kept.push(id),
            Err(refused) => {
                assert_eq!(refused, Refused::Dropped);
                dropped += 1;
            }
        }
    }
    assert!(dropped > 0, "there was always room");
    let written = ids(&path);
    assert!(kept.iter().all(|id| written.contains(&id.to_string())));
}
