//! Tests that a single record that makes a receiver fail is told apart from a receiver that
//! is down.

use std::path::Path;
use std::time::{Duration, Instant};

use audit_log::{AuditLog, Delivery, Destination, Fate, OnFull, Spool, Trouble};

use crate::common::{Folder, LONG, builder, event, records, wait};
use crate::forward::{Receiver, all, give, start};

const FAILED: Delivery = Delivery::Failed(Trouble::Busy);

/// Returns a receiver that fails if a request has a number for which `bad` returns `true`, and
/// otherwise takes the request.
fn fails_over(bad: impl Fn(i64) -> bool + Send + 'static) -> Receiver {
    Receiver::new(move |numbers| {
        if numbers.iter().any(|number| bad(*number)) {
            FAILED
        } else {
            Delivery::Taken
        }
    })
}

/// Gives good records, numbered from 1000, until this many records were refused. Returns how
/// many were given.
fn give_until_refused(log: &AuditLog, refused: u64) -> i64 {
    let mut number = 1000;
    let begun = Instant::now();
    while log.status().destinations[0].refused < refused {
        assert!(begun.elapsed() < LONG, "{:?}", log.status());
        give(log, number..number + 1);
        number += 1;
        std::thread::sleep(Duration::from_micros(100));
    }
    assert_eq!(log.status().destinations[0].refused, refused);
    number - 1000
}

fn sorted(mut numbers: Vec<i64>) -> Vec<i64> {
    numbers.sort_unstable();
    numbers
}

/// Returns the numbers of the records in a file of refused records.
fn refused_in(path: &Path) -> Vec<i64> {
    let number = |line: &serde_json::Value| {
        let record: serde_json::Value =
            serde_json::from_str(line["record"].as_str().unwrap()).unwrap();
        record["details"]["number"].as_i64().unwrap()
    };
    sorted(records(path).iter().map(number).collect())
}

#[test]
fn a_record_that_breaks_the_receiver_holds_up_no_other() {
    let folder = Folder::new();
    let receiver = fails_over(|number| number == 5);
    let destination = receiver
        .destination()
        .batch(20, 1 << 20)
        .refused_records(folder.path("refused"), 1 << 20);
    let log = start(destination);
    give(&log, 0..20);
    wait("the others", || receiver.taken().len() == 19);
    let requests = receiver.0.lock().unwrap().batches.len();
    assert!(requests < 40, "{requests} requests");
    // The record is only refused after 12 failures, each followed by a request that succeeds.
    let status = log.status().destinations.remove(0);
    assert_eq!((status.refused, status.waiting), (0, 1));
    assert!(status.oldest.is_some());

    let given = give_until_refused(&log, 1);
    let left = log.shutdown(LONG);
    assert_eq!((left.records, left.untold), (0, 0));
    assert_eq!(refused_in(&folder.path("refused")), [5]);
    assert_eq!(receiver.taken().len() as i64, 19 + given);
}

#[test]
fn a_document_that_always_fails_holds_up_no_other() {
    // Elasticsearch also answers with a separate fate for each record.
    let receiver = Receiver::new(|numbers| {
        let fate = |number: &i64| match number {
            3 => Fate::Failed(Trouble::Busy),
            _ => Fate::Taken,
        };
        Delivery::Each(numbers.iter().map(fate).collect())
    });
    let log = start(receiver.destination().batch(5, 1 << 20));
    give(&log, 0..10);
    wait("the others", || receiver.taken().len() == 9);
    assert_eq!(log.status().destinations[0].refused, 0);
    let given = give_until_refused(&log, 1);
    log.shutdown(LONG);
    assert_eq!(receiver.taken().len() as i64, 9 + given);
}

#[test]
fn an_outage_refuses_nothing() {
    let folder = Folder::new();
    for (round, spooled) in [false, true].into_iter().enumerate() {
        let receiver = fails_over(|_| true);
        let mut destination = receiver.destination().batch(10, 1 << 20);
        if spooled {
            destination = destination.spool(Spool::new(folder.path("spool")));
        }
        let log = start(destination);
        give(&log, 0..200);
        // This gives time for many attempts, also with single records. There are more records
        // than can be set aside.
        wait("attempts", || {
            receiver.0.lock().unwrap().batches.len() > 200
        });
        let status = log.status().destinations.remove(0);
        assert_eq!(
            (status.refused, status.waiting, status.failing),
            (0, 200, true),
            "round {round}"
        );
        receiver.answers(|_| Delivery::Taken);
        let left = if spooled {
            wait("delivery", || log.status().destinations[0].waiting == 0);
            log.shutdown(LONG).spooled
        } else {
            log.shutdown(LONG).records
        };
        assert_eq!(left, 0);
        assert_eq!(sorted(receiver.taken()), all(0..200));
    }
}

#[test]
fn a_receiver_that_fails_most_of_the_time_gets_every_record() {
    // About 9 of 10 requests fail, whatever their content.
    let mut random = 7_u64;
    let receiver = Receiver::new(move |_| {
        random ^= random << 13;
        random ^= random >> 7;
        random ^= random << 17;
        if random % 10 < 9 {
            FAILED
        } else {
            Delivery::Taken
        }
    });
    let quick = Duration::from_micros(1);
    let log = start(
        receiver
            .destination()
            .batch(20, 1 << 20)
            .retry(quick, quick),
    );
    give(&log, 0..500);
    wait("delivery", || log.status().destinations[0].waiting == 0);
    assert_eq!(log.status().destinations[0].refused, 0);
    log.shutdown(LONG);
    assert_eq!(sorted(receiver.taken()), all(0..500));
}

#[test]
fn many_bad_records_hold_up_no_other() {
    // There are more bad records than can be set aside, and many of them follow each other.
    let is_bad = |number: i64| (100..170).contains(&number) || number % 10 == 3;
    let folder = Folder::new();
    for spooled in [false, true] {
        let refused = folder.path(&format!("refused-{spooled}"));
        let receiver = fails_over(move |number| number < 300 && is_bad(number));
        let mut destination = receiver.destination().refused_records(&refused, 1 << 20);
        if spooled {
            destination = destination.spool(Spool::new(folder.path("spool")));
        }
        let log = start(destination);
        give(&log, 0..300);
        let bad: Vec<_> = (0..300).filter(|number| is_bad(*number)).collect();
        give_until_refused(&log, bad.len() as u64);
        wait("the others", || log.status().destinations[0].waiting == 0);
        log.shutdown(LONG);
        assert_eq!(refused_in(&refused), bad);
        let taken = sorted(receiver.taken());
        let good: Vec<_> = (0..300).filter(|number| !is_bad(*number)).collect();
        assert_eq!(taken[..good.len()], good);
    }
}

#[test]
fn once_no_more_can_be_set_aside_the_worst_ones_go_first() {
    // With their normal waits, none of the records would be refused within minutes.
    let receiver = fails_over(|number| number < 300 && number % 3 == 0);
    let slow = Duration::from_secs(1);
    let log = start(receiver.destination().retry(slow, slow * 60));
    give(&log, 0..300);
    give_until_refused(&log, 5);
    log.shutdown(Duration::ZERO);
}

#[test]
fn a_shutdown_ends_the_search_for_a_bad_record_in_a_spool() {
    let folder = Folder::new();
    // The receiver is slow and always fails.
    let receiver = Receiver::new(|_| {
        std::thread::sleep(Duration::from_millis(50));
        FAILED
    });
    let requests = || receiver.0.lock().unwrap().batches.len();
    let destination = receiver.destination().linger(Duration::from_millis(200));
    let log = start(destination.spool(Spool::new(folder.path("spool"))));
    give(&log, 0..400);
    wait("a request", || requests() > 1);
    let before = requests();
    let left = log.shutdown(LONG);
    // A record that was set aside is counted twice, because it's also among the others that
    // will be sent again.
    let batches = receiver.0.lock().unwrap().batches.clone();
    let alone = batches.iter().filter(|size| **size == 1).count() as u64;
    assert_eq!(left.spooled, 400 + alone);
    assert!(requests() <= before + 2, "{} after {before}", requests());
}

#[test]
fn one_bad_record_does_not_stop_the_application() {
    // The bad record comes first, and nothing else shows that the receiver works.
    let receiver = fails_over(|number| number == 0);
    let log = start(receiver.destination().on_full(OnFull::Stop));
    let logger = log.logger();
    logger.record(event(0)).unwrap();
    wait("the failure", || log.status().destinations[0].failing);
    for number in 1..100 {
        wait("a place", || logger.record(event(number)).is_ok());
    }
    wait("the others", || receiver.taken().len() == 99);
    assert!(logger.ready().is_ok());
    give_until_refused(&log, 1);
    log.shutdown(LONG);
}

#[test]
fn what_is_set_aside_survives_a_restart_and_keeps_no_room_in_the_spool() {
    let folder = Folder::new();
    // Each of the first three records fails alone once. After that, the receiver is too busy
    // for it.
    let mut failed = Vec::new();
    let receiver = Receiver::new(move |numbers| match numbers {
        [number @ 0..3] if failed.contains(number) => Delivery::Again(Trouble::Busy, None),
        [number @ 0..3] => {
            failed.push(*number);
            FAILED
        }
        numbers if numbers.iter().any(|number| (0..3).contains(number)) => FAILED,
        _ => Delivery::Taken,
    });
    let destination = || {
        receiver
            .destination()
            .on_full(OnFull::Stop)
            .spool(Spool::new(folder.path("spool")).size(1 << 20))
    };
    let log = start(destination());
    let logger = log.logger();
    let record = |number| {
        let event = event(number).detail("note", "x".repeat(900));
        logger.record(event).is_ok()
    };
    // These records take three times the room of the spool.
    for number in 0..3000 {
        wait("room", || record(number));
    }
    wait("the others", || log.status().destinations[0].sent == 2997);
    let status = log.status().destinations.remove(0);
    assert_eq!((status.waiting, status.refused), (3, 0), "{status:?}");
    let left = log.shutdown(LONG);
    assert_eq!((left.records, left.spooled), (0, 3));

    // In the second run, the receiver takes each of the three records once.
    receiver.answers(|_| Delivery::Taken);
    let log = start(destination());
    wait("the three", || log.status().destinations[0].waiting == 0);
    assert_eq!(log.shutdown(LONG).spooled, 0);
    assert_eq!(sorted(receiver.taken()), all(0..3000));
    let log = start(destination());
    assert_eq!(log.shutdown(LONG).spooled, 0);
    assert_eq!(receiver.taken().len(), 3000);
}

#[test]
fn a_shutdown_keeps_what_is_set_aside_in_the_file_of_refused_records() {
    let folder = Folder::new();
    let receiver = fails_over(|number| number == 3);
    let destination = || receiver.destination().batch(10, 1 << 20).linger(LONG);
    for (file, lost) in [(true, 0), (false, 1)] {
        let mut destination = destination();
        if file {
            destination = destination.refused_records(folder.path("refused"), 1 << 20);
        }
        let log = start(destination);
        give(&log, 0..10);
        let left = log.shutdown(Duration::from_millis(300));
        assert_eq!(left.records, lost);
    }
    assert_eq!(refused_in(&folder.path("refused")), [3]);
}

#[test]
fn a_batch_taken_in_part_is_counted_once() {
    let folder = Folder::new();
    // The receiver takes all records except number 7, for which it's always too busy.
    let receiver = Receiver::new(|numbers| {
        let fate = |number: &i64| match number {
            7 => Fate::Again(Trouble::Busy),
            _ => Fate::Taken,
        };
        match numbers {
            [7] => Delivery::Again(Trouble::Busy, None),
            _ => Delivery::Each(numbers.iter().map(fate).collect()),
        }
    });
    let destination = || -> Destination {
        receiver
            .destination()
            .batch(100, 1 << 20)
            .linger(LONG)
            .spool(Spool::new(folder.path("spool")))
    };
    let log = start(destination());
    give(&log, 0..100);
    let begun = Instant::now();
    wait("the others", || {
        let status = log.status();
        let siem = &status.destinations[0];
        let sum = status.waiting + siem.waiting + siem.sent;
        assert_eq!(sum, 100, "{status:?}");
        siem.sent == 99
    });
    assert!(begun.elapsed() < LONG);
    // After a restart, all records would be sent again.
    let left = log.shutdown(LONG);
    assert_eq!((left.records, left.spooled), (0, 100));
}

#[test]
fn the_file_of_refused_records_is_the_one_at_its_path() {
    let folder = Folder::new();
    let path = folder.path("refused");
    let receiver = Receiver::new(|_| Delivery::Refused);
    // One line fits into the file, and a second one doesn't.
    let destination = || receiver.destination().refused_records(&path, 600);
    let log = start(destination());
    let refuse = |number: i64| {
        give(&log, number..number + 1);
        wait("the refusal", || {
            // Both numbers come from one status. With two calls, the record could move from
            // one queue to the other in between, and be counted in neither.
            let status = log.status();
            status.waiting == 0 && status.destinations[0].waiting == 0
        });
    };
    refuse(1);
    assert_eq!(refused_in(&path), [1]);
    // The operator handles the record, and removes, moves, or empties the file.
    std::fs::remove_file(&path).unwrap();
    refuse(2);
    assert_eq!(refused_in(&path), [2]);
    std::fs::rename(&path, folder.path("done")).unwrap();
    refuse(3);
    assert_eq!(refused_in(&path), [3]);
    assert_eq!(refused_in(&folder.path("done")), [2]);
    std::fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .unwrap()
        .set_len(0)
        .unwrap();
    refuse(4);
    assert_eq!(refused_in(&path), [4]);

    // No other log can write the file meanwhile.
    let second = builder().to(destination()).start().unwrap_err();
    assert!(second.to_string().contains("another process"), "{second}");
    let left = log.shutdown(LONG);
    assert_eq!((left.records, left.untold), (0, 0));
}

/// Gives records while the receiver is down, until the log drops or refuses one. Returns how many
/// calls succeeded.
fn fill(log: &AuditLog) -> i64 {
    let mut number = 0;
    let before = |log: &AuditLog| log.status().destinations[0].dropped;
    let give = |number| {
        let event = event(number).detail("note", "x".repeat(900));
        log.logger().record(event).is_ok()
    };
    while before(log) == 0 && give(number) {
        number += 1;
        std::thread::sleep(Duration::from_micros(200));
    }
    number
}

/// Gives new records until the receiver has taken one. With `OnFull::Drop`, some may be
/// dropped before that.
fn goes_on(log: &AuditLog, receiver: &Receiver, number: i64) {
    let mut next = number;
    wait("a new record", || {
        let _ = log.logger().record(event(next));
        next += 1;
        receiver.taken().iter().any(|taken| *taken >= number)
    });
}

#[test]
fn records_that_always_fail_do_not_hold_up_a_spool_that_is_full() {
    // There's one bad record, or more of them than can be set aside.
    std::thread::scope(|scope| {
        for (bad, on_full) in [
            (1, OnFull::Stop),
            (1, OnFull::Drop),
            (100, OnFull::Stop),
            (100, OnFull::Drop),
        ] {
            scope.spawn(move || {
                let folder = Folder::new();
                let receiver = Receiver::new(|_| Delivery::Again(Trouble::Connect, None));
                let spool = Spool::new(folder.path("spool")).size(1 << 20);
                let log = start(receiver.destination().on_full(on_full).spool(spool));
                let given = fill(&log);
                let is_bad = move |number: &i64| (3..3 + bad).contains(number);
                receiver.answers(move |numbers| {
                    if numbers.iter().any(is_bad) {
                        FAILED
                    } else {
                        Delivery::Taken
                    }
                });
                goes_on(&log, &receiver, given);
                // Each bad record is refused once enough others were taken.
                let mut number = given + 1_000_000;
                wait("the end", || {
                    let _ = log.logger().record(event(number));
                    number += 1;
                    log.status().destinations[0].refused == bad.unsigned_abs()
                });
                let left = log.shutdown(LONG);
                assert_eq!((left.records, left.spooled, left.untold), (0, 0, 0));
                let taken = sorted(receiver.taken());
                assert!(taken.windows(2).all(|two| two[0] < two[1]), "one twice");
                assert!(!taken.iter().any(is_bad));
                if on_full == OnFull::Stop {
                    let first = taken.iter().filter(|number| **number < given).count();
                    assert_eq!(first as i64, given - bad, "one is missing");
                }
                let others = &receiver.0.lock().unwrap().others;
                let told = others.iter().filter_map(|record| {
                    (record["type"] == "audit_log.records.drop")
                        .then(|| record["details"]["records"].as_u64())?
                });
                assert!(told.sum::<u64>() >= bad.unsigned_abs(), "nobody was told");
            });
        }
    });
}

#[test]
fn records_that_have_to_wait_do_not_hold_up_a_spool_that_is_full() {
    let folder = Folder::new();
    let receiver = Receiver::new(|_| Delivery::Again(Trouble::Connect, None));
    let destination = || {
        let spool = Spool::new(folder.path("spool")).size(1 << 20);
        receiver.destination().on_full(OnFull::Stop).spool(spool)
    };
    let log = start(destination());
    let given = fill(&log);
    // The receiver fails for each request with one of these records. Once a record has failed
    // alone, the receiver is too busy for it when it comes alone again.
    let mut failed = std::collections::HashSet::new();
    receiver.answers(move |numbers| match numbers {
        [number @ 3..67] if !failed.insert(*number) => Delivery::Again(Trouble::Busy, None),
        numbers if numbers.iter().any(|number| (3..67).contains(number)) => FAILED,
        _ => Delivery::Taken,
    });
    goes_on(&log, &receiver, given);
    let left = log.shutdown(LONG);
    assert_eq!((left.records, left.untold), (0, 0));
    assert!(left.spooled >= 64);
    // In the next run, the receiver takes each of them once.
    receiver.answers(|_| Delivery::Taken);
    let log = start(destination());
    wait("the rest", || log.status().destinations[0].waiting == 0);
    log.shutdown(LONG);
    let taken = sorted(receiver.taken());
    assert!(taken.windows(2).all(|two| two[0] < two[1]), "one twice");
    let first: Vec<i64> = taken.into_iter().filter(|number| *number < given).collect();
    assert_eq!(first, all(0..given));
}

#[test]
fn a_full_spool_of_one_segment_from_an_earlier_run_is_delivered() {
    let folder = Folder::new();
    let receiver = Receiver::new(|_| Delivery::Again(Trouble::Connect, None));
    let spool = || Spool::new(folder.path("spool")).size(1 << 20);
    let destination = || receiver.destination().on_full(OnFull::Stop).spool(spool());
    let log = start(destination());
    let given = fill(&log);
    let left = log.shutdown(Duration::from_millis(100));
    // All records are in one segment, as version 0.1 wrote them if many arrived at once.
    let mut segments: Vec<_> = std::fs::read_dir(folder.path("spool"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|end| end == "spool"))
        .collect();
    segments.sort();
    let mut whole = std::fs::read(&segments[0]).unwrap();
    let header = whole.iter().position(|byte| *byte == b'\n').unwrap() + 1;
    for path in &segments[1..] {
        whole.extend_from_slice(&std::fs::read(path).unwrap()[header..]);
        std::fs::remove_file(path).unwrap();
    }
    std::fs::write(&segments[0], whole).unwrap();
    receiver.answers(|numbers| {
        if numbers.contains(&3) {
            FAILED
        } else {
            Delivery::Taken
        }
    });
    // The first run may still be finishing a write.
    let mut log = None;
    wait("the end of the first run", || {
        log = builder().to(destination()).start().ok();
        log.is_some()
    });
    let log = log.unwrap();
    goes_on(&log, &receiver, given);
    log.shutdown(LONG);
    let taken = sorted(receiver.taken());
    let first = taken.iter().filter(|number| **number < given).count() as i64;
    assert_eq!(first, given - 1 - i64::try_from(left.records).unwrap());
}

#[cfg(unix)]
#[test]
fn a_disk_that_takes_nothing_holds_up_the_spool_only_as_long_as_it_does() {
    use std::os::unix::fs::PermissionsExt as _;
    let folder = Folder::new();
    let receiver = Receiver::new(|_| Delivery::Again(Trouble::Connect, None));
    let spool = Spool::new(folder.path("spool")).size(1 << 20);
    let log = start(receiver.destination().on_full(OnFull::Stop).spool(spool));
    let given = fill(&log);
    let mode = |mode| {
        let mode = std::fs::Permissions::from_mode(mode);
        std::fs::set_permissions(folder.path("spool"), mode).unwrap();
    };
    mode(0o500);
    receiver.answers(|numbers| {
        if numbers.contains(&3) {
            FAILED
        } else {
            Delivery::Taken
        }
    });
    // The records in the spool are delivered, except the one that couldn't be set aside. The
    // spool has room for about 800 records, and the others wait in memory.
    wait("what is in the spool", || receiver.taken().len() > 500);
    std::thread::sleep(Duration::from_millis(300));
    assert!(log.logger().ready().is_err() && log.status().destinations[0].failing);
    assert!(!receiver.taken().iter().any(|number| *number >= given));
    mode(0o700);
    goes_on(&log, &receiver, given);
    wait("the end", || {
        let _ = log.logger().record(event(given + 1_000_000));
        log.status().destinations[0].refused == 1
    });
    assert_eq!(log.shutdown(LONG).records, 0);
}

#[test]
fn two_records_with_one_id_are_retried_apart() {
    // Each record fails alone once. After that, the receiver takes record 1, and asks for an
    // hour's wait before record 0.
    let mut failed = std::collections::HashSet::new();
    let receiver = Receiver::new(move |numbers| match numbers {
        [number] if failed.insert(*number) => FAILED,
        [0] => Delivery::Again(Trouble::Busy, Some(Duration::from_secs(3600))),
        _ => Delivery::Taken,
    });
    let log = start(receiver.destination().batch(1, 1));
    // The application takes the ID from its caller.
    let id = audit_log::RecordId::from_bytes([7; 16]);
    for number in [0, 1] {
        log.logger().record(event(number).id(id)).unwrap();
    }
    wait("the second record", || receiver.taken() == [1]);
    log.shutdown(Duration::ZERO);
}
