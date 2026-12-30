//! Tests of batches, retries, refusals, and the spool, with a receiver in the same
//! process.

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use audit_log::{
    AuditLog, Delivery, Destination, Fate, Item, OnFull, Refused, Spool, StartError, Transport,
    Trouble,
};
use serde_json::Value;

use crate::common::{Folder, LONG, builder, event, records, wait};

/// A receiver whose answers a test sets.
#[derive(Clone)]
pub struct Receiver(pub Arc<Mutex<State>>);

type Answer = Box<dyn FnMut(&[i64]) -> Delivery + Send>;

pub struct State {
    answer: Answer,
    /// The numbers of the events that the receiver took. `batches` has the size of each
    /// request.
    taken: Vec<i64>,
    pub others: Vec<Value>,
    pub batches: Vec<usize>,
}

impl Receiver {
    pub fn new(answer: impl FnMut(&[i64]) -> Delivery + Send + 'static) -> Self {
        let (taken, others, batches) = Default::default();
        Receiver(Arc::new(Mutex::new(State {
            answer: Box::new(answer),
            taken,
            others,
            batches,
        })))
    }

    pub fn answers(&self, answer: impl FnMut(&[i64]) -> Delivery + Send + 'static) {
        self.0.lock().unwrap().answer = Box::new(answer);
    }

    pub fn taken(&self) -> Vec<i64> {
        self.0.lock().unwrap().taken.clone()
    }

    pub fn destination(&self) -> Destination {
        let quick = Duration::from_millis(1);
        Destination::transport(self.clone())
            .name("siem")
            .linger(quick)
            .retry(quick, Duration::from_millis(4))
    }
}

fn number(item: &Item) -> i64 {
    let record: Value = serde_json::from_slice(item.bytes()).unwrap();
    assert_eq!(record["id"], item.id().to_string());
    assert_eq!(record["type"], item.kind());
    record["details"]["number"].as_i64().unwrap_or(-1)
}

impl Transport for Receiver {
    fn send(&mut self, items: &[Item], _: Duration) -> Delivery {
        let numbers: Vec<i64> = items.iter().map(number).collect();
        let mut state = self.0.lock().unwrap();
        state.batches.push(items.len());
        let delivery = (state.answer)(&numbers);
        for (at, item) in items.iter().enumerate() {
            let taken = match &delivery {
                Delivery::Taken => true,
                Delivery::Each(fates) => fates.get(at) == Some(&Fate::Taken),
                _ => false,
            };
            if taken && numbers[at] >= 0 {
                state.taken.push(numbers[at]);
            } else if taken {
                state
                    .others
                    .push(serde_json::from_slice(item.bytes()).unwrap());
            }
        }
        delivery
    }
}

pub fn start(destination: Destination) -> AuditLog {
    builder().to(destination).start().unwrap()
}

pub fn give(log: &AuditLog, numbers: std::ops::Range<i64>) {
    for number in numbers {
        log.logger().record(event(number)).unwrap();
    }
}

pub fn all(numbers: std::ops::Range<i64>) -> Vec<i64> {
    numbers.collect()
}

#[test]
fn in_batches_and_in_order() {
    let receiver = Receiver::new(|_| Delivery::Taken);
    let log = start(receiver.destination().batch(10, 1 << 20));
    give(&log, 0..95);
    assert_eq!(log.shutdown(LONG).records, 0);
    assert_eq!(receiver.taken(), all(0..95));
    let batches = receiver.0.lock().unwrap().batches.clone();
    assert!(batches.iter().all(|size| *size <= 10), "{batches:?}");
}

#[test]
fn again_after_every_kind_of_failure() {
    let mut attempts = 0;
    let receiver = Receiver::new(move |_| {
        attempts += 1;
        match attempts {
            1 => Delivery::Again(Trouble::Connect, None),
            2 => Delivery::Again(Trouble::Busy, Some(Duration::from_millis(80))),
            3 => Delivery::Failed(Trouble::Busy),
            4 => Delivery::Again(Trouble::Unauthorized, None),
            _ => Delivery::Taken,
        }
    });
    let log = start(receiver.destination().batch(5, 1 << 20).linger(LONG));
    let start = Instant::now();
    give(&log, 0..5);
    wait("delivery", || receiver.taken().len() == 5);
    assert!(
        start.elapsed() >= Duration::from_millis(80),
        "it didn't wait as long as it was asked to"
    );
    let status = log.status().destinations.remove(0);
    assert!(
        !status.failing && status.trouble.unwrap().kind == Trouble::Unauthorized,
        "{status:?}"
    );
    assert_eq!((status.sent, status.refused, status.dropped), (5, 0, 0));
    log.shutdown(LONG);
    assert_eq!(receiver.taken(), all(0..5));
}

#[test]
fn only_the_part_that_was_not_taken_is_sent_again() {
    let mut attempts = 0;
    let receiver = Receiver::new(move |numbers| {
        attempts += 1;
        let first = attempts == 1;
        let fate = |number: &i64| match number % 3 {
            0 if first => Fate::Again(Trouble::Busy),
            1 => Fate::Refused,
            _ => Fate::Taken,
        };
        Delivery::Each(numbers.iter().map(fate).collect())
    });
    let folder = Folder::new();
    let log = start(
        receiver
            .destination()
            .batch(9, 1 << 20)
            .linger(LONG)
            .refused_records(folder.path("refused"), 1 << 20),
    );
    give(&log, 0..9);
    wait("delivery", || receiver.taken().len() == 6);
    let status = log.status().destinations.remove(0);
    assert_eq!((status.sent, status.refused), (6, 3));
    log.shutdown(LONG);
    let mut taken = receiver.taken();
    taken.sort_unstable();
    assert_eq!(taken, [0, 2, 3, 5, 6, 8]);

    let refused = records(&folder.path("refused"));
    let kept: Vec<Value> = refused
        .iter()
        .map(|line| serde_json::from_str(line["record"].as_str().unwrap()).unwrap())
        .collect();
    assert_eq!(
        kept.iter()
            .map(|record| record["details"]["number"].as_i64().unwrap())
            .collect::<Vec<_>>(),
        [1, 4, 7]
    );
    assert_eq!(refused[0]["id"], kept[0]["id"]);
    assert_eq!(refused[0]["destination"], "siem");
    assert_eq!(
        fs::metadata(folder.path("refused"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
}

#[test]
fn a_record_that_the_transport_forgets_is_sent_again() {
    let mut attempts = 0;
    let receiver = Receiver::new(move |numbers| {
        attempts += 1;
        // The answer has no fate for the last two records.
        let of = |count: usize| Delivery::Each(vec![Fate::Taken; count]);
        if attempts == 1 {
            of(numbers.len() - 2)
        } else {
            of(numbers.len())
        }
    });
    let log = start(receiver.destination().batch(5, 1 << 20).linger(LONG));
    give(&log, 0..5);
    assert_eq!(log.shutdown(LONG).records, 0);
    assert_eq!(receiver.taken(), all(0..5));
    assert_eq!(log_sizes(&receiver), [5, 2]);
}

fn log_sizes(receiver: &Receiver) -> Vec<usize> {
    receiver.0.lock().unwrap().batches.clone()
}

#[test]
fn what_is_sent_again_goes_before_the_rest() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let list = Arc::clone(&seen);
    let receiver = Receiver::new(move |numbers| {
        let mut list = list.lock().unwrap();
        list.push(numbers.to_vec());
        match list.len() {
            // The next request has half of the records.
            1 => Delivery::Refused,
            2 => {
                let mut fates = vec![Fate::Taken; numbers.len()];
                fates[0] = Fate::Again(Trouble::Busy);
                Delivery::Each(fates)
            }
            _ => Delivery::Taken,
        }
    });
    let log = start(receiver.destination().batch(8, 1 << 20).linger(LONG));
    give(&log, 0..8);
    log.shutdown(LONG);
    let seen = seen.lock().unwrap();
    assert_eq!(seen[1..], [all(0..4), vec![0, 4, 5, 6, 7]], "{seen:?}");
}

#[test]
fn a_shutdown_leaves_a_spool_as_it_is_while_the_receiver_fails() {
    let folder = Folder::new();
    let receiver = Receiver::new(|_| Delivery::Again(Trouble::Connect, None));
    let spool = Spool::new(folder.path("spool"));
    let log = start(receiver.destination().spool(spool));
    give(&log, 0..5);
    wait("an attempt", || log.status().destinations[0].failing);
    let begun = Instant::now();
    assert_eq!(log.shutdown(LONG).spooled, 5);
    assert!(begun.elapsed() < LONG / 3, "{:?}", begun.elapsed());
}

#[test]
fn one_bad_record_is_found_in_a_batch() {
    let receiver = Receiver::new(|numbers| match numbers {
        numbers if numbers.contains(&37) || numbers.contains(&38) => Delivery::Refused,
        _ => Delivery::Taken,
    });
    let log = start(receiver.destination().batch(100, 1 << 20).linger(LONG));
    give(&log, 0..100);
    assert_eq!(log.shutdown(LONG).records, 0);
    let expected: Vec<_> = (0..100)
        .filter(|number| ![37, 38].contains(number))
        .collect();
    assert_eq!(receiver.taken(), expected);
    assert!(receiver.0.lock().unwrap().batches.len() < 40);
}

#[test]
fn a_spool_keeps_records_through_an_outage_and_a_restart() {
    let folder = Folder::new();
    let receiver = Receiver::new(|_| Delivery::Again(Trouble::Connect, None));
    let destination = || {
        receiver
            .destination()
            .batch(10, 1 << 20)
            .spool(Spool::new(folder.path("spool")))
    };
    let log = start(destination().on_full(OnFull::Stop));
    let logger = log.logger();
    // A dead receiver doesn't stop the application, because the records are safe.
    for number in 0..50 {
        logger.record_and_wait(event(number), LONG).unwrap();
    }
    // The records are safe before the sender has tried the receiver.
    wait("a failure", || log.status().destinations[0].failing);
    let status = log.status().destinations.remove(0);
    assert_eq!((status.waiting, status.failing), (50, true), "{status:?}");
    assert!(status.oldest.is_some());
    let begun = Instant::now();
    let left = log.shutdown(LONG);
    assert!(
        begun.elapsed() < Duration::from_secs(5),
        "it waited for a dead receiver"
    );
    assert_eq!((left.records, left.spooled), (0, 50));

    let mode = |name: &str| {
        fs::metadata(folder.path(name))
            .unwrap()
            .permissions()
            .mode()
            & 0o777
    };
    assert_eq!(mode("spool"), 0o700);
    for file in fs::read_dir(folder.path("spool")).unwrap() {
        assert_eq!(
            file.unwrap().metadata().unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    // The second run delivers three batches, and then the receiver fails again.
    let mut left = 3;
    receiver.answers(move |_| {
        left -= 1;
        if left >= 0 {
            Delivery::Taken
        } else {
            Delivery::Again(Trouble::Timeout, None)
        }
    });
    let log = start(destination());
    wait("30 records", || receiver.taken().len() == 30);
    wait("a failure", || log.status().destinations[0].failing);
    give(&log, 50..60);
    let left = log.shutdown(LONG);
    assert_eq!((left.records, left.spooled), (0, 30));

    receiver.answers(|_| Delivery::Taken);
    let log = start(destination());
    assert_eq!(log.shutdown(LONG).spooled, 0);
    assert_eq!(receiver.taken(), all(0..60));
    // Only the last segment is left, and it's empty.
    let log = start(destination());
    wait("nothing", || log.status().destinations[0].waiting == 0);
    log.shutdown(LONG);
    assert_eq!(receiver.taken().len(), 60);
}

#[test]
fn what_a_full_spool_drops_is_counted_once() {
    let folder = Folder::new();
    let receiver = Receiver::new(|_| Delivery::Again(Trouble::Connect, None));
    let spool = Spool::new(folder.path("spool")).size(1 << 20);
    let log = start(receiver.destination().spool(spool));
    let count = 8000;
    give(&log, 0..count);
    // At any moment, each event is in exactly one place. The drop reports are a few more
    // records.
    let most = count as u64 + 5;
    let start = Instant::now();
    loop {
        let status = log.status();
        let siem = &status.destinations[0];
        let sum = status.waiting + siem.waiting + siem.sent + siem.dropped;
        assert!((count as u64..=most).contains(&sum), "{status:?}");
        if status.waiting == 0 && siem.waiting + siem.dropped > count as u64 {
            break;
        }
        assert!(start.elapsed() < LONG, "{status:?}");
        std::thread::yield_now();
    }
    // The drop report is longer than the room that the dropped records leave.
    let left = log.shutdown(LONG);
    assert_eq!(left.records, 0);
    let sum = left.spooled + left.untold;
    assert!((count as u64 + 1..=most).contains(&sum), "{left:?}");
}

#[test]
fn a_full_spool() {
    let folder = Folder::new();
    let long = || "n".repeat(4000);
    let receiver = Receiver::new(|_| Delivery::Again(Trouble::Connect, None));
    let spool = |name: &str| Spool::new(folder.path(name)).size(1 << 20);

    let log = start(receiver.destination().spool(spool("drop")));
    for number in 0..500 {
        log.logger()
            .record(event(number).detail("note", long()))
            .unwrap();
    }
    wait("drops", || log.status().destinations[0].dropped > 200);
    assert!(log.status().destinations[0].trouble.is_some());
    receiver.answers(|_| Delivery::Taken);
    // A shutdown leaves the records in the spool while the receiver fails, so the test
    // waits first.
    wait("the rest", || log.status().destinations[0].waiting == 0);
    let left = log.shutdown(LONG);
    assert_eq!((left.records, left.spooled, left.untold), (0, 0, 0));
    let taken = receiver.taken();
    assert!(taken.len() > 200 && taken.len() < 300, "{}", taken.len());
    let told = |receiver: &Receiver| {
        let state = receiver.0.lock().unwrap();
        state
            .others
            .iter()
            .map(|record| record["details"]["records"].as_u64().unwrap())
            .sum::<u64>()
    };
    assert_eq!(told(&receiver) as usize + taken.len(), 500);

    let receiver = Receiver::new(|_| Delivery::Again(Trouble::Connect, None));
    let log = start(
        receiver
            .destination()
            .spool(spool("stop"))
            .on_full(OnFull::Stop),
    );
    let logger = log.logger();
    let mut taken = 0;
    // An event for which `Late` is returned was accepted. Once the spool is full, no
    // event is accepted.
    loop {
        let event = event(taken).detail("note", long());
        match logger.record_and_wait(event, Duration::from_millis(500)) {
            Ok(_) | Err(Refused::Late) => taken += 1,
            Err(refused) => {
                assert_eq!(refused, Refused::Unwritable);
                break;
            }
        }
    }
    assert_eq!(logger.ready(), Err(Refused::Unwritable));
    assert_eq!(
        log.status().destinations[0].trouble.unwrap().kind,
        Trouble::SpoolFull
    );
    receiver.answers(|_| Delivery::Taken);
    wait("room", || logger.ready().is_ok());
    log.shutdown(LONG);
    assert_eq!(receiver.taken(), all(0..taken));
}

#[test]
fn damage_in_a_spool() {
    let folder = Folder::new();
    let path = folder.path("spool");
    let receiver = Receiver::new(|_| Delivery::Again(Trouble::Connect, None));
    let destination = || receiver.destination().spool(Spool::new(&path));
    let log = start(destination());
    give(&log, 0..10);
    assert_eq!(log.shutdown(LONG).spooled, 10);
    let segment = |at: usize| {
        let mut names: Vec<_> = fs::read_dir(&path)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect();
        names.retain(|name| name.extension().is_some_and(|end| end == "spool"));
        names.sort();
        names.remove(at)
    };
    let lost = |log: &AuditLog| log.status().destinations[0].dropped;
    // A crash has cut the last frame.
    let bytes = fs::read(segment(0)).unwrap();
    fs::write(segment(0), &bytes[..bytes.len() - 20]).unwrap();
    let log = start(destination());
    assert_eq!(lost(&log), 1);
    // Nine records are left, and one reports the lost record.
    wait("the report", || log.status().destinations[0].waiting == 10);
    log.shutdown(LONG);
    // The loss is only reported once.
    let log = start(destination());
    assert_eq!((lost(&log), log.status().destinations[0].waiting), (0, 10));
    log.shutdown(LONG);
    // A bit changed in the fifth frame, either in its text or in its length. The changed
    // length leads past the end of the file, or is wrong by one byte. The frames after it
    // are complete.
    let bytes = fs::read(segment(0)).unwrap();
    let starts: Vec<usize> = {
        let mut starts = vec![bytes.iter().position(|byte| *byte == b'\n').unwrap() + 1];
        while let Some(length) = bytes
            .get(*starts.last().unwrap()..)
            .and_then(|rest| rest.first_chunk())
        {
            starts.push(starts.last().unwrap() + 12 + u32::from_be_bytes(*length) as usize);
        }
        starts
    };
    receiver.answers(|_| Delivery::Taken);
    for (at, bit) in [
        (starts[4] + 100, 1),
        (starts[4] + 1, 0x10),
        (starts[4] + 3, 1),
    ] {
        let mut bytes = bytes.clone();
        bytes[at] ^= bit;
        let copy = Folder::new();
        fs::create_dir_all(copy.path("spool")).unwrap();
        fs::write(
            copy.path("spool").join(segment(0).file_name().unwrap()),
            bytes,
        )
        .unwrap();
        for file in [
            copy.path("spool"),
            copy.path("spool").join(segment(0).file_name().unwrap()),
        ] {
            let mode = if file.is_dir() { 0o700 } else { 0o600 };
            fs::set_permissions(file, fs::Permissions::from_mode(mode)).unwrap();
        }
        receiver.0.lock().unwrap().taken.clear();
        let log = start(receiver.destination().spool(Spool::new(copy.path("spool"))));
        assert_eq!(lost(&log), 1, "byte {at}");
        wait("the rest", || receiver.taken().len() == 8);
        log.shutdown(LONG);
        assert_eq!(receiver.taken(), [0, 1, 2, 3, 5, 6, 7, 8], "byte {at}");
    }
    let log = start(destination());
    log.shutdown(LONG);
    receiver.0.lock().unwrap().taken.clear();

    // A spool that is already in use, or that has another format, can't be opened.
    let log = start(destination());
    receiver.answers(|_| Delivery::Again(Trouble::Connect, None));
    assert!(matches!(
        builder().to(destination()).start(),
        Err(StartError::Open(..))
    ));
    give(&log, 0..1);
    log.shutdown(LONG);
    let text = fs::read(segment(0)).unwrap();
    let text = String::from_utf8_lossy(&text).replacen("1 json", "1 ocsf", 1);
    fs::write(segment(0), text).unwrap();
    assert!(
        builder()
            .to(destination())
            .start()
            .unwrap_err()
            .to_string()
            .contains("another format")
    );
}

#[test]
fn without_a_spool_a_dead_receiver_stops_the_application_if_wanted() {
    let receiver = Receiver::new(|_| Delivery::Again(Trouble::Connect, None));
    let log = start(receiver.destination().on_full(OnFull::Stop));
    let logger = log.logger();
    assert_eq!(
        logger.record_and_wait(event(0), Duration::from_millis(100)),
        Err(Refused::Late)
    );
    wait("the state", || logger.ready() == Err(Refused::Unwritable));
    receiver.answers(|_| Delivery::Refused);
    wait("the refusal", || logger.ready().is_ok());
    // A record that the receiver will never take isn't safe.
    assert_eq!(
        logger.record_and_wait(event(1), LONG),
        Err(Refused::Unwritable)
    );
    receiver.answers(|_| Delivery::Taken);
    logger.record_and_wait(event(2), LONG).unwrap();
    log.shutdown(LONG);
    assert_eq!(receiver.taken(), [2]);
    // Two records were refused and aren't in any file, so the log reports them as lost.
    let state = receiver.0.lock().unwrap();
    let told = state
        .others
        .iter()
        .filter(|record| record["type"] == "audit_log.records.drop")
        .map(|record| record["details"]["records"].as_u64().unwrap());
    assert_eq!(told.sum::<u64>(), 2);
}

#[test]
fn a_position_that_is_not_whole_loses_nothing() {
    let folder = Folder::new();
    let path = folder.path("spool");
    let mut batches = 0;
    let receiver = Receiver::new(move |_| {
        batches += 1;
        if batches <= 2 {
            Delivery::Taken
        } else {
            Delivery::Again(Trouble::Connect, None)
        }
    });
    let destination = || {
        receiver
            .destination()
            .batch(2, 1 << 20)
            // Each batch waits up to 30 seconds for its second record.
            .linger(LONG)
            .spool(Spool::new(&path))
    };
    let log = start(destination());
    give(&log, 0..10);
    wait("the first four", || receiver.taken().len() == 4);
    wait("the failure", || log.status().destinations[0].failing);
    assert_eq!(log.shutdown(LONG).spooled, 6);
    // A power failure can leave a file that is incomplete or has a wrong digit.
    let position = fs::read_to_string(path.join("position")).unwrap();
    let digits = position.split(':').nth(1).unwrap().len();
    let at = position.find(':').unwrap() + digits;
    let mut other = position.into_bytes();
    other[at] = if other[at] == b'9' {
        b'1'
    } else {
        other[at] + 1
    };
    fs::write(path.join("position"), other).unwrap();
    receiver.0.lock().unwrap().taken.clear();
    receiver.answers(|_| Delivery::Taken);
    let log = start(destination());
    assert_eq!(log.status().destinations[0].dropped, 0);
    wait("all", || receiver.taken().len() == 10);
    log.shutdown(LONG);
    assert_eq!(receiver.taken(), all(0..10));
}

#[test]
fn a_transport_that_panics_is_a_dead_destination() {
    let receiver = Receiver::new(|_| panic!("told to panic"));
    let log = start(receiver.destination().on_full(OnFull::Stop));
    log.logger().record(event(0)).unwrap();
    wait("the state", || {
        log.logger().ready() == Err(Refused::Unwritable)
    });
    log.shutdown(Duration::from_millis(200));
}

#[test]
fn settings_of_a_receiver_on_a_file() {
    let file = Destination::writer(std::io::sink()).batch(1, 1);
    assert!(matches!(
        builder().to(file).start(),
        Err(StartError::Settings(..))
    ));
}
