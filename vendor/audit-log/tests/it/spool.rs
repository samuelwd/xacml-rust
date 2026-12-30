//! Tests of what a spool keeps, and of a spool whose files were changed by others.

use std::fs;
use std::path::PathBuf;
use std::time::Duration;

use audit_log::{Delivery, OnFull, Spool, StartError, Trouble};

use crate::common::{Folder, LONG, builder, event, wait};
use crate::forward::{Receiver, all, give, start};

/// Returns the segments of a spool, the oldest first.
fn segments(folder: &std::path::Path) -> Vec<PathBuf> {
    let mut found: Vec<PathBuf> = fs::read_dir(folder)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|end| end == "spool"))
        .collect();
    found.sort();
    found
}

#[test]
fn a_batch_that_ends_by_its_bytes_loses_nothing() {
    let folder = Folder::new();
    let receiver = Receiver::new(|_| Delivery::Again(Trouble::Connect, None));
    let spool = Spool::new(folder.path("spool"));
    let log = start(receiver.destination().batch(1000, 4 << 10).spool(spool));
    for number in 0..200 {
        let event = event(number).detail("note", "x".repeat(700));
        log.logger().record(event).unwrap();
    }
    wait("the spool", || log.status().waiting == 0);
    receiver.answers(|_| Delivery::Taken);
    wait("delivery", || log.status().destinations[0].waiting == 0);
    log.shutdown(LONG);
    assert_eq!(receiver.taken(), all(0..200));
}

#[test]
fn what_is_damaged_while_it_runs_is_counted_and_told() {
    for is_removed in [false, true] {
        let folder = Folder::new();
        let receiver = Receiver::new(|_| Delivery::Again(Trouble::Connect, None));
        let spool = Spool::new(folder.path("spool")).size(1 << 20);
        let log = start(receiver.destination().batch(10, 1 << 20).spool(spool));
        for number in 0..1000 {
            let event = event(number).detail("note", "x".repeat(400));
            log.logger().record(event).unwrap();
        }
        // `status` also counts records that haven't reached the disk yet, so the files are
        // read.
        let records = |path: &PathBuf| {
            let bytes = fs::read(path).unwrap();
            bytes.windows(6).filter(|part| part == b"\"id\":\"").count()
        };
        wait("the spool", || {
            let segments = segments(&folder.path("spool"));
            segments.iter().map(records).sum::<usize>() == 1000
        });
        let segments = segments(&folder.path("spool"));
        assert!(segments.len() > 2);
        if is_removed {
            fs::remove_file(&segments[1]).unwrap();
        } else {
            let len = fs::read(&segments[1]).unwrap().len();
            fs::write(&segments[1], vec![0xff; len]).unwrap();
        }
        receiver.answers(|_| Delivery::Taken);
        wait("delivery", || log.status().destinations[0].waiting == 0);
        let dropped = log.status().destinations[0].dropped;
        let left = log.shutdown(LONG);
        assert!(dropped > 0, "nothing was damaged");
        assert_eq!(receiver.taken().len() as u64 + dropped, 1000);
        let others = &receiver.0.lock().unwrap().others;
        let told: u64 = others
            .iter()
            .filter_map(|record| record["details"]["records"].as_u64())
            .sum();
        assert_eq!(told + left.untold, dropped, "is_removed: {is_removed}");
    }
}

#[test]
fn a_batch_waits_for_more_however_much_the_spool_has_had() {
    let folder = Folder::new();
    let receiver = Receiver::new(|_| Delivery::Taken);
    let destination = || {
        receiver
            .destination()
            .batch(100, 1 << 20)
            .linger(LONG)
            .spool(Spool::new(folder.path("spool")))
    };
    let log = start(destination());
    // These records have more bytes than a batch can hold. All of them are delivered.
    for number in 0..500 {
        let event = event(number).detail("note", "x".repeat(4000));
        log.logger().record(event).unwrap();
    }
    wait("delivery", || receiver.taken().len() == 500);
    let before = receiver.0.lock().unwrap().batches.len();
    give(&log, 500..599);
    wait("the others", || {
        let status = log.status().destinations.remove(0);
        status.sent + status.waiting == 599
    });
    std::thread::sleep(Duration::from_millis(200));
    let status = log.status().destinations.remove(0);
    assert_eq!((status.sent, status.waiting), (500, 99), "it didn't wait");
    // While the batch waits for more records, the first one in it is the oldest.
    assert!(status.oldest.unwrap() >= Duration::from_millis(150));
    give(&log, 599..600);
    wait("the batch", || receiver.taken().len() == 600);
    assert_eq!(receiver.0.lock().unwrap().batches[before..], [100]);
    log.shutdown(LONG);
}

#[test]
fn the_oldest_record_has_an_age_while_a_batch_waits_in_memory() {
    let receiver = Receiver::new(|_| Delivery::Taken);
    let log = start(receiver.destination().linger(LONG));
    give(&log, 0..1);
    wait("its age", || {
        let oldest = log.status().destinations[0].oldest;
        oldest.is_some_and(|age| age >= Duration::from_millis(50))
    });
    assert!(receiver.taken().is_empty());
    log.shutdown(LONG);
}

#[test]
fn a_spool_with_nothing_to_deliver_has_all_its_room() {
    use audit_log::{Catalog, EventType, Field};
    let folder = Folder::new();
    let receiver = Receiver::new(|_| Delivery::Taken);
    let kind = EventType::new("door.lock.open", "Door opened")
        .field(Field::integer("number"))
        .field(Field::texts("notes", 64, 4096))
        .field(Field::texts("more", 64, 4096));
    let log = builder()
        .catalog(Catalog::new([kind]).unwrap())
        .longest_record(512 << 10)
        .to(receiver
            .destination()
            .on_full(OnFull::Stop)
            .spool(Spool::new(folder.path("spool")).size(1 << 20)))
        .start()
        .unwrap();
    let logger = log.logger();
    // Three records in a row don't fit in the spool together, so the room of delivered records must
    // become free.
    for number in 0..30 {
        let large = |texts| vec!["x".repeat(4000); texts];
        let event = match number % 3 {
            0 => event(number).detail("notes", large(30)),
            _ => event(number)
                .detail("notes", large(63))
                .detail("more", large(63)),
        };
        logger.record_and_wait(event, LONG).unwrap();
        wait("delivery", || log.status().destinations[0].waiting == 0);
    }
    log.shutdown(LONG);
    assert_eq!(receiver.taken(), all(0..30));
}

#[test]
fn a_spool_has_room_for_two_of_the_longest_records() {
    let folder = Folder::new();
    let spool = || Spool::new(folder.path("spool")).size(1 << 20);
    let receiver = Receiver::new(|_| Delivery::Taken);
    let started = |longest| {
        let destination = receiver.destination().spool(spool());
        builder().longest_record(longest).to(destination).start()
    };
    assert!(matches!(
        started((512 << 10) + 1),
        Err(StartError::Settings(..))
    ));
    assert!(!folder.path("spool").exists());
    started(512 << 10).unwrap().shutdown(LONG);
}

#[test]
fn a_spool_that_somebody_made_holds_up_nothing() {
    let folder = Folder::new();
    let path = folder.path("spool");
    fs::create_dir(&path).unwrap();
    // Every fourth byte looks like the start of a frame, and some of these frames would be
    // longer than the file. The unit tests of the frames check how much work this may cause.
    let header = b"audit-log spool 1 json\n";
    let whole = |length: u32| {
        let mut bytes = header.to_vec();
        while bytes.len() < 64 << 10 {
            bytes.extend_from_slice(&length.to_be_bytes());
        }
        bytes
    };
    for (number, length) in [(1, 0x0002_0000), (2, 0x0000_0060), (3, 0x0010_0000)] {
        let file = path.join(format!("{number:020}.spool"));
        fs::write(&file, whole(length)).unwrap();
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let receiver = Receiver::new(|_| Delivery::Taken);
    let log = start(receiver.destination().spool(Spool::new(&path)));
    give(&log, 0..1);
    wait("the record", || receiver.taken().len() == 1);
    // At least one record is counted as lost for each of the three files.
    assert!(log.status().destinations[0].dropped >= 3);
    log.shutdown(LONG);
}

#[test]
fn a_spool_is_never_longer_than_its_size() {
    let folder = Folder::new();
    let path = folder.path("spool");
    let receiver = Receiver::new(|_| Delivery::Again(Trouble::Connect, None));
    let most = 1 << 20;
    let log = start(receiver.destination().spool(Spool::new(&path).size(most)));
    for number in 0..400 {
        let event = event(number).detail("note", "x".repeat(3900));
        log.logger().record(event).unwrap();
    }
    wait("a full spool", || {
        log.status().destinations[0].dropped > 100
    });
    let sizes = segments(&path).into_iter();
    let bytes: u64 = sizes.map(|file| fs::metadata(file).unwrap().len()).sum();
    assert!(bytes > most / 2 && bytes <= most, "{bytes}");
    log.shutdown(LONG);
}

#[test]
fn damage_in_what_the_receiver_has_is_no_loss() {
    let folder = Folder::new();
    let path = folder.path("spool");
    // The receiver takes the first five records.
    let receiver = Receiver::new(|numbers| match numbers[0] {
        0..5 => Delivery::Taken,
        _ => Delivery::Again(Trouble::Connect, None),
    });
    let log = start(
        receiver
            .destination()
            .batch(1, 1 << 20)
            .spool(Spool::new(&path)),
    );
    give(&log, 0..10);
    wait("the first", || receiver.taken().len() == 5);
    wait("the failure", || log.status().destinations[0].failing);
    assert_eq!(log.shutdown(LONG).spooled, 5);
    let segment = segments(&path).remove(0);
    let mut bytes = fs::read(&segment).unwrap();
    // This changes the second record.
    let at = bytes
        .windows(10)
        .position(|part| part == b"\"number\":1")
        .unwrap();
    bytes[at] ^= 1;
    fs::write(&segment, bytes).unwrap();
    receiver.answers(|_| Delivery::Taken);
    let log = start(receiver.destination().spool(Spool::new(&path)));
    wait("the rest", || receiver.taken().len() == 10);
    assert_eq!(log.status().destinations[0].dropped, 0);
    log.shutdown(LONG);
    assert_eq!(receiver.taken(), all(0..10));
}

#[test]
fn a_batch_of_one_byte_has_one_record() {
    let folder = Folder::new();
    for spooled in [true, false] {
        let receiver = Receiver::new(|_| Delivery::Taken);
        let mut destination = receiver.destination().batch(10, 1);
        if spooled {
            destination = destination.spool(Spool::new(folder.path("spool")));
        }
        let log = start(destination);
        give(&log, 0..5);
        wait("delivery", || receiver.taken().len() == 5);
        log.shutdown(LONG);
        assert_eq!(receiver.taken(), all(0..5));
        assert_eq!(receiver.0.lock().unwrap().batches, [1; 5]);
    }
}
