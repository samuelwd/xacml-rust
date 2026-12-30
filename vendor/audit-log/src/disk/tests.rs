//! Tests what happens to records on a full or broken disk.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering::SeqCst;
use std::sync::atomic::{AtomicBool, AtomicU32};
use std::time::{Duration, Instant};

use super::faults::{self, Faults};
use crate::{
    AuditLog, Catalog, Delivery, Destination, Event, EventType, Field, Item, LogFile, OnFull,
    Refused, Service, Spool, Sync, Transport, Trouble, verify,
};

const LONG: Duration = Duration::from_secs(30);
const SHORT: Duration = Duration::from_millis(300);

struct Folder(PathBuf, Arc<Faults>);

impl Folder {
    fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let name = format!(
            "audit-log-disk-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, SeqCst)
        );
        let path = std::env::temp_dir().join(name);
        fs::create_dir_all(&path).unwrap();
        let faults = faults::at(&path);
        Folder(path, faults)
    }

    fn file(&self) -> PathBuf {
        self.0.join("audit.log")
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn log(destination: Destination) -> AuditLog {
    let open = EventType::new("door.lock.open", "Door opened")
        .field(Field::integer("number"))
        .field(Field::text("note", 4096));
    AuditLog::builder(Service::new("doors", "1"))
        .catalog(Catalog::new([open]).unwrap())
        .to(destination)
        .start()
        .unwrap()
}

fn event(number: i64) -> Event {
    Event::new("door.lock.open").detail("number", number)
}

fn wait(what: &str, mut is_so: impl FnMut() -> bool) {
    let start = Instant::now();
    while !is_so() {
        assert!(start.elapsed() < LONG, "waited too long: {what}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn records(path: &Path) -> Vec<serde_json::Value> {
    let text = fs::read_to_string(path).unwrap();
    assert!(text.is_empty() || text.ends_with('\n'), "{text}");
    text.lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

fn numbers(path: &Path) -> Vec<i64> {
    let number = |record: &serde_json::Value| record["details"]["number"].as_i64();
    records(path).iter().filter_map(number).collect()
}

/// Sums a detail over the `audit_log.file.recover` records.
fn found(path: &Path, detail: &str) -> i64 {
    records(path)
        .iter()
        .filter(|record| record["type"] == "audit_log.file.recover")
        .filter_map(|record| record["details"][detail].as_i64())
        .sum()
}

#[test]
fn a_record_is_safe_only_after_fdatasync() {
    let folder = Folder::new();
    let path = folder.file();
    let file = LogFile::new(&path).chain().sync(Sync::Always);
    let log = log(Destination::file(file).on_full(OnFull::Stop));
    let logger = log.logger();
    logger.record_and_wait(event(1), LONG).unwrap();
    assert!(folder.1.syncs.load(SeqCst) >= 1, "it wasn't called");

    folder.1.bad_syncs.store(u32::MAX, SeqCst);
    assert_eq!(logger.record_and_wait(event(2), SHORT), Err(Refused::Late));
    assert_eq!(logger.ready(), Err(Refused::Unwritable));
    // The log retries many times. No attempt may leave a line that isn't safe.
    std::thread::sleep(SHORT);
    folder.1.bad_syncs.store(1, SeqCst);
    wait("the disk", || logger.ready().is_ok());
    logger.record_and_wait(event(3), LONG).unwrap();
    assert!(!folder.1.lost(), "a line isn't on the disk");
    log.shutdown(LONG);
    assert_eq!(numbers(&path), [1, 2, 3]);
    verify(&[&path], &[]).unwrap();
}

#[test]
fn a_record_that_stays_without_fdatasync_is_not_safe() {
    let folder = Folder::new();
    let path = folder.file();
    let file = LogFile::new(&path).chain().sync(Sync::Always);
    let log = log(Destination::file(file).on_full(OnFull::Stop));
    let logger = log.logger();
    logger.record_and_wait(event(1), LONG).unwrap();
    folder.1.append_only.store(true, SeqCst);
    folder.1.bad_syncs.store(1, SeqCst);
    assert_eq!(
        logger.record_and_wait(event(2), LONG),
        Err(Refused::Unwritable)
    );
    wait("the disk", || logger.ready().is_ok());
    logger.record_and_wait(event(3), LONG).unwrap();
    log.shutdown(LONG);
    assert_eq!(numbers(&path), [1, 2, 3]);
    assert_eq!(found(&path, "unsynced_records"), 1);
    verify(&[&path], &[]).unwrap();
}

#[test]
fn a_caller_is_told_that_a_full_file_dropped_the_record() {
    let folder = Folder::new();
    let log = log(Destination::file(LogFile::new(folder.file())).queue(1, 1 << 20));
    let logger = log.logger();
    folder.1.room.store(0, SeqCst);
    // One record is being written, and one waits in the queue.
    logger.record(event(1)).unwrap();
    wait("the first", || log.status().destinations[0].failing);
    logger.record(event(2)).unwrap();
    assert_eq!(
        logger.record_and_wait(event(3), LONG),
        Err(Refused::Dropped)
    );
    folder.1.room.store(u64::MAX, SeqCst);
    assert_eq!(log.shutdown(LONG).records, 0);
    assert_eq!(numbers(&folder.file()), [1, 2]);
}

#[test]
fn a_failed_fdatasync_now_and_then_is_told() {
    let folder = Folder::new();
    let path = folder.file();
    let every = Sync::Every(Duration::from_millis(1));
    let log = log(Destination::file(LogFile::new(&path).sync(every)));
    folder.1.bad_syncs.store(2, SeqCst);
    for number in 0..3 {
        log.logger().record(event(number)).unwrap();
    }
    let status = || log.status().destinations.remove(0);
    wait("the failure", || status().trouble.is_some());
    assert_eq!(status().trouble.unwrap().kind, Trouble::Write);
    wait("the recovery", || {
        !status().failing && folder.1.syncs.load(SeqCst) > 0
    });
    log.shutdown(LONG);
    assert_eq!(numbers(&path), [0, 1, 2]);
    // The recovery records are lines too, and can also be unsynced.
    let told = found(&path, "unsynced_records");
    let lines = records(&path).len() as i64;
    assert!((1..=lines).contains(&told), "{told} of {lines}");
}

#[test]
fn the_disk_has_a_file_that_is_rotated_or_closed() {
    let folder = Folder::new();
    // The sync interval is longer than the test, so only a rotation or shutdown syncs the
    // file.
    let file = LogFile::new(folder.file())
        .sync(Sync::Every(LONG * 100))
        .rotate_at(64 << 10);
    let log = log(Destination::file(file));
    let note = "x".repeat(1000);
    for number in 0..60 {
        let event = event(number).detail("note", note.clone());
        log.logger().record_and_wait(event, LONG).unwrap();
    }
    assert_eq!(crate::rotated_files(folder.file()).len(), 1);
    assert_eq!(folder.1.syncs.load(SeqCst), 1);
    log.shutdown(LONG);
    assert_eq!(folder.1.syncs.load(SeqCst), 2);
}

#[test]
fn a_full_disk_leaves_whole_lines_and_the_rest_follows() {
    for append_only in [false, true] {
        let folder = Folder::new();
        let path = folder.file();
        let log = log(Destination::file(LogFile::new(&path).chain()).on_full(OnFull::Stop));
        let logger = log.logger();
        logger.record_and_wait(event(0), LONG).unwrap();
        folder.1.append_only.store(append_only, SeqCst);
        // Enough room for one line, its `.head`, and a part of the next line.
        folder.1.room.store(700, SeqCst);
        for number in 1..5 {
            logger.record(event(number)).unwrap();
        }
        wait("the failure", || logger.ready() == Err(Refused::Unwritable));
        std::thread::sleep(SHORT);
        folder.1.room.store(u64::MAX, SeqCst);
        wait("room", || logger.ready().is_ok());
        logger.record_and_wait(event(5), LONG).unwrap();
        log.shutdown(LONG);
        assert_eq!(numbers(&path), [0, 1, 2, 3, 4, 5]);
        assert_eq!(verify(&[&path], &[]).unwrap().unwrap().lines, 6);
        assert!(!folder.0.join("audit.log.cut").exists(), "no copies");
    }
}

#[test]
fn a_file_is_not_rotated_in_the_middle_of_a_line() {
    let folder = Folder::new();
    let path = folder.file();
    let age = Duration::from_secs(1);
    let log = log(Destination::file(LogFile::new(&path).rotate_after(age)));
    let logger = log.logger();
    logger.record_and_wait(event(1), LONG).unwrap();
    // A part of the next line stays in the file. The file reaches its rotation age before
    // the rest can be written.
    folder.1.append_only.store(true, SeqCst);
    folder.1.room.store(50, SeqCst);
    logger.record(event(2)).unwrap();
    wait("the full disk", || log.status().destinations[0].failing);
    std::thread::sleep(age);
    folder.1.room.store(u64::MAX, SeqCst);
    wait("the rest", || log.status().destinations[0].sent == 2);
    log.shutdown(LONG);
    let mut files = crate::rotated_files(&path);
    files.push(path);
    // Each file has only whole lines.
    let all: Vec<_> = files.iter().flat_map(|file| numbers(file)).collect();
    assert_eq!(all, [1, 2]);
}

#[test]
fn an_unfinished_line_that_cannot_be_moved_leaves_no_copies() {
    let folder = Folder::new();
    let path = folder.file();
    log(Destination::file(LogFile::new(&path))).shutdown(LONG);
    fs::write(&path, "{\"half").unwrap();
    folder.1.append_only.store(true, SeqCst);
    for _ in 0..5 {
        assert!(crate::file::FileSink::open(LogFile::new(&path)).is_err());
    }
    let names = fs::read_dir(&folder.0).unwrap();
    let copies = names
        .filter(|name| {
            let name = name.as_ref().unwrap().file_name();
            name.to_string_lossy().contains(".cut")
        })
        .count();
    assert_eq!(copies, 0);
    assert_eq!(fs::read(&path).unwrap(), b"{\"half");
}

/// A receiver that takes every batch, or none while `dead` is set.
#[derive(Clone, Default)]
struct Receiver {
    taken: Arc<std::sync::Mutex<Vec<i64>>>,
    dead: Arc<AtomicBool>,
}

impl Transport for Receiver {
    fn send(&mut self, items: &[Item], _: Duration) -> Delivery {
        if self.dead.load(SeqCst) {
            return Delivery::Again(Trouble::Connect, None);
        }
        let mut taken = self.taken.lock().unwrap();
        for item in items {
            let record: serde_json::Value = serde_json::from_slice(item.bytes()).unwrap();
            taken.extend(record["details"]["number"].as_i64());
        }
        Delivery::Taken
    }
}

impl Receiver {
    fn destination(&self, folder: &Folder, sync: Sync) -> Destination {
        let quick = Duration::from_millis(1);
        Destination::transport(self.clone())
            .linger(quick)
            .retry(quick, quick * 4)
            .spool(Spool::new(folder.0.join("spool")).size(1 << 20).sync(sync))
            .on_full(OnFull::Stop)
    }

    fn numbers(&self) -> Vec<i64> {
        self.taken.lock().unwrap().clone()
    }
}

#[test]
fn a_spool_whose_new_segment_finds_no_room_goes_on_once_there_is_some() {
    let folder = Folder::new();
    let receiver = Receiver::default();
    receiver.dead.store(true, SeqCst);
    let destination = receiver.destination(&folder, Sync::Never);
    let log = log(destination.batch(10, 1 << 20));
    let logger = log.logger();
    let mut next = 0;
    let mut give = |note: usize, wait: Duration| {
        let event = event(next).detail("note", "x".repeat(note));
        next += 1;
        logger.record_and_wait(event, wait)
    };
    // Fills the first segment, whose size is an eighth of the spool, until it has no room
    // for another record.
    let largest = || {
        let files = fs::read_dir(folder.0.join("spool")).unwrap();
        let sizes = files.map(|file| file.unwrap().metadata().unwrap().len());
        sizes.max().unwrap()
    };
    while largest() < (1 << 17) - 4000 {
        give(4000, LONG).unwrap();
    }
    folder.1.room.store(5, SeqCst);
    assert_eq!(give(4000, SHORT), Err(Refused::Late));
    std::thread::sleep(SHORT);
    folder.1.room.store(u64::MAX, SeqCst);
    wait("room", || logger.ready().is_ok());
    give(10, LONG).unwrap();
    // The failed attempts left no extra segment files.
    let files = fs::read_dir(folder.0.join("spool")).unwrap();
    let segments = files
        .filter(|file| file.as_ref().unwrap().path().extension() == Some("spool".as_ref()))
        .count();
    assert_eq!(segments, 2);
    receiver.dead.store(false, SeqCst);
    wait("all", || receiver.numbers().len() as i64 == next);
    assert_eq!(receiver.numbers(), (0..next).collect::<Vec<_>>());
    log.shutdown(LONG);
}

#[test]
fn a_failed_read_gives_up_nothing_of_a_spool() {
    let folder = Folder::new();
    let receiver = Receiver::default();
    receiver.dead.store(true, SeqCst);
    let log = log(receiver
        .destination(&folder, Sync::Never)
        .batch(10, 1 << 20));
    let logger = log.logger();
    let note = "x".repeat(400);
    for number in 0..500 {
        let event = event(number).detail("note", note.clone());
        logger.record_and_wait(event, LONG).unwrap();
    }
    wait("a batch", || log.status().destinations[0].failing);
    folder.1.bad_reads.store(3, SeqCst);
    receiver.dead.store(false, SeqCst);
    wait("the failure", || folder.1.bad_reads.load(SeqCst) == 0);
    let trouble = log.status().destinations[0].trouble.unwrap().kind;
    assert_eq!(trouble, Trouble::SpoolUnreadable);
    wait("all", || receiver.numbers().len() == 500);
    assert_eq!(receiver.numbers(), (0..500).collect::<Vec<_>>());
    let status = log.status().destinations.remove(0);
    assert_eq!((status.dropped, status.failing), (0, false), "{status:?}");
    log.shutdown(LONG);
}

#[test]
fn a_spool_goes_on_after_a_failed_fdatasync() {
    let folder = Folder::new();
    let receiver = Receiver::default();
    receiver.dead.store(true, SeqCst);
    let log = log(receiver.destination(&folder, Sync::Every(Duration::from_millis(1))));
    let logger = log.logger();
    logger.record_and_wait(event(0), LONG).unwrap();
    folder.1.bad_syncs.store(3, SeqCst);
    logger.record_and_wait(event(1), LONG).unwrap();
    wait("the failure", || logger.ready() == Err(Refused::Unwritable));
    // The log refuses every event now, so it must find out without a new record that the
    // disk works again.
    wait("the recovery", || logger.ready().is_ok());
    logger.record_and_wait(event(2), LONG).unwrap();
    receiver.dead.store(false, SeqCst);
    wait("all", || receiver.numbers() == [0, 1, 2]);
    log.shutdown(LONG);
}

#[test]
fn a_spooled_record_is_safe_only_after_fdatasync() {
    let folder = Folder::new();
    let receiver = Receiver::default();
    receiver.dead.store(true, SeqCst);
    let log = log(receiver.destination(&folder, Sync::Always));
    let logger = log.logger();
    logger.record_and_wait(event(0), LONG).unwrap();
    assert!(folder.1.syncs.load(SeqCst) >= 1, "it wasn't called");
    folder.1.bad_syncs.store(u32::MAX, SeqCst);
    assert_eq!(logger.record_and_wait(event(1), SHORT), Err(Refused::Late));
    std::thread::sleep(SHORT);
    folder.1.bad_syncs.store(0, SeqCst);
    wait("the disk", || logger.ready().is_ok());
    assert!(!folder.1.lost(), "a record isn't on the disk");
    receiver.dead.store(false, SeqCst);
    logger.record_and_wait(event(2), LONG).unwrap();
    wait("all", || receiver.numbers().len() >= 3);
    log.shutdown(LONG);
    // Each record arrives once, because the failed attempts left nothing in the spool.
    assert_eq!(receiver.numbers(), [0, 1, 2]);
}

#[test]
fn any_changed_byte_in_a_spool_costs_one_record_which_is_counted() {
    let folder = Folder::new();
    let receiver = Receiver::default();
    receiver.dead.store(true, SeqCst);
    let spooled = log(receiver.destination(&folder, Sync::Never));
    for number in 0..6 {
        spooled.logger().record(event(number)).unwrap();
    }
    assert_eq!(spooled.shutdown(LONG).spooled, 6);
    let segment = fs::read_dir(folder.0.join("spool"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| path.extension().is_some_and(|end| end == "spool"))
        .unwrap();
    let whole = fs::read(&segment).unwrap();
    let begin = whole.iter().position(|byte| *byte == b'\n').unwrap() + 1;
    // Changes one bit in each byte after the header in turn. The position of the bit is
    // different from byte to byte.
    for at in begin..whole.len() {
        let mut bytes = whole.clone();
        bytes[at] ^= 1 << (at % 8);
        fs::write(&segment, bytes).unwrap();
        fs::set_permissions(
            &segment,
            std::os::unix::fs::PermissionsExt::from_mode(0o600),
        )
        .unwrap();
        let spool = Spool::new(folder.0.join("spool"));
        let opened = crate::forward::spool::Spooled::open(spool, "json").unwrap();
        assert_eq!((opened.waiting(), opened.lost()), (5, 1), "byte {at}");
        for entry in fs::read_dir(folder.0.join("spool")).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().is_some_and(|end| end == "spool") {
                fs::remove_file(path).unwrap();
            }
        }
    }
}

#[test]
fn a_refused_record_counts_as_kept_once_the_disk_has_it() {
    let folder = Folder::new();
    let path = folder.0.join("refused");
    struct Refuses;
    impl Transport for Refuses {
        fn send(&mut self, _: &[Item], _: Duration) -> Delivery {
            Delivery::Refused
        }
    }
    let destination = Destination::transport(Refuses).linger(Duration::ZERO);
    let log = log(destination.refused_records(&path, 1 << 20));
    let refused = |count| {
        log.logger().record(event(1)).unwrap();
        wait("the refusal", || {
            log.status().destinations[0].refused == count
        });
    };
    refused(1);
    assert_eq!(folder.1.syncs.load(SeqCst), 1);
    folder.1.bad_syncs.store(1, SeqCst);
    refused(2);
    // The record isn't in the file, because `fdatasync` failed. The drop report about it
    // is refused too, and is written to the file.
    assert_eq!(records(&path).len(), 1);
    wait("the notice", || log.status().destinations[0].refused >= 3);
    assert_eq!(records(&path).len(), 2);
    log.shutdown(LONG);
}

#[test]
fn a_child_process_does_not_keep_the_lock() {
    let folder = Folder::new();
    let path = folder.0.join("a.log");
    let lock = super::lock(&path).unwrap();
    assert!(super::lock(&path).is_err());
    // A child process has such a copy between `fork` and `exec`.
    let copy = lock.0.try_clone().unwrap();
    drop(lock);
    super::lock(&path).unwrap();
    drop(copy);
}

#[test]
fn a_part_of_a_frame_that_stays_costs_no_record() {
    let folder = Folder::new();
    let receiver = Receiver::default();
    receiver.dead.store(true, SeqCst);
    let log = log(receiver.destination(&folder, Sync::Never));
    let logger = log.logger();
    let give = |number| logger.record_and_wait(event(number), LONG).unwrap();
    give(0);
    // A part of the frame is written and can't be removed.
    folder.1.append_only.store(true, SeqCst);
    folder.1.room.store(100, SeqCst);
    logger.record(event(1)).unwrap();
    // `failing` can't be used here, because the unreachable receiver sets it too.
    wait("the failure", || logger.ready().is_err());
    folder.1.room.store(u64::MAX, SeqCst);
    wait("room", || logger.ready().is_ok());
    give(2);
    folder.1.append_only.store(false, SeqCst);
    receiver.dead.store(false, SeqCst);
    wait("all", || receiver.numbers().len() == 3);
    assert_eq!(receiver.numbers(), [0, 1, 2]);
    assert_eq!(log.status().destinations[0].dropped, 0);
    log.shutdown(LONG);
}
