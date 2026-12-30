//! Compatibility with version 0.1.0: a file with a hash chain and hashed values, and a spool.
//! The tests read and continue the files that 0.1.0 wrote, and check that the current code
//! writes the same bytes.
//!
//! The files in `tests/fixtures/released` were written by these tests at the commit of 0.1.0,
//! with `AUDIT_LOG_WRITE=1`.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use audit_log::{
    AuditLog, Checkpoint, Destination, Event, HashKey, LogFile, Party, Privacy, RecordId, Service,
    verify,
};

use crate::common::{Folder, LONG, catalog};

const KEY: &[u8] = b"0123456789abcdef0123456789abcdef";

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/released")
        .join(name)
}

/// Starts a log with fixed settings, so that its records are the same in each run.
fn log(to: Destination) -> AuditLog {
    let privacy = Privacy::new()
        .hash_key(HashKey::new(KEY).unwrap())
        .hash("/actor/id")
        .unwrap()
        .hash("/details/number")
        .unwrap();
    AuditLog::builder(Service::new("doors", "1.2.3").host("gate"))
        .catalog(catalog())
        .privacy(privacy)
        .to(to)
        .start()
        .unwrap()
}

fn event(number: u8) -> Event {
    let time = 1_767_000_000_123_456 + u64::from(number) * 1_000_001;
    Event::new("door.lock.open")
        .id(RecordId::from_bytes([number; 16]))
        .at(SystemTime::UNIX_EPOCH + Duration::from_micros(time))
        .actor(Party::new("user", format!("zoë-{number}")))
        .detail("number", i64::from(number))
        .detail("note", "\"seq\":1, \n and \u{2028}")
}

fn give(log: &AuditLog, numbers: std::ops::RangeInclusive<u8>) {
    for number in numbers {
        log.logger().record(event(number)).unwrap();
    }
}

/// Compares a file with the one that 0.1.0 wrote. With `AUDIT_LOG_WRITE` set, replaces the
/// stored file instead.
#[track_caller]
fn same(written: &Path, name: &str) {
    let bytes = fs::read(written).unwrap();
    if std::env::var_os("AUDIT_LOG_WRITE").is_some() {
        fs::create_dir_all(fixture("")).unwrap();
        fs::write(fixture(name), bytes).unwrap();
        return;
    }
    let released = fs::read(fixture(name)).unwrap();
    assert!(bytes == released, "{}", String::from_utf8_lossy(&bytes));
}

#[test]
fn a_chain_and_its_hashed_values_are_the_same_bytes() {
    let folder = Folder::new();
    let path = folder.path("audit.log");
    let log = log(Destination::file(LogFile::new(&path).chain()));
    give(&log, 1..=6);
    assert_eq!(log.shutdown(LONG).records, 0);
    same(&path, "audit.log");
    same(&folder.path("audit.log.head"), "audit.log.head");
}

#[test]
fn a_chain_of_0_1_0_verifies_and_goes_on() {
    let head = fs::read_to_string(fixture("audit.log.head")).unwrap();
    let kept: Checkpoint = head.parse().unwrap();
    let verified = verify(&[fixture("audit.log")], std::slice::from_ref(&kept));
    let verified = verified.unwrap().unwrap();
    assert_eq!((verified.lines, verified.checkpoints), (6, 1));

    let folder = Folder::new();
    let path = folder.path("audit.log");
    for name in ["audit.log", "audit.log.head"] {
        // `fs::copy` would also copy the file mode of the fixture.
        fs::write(folder.path(name), fs::read(fixture(name)).unwrap()).unwrap();
        let mode = std::os::unix::fs::PermissionsExt::from_mode(0o600);
        fs::set_permissions(folder.path(name), mode).unwrap();
    }
    let log = log(Destination::file(LogFile::new(&path).chain()));
    give(&log, 7..=9);
    log.shutdown(LONG);
    let verified = verify(&[path], &[kept]).unwrap().unwrap();
    assert_eq!((verified.lines, verified.checkpoints), (9, 1));
}

#[cfg(feature = "forward")]
mod spool {
    use std::sync::{Arc, Mutex};

    use audit_log::{Delivery, Item, Spool, Transport, Trouble};

    use super::*;
    use crate::common::wait;

    /// Accepts a set number of records, one at a time, and stores the first byte of their IDs.
    /// After that, answers that the receiver can't be reached.
    #[derive(Clone)]
    struct Taker(Arc<Mutex<(usize, Vec<u8>)>>);

    impl Taker {
        fn new(most: usize) -> Self {
            Taker(Arc::new(Mutex::new((most, Vec::new()))))
        }

        fn to(&self, folder: &Path) -> Destination {
            Destination::transport(self.clone())
                .batch(1, 1 << 20)
                .linger(Duration::ZERO)
                .spool(Spool::new(folder))
        }
    }

    impl Transport for Taker {
        fn send(&mut self, records: &[Item], _: Duration) -> Delivery {
            let mut state = self.0.lock().unwrap();
            if state.1.len() == state.0 {
                return Delivery::Again(Trouble::Connect, None);
            }
            state.1.push(records[0].id().to_bytes()[0]);
            Delivery::Taken
        }
    }

    const SEGMENT: &str = "00000000000000000001.spool";

    #[test]
    fn a_spool_is_the_same_bytes() {
        let folder = Folder::new();
        let taker = Taker::new(2);
        let log = log(taker.to(&folder.path("spool")));
        give(&log, 1..=6);
        wait("the first two", || log.status().destinations[0].sent == 2);
        assert_eq!(log.shutdown(LONG).spooled, 4);
        for name in [SEGMENT, "position"] {
            same(&folder.path("spool").join(name), name);
        }
    }

    #[test]
    fn a_spool_of_0_1_0_is_sent_from_its_position() {
        let folder = Folder::new();
        let path = folder.path("spool");
        fs::create_dir(&path).unwrap();
        for name in [SEGMENT, "position"] {
            fs::write(path.join(name), fs::read(fixture(name)).unwrap()).unwrap();
            let mode = std::os::unix::fs::PermissionsExt::from_mode(0o600);
            fs::set_permissions(path.join(name), mode).unwrap();
        }
        let mode = std::os::unix::fs::PermissionsExt::from_mode(0o700);
        fs::set_permissions(&path, mode).unwrap();
        let taker = Taker::new(100);
        let log = log(taker.to(&path));
        wait("the rest", || log.status().destinations[0].sent == 4);
        assert_eq!(log.status().destinations[0].dropped, 0);
        log.shutdown(LONG);
        assert_eq!(taker.0.lock().unwrap().1, [3, 4, 5, 6]);
    }
}
