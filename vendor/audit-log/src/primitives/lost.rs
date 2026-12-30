//! Tests that let a check of the FIPS module fail, at each check in turn. Chained files and
//! spools must lose no record, HTTP destinations must send the record later, and nothing may
//! start without the module.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant, UNIX_EPOCH};

use super::{fault, unready};
use crate::destination::{Item, Queue};
use crate::file::FileSink;
use crate::forward::spool::Spooled;
use crate::sink::{Done, Sink as _};
use crate::status::State;
use crate::{Destination, LogFile, RecordId, Severity, Spool, Sync, Text, verify};

struct Folder(PathBuf);

impl Folder {
    fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let number = NEXT.fetch_add(1, Ordering::Relaxed);
        let name = format!("audit-log-lost-{}-{number}", std::process::id());
        let path = std::env::temp_dir().join(name);
        fs::create_dir_all(&path).unwrap();
        Folder(path)
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn items(numbers: std::ops::Range<u8>) -> Vec<Item> {
    let item = |number: u8| Item {
        id: RecordId::from_bytes([number; 16]),
        kind: Text::from("door.lock.open"),
        time: UNIX_EPOCH,
        severity: Severity::Info,
        trace: None,
        bytes: format!("{{\"number\":{number}}}").into_bytes().into(),
        ack: None,
        promised: false,
        tells: 0,
    };
    numbers.map(item).collect()
}

fn ids(items: &[Item]) -> Vec<u8> {
    items.iter().map(|item| item.id.to_bytes()[0]).collect()
}

/// When the module fails in the middle of a batch, the lines before the failure are written
/// with their hashes, and the remaining records are written by the next attempt.
#[test]
fn a_chained_file_has_no_line_without_its_hash() {
    let items = items(0..6);
    for sync in [Sync::Never, Sync::Always] {
        for good in 0..6 {
            let folder = Folder::new();
            let path = folder.0.join("audit.log");
            let mut sink = FileSink::open(LogFile::new(&path).chain().sync(sync)).unwrap();

            fault::after(Some(good));
            let mut done = Done::default();
            let error = sink.write(&items, &mut done).unwrap_err();
            assert!(unready(&error).is_some(), "{error}");
            assert_eq!((done.safe, done.unsafe_), (good as usize, 0));
            let verified = verify(&[&path], &[]).unwrap();
            assert_eq!(
                verified.map_or(0, |verified| verified.lines),
                u64::from(good)
            );

            let mut rest = Done::default();
            sink.write(&items[done.all()..], &mut rest).unwrap();
            assert_eq!(done.safe + rest.safe, items.len());
            let verified = verify(&[&path], &[]).unwrap().unwrap();
            assert_eq!((verified.first, verified.lines), (1, 6));
            let text = fs::read_to_string(&path).unwrap();
            for (number, line) in text.lines().enumerate() {
                assert!(
                    line.starts_with(&format!("{{\"number\":{number},")),
                    "{line}"
                );
            }
        }
    }
}

/// If the module fails while a chained file is opened, `open` returns the module's error. It
/// neither appends to the file nor treats its last line as changed.
#[test]
fn a_chained_file_is_opened_whole_or_not_at_all() {
    let folder = Folder::new();
    let path = folder.0.join("audit.log");
    let settings = || LogFile::new(&path).chain();
    let mut sink = FileSink::open(settings()).unwrap();
    sink.write(&items(0..3), &mut Done::default()).unwrap();
    drop(sink);
    let rotated = folder.0.join("audit.log.20260101T000000Z");
    for is_rotated in [false, true] {
        if is_rotated {
            fs::rename(&path, &rotated).unwrap();
        }
        fault::after(Some(0));
        let error = FileSink::open(settings()).err().unwrap();
        assert!(unready(&error).is_some(), "{error}");
        let mut sink = FileSink::open(settings()).unwrap();
        sink.write(&items(3..4), &mut Done::default()).unwrap();
        drop(sink);
        let files = [rotated.clone(), path.clone()];
        let verified = verify(&files[usize::from(!is_rotated)..], &[]);
        let lines = verified.unwrap().unwrap().lines;
        assert_eq!(lines, if is_rotated { 5 } else { 4 });
    }
}

/// Writes records to a spool, reads some, reopens the spool, and reads the rest. The module fails
/// once, after `good` successful checks. Returns `false` if there were no more checks than that, so
/// that the failure never happened.
fn through_a_spool(good: u32) -> bool {
    let folder = Folder::new();
    let state = State::new(&Destination::writer(std::io::sink()));
    let open = || {
        loop {
            match Spooled::open(Spool::new(folder.0.join("spool")), "json") {
                Ok(spool) => break spool,
                Err(error) => assert!(unready(&error).is_some(), "{error}"),
            }
        }
    };
    let keep = |spool: &Spooled, items: Vec<Item>| {
        let queue = Queue::new(100, 1 << 20);
        items
            .into_iter()
            .for_each(|item| assert!(queue.push(item).is_ok()));
        queue.close(Instant::now() + Duration::from_secs(30));
        spool.keep(&queue, &state);
        assert_eq!(queue.waiting(|| ()).0, 0);
    };
    let mut taken = Vec::new();
    let take = |spool: &Spooled, taken: &mut Vec<u8>, most: usize| {
        let mut attempts = 0;
        while most > 0 && attempts < 3 {
            let look = Duration::from_millis(1);
            let Some(items) = spool.next((most, 1 << 20), Duration::ZERO, look, &state) else {
                break;
            };
            attempts = if items.is_empty() { attempts + 1 } else { 0 };
            taken.extend(ids(&items));
            spool.delivered(&state);
            if most == 2 && !items.is_empty() {
                break;
            }
        }
    };

    fault::after(Some(good));
    let spool = open();
    keep(&spool, items(0..5));
    take(&spool, &mut taken, 2);
    drop(spool);
    let spool = open();
    assert_eq!(spool.lost(), 0, "a failure at {good} counts as damage");
    keep(&spool, items(5..7));
    take(&spool, &mut taken, 100);
    assert_eq!(state.dropped.load(Ordering::Relaxed), 0);
    // If the read position couldn't be saved, some records are read again after the reopening.
    taken.sort_unstable();
    taken.dedup();
    assert_eq!(taken, [0, 1, 2, 3, 4, 5, 6], "a failure at {good}");
    let is_ahead = fault::is_ahead();
    fault::after(None);
    !is_ahead
}

#[test]
fn a_spool_loses_no_record_and_takes_none_for_damaged() {
    let last = (0..200).find(|good| !through_a_spool(*good)).unwrap();
    // Seven records are each hashed when they are written and when they are read. The reopening
    // hashes the first five again, and the positions are hashed too, so there must be more than 20
    // checks.
    assert!(last > 20, "{last}");
}

/// With `fips-aws-lc`, the destinations that use HTTP need the module for each request, also
/// without TLS. If any of the checks fails, `send` returns `Trouble::Fips`, and a later attempt
/// delivers the record.
#[cfg(all(
    feature = "fips-aws-lc",
    feature = "elasticsearch",
    feature = "splunk",
    feature = "otlp"
))]
mod sent {
    use std::io::{BufRead as _, BufReader, Read as _, Write as _};
    use std::net::TcpListener;

    use super::*;
    use crate::{Delivery, Elasticsearch, Endpoint, Format, Service, Splunk, Transport, Trouble};

    /// Starts a receiver that answers every request with this body, and returns its URL.
    fn receiver(body: &'static str) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = BufReader::new(stream.unwrap());
                std::thread::spawn(move || {
                    loop {
                        let mut length = 0;
                        loop {
                            let mut line = String::new();
                            if stream.read_line(&mut line).unwrap_or(0) == 0 {
                                return;
                            }
                            if line == "\r\n" {
                                break;
                            }
                            if let Some(value) = line.strip_prefix("content-length: ") {
                                length = value.trim().parse().unwrap();
                            }
                        }
                        stream.read_exact(&mut vec![0; length]).unwrap();
                        let head =
                            format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n", body.len());
                        let answer = head + body;
                        stream.get_mut().write_all(answer.as_bytes()).unwrap();
                    }
                });
            }
        });
        url
    }

    #[test]
    fn each_request_needs_the_module() {
        use crate::forward::{elasticsearch, http, otlp, splunk};
        let service = Service::new("doors", "1");
        let token = Folder::new();
        fs::write(token.0.join("token"), "t").unwrap();
        let token = token.0.join("token");
        let new = |kind: usize| -> (Box<dyn Transport>, Format) {
            match kind {
                0 => {
                    let endpoint = Endpoint::new(receiver("")).bearer_file(&token);
                    (Box::new(http::Plain::new(endpoint, true)), Format::Json)
                }
                1 => {
                    let endpoint = Endpoint::new(receiver(r#"{"errors":false}"#));
                    let settings = Elasticsearch::new(endpoint);
                    (Box::new(elasticsearch::Sender::new(settings)), Format::Ecs)
                }
                2 => {
                    let url = receiver(r#"{"text":"Success","code":0}"#);
                    let settings = Splunk::new(Endpoint::new(url), &token);
                    (Box::new(splunk::Sender::new(settings)), Format::Json)
                }
                _ => {
                    let endpoint = Endpoint::new(receiver("{}"));
                    (Box::new(otlp::Sender::new(endpoint)), Format::Json)
                }
            }
        };
        for kind in 0..4 {
            let mut failures = 0;
            for good in 0..100 {
                let (mut transport, format) = new(kind);
                transport.prepare(&service, format).unwrap();
                fault::after(Some(good));
                let time = Duration::from_secs(10);
                let delivery = transport.send(&items(0..1), time);
                if fault::is_ahead() {
                    fault::after(None);
                    assert_eq!(delivery, Delivery::Taken);
                    break;
                }
                failures += 1;
                assert_eq!(
                    delivery,
                    Delivery::Again(Trouble::Fips, None),
                    "{kind}: {good}"
                );
                assert_eq!(transport.send(&items(0..1), time), Delivery::Taken);
            }
            assert!(failures > 1, "{kind}: {failures}");
        }
    }
}

/// If the module can't be used, nothing starts, and no file is created.
#[test]
fn without_the_module_nothing_starts() {
    let folder = Folder::new();
    let path = folder.0.join("audit.log");
    let start = || {
        let to = Destination::file(LogFile::new(&path));
        crate::AuditLog::builder(crate::Service::new("doors", "1"))
            .to(to)
            .start()
    };
    fault::after(Some(0));
    assert!(matches!(start(), Err(crate::StartError::Fips(_))));
    assert!(!path.exists());
    fault::after(Some(0));
    let key = [1; 32];
    assert!(crate::HashKey::from_bytes(&key).is_err_and(|error| unready(&error).is_some()));
    fault::after(Some(0));
    assert!(crate::HashKey::new(&key).is_none());
    fault::after(Some(0));
    assert!(matches!(
        verify(&[&path], &[]),
        Err(crate::VerifyError::Fips(_))
    ));
    assert!(start().is_ok());
}

/// A transport only returns the kind of trouble. The status still has the failed check.
#[test]
fn the_status_has_the_check_that_failed_in_a_transport() {
    let state = State::new(&Destination::writer(std::io::sink()));
    fault::after(Some(0));
    state.unreachable(crate::Trouble::Fips);
    let status = state.status();
    assert!(status.failing);
    let error = status.fips_error.unwrap();
    assert!(
        error.ends_with("can't be used: a test lets it fail"),
        "{error}"
    );
}
