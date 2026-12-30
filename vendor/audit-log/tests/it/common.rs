use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use audit_log::{
    AuditLog, Builder, Catalog, Destination, Event, EventType, Field, LogFile, Service,
};
use serde_json::Value;

/// A folder that is removed at the end of the test.
pub struct Folder(PathBuf);

impl Folder {
    pub fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let name = format!(
            "audit-log-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        );
        let path = std::env::temp_dir().join(name);
        std::fs::create_dir_all(&path).unwrap();
        Folder(path)
    }

    pub fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub fn catalog() -> Catalog {
    Catalog::new([
        EventType::new("door.lock.open", "Door opened")
            .field(Field::integer("number"))
            .field(Field::text("note", 4096)),
        EventType::new("door.lock.refuse", "Door stayed closed"),
    ])
    .unwrap()
}

pub fn builder() -> Builder {
    AuditLog::builder(Service::new("doors", "1.2.3")).catalog(catalog())
}

pub fn log(destination: Destination) -> AuditLog {
    builder().to(destination).start().unwrap()
}

pub fn chained(path: &Path) -> AuditLog {
    log(Destination::file(LogFile::new(path).chain()))
}

pub fn event(number: i64) -> Event {
    Event::new("door.lock.open").detail("number", number)
}

/// Returns the records of a file. Each line must be JSON.
pub fn records(path: &Path) -> Vec<Value> {
    let text = std::fs::read_to_string(path).unwrap();
    assert!(
        text.is_empty() || text.ends_with('\n'),
        "an unfinished line"
    );
    text.lines()
        .map(|line| serde_json::from_str(line).unwrap_or_else(|error| panic!("{error}: {line}")))
        .collect()
}

/// Returns the numbers of the events in a file.
pub fn numbers(path: &Path) -> Vec<i64> {
    records(path)
        .iter()
        .filter_map(|record| record["details"]["number"].as_i64())
        .collect()
}

/// Waits until a condition is true.
pub fn wait(what: &str, mut is_so: impl FnMut() -> bool) {
    let start = Instant::now();
    while !is_so() {
        assert!(
            start.elapsed() < Duration::from_secs(30),
            "waited too long: {what}"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}

pub const LONG: Duration = Duration::from_secs(30);

/// A writer that a test can block or make fail.
#[derive(Clone, Default)]
pub struct Gate(Arc<(Mutex<State>, Condvar)>);

#[derive(Default)]
struct State {
    closed: bool,
    failing: bool,
    /// The most bytes that a single write takes, or 0 for no limit.
    piece: usize,
    written: Vec<u8>,
}

impl Gate {
    pub fn set(&self, closed: bool, failing: bool) {
        let mut state = self.0.0.lock().unwrap();
        (state.closed, state.failing) = (closed, failing);
        self.0.1.notify_all();
    }

    pub fn piece(&self, bytes: usize) {
        self.0.0.lock().unwrap().piece = bytes;
    }

    pub fn text(&self) -> String {
        String::from_utf8(self.0.0.lock().unwrap().written.clone()).unwrap()
    }

    pub fn records(&self) -> Vec<Value> {
        self.text()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }
}

impl Write for Gate {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let mut state = self
            .0
            .1
            .wait_while(self.0.0.lock().unwrap(), |state| state.closed)
            .unwrap();
        if state.failing {
            return Err(io::Error::other("told to fail"));
        }
        let taken = if state.piece == 0 {
            bytes.len()
        } else {
            state.piece.min(bytes.len())
        };
        if state.piece > 0 && state.written.len() % 211 == 3 {
            state.written.extend_from_slice(&bytes[..1]);
            state.failing = true;
            return Ok(1);
        }
        state.written.extend_from_slice(&bytes[..taken]);
        Ok(taken)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
