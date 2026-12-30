//! Measures how long recording a decision takes on the caller's thread, and how
//! many records per second the log writes.
//!
//! ```sh
//! cargo bench --features decision,ocsf,forward --bench cost
//! ```

use std::hint::black_box;
use std::io::{self, Write};
use std::sync::Arc;
use std::time::{Duration, Instant};

use audit_log::{
    AuditLog, Catalog, Decision, Delivery, Destination, Effect, Event, Format, Item, LogFile,
    Logger, OnFull, Party, Privacy, Service, Spool, Transport, decision_server_events,
};
use serde_json::{Value, json};

struct Nowhere;

impl Write for Nowhere {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        Ok(black_box(bytes).len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// A receiver that accepts each batch immediately.
impl Transport for Nowhere {
    fn send(&mut self, records: &[Item], _: Duration) -> Delivery {
        black_box(records);
        Delivery::Taken
    }
}

fn event(input: &Arc<Value>) -> Event {
    let decision = Decision::new(Effect::Permit)
        .subject(Party::new("user", "alice".to_owned()))
        .action("read")
        .resource(Party::new("account", "42".to_owned()))
        .policy("payments-read".to_owned(), Some("1.0".to_owned().into()))
        .duration(Duration::from_nanos(850))
        .input(Arc::clone(input) as _);
    Event::decision(decision)
        .actor(Party::new("certificate", "CN=billing".to_owned()))
        .address("10.1.2.3:4567".to_owned())
        .request_id("0193f0a1b2c3".to_owned())
}

fn log(privacy: Privacy, to: Destination) -> AuditLog {
    AuditLog::builder(Service::new("bench", "1"))
        .catalog(Catalog::new(decision_server_events()).expect("a catalog"))
        .privacy(privacy)
        .queue(1 << 20, 1 << 32)
        .to(to.queue(1 << 20, 1 << 30))
        .start()
        .expect("a log")
}

/// Records `count` events at a pace that the log can keep up with. Returns the
/// duration of each call in nanoseconds, sorted.
fn calls(logger: &Logger, input: &Arc<Value>, count: usize) -> Vec<u64> {
    let mut taken = Vec::with_capacity(count);
    for _ in 0..count {
        let event = event(input);
        let start = Instant::now();
        let result = logger.record(event);
        taken.push(u64::try_from(start.elapsed().as_nanos()).unwrap_or(u64::MAX));
        result.expect("a place");
        let pause = Instant::now();
        while pause.elapsed() < Duration::from_micros(20) {
            std::hint::spin_loop();
        }
    }
    taken.sort_unstable();
    taken
}

fn main() {
    let folder = std::env::temp_dir().join(format!("audit-log-bench-{}", std::process::id()));
    std::fs::create_dir(&folder).expect("a folder");
    let input: Arc<Value> = Arc::new(json!({
        "user": {"id": "alice", "groups": ["a", "b", "c"], "department": "payments"},
        "request": {"method": "GET", "path": "/accounts/42", "headers": {"accept": "application/json"}},
        "account": {"id": 42, "owner": "bob", "closed": false},
    }));
    let open = || Privacy::new().allow("/decision").expect("a path");
    let file = |name: &str| LogFile::new(folder.join(name)).rotate_at(1 << 40);

    let making = Instant::now();
    for _ in 0..200_000 {
        drop(black_box(event(&input)));
    }
    println!(
        "making the event: {} ns",
        making.elapsed().as_nanos() / 200_000
    );

    for (name, on_full) in [("drop", OnFull::Drop), ("stop", OnFull::Stop)] {
        let log = log(
            Privacy::new(),
            Destination::file(file(name)).on_full(on_full),
        );
        calls(&log.logger(), &input, 20_000);
        let taken = calls(&log.logger(), &input, 200_000);
        let at = |part: usize| taken[(taken.len() - 1) * part / 1000];
        println!(
            "record() at 50,000 a second, {name}: median {} ns, p99 {} ns, p99.9 {} ns",
            at(500),
            at(990),
            at(999)
        );
        log.shutdown(Duration::from_secs(60));
    }

    let kinds: [(&str, Privacy, Destination); 8] = [
        (
            "JSON to nowhere, nothing private",
            Privacy::new(),
            Destination::writer(Nowhere),
        ),
        (
            "JSON to nowhere, with the input",
            open(),
            Destination::writer(Nowhere),
        ),
        (
            "OPA to nowhere, with the input",
            open(),
            Destination::writer(Nowhere).format(Format::Opa),
        ),
        (
            "OCSF to nowhere, nothing private",
            Privacy::new(),
            Destination::writer(Nowhere).format(Format::Ocsf),
        ),
        (
            "JSON to a file, nothing private",
            Privacy::new(),
            Destination::file(file("plain")),
        ),
        (
            "JSON to a file, with a chain",
            Privacy::new(),
            Destination::file(file("chain").chain()),
        ),
        (
            "JSON to a file, with a chain and the input",
            open(),
            Destination::file(file("both").chain()),
        ),
        (
            "JSON through a spool, nothing private",
            Privacy::new(),
            Destination::transport(Nowhere)
                .spool(Spool::new(folder.join("spool")).size(1 << 32))
                .linger(Duration::ZERO),
        ),
    ];
    for (name, privacy, to) in kinds {
        const COUNT: usize = 300_000;
        let log = log(privacy, to);
        let logger = log.logger();
        let start = Instant::now();
        for _ in 0..COUNT {
            logger.record(event(&input)).expect("a place");
        }
        let given = start.elapsed();
        while log.status().destinations[0].sent < COUNT as u64 {
            std::thread::sleep(Duration::from_millis(1));
        }
        let all = start.elapsed().as_secs_f64();
        assert_eq!(
            (log.status().dropped, log.status().destinations[0].dropped),
            (0, 0)
        );
        log.shutdown(Duration::from_secs(60));
        println!(
            "{name}: {:.0} records a second (given in {} ms)",
            COUNT as f64 / all,
            given.as_millis()
        );
    }
    let _ = std::fs::remove_dir_all(&folder);
}
