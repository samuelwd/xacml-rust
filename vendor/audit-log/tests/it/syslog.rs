//! Syslog over TCP, TLS, and a Unix socket.

use std::io::{BufReader, Read, Write as _};
use std::os::unix::net::UnixDatagram;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use audit_log::{Destination, Syslog, Trouble};
use serde_json::Value;

use crate::common::{Folder, LONG, event, wait};
#[cfg(feature = "syslog-tls")]
use crate::server::Certificates;
use crate::server::{Stream, give, listen, numbers, start, start_batch};

/// Reads one message by its length.
fn frame(stream: &mut impl Read) -> Option<String> {
    let mut length = String::new();
    loop {
        let mut byte = [0];
        stream.read_exact(&mut byte).ok()?;
        if byte[0] == b' ' {
            break;
        }
        length.push(char::from(byte[0]));
    }
    let mut message = vec![0; length.parse().unwrap()];
    stream.read_exact(&mut message).ok()?;
    Some(String::from_utf8(message).unwrap())
}

/// Checks the header, and gives the record.
fn record(message: &str) -> Value {
    let parts: Vec<&str> = message.splitn(8, ' ').collect();
    // Facility 13 and severity 6.
    assert_eq!(
        (parts[0], parts[2], parts[3]),
        ("<110>1", "node-1", "doors"),
        "{message}"
    );
    assert_eq!(parts[4], std::process::id().to_string());
    assert_eq!((parts[5], parts[6]), ("door.lock.open", "-"));
    assert!(message.is_ascii() && !message.contains(|c: char| c.is_ascii_control()));
    let record: Value = serde_json::from_str(parts[7]).unwrap();
    assert_eq!(record["time"], parts[1]);
    record
}

type Seen = Arc<Mutex<Vec<String>>>;

/// Reads messages into a list, and closes the first connection after some.
fn receiver(seen: &Seen, first: usize) -> impl Fn(Box<dyn Stream>) + Send + Sync + 'static {
    let (seen, connections) = (Arc::clone(seen), Mutex::new(0));
    move |stream| {
        let number = {
            let mut connections = connections.lock().unwrap();
            *connections += 1;
            *connections
        };
        let mut stream = BufReader::new(stream);
        let mut count = 0;
        while let Some(message) = frame(&mut stream) {
            seen.lock().unwrap().push(message);
            count += 1;
            if number == 1 && count == first {
                return;
            }
        }
    }
}

fn found(seen: &Seen) -> Vec<Value> {
    seen.lock()
        .unwrap()
        .iter()
        .map(|message| record(message))
        .collect()
}

#[test]
fn over_tcp_with_every_byte_in_ascii() {
    let seen = Seen::default();
    let address = listen(None, receiver(&seen, usize::MAX));
    let log = start(Destination::syslog(Syslog::tcp(address.to_string())));
    give(&log, 2);
    log.logger()
        .record(event(2).detail("note", "é\n<13>1 \u{2028}💥"))
        .unwrap();
    log.shutdown(LONG);
    wait("all", || seen.lock().unwrap().len() == 3);
    let records = found(&seen);
    assert_eq!(numbers(&records), [0, 1, 2]);
    assert_eq!(records[2]["details"]["note"], "é\n<13>1 \u{2028}💥");
}

#[test]
fn a_broken_connection_loses_nothing() {
    let seen = Seen::default();
    let address = listen(None, receiver(&seen, 2));
    let log = start_batch(Destination::syslog(Syslog::tcp(address.to_string())), 5);
    give(&log, 5);
    wait("the first batch", || log.status().destinations[0].sent == 5);
    wait("the end of the connection", || {
        seen.lock().unwrap().len() == 2
    });
    std::thread::sleep(Duration::from_millis(100));
    log.logger().record(event(5)).unwrap();
    assert_eq!(log.shutdown(LONG).records, 0);
    // The first two came twice, by the same IDs.
    wait("the rest", || seen.lock().unwrap().len() == 8);
    let records = found(&seen);
    assert_eq!(numbers(&records), [0, 1, 0, 1, 2, 3, 4, 5]);
    assert_eq!(records[0]["id"], records[2]["id"]);
}

#[test]
fn every_batch_on_a_dead_connection_is_sent_again() {
    // Takes connections at the port, and reads nothing from the first one until it dies
    // with all that is in the kernel's buffers.
    let seen = Seen::default();
    let read = receiver(&seen, usize::MAX);
    let connections = Mutex::new(0);
    let (die, dead) = std::sync::mpsc::channel::<()>();
    let dead = Mutex::new(dead);
    let address = listen(None, move |stream| {
        let first = {
            let mut connections = connections.lock().unwrap();
            *connections += 1;
            *connections == 1
        };
        if first {
            dead.lock().unwrap().recv().unwrap();
        } else {
            read(stream);
        }
    });
    let destination = Destination::syslog(Syslog::tcp(address.to_string()));
    let log = start(destination);
    for number in 0..5 {
        log.logger().record(event(number)).unwrap();
        wait("a batch", || {
            log.status().destinations[0].sent == number as u64 + 1
        });
    }
    die.send(()).unwrap();
    // Nothing else is recorded that would make the sender look at its connection.
    wait("all of them", || seen.lock().unwrap().len() == 5);
    assert_eq!(numbers(&found(&seen)), [0, 1, 2, 3, 4]);
    log.shutdown(LONG);
}

#[test]
fn a_receiver_that_ends_each_connection_gets_a_record_twice_at_most() {
    let seen = Seen::default();
    let list = Arc::clone(&seen);
    let address = listen(None, move |mut stream| {
        // Reads what comes for a while, and ends the connection in good order.
        let end = std::time::Instant::now() + Duration::from_millis(1500);
        while let Some(message) = frame(&mut stream) {
            list.lock().unwrap().push(message);
            if std::time::Instant::now() > end {
                break;
            }
            std::thread::sleep(Duration::from_millis(1200));
            if list.lock().unwrap().len() >= 2 {
                break;
            }
        }
    });
    let log = start(Destination::syslog(Syslog::tcp(address.to_string())));
    log.logger().record(event(0)).unwrap();
    std::thread::sleep(Duration::from_secs(8));
    let times = seen.lock().unwrap().len();
    assert!((1..=2).contains(&times), "{times}");
    log.shutdown(LONG);
}

#[cfg(feature = "syslog-tls")]
#[test]
fn a_handshake_ends_in_time_however_slowly_its_bytes_come() {
    let certificates = Certificates::new();
    let address = listen(None, |mut stream| {
        let mut hello = [0; 1024];
        let _ = stream.read(&mut hello);
        // The header of a TLS record of 16 KiB, and then a byte now and then.
        let _ = stream.write_all(&[22, 3, 3, 0x40, 0]);
        while stream.write_all(&[2]).is_ok() {
            std::thread::sleep(Duration::from_millis(50));
        }
    });
    let to = Syslog::tls(format!("127.0.0.1:{}", address.port()))
        .ca_file(certificates.path("ca.pem"))
        .server_name("siem.example");
    let half = Duration::from_millis(500);
    let log = start(Destination::syslog(to).timeout(half));
    give(&log, 1);
    // The bytes would go on for 13 minutes.
    wait("the failure", || log.status().destinations[0].failing);
    log.shutdown(Duration::from_millis(100));
}

#[cfg(feature = "syslog-tls")]
#[test]
fn over_tls() {
    let certificates = Certificates::new();
    certificates.issue("client", "pdp.example");
    let seen = Seen::default();
    let address = listen(
        Some(certificates.server("siem.example", true)),
        receiver(&seen, 2),
    );
    let to = || {
        let syslog = Syslog::tls(format!("127.0.0.1:{}", address.port()))
            .ca_file(certificates.path("ca.pem"));
        syslog.client_certificate(
            certificates.path("client.pem"),
            certificates.path("client.key"),
        )
    };
    let log = start(Destination::syslog(to().server_name("siem.example")));
    give(&log, 2);
    wait("the end of the connection", || {
        seen.lock().unwrap().len() == 2
    });
    std::thread::sleep(Duration::from_millis(100));
    log.logger().record(event(2)).unwrap();
    wait("the last", || log.status().destinations[0].sent == 3);
    log.shutdown(LONG);
    wait("the rest", || seen.lock().unwrap().len() == 5);
    assert_eq!(numbers(&found(&seen)), [0, 1, 0, 1, 2]);

    // The certificate is for another name.
    let log = start(Destination::syslog(to()));
    give(&log, 1);
    wait("the failure", || log.status().destinations[0].failing);
    assert_eq!(
        log.status().destinations[0].trouble.unwrap().kind,
        Trouble::Tls
    );
    log.shutdown(Duration::from_millis(100));
    assert_eq!(seen.lock().unwrap().len(), 5);
}

#[test]
fn to_a_unix_socket() {
    let folder = Folder::new();
    let path = folder.path("syslog.sock");
    let log = start(Destination::syslog(Syslog::unix(&path)));
    give(&log, 2);
    wait("the failure", || log.status().destinations[0].failing);
    let socket = UnixDatagram::bind(&path).unwrap();
    socket.set_read_timeout(Some(LONG)).unwrap();
    let read = || {
        let mut bytes = vec![0; 65536];
        let length = socket.recv(&mut bytes).unwrap();
        record(std::str::from_utf8(&bytes[..length]).unwrap())
    };
    assert_eq!(numbers(&[read(), read()]), [0, 1]);
    log.shutdown(LONG);
}

#[test]
fn a_receiver_that_does_not_read() {
    let address = listen(None, |stream| {
        let _held = stream;
        std::thread::sleep(Duration::from_secs(20));
    });
    let log = start(
        Destination::syslog(Syslog::tcp(address.to_string())).timeout(Duration::from_millis(200)),
    );
    // How much the operating system takes in the receiver's place differs.
    wait("the failure", || {
        for number in 0..500 {
            log.logger()
                .record(event(number).detail("note", "x".repeat(4000)))
                .unwrap();
        }
        log.status().destinations[0].failing
    });
    assert_eq!(
        log.status().destinations[0].trouble.unwrap().kind,
        Trouble::Timeout
    );
    assert!(log.shutdown(Duration::from_millis(500)).records > 0);
}

/// Listens at an address, and gives each connection and its number to a function.
fn connections(take: impl Fn(usize, std::net::TcpStream) + Send + 'static) -> std::net::SocketAddr {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for (number, stream) in listener.incoming().enumerate() {
            take(number, stream.unwrap());
        }
    });
    address
}

#[test]
fn no_message_is_longer_than_the_receiver_takes() {
    let seen = Seen::default();
    let address = listen(None, receiver(&seen, usize::MAX));
    let syslog = || Syslog::tcp(address.to_string()).hostname("node-1");
    // What is short in the record is six times as long in ASCII.
    let long = || event(1).detail("note", "\u{e9}".repeat(2000));
    let formats = [
        audit_log::Format::Json,
        #[cfg(feature = "ecs")]
        audit_log::Format::Ecs,
        #[cfg(feature = "ocsf")]
        audit_log::Format::Ocsf,
    ];
    let limits = [(8000, None), (2048, Some(2048))];
    let cases = limits
        .into_iter()
        .flat_map(|limit| formats.iter().map(move |format| (limit, *format)));
    for ((most, set), format) in cases {
        let mut syslog = syslog();
        if let Some(set) = set {
            syslog = syslog.longest_message(set);
        }
        seen.lock().unwrap().clear();
        let log = start(Destination::syslog(syslog).format(format));
        log.logger().record(long()).unwrap();
        log.logger().record(event(2)).unwrap();
        assert_eq!(log.shutdown(LONG).records, 0);
        wait("both", || seen.lock().unwrap().len() == 2);
        let seen = seen.lock().unwrap();
        assert!(seen[0].len() <= most, "{format:?}: {}", seen[0].len());
        // It says what is missing.
        assert!(seen[0].contains("/details"), "{format:?}: {}", seen[0]);
        assert!(!seen[1].contains("/details"), "{format:?}: {}", seen[1]);
    }
}

#[test]
fn a_record_from_a_spool_that_is_too_long_now_is_refused() {
    use audit_log::Spool;
    let folder = Folder::new();
    let seen = Seen::default();
    let spool = || Spool::new(folder.path("spool"));
    let give_long = |log: &audit_log::AuditLog| {
        let event = event(1).detail("note", "x".repeat(4000));
        log.logger().record(event).unwrap();
    };
    let log = start(Destination::syslog(Syslog::tcp("127.0.0.1:1")).spool(spool()));
    give_long(&log);
    log.logger().record(event(2)).unwrap();
    assert_eq!(log.shutdown(LONG).spooled, 2);

    let address = listen(None, receiver(&seen, usize::MAX));
    let syslog = Syslog::tcp(address.to_string()).longest_message(2048);
    let log = start(Destination::syslog(syslog).spool(spool()));
    wait("the notice", || seen.lock().unwrap().len() == 2);
    assert_eq!(log.status().destinations[0].refused, 1);
    log.shutdown(LONG);
    let seen = seen.lock().unwrap();
    assert!(seen[0].contains("\"number\":2"), "{}", seen[0]);
    assert!(seen[1].contains("audit_log.records.drop"), "{}", seen[1]);
}

#[test]
fn a_message_over_which_the_receiver_ends_the_connection_holds_up_no_other() {
    let seen = Seen::default();
    let list = Arc::clone(&seen);
    // As a receiver does that gets a longer message than it takes: it reads no further.
    let address = listen(None, move |stream| {
        let mut stream = BufReader::new(stream);
        while let Some(message) = frame(&mut stream) {
            if message.contains("poison") {
                return;
            }
            list.lock().unwrap().push(message);
        }
    });
    let destination = Destination::syslog(Syslog::tcp(address.to_string()));
    let log = start(destination.linger(Duration::from_millis(100)));
    for number in 0..10 {
        let event = match number {
            4 => event(4).detail("note", "poison"),
            number => event(number),
        };
        log.logger().record(event).unwrap();
    }
    let of = |number: i64| {
        let wanted = format!("\"number\":{number}}}");
        let seen = seen.lock().unwrap();
        seen.iter().any(|message| message.contains(&wanted))
    };
    wait("the others", || {
        (0..10).all(|number| number == 4 || of(number))
    });
    // Nothing is given up while no other one shows that the receiver works.
    std::thread::sleep(Duration::from_secs(1));
    assert_eq!(log.status().destinations[0].dropped, 0);
    // Then it's told, and the next ones arrive.
    let mut next = 10;
    wait("the end of the attempts", || {
        log.logger().record(event(next)).unwrap();
        next += 1;
        std::thread::sleep(Duration::from_millis(100));
        log.status().destinations[0].dropped == 1
    });
    wait("the next ones", || (10..next).all(of));
    wait("the notice", || {
        let seen = seen.lock().unwrap();
        seen.iter()
            .any(|message| message.contains("audit_log.records.drop"))
    });
    let left = log.shutdown(LONG);
    assert_eq!((left.records, left.untold), (0, 0));
}

#[test]
fn a_shutdown_makes_one_more_attempt_after_a_break() {
    let seen = Seen::default();
    let read = receiver(&seen, usize::MAX);
    let address = connections(move |number, stream| {
        if number == 0 {
            // It goes away with everything that it was sent.
            stream.peek(&mut [0]).unwrap();
            drop(stream);
        } else {
            read(Box::new(stream));
        }
    });
    let log = start(Destination::syslog(Syslog::tcp(address.to_string())));
    log.logger().record(event(1)).unwrap();
    wait("the batch", || log.status().destinations[0].sent == 1);
    log.shutdown(LONG);
    wait("the record", || seen.lock().unwrap().len() == 1);
}

#[test]
fn an_outage_behind_a_balancer_gives_up_nothing() {
    // It takes connections, and ends them as nobody is behind it.
    let down = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let is_down = Arc::clone(&down);
    let seen = Seen::default();
    let read = Arc::new(receiver(&seen, usize::MAX));
    let address = connections(move |_, stream| {
        if is_down.load(std::sync::atomic::Ordering::SeqCst) {
            let _ = stream.set_read_timeout(Some(Duration::from_millis(50)));
            let _ = stream.peek(&mut [0]);
            return;
        }
        let read = Arc::clone(&read);
        std::thread::spawn(move || read(Box::new(stream)));
    });
    let destination = Destination::syslog(Syslog::tcp(address.to_string()));
    let quick = Duration::from_millis(20);
    let log = start(destination.linger(quick).retry(quick, quick * 4));
    for number in 0..60 {
        log.logger().record(event(number)).unwrap();
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(log.status().destinations[0].failing);
    down.store(false, std::sync::atomic::Ordering::SeqCst);
    let mut number = 60;
    wait("every record", || {
        // Records go on coming.
        log.logger().record(event(number)).unwrap();
        number += 1;
        std::thread::sleep(Duration::from_millis(50));
        let found = numbers(&found(&seen));
        (0..60).all(|number| found.contains(&number))
    });
    let status = log.status().destinations.remove(0);
    assert_eq!((status.dropped, status.refused), (0, 0));
    let left = log.shutdown(LONG);
    assert_eq!((left.records, left.untold), (0, 0));
}

#[test]
fn a_message_that_failed_alone_is_told_at_the_end() {
    let address = listen(None, |mut stream| {
        // It ends every connection over what it's sent.
        while let Some(message) = frame(&mut stream) {
            if message.contains("poison") {
                return;
            }
        }
    });
    let log = start(Destination::syslog(Syslog::tcp(address.to_string())));
    log.logger()
        .record(event(1).detail("note", "poison"))
        .unwrap();
    wait("the search", || log.status().destinations[0].failing);
    std::thread::sleep(Duration::from_secs(3));
    let left = log.shutdown(LONG);
    assert_eq!(left.records + left.untold, 1, "{left:?}");
}

#[test]
fn a_message_that_failed_alone_arrives_after_an_outage_though_nothing_follows() {
    let down = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let is_down = Arc::clone(&down);
    let seen = Seen::default();
    let read = Arc::new(receiver(&seen, usize::MAX));
    let address = connections(move |_, stream| {
        if is_down.load(std::sync::atomic::Ordering::SeqCst) {
            let _ = stream.set_read_timeout(Some(Duration::from_millis(50)));
            let _ = stream.peek(&mut [0]);
            return;
        }
        let read = Arc::clone(&read);
        std::thread::spawn(move || read(Box::new(stream)));
    });
    let log = start(Destination::syslog(Syslog::tcp(address.to_string())));
    log.logger().record(event(1)).unwrap();
    // Long enough for the search to end with the only message.
    std::thread::sleep(Duration::from_secs(5));
    down.store(false, std::sync::atomic::Ordering::SeqCst);
    wait("the message", || numbers(&found(&seen)).contains(&1));
    let left = log.shutdown(LONG);
    assert_eq!((left.records, left.untold), (0, 0));
}

#[test]
fn after_an_outage_it_is_as_quick_as_before() {
    let down = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let is_down = Arc::clone(&down);
    let seen = Seen::default();
    let read = Arc::new(receiver(&seen, usize::MAX));
    let address = connections(move |_, stream| {
        if !is_down.load(std::sync::atomic::Ordering::SeqCst) {
            let read = Arc::clone(&read);
            std::thread::spawn(move || read(Box::new(stream)));
        }
    });
    let quick = Duration::from_millis(20);
    let destination = Destination::syslog(Syslog::tcp(address.to_string()));
    let log = start(destination.linger(quick).retry(quick, quick));
    log.logger().record(event(0)).unwrap();
    // Long enough for connections that end though nothing was sent over them.
    std::thread::sleep(Duration::from_secs(4));
    down.store(false, std::sync::atomic::Ordering::SeqCst);
    log.logger().record(event(1)).unwrap();
    wait("both", || numbers(&found(&seen)).len() >= 2);
    // One after the other. If each connection were still watched for half a second, none
    // would arrive sooner. On a slow machine some don't either.
    let quickest = (2..42).map(|number| {
        let begin = std::time::Instant::now();
        log.logger().record(event(number)).unwrap();
        wait("the next", || numbers(&found(&seen)).contains(&number));
        begin.elapsed()
    });
    let quickest = quickest.min().unwrap();
    assert!(quickest < Duration::from_millis(500), "{quickest:?}");
}
