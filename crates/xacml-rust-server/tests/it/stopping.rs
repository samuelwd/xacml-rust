//! Tests how the server stops, and what its log contains.

use std::io::{Read as _, Write as _};
use std::net::TcpStream;
use std::time::Duration;

use crate::support::{
    Server, XML, exchange, folder_with, is, message, permits, slow_policy, until, with_integers, with_string,
};

#[test]
fn requests_that_run_are_finished() {
    let arguments = ["--body-timeout", "600", "--shutdown-timeout", "600"];
    let mut server = Server::start(&folder_with(&permits()), &arguments);
    let mut idle = server.connect();
    let entry = message("GET", "/", &[], b"");
    assert_eq!(exchange(&mut idle, &entry).expect("an answer").status, 200);
    // The server asks for the body, which shows that it has the request. It
    // can't finish the request without the body.
    let mut running = server.connect();
    let body = with_string("a", false);
    let whole = message("POST", "/pdp", &[("Content-Type", XML), ("Expect", "100-continue")], body.as_bytes());
    let (head, body) = whole.split_at(whole.len() - body.len());
    running.write_all(head).expect("it's sent");
    let goes_on = b"HTTP/1.1 100 Continue\r\n\r\n";
    let mut read = [0; 25];
    running.read_exact(&mut read).expect("the server wants the body");
    assert_eq!(read, *goes_on);
    server.signal("TERM");
    server.wait_for_log("stopping");
    let ready = || server.ask(server.admin, "GET", "/health/ready", &[]);
    let stopping = until("503", || Some(ready()).filter(|answer| answer.status == 503));
    assert!(stopping.body.contains("\"status\":\"stopping\""));
    until("no new connections", || TcpStream::connect(server.address).err());
    // An idle connection is closed at once.
    assert!(exchange(&mut idle, &entry).is_err());
    let answer = exchange(&mut running, body).expect("an answer");
    assert!(is(&answer.body, "Permit", "ok"), "{answer:?}");
    assert!(server.end().success());
}

/// During the delay, a load balancer has time to notice that the server isn't
/// ready.
#[test]
fn new_connections_are_accepted_during_the_delay() {
    let mut server = Server::start(&folder_with(&permits()), &["--shutdown-delay", "600"]);
    server.signal("TERM");
    server.wait_for_log("stopping");
    for address in [server.address, server.admin] {
        assert_eq!(server.ask(address, "GET", "/health/ready", &[]).status, 503);
        assert_eq!(server.ask(address, "GET", "/health/live", &[]).status, 200);
    }
    assert!(is(&server.decide(&with_string("a", false)).body, "Permit", "ok"));
    assert!(server.runs());
    // A second signal ends the delay.
    server.signal("TERM");
    assert!(server.end().success());
}

/// During the shutdown delay, the server closes each persistent connection after
/// its next response so the client can reconnect through a load balancer.
#[test]
fn open_connections_end_with_their_next_answer_during_the_delay() {
    let mut server = Server::start(&folder_with(&permits()), &["--shutdown-delay", "600"]);
    let body = with_string("a", false);
    let decision = message("POST", "/pdp", &[("Content-Type", XML)], body.as_bytes());
    // Requests whose answers leave the connection open while the server runs
    // normally.
    let requests = [
        (200, decision.clone()),
        (200, message("GET", "/", &[], b"")),
        (400, message("POST", "/pdp", &[("Content-Type", XML)], b"<Request")),
        (406, message("GET", "/", &[("Accept", "text/html")], b"")),
        (415, message("POST", "/pdp", &[("Content-Type", "text/plain")], body.as_bytes())),
    ];
    let mut open: Vec<_> = requests.iter().map(|_| server.connect()).collect();
    for (stream, (status, request)) in open.iter_mut().zip(&requests) {
        let answer = exchange(stream, request).expect("an answer");
        assert_eq!((answer.status, answer.header("connection")), (*status, None));
    }
    server.signal("TERM");
    server.wait_for_log("stopping");
    for (stream, (status, request)) in open.iter_mut().zip(&requests) {
        let answer = exchange(stream, request).expect("an answer");
        assert_eq!((answer.status, answer.header("connection")), (*status, Some("close")));
        assert!(exchange(stream, &decision).is_err(), "the connection of {status} is open");
    }
    server.signal("TERM");
    assert!(server.end().success());
}

#[test]
fn a_request_that_takes_too_long_does_not_hold_the_server() {
    let arguments = ["--threads", "1", "--budget", "1000000000000", "--shutdown-timeout", "1"];
    let mut server = Server::start(&folder_with(&slow_policy()), &arguments);
    let mut stream = server.connect();
    let slow = with_integers(8000);
    let client = std::thread::spawn(move || {
        exchange(&mut stream, &message("POST", "/pdp", &[("Content-Type", XML)], slow.as_bytes()))
    });
    std::thread::sleep(Duration::from_millis(500));
    server.signal("TERM");
    assert!(server.end().success());
    server.wait_for_log("open connections are closed connections=1");
    // The client got no answer, and therefore no decision.
    assert!(client.join().expect("the client").is_err());
}

#[test]
fn the_log_has_nothing_of_a_request_or_policy() {
    let server = Server::start(&folder_with(&slow_policy()), &["--request-limits", "nodes=100"]);
    server.decide(&with_string("secret-value", true));
    server.decide(&with_integers(500));
    server.decide("<Request secret-value=\"1\"");
    server.post(&[("Content-Type", "secret/value")], b"secret-value");
    let log = server.log();
    // One line for the loaded policies, and one for each of the two addresses. A FIPS build
    // has one more, which names its module.
    let lines = 3 + usize::from(cfg!(feature = "fips-aws-lc"));
    assert_eq!(log.lines().count(), lines, "{log}");
    assert!(!log.contains("secret") && !log.contains("urn:"), "{log}");
}
