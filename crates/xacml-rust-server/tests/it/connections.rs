//! Tests clients that are slow, send large requests, or open many connections.

use std::io::{Read as _, Write as _};
use std::net::TcpStream;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use crate::support::{
    PATIENCE, Server, XML, connect, exchange, folder, folder_with, is, message, permits, read_answer, run, slow_policy,
    until, with_integers, with_string,
};

/// Reads until the connection ends. A reset also counts as the end.
fn rest(stream: &mut TcpStream) -> String {
    let mut bytes = Vec::new();
    let _ = stream.read_to_end(&mut bytes);
    String::from_utf8_lossy(&bytes).into_owned()
}

#[test]
fn slow_headers_end_the_connection() {
    let server = Server::start(&folder_with(&permits()), &["--header-timeout", "1"]);
    let start = Instant::now();
    let mut stream = server.connect();
    stream.write_all(b"POST /pdp HTTP/1.1\r\nX-Slow: ").expect("the start");
    // Sending single bytes doesn't extend the time limit.
    while stream.write_all(b"a").is_ok() {
        assert!(start.elapsed() < PATIENCE, "the server waits");
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(!rest(&mut stream).starts_with("HTTP/1.1 200"));
    // An idle connection ends too.
    assert!(!rest(&mut server.connect()).starts_with("HTTP/1.1 200"));
    assert!(start.elapsed() < PATIENCE, "the server waits");
}

#[test]
fn a_slow_body_has_status_408() {
    let server = Server::start(&folder_with(&permits()), &["--body-timeout", "1"]);
    let mut stream = server.connect();
    let head =
        format!("POST /pdp HTTP/1.1\r\nHost: localhost\r\nContent-Type: {XML}\r\nContent-Length: 100\r\n\r\n<Request");
    let answer = exchange(&mut stream, head.as_bytes()).expect("an answer");
    assert_eq!((answer.status, answer.header("connection")), (408, Some("close")));
    assert_eq!(rest(&mut stream), "");
}

#[test]
fn a_large_body_has_status_413_before_it_is_read() {
    let limit = "document_bytes=1000";
    let server = Server::start(&folder_with(&permits()), &["--request-limits", limit]);
    // `Content-Length` is over the limit, so the server refuses the request before any of
    // the body is sent.
    let mut stream = server.connect();
    let head = format!("POST /pdp HTTP/1.1\r\nHost: localhost\r\nContent-Type: {XML}\r\nContent-Length: 1001\r\n\r\n");
    assert_eq!(exchange(&mut stream, head.as_bytes()).expect("an answer").status, 413);
    // There is no length, and the chunks together exceed the limit.
    let chunk = format!("384\r\n{}\r\n", " ".repeat(900));
    let head =
        format!("POST /pdp HTTP/1.1\r\nHost: localhost\r\nContent-Type: {XML}\r\nTransfer-Encoding: chunked\r\n\r\n");
    let answer = exchange(&mut server.connect(), format!("{head}{chunk}{chunk}").as_bytes()).expect("an answer");
    assert_eq!((answer.status, answer.header("connection")), (413, Some("close")));
    // A body of exactly the maximum size, in two chunks.
    let body = with_string("a", false);
    let body = format!("{body}{}", " ".repeat(1000 - body.len()));
    let (first, second) = body.split_at(500);
    let chunks = format!("{head}1f4\r\n{first}\r\n1f4\r\n{second}\r\n0\r\n\r\n");
    let answer = exchange(&mut server.connect(), chunks.as_bytes()).expect("an answer");
    assert!(answer.status == 200 && is(&answer.body, "Permit", "ok"), "{answer:?}");
}

#[test]
fn large_headers_are_refused() {
    let server = Server::start(&folder_with(&permits()), &[]);
    let mut stream = server.connect();
    // Hyper doubles its buffer as needed, so its limit of 64 KB only takes effect from 128
    // KB on.
    let headers = [("Content-Type", XML), ("X-Large", &"a".repeat(130_000))];
    let message = message("POST", "/pdp", &headers, with_string("a", false).as_bytes());
    // The server may stop reading before everything is sent.
    let _ = stream.write_all(&message);
    let answer = rest(&mut stream);
    assert!(answer.is_empty() || answer.starts_with("HTTP/1.1 431 "), "{answer}");
    assert_eq!(server.decide(&with_string("a", false)).status, 200);
}

/// Hyper reads each piece into a buffer of 8 KB or more. A single byte must not keep such a
/// buffer in memory.
#[test]
fn a_body_in_small_pieces_takes_no_more_memory() {
    let server = Server::start(&folder_with(&permits()), &["--body-timeout", "60"]);
    let before = server.peak_memory();
    let head = format!("POST /pdp HTTP/1.1\r\nHost: localhost\r\nContent-Type: {XML}\r\n");
    let chunks = format!("{head}Transfer-Encoding: chunked\r\n\r\n{}", "1\r\n \r\n".repeat(300_000));
    let start = Instant::now();
    std::thread::scope(|scope| {
        for _ in 0..8 {
            scope.spawn(|| server.connect().write_all(chunks.as_bytes()).expect("all chunks"));
        }
        // Each client writes one byte at a time with TCP_NODELAY enabled.
        for _ in 0..8 {
            scope.spawn(|| {
                let mut stream = server.connect();
                stream.set_nodelay(true).expect("no delay");
                stream.write_all(format!("{head}Content-Length: 1000000\r\n\r\n").as_bytes()).expect("the start");
                for _ in 0..20_000 {
                    if start.elapsed() > Duration::from_secs(8) || stream.write_all(b" ").is_err() {
                        break;
                    }
                    std::thread::sleep(Duration::from_micros(50));
                }
            });
        }
    });
    let after = server.peak_memory();
    // Allows for a body of 1 MB on each connection, and the growth of its buffer.
    assert!(after < before + 48, "{before} to {after} MiB");
}

/// The allocator keeps memory for each thread, so the number of threads must not depend on
/// the number of cores.
#[test]
fn few_threads_run_on_many_cores() {
    let server = Server::start(&folder_with(&permits()), &["--threads", "1"]);
    // The main thread, one for the network, and one that has read the policies.
    assert!(server.threads() <= 3, "{} threads", server.threads());
}

/// Each client sends one byte of a declared 1 MB body. The incomplete requests must leave
/// the decision queue free and keep the increase in peak resident memory below 30 MiB.
#[test]
fn bodies_that_do_not_come_hold_nobody_up() {
    let server = Server::start(&folder_with(&permits()), &["--threads", "1", "--queue", "1"]);
    let before = server.peak_memory();
    let head =
        format!("POST /pdp HTTP/1.1\r\nHost: localhost\r\nContent-Type: {XML}\r\nContent-Length: 1000000\r\n\r\n ");
    let held: Vec<TcpStream> = (0..100)
        .map(|_| {
            let mut stream = server.connect();
            stream.write_all(head.as_bytes()).expect("the start");
            stream
        })
        .collect();
    for _ in 0..20 {
        assert_eq!(server.decide(&with_string("a", false)).status, 200);
    }
    let after = server.peak_memory();
    assert!(after < before + 30, "{before} to {after} MiB");
    drop(held);
}

/// Clients behind a proxy share one address. A client can protect two of the address's four
/// connections, and the oldest of its other connections makes room for a new one.
#[test]
fn a_client_does_not_keep_all_connections() {
    let (one, other) = ("0123456789abcdef0123456789abcdef", "1123456789abcdef0123456789abcdef");
    let file = folder().join("tokens");
    std::fs::write(&file, format!("one {one}\nother {other}")).expect("a file");
    let tokens = ["--tokens", file.to_str().expect("a name")];
    let server = Server::start(
        &folder_with(&permits()),
        &[&tokens[..], &["--connections", "100", "--connections-per-address", "4"]].concat(),
    );
    let entry = |token: &str| message("GET", "/", &[("Authorization", &format!("Bearer {token}"))], b"");
    let mut open: Vec<TcpStream> = (0..4).map(|_| server.connect()).collect();
    for stream in &mut open {
        assert_eq!(exchange(stream, &entry(one)).expect("an answer").status, 200);
    }
    let mut new = server.connect();
    assert_eq!(exchange(&mut new, &entry(other)).expect("an answer").status, 200);
    assert_eq!(rest(&mut open[2]), "");
    for at in [0, 1, 3] {
        assert_eq!(exchange(&mut open[at], &entry(one)).expect("an answer").status, 200);
    }
}

#[test]
fn a_known_client_keeps_its_place() {
    let server = Server::start(&folder_with(&permits()), &["--connections", "3", "--connections-per-address", "3"]);
    let entry = message("GET", "/", &[], b"");
    let mut open: Vec<TcpStream> = (0..3).map(|_| server.connect()).collect();
    for stream in &mut open {
        assert_eq!(exchange(stream, &entry).expect("an answer").status, 200);
    }
    assert_eq!(rest(&mut server.connect()), "");
    assert_eq!(server.metric("xacml_refused_connections_total"), 1);
    // The open connections continue to work, and a new connection gets the place of one that
    // ends.
    assert_eq!(exchange(&mut open[0], &entry).expect("an answer").status, 200);
    open.pop();
    until("a free place", || exchange(&mut server.connect(), &entry).ok());
}

/// Connections that send nothing, or whose client isn't authenticated, don't keep other
/// clients out.
#[test]
fn strangers_make_room() {
    let token = "0123456789abcdef0123456789abcdef";
    let file = folder().join("tokens");
    std::fs::write(&file, format!("app {token}")).expect("a file");
    let tokens = ["--tokens", file.to_str().expect("a name")];
    let server = Server::start(&folder_with(&permits()), &[&tokens[..], &["--connections", "8"]].concat());
    let authorization = format!("Bearer {token}");
    let headers = [("Content-Type", XML), ("Authorization", authorization.as_str())];
    let message = message("POST", "/pdp", &headers, with_string("a", false).as_bytes());
    let mut known = server.connect();
    assert_eq!(exchange(&mut known, &message).expect("an answer").status, 200);
    let _idle: Vec<TcpStream> = (0..20).map(|_| server.connect()).collect();
    assert_eq!(exchange(&mut server.connect(), &message).expect("an answer").status, 200);
    assert_eq!(exchange(&mut known, &message).expect("an answer").status, 200);
    server.wait_for_log("too many connections are open");
    // The same holds for the few places of the admin listener. Otherwise, a failed health
    // check could cause an orchestrator to restart the server.
    let _idle: Vec<TcpStream> = (0..40).map(|_| connect(server.admin)).collect();
    let check = run(&["--health-check", "live", "--admin-listen", &server.admin.to_string()], &[]);
    assert!(check.status.success(), "{check:?}");
}

#[test]
fn an_address_has_a_limit_of_its_own() {
    let server = Server::start(&folder_with(&permits()), &["--connections-per-address", "2"]);
    let entry = message("GET", "/", &[], b"");
    let mut open: Vec<TcpStream> = (0..2).map(|_| server.connect()).collect();
    assert_eq!(exchange(&mut open[1], &entry).expect("an answer").status, 200);
    // The first connection is a stranger, so it's displaced.
    let mut third = server.connect();
    assert_eq!(exchange(&mut third, &entry).expect("an answer").status, 200);
    assert_eq!(rest(&mut open[0]), "");
    assert_eq!(rest(&mut server.connect()), "");
    assert_eq!(exchange(&mut open[1], &entry).expect("an answer").status, 200);
}

#[test]
fn a_health_check_does_not_hold_a_connection() {
    let server = Server::start(&folder_with(&permits()), &[]);
    let ask =
        |stream: &mut TcpStream, path: &str| exchange(stream, &message("GET", path, &[], b"")).expect("an answer");
    for path in ["/health/live", "/health/ready", "/none", "/pdp"] {
        let mut stream = server.connect();
        assert_eq!(ask(&mut stream, "/").header("connection"), None);
        // The connection also closes if its client was recognized before, because the
        // client's token may have been removed since.
        assert_eq!(ask(&mut stream, path).header("connection"), Some("close"));
        assert_eq!(rest(&mut stream), "");
    }
    for path in ["/health/live", "/metrics"] {
        let mut stream = connect(server.admin);
        assert_eq!(ask(&mut stream, path).header("connection"), Some("close"));
    }
}

/// With two threads and a queue of two, a client may have two requests at a time, and
/// another client is still answered.
#[test]
fn a_client_does_not_fill_the_queue() {
    let (one, other) = ("0123456789abcdef0123456789abcdef", "1123456789abcdef0123456789abcdef");
    let file = folder().join("tokens");
    std::fs::write(&file, format!("one {one}\nother {other}")).expect("a file");
    let arguments =
        ["--tokens", file.to_str().expect("a name"), "--threads", "2", "--queue", "2", "--budget", "1000000000000"];
    let server = Server::start(&folder_with(&slow_policy()), &arguments);
    let ask = |token: &str, count: usize| {
        let authorization = format!("Bearer {token}");
        server.post(&[("Content-Type", XML), ("Authorization", &authorization)], with_integers(count).as_bytes())
    };
    std::thread::scope(|scope| {
        // One of these can only be refused while the client's own quick request is being
        // processed.
        let slow = || until("a place", || Some(ask(one, 2000)).filter(|answer| answer.status != 503));
        let running: Vec<_> = (0..2).map(|_| scope.spawn(slow)).collect();
        let is_over = || running.iter().any(|one| one.is_finished());
        until("its share", || {
            assert!(!is_over(), "the slow requests were too quick");
            Some(ask(one, 1)).filter(|answer| answer.status == 503)
        });
        // Both threads are busy, so this request waits in the queue.
        assert_eq!(ask(other, 1).status, 200);
        for one in running {
            assert_eq!(one.join().expect("an answer").status, 200);
        }
    });
    server.wait_for_log("client=token \"one\"");
    assert_eq!(ask(one, 1).status, 200);
}

/// One client has sent five slow requests for a single thread. A request from another client
/// waits for the one that is running, and perhaps for one more, but not for all.
#[test]
fn clients_have_the_threads_in_turn() {
    let (one, other) = ("0123456789abcdef0123456789abcdef", "1123456789abcdef0123456789abcdef");
    let file = folder().join("tokens");
    std::fs::write(&file, format!("one {one}\nother {other}")).expect("a file");
    let arguments = ["--tokens", file.to_str().expect("a name"), "--threads", "1", "--budget", "1000000000000"];
    let server = Server::start(&folder_with(&slow_policy()), &arguments);
    let ask = |token: &str, count: usize| {
        let authorization = format!("Bearer {token}");
        server.post(&[("Content-Type", XML), ("Authorization", &authorization)], with_integers(count).as_bytes())
    };
    let ended = AtomicUsize::new(0);
    std::thread::scope(|scope| {
        for _ in 0..5 {
            scope.spawn(|| {
                assert_eq!(ask(one, 1200).status, 200);
                ended.fetch_add(1, Ordering::Relaxed);
            });
        }
        until("the first", || (ended.load(Ordering::Relaxed) == 1).then_some(()));
        assert_eq!(ask(other, 1).status, 200);
        let ended = ended.load(Ordering::Relaxed);
        assert!(ended <= 3, "it was answered after {ended}");
    });
}

/// With one thread and one place in the queue, a third request is refused at once, and the
/// network threads continue to work.
#[test]
fn a_full_queue_has_status_503() {
    let arguments = ["--threads", "1", "--queue", "1", "--budget", "1000000000000"];
    let server = Server::start(&folder_with(&slow_policy()), &arguments);
    let slow = with_integers(1500);
    std::thread::scope(|scope| {
        let mut running: Vec<_> = (0..3).map(|_| scope.spawn(|| server.decide(&slow))).collect();
        let at = until("a full queue", || running.iter().position(|one| one.is_finished()));
        let busy = running.remove(at).join().expect("an answer");
        assert_eq!((busy.status, busy.header("retry-after")), (503, Some("1")));
        assert!(!busy.body.contains("Permit"));
        assert_eq!(server.ask(server.address, "GET", "/health/live", &[]).status, 200);
        assert!(!running.iter().any(|one| one.is_finished()), "the network threads waited");
        for one in running {
            assert!(is(&one.join().expect("an answer").body, "Permit", "ok"));
        }
    });
    assert_eq!(server.decide(&with_integers(1)).status, 200);
    assert_eq!(server.metric("xacml_http_responses_total{code=\"503\"}"), 1);
}

/// A client that sends requests without reading the responses keeps its connection only for
/// a limited time.
#[test]
fn a_client_that_does_not_read_is_cut_off() {
    let server = Server::start(&folder_with(&permits()), &["--connections", "1", "--body-timeout", "1"]);
    let large = with_string(&"a".repeat(900_000), true);
    let message = message("POST", "/pdp", &[("Content-Type", XML)], large.as_bytes());
    let mut stream = server.connect();
    let first = exchange(&mut stream, &message).expect("an answer");
    assert!(is(&first.body, "Permit", "ok") && first.body.len() > 900_000);
    // Far more than the buffers of both sockets hold.
    let wrote_all = (0..60).all(|_| stream.write_all(&message).is_ok());
    assert!(!wrote_all, "the server took everything");
    until("a free place", || {
        let mut other = server.connect();
        other.write_all(b"GET /health/live HTTP/1.1\r\nHost: localhost\r\n\r\n").ok()?;
        read_answer(&mut other, false).ok()
    });
    drop(stream);
}

/// Each connection holds only one waiting response, regardless of what else its client
/// sends, and only for a limited time.
#[test]
fn responses_that_nobody_reads_are_dropped() {
    const CLIENTS: usize = 50;
    let server = Server::start(&folder_with(&permits()), &["--body-timeout", "3"]);
    let large = with_string(&"a".repeat(900_000), true);
    let message = message("POST", "/pdp", &[("Content-Type", XML)], large.as_bytes());
    let before = server.peak_memory();
    std::thread::scope(|scope| {
        for _ in 0..CLIENTS {
            scope.spawn(|| {
                let mut stream = server.connect();
                stream.set_write_timeout(Some(PATIENCE / 2)).expect("a timeout");
                let start = Instant::now();
                // Far more than the buffers of both sockets hold.
                let wrote_all = (0..60).all(|_| stream.write_all(&message).is_ok());
                assert!(!wrote_all, "the server took everything");
                assert!(start.elapsed() < PATIENCE / 2, "nothing cut it off");
            });
        }
        std::thread::sleep(Duration::from_millis(1500));
        // Other clients are still answered.
        assert_eq!(server.decide(&with_string("a", false)).status, 200);
    });
    // Allows for a request and a response of 1 MB for each client, and for reading and
    // writing them.
    let after = server.peak_memory();
    assert!(after < before + 4 * CLIENTS as u64, "{before} to {after} MiB");
}

/// The server reads the start of the second request before it sends the first response. A
/// `#` in the rest of the body must not be treated as part of a request line.
#[test]
fn a_body_that_comes_in_pieces_is_left_as_it_is() {
    let server = Server::start(&folder_with(&permits()), &[]);
    let first = message("POST", "/pdp", &[("Content-Type", XML)], with_string("a", false).as_bytes());
    let body = with_string("b#c", true);
    let second = message("POST", "/pdp", &[("Content-Type", XML)], body.as_bytes());
    let (start, rest) = second.split_at(second.len() - body.len() + 20);
    let mut stream = server.connect();
    let answer = exchange(&mut stream, &[&first, start].concat()).expect("an answer");
    assert_eq!(answer.status, 200, "{answer:?}");
    let answer = exchange(&mut stream, rest).expect("an answer");
    assert!(answer.status == 200 && answer.body.contains(">b#c<"), "{answer:?}");
}
