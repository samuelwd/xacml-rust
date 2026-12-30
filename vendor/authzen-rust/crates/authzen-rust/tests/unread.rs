//! PEPs that don't read what they asked for, with axum. A program of its own,
//! because it measures the memory of the process.

#![cfg(any(feature = "server", feature = "server-fips"))]

use std::time::{Duration, Instant};

use authzen_rust::server::{Call, Error, Found, Limits, Pdp, PdpService};
use authzen_rust::{
    Api, Decision, EvaluationRequest, Resource, ResourceSearchRequest, serde_json::json,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// Every page has 1,000 results of 5 kB.
struct Large;

impl Pdp for Large {
    type Caller = ();

    async fn authenticate(&self, _: &http::request::Parts) -> Result<(), Error> {
        Ok(())
    }

    fn apis(&self) -> &[Api] {
        &[Api::ResourceSearch]
    }

    async fn evaluate(&self, _: &Call<()>, _: &EvaluationRequest) -> Result<Decision, Error> {
        Ok(Decision::permit())
    }

    async fn search_resources(
        &self,
        _: &Call<()>,
        _: &ResourceSearchRequest,
    ) -> Result<Found<Resource>, Error> {
        let text = "x".repeat(5_000);
        let record = |id: u32| Resource::new("record", id.to_string());
        Ok(Found::all(
            (0..1_000).map(|id| record(id).with_property("text", text.clone())),
        ))
    }
}

const SEARCH: &str = "/access/v1/search/resource";
const TIMEOUT: Duration = Duration::from_secs(3);
const MIB: usize = 1024 * 1024;

fn body() -> String {
    json!({
        "subject": { "type": "user", "id": "alice" },
        "action": { "name": "read" },
        "resource": { "type": "record" },
        "page": { "limit": 1_000 }
    })
    .to_string()
}

fn frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
    let mut frame = (payload.len() as u32).to_be_bytes()[1..].to_vec();
    frame.extend([kind, flags]);
    frame.extend(stream.to_be_bytes());
    frame.extend(payload);
    frame
}

/// The status of each of `count` searches on one HTTP/2 connection, whose
/// windows have no room for any byte of a body. Whether it is 200.
async fn without_window(address: &str, count: u32) -> (TcpStream, Vec<bool>) {
    let mut stream = TcpStream::connect(address).await.unwrap();
    let mut hello = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    // SETTINGS_INITIAL_WINDOW_SIZE is 0.
    hello.extend(frame(4, 0, 0, &[0, 4, 0, 0, 0, 0]));
    stream.write_all(&hello).await.unwrap();
    let mut head = Vec::new();
    for (name, value) in [
        (":method", "POST"),
        (":scheme", "http"),
        (":authority", "localhost"),
        (":path", SEARCH),
        ("content-type", "application/json"),
    ] {
        // A literal that isn't indexed (RFC 7541, section 6.2.2).
        head.extend([0, name.len() as u8]);
        head.extend(name.as_bytes());
        head.push(value.len() as u8);
        head.extend(value.as_bytes());
    }
    let mut statuses = Vec::new();
    for number in 0..count {
        let id = 2 * number + 1;
        let mut request = frame(1, 4, id, &head);
        request.extend(frame(0, 1, id, body().as_bytes()));
        stream.write_all(&request).await.unwrap();
        loop {
            let mut start = [0; 9];
            stream.read_exact(&mut start).await.unwrap();
            let length = u32::from_be_bytes([0, start[0], start[1], start[2]]);
            let mut payload = vec![0; length as usize];
            stream.read_exact(&mut payload).await.unwrap();
            assert_ne!(start[3], 0, "a body without a window");
            if start[3] == 1 {
                // `:status: 200` is the entry 8 of the static table.
                statuses.push(payload[0] == 0x88);
                break;
            }
        }
    }
    (stream, statuses)
}

/// One search over HTTP/1.1, whose response is read after `wait`: the length
/// that it says, and what arrived.
async fn over_http1(address: &str, wait: Duration) -> (usize, usize) {
    let mut stream = TcpStream::connect(address).await.unwrap();
    let body = body();
    let request = format!(
        "POST {SEARCH} HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n\
         content-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    tokio::time::sleep(wait).await;
    let mut response = Vec::new();
    // An error is one way for a connection to end.
    let _ = stream.read_to_end(&mut response).await;
    let end = response.windows(4).position(|four| four == b"\r\n\r\n");
    let head = String::from_utf8_lossy(&response[..end.unwrap()]).to_lowercase();
    assert!(head.starts_with("http/1.1 200"), "{head}");
    let length = head.split("content-length: ").nth(1).unwrap();
    let length = length.split("\r\n").next().unwrap().parse().unwrap();
    (length, response.len() - end.unwrap() - 4)
}

#[cfg(target_os = "linux")]
fn memory() -> usize {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let line = status.lines().find(|line| line.starts_with("VmRSS"));
    let kib = line.unwrap().split_whitespace().nth(1).unwrap();
    kib.parse::<usize>().unwrap() * 1024
}

#[cfg(not(target_os = "linux"))]
fn memory() -> usize {
    0
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unread_responses_have_a_limit_in_memory_and_in_time() {
    let mut limits = Limits::default();
    limits.max_concurrent_searches = 2;
    limits.response_timeout = TIMEOUT;
    let service = PdpService::builder(Large).limits(limits).build().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let app = axum::Router::new().fallback_service(service);
    tokio::spawn(async move { axum::serve(listener, app).await });

    // One that is read. Its memory is there for the next ones.
    let (length, arrived) = over_http1(&address, Duration::ZERO).await;
    assert!(length > 5_000_000 && arrived == length);

    let before = memory();
    let mut connections = Vec::new();
    let begun = Instant::now();
    for number in 0..4 {
        let (connection, statuses) = without_window(&address, 20).await;
        connections.push(connection);
        let made = statuses.iter().filter(|made| **made).count();
        // Without time to give one up, only the first two have an answer.
        if begun.elapsed() < TIMEOUT {
            assert_eq!(made, if number == 0 { 2 } else { 0 }, "{number}");
        }
    }
    // Without the limit it's 400 MB.
    let grown = memory().saturating_sub(before) / MIB;
    assert!(grown < 60, "{grown} MiB for two responses of 5 MB");

    // The PEP that doesn't read loses its places, though it is still there.
    tokio::time::sleep(TIMEOUT + Duration::from_millis(500)).await;
    let (length, arrived) = over_http1(&address, Duration::ZERO).await;
    assert_eq!(length, arrived);

    // A part of a response is never taken for the whole.
    let (length, arrived) = over_http1(&address, TIMEOUT + Duration::from_secs(1)).await;
    assert!(arrived < length, "{arrived} of {length}");
}
