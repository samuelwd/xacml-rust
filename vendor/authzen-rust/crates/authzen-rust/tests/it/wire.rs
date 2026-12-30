//! An HTTP server for tests that sends any bytes, whether they are valid or
//! not.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;

/// A request as the server received it.
#[derive(Debug, Clone)]
pub struct Seen {
    /// The request line and the headers.
    pub head: String,
    pub body: String,
    /// The number of the connection that the request arrived on, starting at 0.
    pub connection: usize,
}

impl Seen {
    pub fn header(&self, name: &str) -> Option<&str> {
        let mut lines = self.head.lines().filter_map(|line| line.split_once(": "));
        lines
            .find(|(found, _)| found.eq_ignore_ascii_case(name))
            .map(|(_, value)| value)
    }

    pub fn path(&self) -> &str {
        self.head.split(' ').nth(1).unwrap()
    }
}

/// What the server does after a request.
#[derive(Debug, Clone)]
pub enum Reply {
    /// Sends these bytes.
    Bytes(Vec<u8>),
    /// Sends these bytes, then nothing more, and keeps the connection open for
    /// 60 seconds.
    Hang(Vec<u8>),
    /// Sends these bytes, and closes the connection.
    Close(Vec<u8>),
}

/// Returns a response with this status, these headers, and the length of its
/// body.
pub fn respond(status: u16, headers: &[(&str, &str)], body: &str) -> Reply {
    let mut head = format!("HTTP/1.1 {status} X\r\ncontent-length: {}\r\n", body.len());
    headers
        .iter()
        .for_each(|(name, value)| head += &format!("{name}: {value}\r\n"));
    Reply::Bytes(format!("{head}\r\n{body}").into_bytes())
}

/// A header for a [`Reply`]. The server replaces the value with the
/// `X-Request-ID` of the request.
pub const SAME_ID: (&str, &str) = ("x-request-id", "{same}");

/// Returns a response with status 200, `application/json`, and the
/// `X-Request-ID` of the request.
pub fn ok(body: &str) -> Reply {
    respond(200, &[("content-type", "application/json"), SAME_ID], body)
}

/// Replaces the placeholder of [`SAME_ID`] in the reply with the `X-Request-ID`
/// of the request.
fn with_id(reply: Vec<u8>, seen: &Seen) -> Vec<u8> {
    let Some(at) = reply
        .windows(SAME_ID.1.len())
        .position(|part| part == SAME_ID.1.as_bytes())
    else {
        return reply;
    };
    let id = seen.header("x-request-id").unwrap_or_default();
    [&reply[..at], id.as_bytes(), &reply[at + SAME_ID.1.len()..]].concat()
}

type Script = Arc<dyn Fn(&Seen) -> Reply + Send + Sync>;

pub struct Wire {
    pub url: String,
    seen: Arc<Mutex<Vec<Seen>>>,
}

impl Wire {
    pub async fn start(script: impl Fn(&Seen) -> Reply + Send + Sync + 'static) -> Wire {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let seen = Arc::new(Mutex::new(Vec::new()));
        let (script, log): (Script, _) = (Arc::new(script), seen.clone());
        tokio::spawn(async move {
            for connection in 0..usize::MAX {
                let (stream, _) = listener.accept().await.unwrap();
                tokio::spawn(serve(stream, connection, script.clone(), log.clone()));
            }
        });
        Wire { url, seen }
    }

    pub fn seen(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }
}

/// Responds to the requests on one connection.
pub async fn serve(
    mut stream: impl AsyncRead + AsyncWrite + Unpin,
    connection: usize,
    script: Script,
    log: Arc<Mutex<Vec<Seen>>>,
) {
    let mut buffer = Vec::new();
    loop {
        let end = loop {
            if let Some(end) = buffer.windows(4).position(|w| w == b"\r\n\r\n") {
                break end + 4;
            }
            if stream.read_buf(&mut buffer).await.unwrap_or(0) == 0 {
                return;
            }
        };
        let head = String::from_utf8(buffer.drain(..end).collect()).unwrap();
        let mut seen = Seen {
            head,
            body: String::new(),
            connection,
        };
        let length = seen
            .header("content-length")
            .map_or(0, |length| length.parse::<usize>().unwrap());
        while buffer.len() < length {
            if stream.read_buf(&mut buffer).await.unwrap_or(0) == 0 {
                return;
            }
        }
        seen.body = String::from_utf8(buffer.drain(..length).collect()).unwrap();
        log.lock().unwrap().push(seen.clone());
        let (bytes, hang) = match script(&seen) {
            Reply::Bytes(bytes) => (bytes, None),
            Reply::Hang(bytes) => (bytes, Some(Duration::from_secs(60))),
            Reply::Close(bytes) => (bytes, Some(Duration::ZERO)),
        };
        let bytes = with_id(bytes, &seen);
        // The client may have closed the connection.
        let _ = stream.write_all(&bytes).await;
        let _ = stream.flush().await;
        if let Some(pause) = hang {
            tokio::time::sleep(pause).await;
            return;
        }
    }
}
