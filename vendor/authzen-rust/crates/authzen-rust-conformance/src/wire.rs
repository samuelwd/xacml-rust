//! A small HTTP/1.1 listener that gives a test control over every byte of a
//! response. The client suite uses it, and a crate's own tests can use it for a
//! reference server. It isn't suitable for any other purpose.

use std::{
    io::{self, Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Duration,
};

use rustls::{ServerConfig, ServerConnection, StreamOwned};

const LONGEST_HEAD: usize = 256 << 10;
const LONGEST_BODY: usize = 64 << 20;

/// A request as it was received.
#[derive(Clone, Debug, Default)]
pub struct Request {
    /// The method.
    pub method: String,
    /// The request target: the path and the query, if there is one.
    pub target: String,
    /// The headers in their original order, with lowercase names.
    pub headers: Vec<(String, String)>,
    /// The body.
    pub body: Vec<u8>,
}

impl Request {
    /// Returns the first header with this name. `name` must be lowercase.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(own, _)| own == name)
            .map(|(_, value)| value.as_str())
    }
}

/// The connection to the client.
pub trait Line: Read + Write {}
impl<T: Read + Write> Line for T {}

/// Answers one request by writing to the connection, which is closed afterward.
pub type Handler = dyn Fn(&Request, &mut dyn Line) -> io::Result<()> + Send + Sync;

/// A listener on a free port of 127.0.0.1. Dropping the value stops the
/// listener.
pub struct Listener {
    address: SocketAddr,
    tls: bool,
    stop: Arc<AtomicBool>,
}

impl Listener {
    /// Starts a listener, which uses TLS if `tls` is `Some`.
    pub fn start(tls: Option<Arc<ServerConfig>>, handler: Arc<Handler>) -> io::Result<Listener> {
        let socket = TcpListener::bind("127.0.0.1:0")?;
        let address = socket.local_addr()?;
        let stop = Arc::new(AtomicBool::new(false));
        let (stopped, secure) = (stop.clone(), tls.is_some());
        thread::spawn(move || {
            for stream in socket.incoming() {
                if stopped.load(Ordering::SeqCst) {
                    break;
                }
                let Ok(stream) = stream else { continue };
                let (tls, handler) = (tls.clone(), handler.clone());
                // Ignores errors, because a client may disconnect at any time.
                thread::spawn(move || drop(serve(stream, tls, &handler)));
            }
        });
        Ok(Listener {
            address,
            tls: secure,
            stop,
        })
    }

    /// Returns the listener's address: scheme, host, and port.
    pub fn url(&self) -> String {
        let scheme = if self.tls { "https" } else { "http" };
        format!("{scheme}://{}", self.address)
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        // Wakes the thread that waits for a connection.
        drop(TcpStream::connect(self.address));
    }
}

fn serve(
    stream: TcpStream,
    tls: Option<Arc<ServerConfig>>,
    handler: &Arc<Handler>,
) -> io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(60)))?;
    stream.set_write_timeout(Some(Duration::from_secs(60)))?;
    stream.set_nodelay(true)?;
    match tls {
        None => {
            let mut line = stream;
            answer(&mut line, handler)?;
            finish(&line)
        }
        Some(config) => {
            let connection = ServerConnection::new(config).map_err(io::Error::other)?;
            let mut line = StreamOwned::new(connection, stream);
            answer(&mut line, handler)?;
            line.conn.send_close_notify();
            line.flush()?;
            finish(&line.sock)
        }
    }
}

fn answer(line: &mut dyn Line, handler: &Arc<Handler>) -> io::Result<()> {
    if let Some(request) = read(line)? {
        handler(&request, line)?;
        line.flush()?;
    }
    Ok(())
}

/// Tells the client that no more data follows, and waits until the client
/// closes the connection or sends nothing for 500 ms.
fn finish(stream: &TcpStream) -> io::Result<()> {
    stream.shutdown(std::net::Shutdown::Write)?;
    stream.set_read_timeout(Some(Duration::from_millis(500)))?;
    let mut rest = [0; 4096];
    let mut stream = stream;
    while matches!(stream.read(&mut rest), Ok(1..)) {}
    Ok(())
}

/// Reads one request. Returns `None` if the client disconnected before the
/// request was complete. A disconnect within a chunked body is an error.
fn read(line: &mut dyn Line) -> io::Result<Option<Request>> {
    let mut held = Vec::new();
    let end = loop {
        let end = held.windows(4).position(|four| four == b"\r\n\r\n");
        let end = end.map(|at| at + 4);
        // Without an end, the head is at least as long as what was read so far.
        if end.unwrap_or(held.len()) > LONGEST_HEAD {
            return Err(io::Error::other("a request's head is too long"));
        }
        if let Some(end) = end {
            break end;
        }
        if !more(line, &mut held)? {
            return Ok(None);
        }
    };
    let mut slots = [httparse::EMPTY_HEADER; 100];
    let mut parsed = httparse::Request::new(&mut slots);
    parsed.parse(&held[..end]).map_err(io::Error::other)?;
    let mut request = Request {
        method: parsed.method.unwrap_or_default().to_owned(),
        target: parsed.path.unwrap_or_default().to_owned(),
        headers: parsed
            .headers
            .iter()
            .map(|header| {
                (
                    header.name.to_ascii_lowercase(),
                    String::from_utf8_lossy(header.value).into_owned(),
                )
            })
            .collect(),
        body: Vec::new(),
    };
    let mut rest = held.split_off(end);
    if request
        .header("expect")
        .is_some_and(|value| value.eq_ignore_ascii_case("100-continue"))
    {
        line.write_all(b"HTTP/1.1 100 Continue\r\n\r\n")?;
        line.flush()?;
    }
    if request
        .header("transfer-encoding")
        .is_some_and(|value| value.to_ascii_lowercase().contains("chunked"))
    {
        request.body = chunks(line, rest)?;
    } else {
        let length = request
            .header("content-length")
            .and_then(|value| value.parse::<usize>().ok())
            .unwrap_or(0);
        if length > LONGEST_BODY {
            return Err(io::Error::other("a request's body is too long"));
        }
        while rest.len() < length {
            if !more(line, &mut rest)? {
                return Ok(None);
            }
        }
        rest.truncate(length);
        request.body = rest;
    }
    Ok(Some(request))
}

fn more(line: &mut dyn Line, held: &mut Vec<u8>) -> io::Result<bool> {
    let mut part = [0; 16 << 10];
    let count = line.read(&mut part)?;
    held.extend_from_slice(&part[..count]);
    Ok(count > 0)
}

fn chunks(line: &mut dyn Line, mut held: Vec<u8>) -> io::Result<Vec<u8>> {
    let mut body = Vec::new();
    loop {
        let (start, size) = loop {
            match httparse::parse_chunk_size(&held) {
                Ok(httparse::Status::Complete(found)) => break found,
                Ok(httparse::Status::Partial) if more(line, &mut held)? => {}
                _ => return Err(io::Error::other("a broken chunk")),
            }
        };
        let size = usize::try_from(size).map_err(io::Error::other)?;
        if body.len().saturating_add(size) > LONGEST_BODY {
            return Err(io::Error::other("a request's body is too long"));
        }
        while held.len() < start + size + 2 {
            if !more(line, &mut held)? {
                return Err(io::Error::other("a broken chunk"));
            }
        }
        if size == 0 {
            return Ok(body);
        }
        body.extend_from_slice(&held[start..start + size]);
        held.drain(..start + size + 2);
    }
}

/// Writes a complete response and adds `Content-Length` unless the status
/// is 204.
pub fn respond(
    line: &mut dyn Line,
    status: u16,
    headers: &[(&str, &str)],
    body: &[u8],
) -> io::Result<()> {
    line.write_all(&head(status, headers, Some(body.len())))?;
    line.write_all(body)
}

/// Returns the head of a response, with a `Content-Length` if `length` is
/// `Some` and the status isn't 204.
pub(crate) fn head(status: u16, headers: &[(&str, &str)], length: Option<usize>) -> Vec<u8> {
    let mut head = format!("HTTP/1.1 {status} -\r\nConnection: close\r\n");
    for (name, value) in headers {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    if let Some(length) = length
        && status != 204
    {
        head.push_str(&format!("Content-Length: {length}\r\n"));
    }
    head.push_str("\r\n");
    head.into_bytes()
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::{LONGEST_HEAD, read};

    /// Checks the limit when the end of the head arrives together with the bytes
    /// that exceed the limit.
    #[test]
    fn a_head_over_the_limit_is_refused() {
        for (length, accepted) in [(LONGEST_HEAD, true), (LONGEST_HEAD + 1, false)] {
            let (start, end) = ("GET / HTTP/1.1\r\nX: ", "\r\n\r\n");
            let value = "a".repeat(length - start.len() - end.len());
            let mut line = Cursor::new(format!("{start}{value}{end}").into_bytes());
            assert_eq!(read(&mut line).is_ok(), accepted, "{length}");
        }
    }
}
