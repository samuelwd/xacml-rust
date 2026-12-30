//! Handles connections: their number, their timeouts, TLS, and how they end.

use std::convert::Infallible;
use std::io::{self, IoSlice};
use std::net::SocketAddr;
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::task::{Context, Poll};
use std::time::Duration;

use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::watch;
use tokio::time::{Sleep, sleep, timeout};
use tokio_rustls::TlsAcceptor;

use crate::auth::{Certified, seconds};
use crate::connections::{Connections, Place};
use crate::events::{Asker, Event, Refusal};
use crate::log;
use crate::server::{Peer, Server, Side};
use crate::socket::Accept;

/// The maximum bytes of the request line and headers.
const HEAD_BYTES: usize = 64 << 10;

/// Accepts connections until `stop` changes.
pub(crate) async fn listen<L: Accept>(
    server: Arc<Server>,
    side: Side,
    listener: L,
    connections: Arc<Connections>,
    mut stop: watch::Receiver<bool>,
) {
    loop {
        let accepted = tokio::select! {
            _ = stop.changed() => return,
            accepted = listener.accept() => accepted,
        };
        let (stream, address) = match accepted {
            Ok(accepted) => accepted,
            Err(error) => {
                static FAILED: log::Repeated = log::Repeated::new();
                // The client closed the connection. The next one may already be waiting.
                if error.kind() != io::ErrorKind::ConnectionAborted {
                    FAILED.log(|left_out| tracing::warn!(left_out, %error, "a connection can't be accepted"));
                    // A likely cause is that the process has too many open files. Waiting gives
                    // some of them time to close.
                    sleep(Duration::from_millis(50)).await;
                }
                continue;
            }
        };
        let opened = connections.enter(address.map(|address| address.ip()));
        if opened.has_displaced || opened.place.is_none() {
            server.events.report(&Event::Refused(Refusal::TooManyConnections));
        }
        if let Some(place) = opened.place {
            let from = From { side, address, place };
            tokio::spawn(connection(Arc::clone(&server), from, stream, stop.clone()));
        }
    }
}

/// The origin of a connection.
struct From {
    side: Side,
    address: Option<SocketAddr>,
    place: Place,
}

async fn connection<S>(server: Arc<Server>, from: From, stream: S, mut stop: watch::Receiver<bool>)
where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let From { side, address, place } = from;
    // Reads the TLS settings and the number of their client CA together, so that they match even if
    // new files are loaded during the handshake.
    let access = server.files.access();
    let tls = if side == Side::Decisions { access.tls } else { None };
    let Some(tls) = tls else {
        return requests(server, Peer { side, certificate: None, address, place }, stream, stop).await;
    };
    let start = seconds().unwrap_or(0);
    let handshake = timeout(server.config.header_timeout, TlsAcceptor::from(tls).accept(stream));
    let result = tokio::select! {
        _ = stop.changed() => return,
        _ = place.displaced() => return,
        result = handshake => result,
    };
    let reason = match result {
        Ok(Ok(stream)) => {
            // The verifier has already checked the certificates, if there is a client CA.
            let chain = stream.get_ref().1.peer_certificates();
            match chain.map(|chain| Certified::read(chain, access.authority, start)).transpose() {
                Ok(certificate) => {
                    if let Some(certificate) = &certificate {
                        place.recognize(Some(&certificate.client));
                    }
                    return requests(server, Peer { side, certificate, address, place }, stream, stop).await;
                }
                Err(reason) => reason.to_owned(),
            }
        }
        Ok(Err(error)) => error.to_string(),
        Err(_) => "it took too long".into(),
    };
    server.events.report(&Event::Refused(Refusal::Handshake(&Asker { address, ..Asker::default() }, &reason)));
}

/// Answers the requests of a connection.
async fn requests<S>(server: Arc<Server>, peer: Peer, stream: S, mut stop: watch::Receiver<bool>)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let peer = Arc::new(peer);
    let header_timeout = server.config.header_timeout;
    let is_answered = Arc::new(AtomicBool::new(true));
    let stream = TokioIo::new(Timed {
        stream,
        limit: server.config.body_timeout,
        timer: None,
        is_answered: Arc::clone(&is_answered),
        line: Line::Before,
    });
    let service = service_fn(|request| {
        // Hyper may have read the head of this request before it sent the last response. Bytes that
        // are read from now on belong to the body.
        is_answered.store(false, Relaxed);
        let answer = Arc::clone(&server).answer(Arc::clone(&peer), request);
        let is_answered = Arc::clone(&is_answered);
        async move {
            let answer = answer.await;
            is_answered.store(true, Relaxed);
            Ok::<_, Infallible>(answer)
        }
    });
    // Hyper serves HTTP/1.0 and HTTP/1.1 here. Each connection processes one request at a time,
    // so the connection limit also bounds concurrent requests.
    let connection = http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(header_timeout)
        .max_buf_size(HEAD_BYTES)
        .serve_connection(stream, service);
    let mut connection = pin!(connection);
    // A disconnect, malformed request, or timeout can end the connection. Hyper handles HTTP
    // errors when a response is possible.
    let to_the_end = async {
        tokio::select! {
            _ = connection.as_mut() => {}
            _ = stop.changed() => {
                connection.as_mut().graceful_shutdown();
                let _ = connection.await;
            }
        }
    };
    tokio::select! {
        _ = to_the_end => {}
        _ = peer.place.displaced() => {}
    }
}

/// A stream that fails if written data isn't sent within a time limit. Hyper has no such limit, so
/// a client that doesn't read could keep its response in memory indefinitely.
///
/// The stream also makes a request line with a `#` invalid, so that hyper answers with status 400.
/// Otherwise, hyper would silently cut the target at the `#`, while a proxy that allows only some
/// paths may not. This check doesn't cover a request that the client sent before it got the last
/// response.
struct Timed<S> {
    stream: S,
    limit: Duration,
    /// Starts when a write, flush, or shutdown first blocks. A completed flush clears the timer.
    timer: Option<Pin<Box<Sleep>>>,
    /// Whether no byte of the next request has been read since the last response, or since the
    /// start of the connection.
    is_answered: Arc<AtomicBool>,
    line: Line,
}

/// The position of the next byte relative to the request line.
#[derive(Clone, Copy)]
enum Line {
    /// Before the request line. Empty lines can come first.
    Before,
    In,
    After,
}

impl<S> Timed<S> {
    fn look_at_line(&mut self, new: &mut [u8]) {
        if !new.is_empty() && self.is_answered.swap(false, Relaxed) {
            self.line = Line::Before;
        }
        for byte in new {
            self.line = match (self.line, *byte) {
                (Line::After, _) => return,
                (Line::Before, b'\r' | b'\n') => Line::Before,
                (Line::In, b'\r' | b'\n') => Line::After,
                (_, b'#') => {
                    *byte = 0;
                    Line::In
                }
                _ => Line::In,
            };
        }
    }

    fn check<T>(&mut self, cx: &mut Context<'_>, result: Poll<io::Result<T>>) -> Poll<io::Result<T>> {
        if result.is_pending() {
            let timer = self.timer.get_or_insert_with(|| Box::pin(sleep(self.limit)));
            if timer.as_mut().poll(cx).is_ready() {
                return Poll::Ready(Err(io::ErrorKind::TimedOut.into()));
            }
        }
        result
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Timed<S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buffer: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let before = buffer.filled().len();
        let result = Pin::new(&mut self.stream).poll_read(cx, buffer);
        if let Some(new) = buffer.filled_mut().get_mut(before..) {
            self.look_at_line(new);
        }
        result
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Timed<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, bytes: &[u8]) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.stream).poll_write(cx, bytes);
        self.check(cx, result)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        slices: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.stream).poll_write_vectored(cx, slices);
        self.check(cx, result)
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let result = Pin::new(&mut self.stream).poll_flush(cx);
        if result.is_ready() {
            self.timer = None;
        }
        self.check(cx, result)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let result = Pin::new(&mut self.stream).poll_shutdown(cx);
        self.check(cx, result)
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, duplex};

    use super::*;

    const LIMIT: Duration = Duration::from_millis(500);

    fn timed<S>(stream: S) -> Timed<S> {
        Timed { stream, limit: LIMIT, timer: None, is_answered: Arc::new(AtomicBool::new(true)), line: Line::Before }
    }

    /// Each completed flush resets the timeout, so sending the whole response can take longer
    /// than the limit. The paused clock advances automatically when all tasks wait.
    #[tokio::test(start_paused = true)]
    async fn a_reader_that_goes_on_reading_has_the_time() {
        let (mut client, server) = duplex(10);
        let mut server = timed(server);
        let reading = tokio::spawn(async move {
            let mut read = Vec::new();
            for _ in 0..10 {
                sleep(LIMIT / 5).await;
                let mut bytes = [0; 10];
                client.read_exact(&mut bytes).await.unwrap();
                read.extend(bytes);
            }
            read
        });
        for _ in 0..10 {
            server.write_all(&[7; 10]).await.unwrap();
            server.flush().await.unwrap();
        }
        assert_eq!(reading.await.unwrap(), [7; 100]);
    }

    /// Accepts no data, but always asks to be polled again.
    struct Stuck;

    impl AsyncWrite for Stuck {
        fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, _: &[u8]) -> Poll<io::Result<usize>> {
            cx.waker().wake_by_ref();
            Poll::Pending
        }

        fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            cx.waker().wake_by_ref();
            Poll::Pending
        }

        fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    }

    #[tokio::test]
    async fn nothing_waits_for_ever() {
        let late = |result: io::Result<()>| assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
        let long = LIMIT * 20;
        late(timeout(long, timed(Stuck).write_all(b"a")).await.unwrap());
        late(timeout(long, timed(Stuck).flush()).await.unwrap());
        late(timeout(long, timed(Stuck).shutdown()).await.unwrap());
    }

    /// A `#` must be replaced only in the request line, regardless of how the bytes are split.
    #[test]
    fn a_fragment_is_seen_in_each_request_line() {
        let (first, second) = ("\r\nPOST /pdp#x HTTP/1.1\r\nA: #\r\n\r\n#", "GET /#a#b HTTP/1.1\nB: #\n\n");
        let spoiled = (first.replace("pdp#", "pdp\0"), second.replace("/#a#b", "/\0a\0b"));
        for size in 1..=first.len() {
            let mut stream = timed(());
            let mut look = |text: &str| -> String {
                let mut bytes = text.as_bytes().to_vec();
                bytes.chunks_mut(size).for_each(|chunk| stream.look_at_line(chunk));
                stream.is_answered.store(true, Relaxed);
                String::from_utf8(bytes).unwrap()
            };
            assert_eq!((look(first), look(second)), spoiled, "in pieces of {size}");
        }
    }
}
