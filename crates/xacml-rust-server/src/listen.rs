//! Connections: their number, their timeouts, TLS, and how they end.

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

/// The request line and headers of a request, at most.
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
                // The client is gone, and the next one waits.
                if error.kind() != io::ErrorKind::ConnectionAborted {
                    FAILED.log(|left_out| tracing::warn!(left_out, %error, "a connection can't be accepted"));
                    // The process has too many open files: some may close.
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

/// Where a connection is from.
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
    // The number of the client CA is that of these settings, whatever is loaded meanwhile.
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
            // The verifier has checked it, if there's one.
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
        // Hyper had the head from before the last response, and what is read now is its body.
        is_answered.store(false, Relaxed);
        let answer = Arc::clone(&server).answer(Arc::clone(&peer), request);
        let is_answered = Arc::clone(&is_answered);
        async move {
            let answer = answer.await;
            is_answered.store(true, Relaxed);
            Ok::<_, Infallible>(answer)
        }
    });
    // HTTP/1.1 alone: with one request at a time, the limit on connections is one on requests.
    let connection = http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(header_timeout)
        .max_buf_size(HEAD_BYTES)
        .serve_connection(stream, service);
    let mut connection = pin!(connection);
    // An error is a client that went away or sent no HTTP, which has its answer.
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

/// A stream that fails if what is written isn't sent within a time. Hyper has
/// no such limit, and a client that doesn't read would hold its response.
///
/// It also spoils a request line with a `#`, so that hyper answers it with status
/// 400. Hyper would cut the target there without a word, and a proxy that allows only
/// some paths may not. In a request that was sent before the last response, it isn't seen.
struct Timed<S> {
    stream: S,
    limit: Duration,
    /// Runs from the first write that has to wait, to the end of a flush.
    timer: Option<Pin<Box<Sleep>>>,
    /// Whether nothing of the next request was read since the last response, or at all.
    is_answered: Arc<AtomicBool>,
    line: Line,
}

/// Where the next byte is, seen from the request line.
#[derive(Clone, Copy)]
enum Line {
    /// Empty lines can come before it.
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

    /// The limit is on each wait, not on a response as a whole. The clock goes on when nothing else does.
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

    /// Takes nothing, but asks to be tried again and again.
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

    /// However the bytes come, a `#` is spoiled in the request line alone.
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
