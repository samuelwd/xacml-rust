//! The body of a response, and a function that reads the body of a request.

use std::future::poll_fn;
use std::pin::{Pin, pin};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::task::{Context, Poll};
use std::time::Duration;
use std::{fmt, io};

use bytes::{Buf, Bytes};
use http_body::{Frame, SizeHint};
use tokio::task::AbortHandle;

use super::Error;
use super::ErrorCode::{BadRequest, ContentTooLarge};
use super::pdp::Slot;

/// The maximum number of bytes in a frame of a response. The service can't take
/// back bytes that an HTTP server has received but not yet sent, so each frame
/// is small.
const FRAME: usize = 16 * 1024;

/// The body of a response.
///
/// The body is sent in frames of up to 16 KiB. The request keeps its places in
/// [`Limits::max_concurrent_requests`](super::Limits::max_concurrent_requests)
/// and
/// [`Limits::max_concurrent_searches`](super::Limits::max_concurrent_searches)
/// until the last frame and every clone of the body are dropped. An HTTP server
/// drops them when it has sent them, or when the connection ends. After
/// [`Limits::response_timeout`](super::Limits::response_timeout), the body
/// releases its bytes and its places. The next frame is then an error, so that
/// a PEP doesn't mistake the part that it received for the whole response.
#[derive(Clone, Default)]
pub struct Body {
    shared: Option<Arc<Shared>>,
    len: usize,
    sent: usize,
}

/// The state that a body, its clones, and its unsent frames share.
struct Shared {
    /// `None` once the time for sending has ended.
    content: Mutex<Option<Content>>,
    timer: OnceLock<AbortHandle>,
}

struct Content {
    bytes: Bytes,
    held: Option<Held>,
}

/// The values that a request keeps until its response is sent.
pub(super) struct Held {
    pub(super) _slot: Slot,
    /// The caller. Its type belongs to the PDP, and may hold a place in a limit
    /// of the PDP's own.
    pub(super) _caller: Arc<dyn Send + Sync>,
}

impl Shared {
    fn content(&self) -> MutexGuard<'_, Option<Content>> {
        self.content.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn give_up(&self) {
        let content = self.content().take();
        // Drops the content after releasing the lock, because the drop runs the
        // PDP's own code for the caller.
        drop(content);
    }
}

impl Drop for Shared {
    fn drop(&mut self) {
        if let Some(timer) = self.timer.get() {
            timer.abort();
        }
    }
}

/// A frame of the response. The request keeps its places until the frame is
/// dropped or the response timeout ends.
struct Piece {
    bytes: Bytes,
    _shared: Arc<Shared>,
}

impl AsRef<[u8]> for Piece {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

impl Body {
    pub(super) fn new(bytes: impl Into<Bytes>) -> Body {
        let bytes = bytes.into();
        let len = bytes.len();
        let content = Mutex::new(Some(Content { bytes, held: None }));
        let timer = OnceLock::new();
        Body {
            shared: (len > 0).then(|| Arc::new(Shared { content, timer })),
            len,
            sent: 0,
        }
    }

    /// Keeps `held` until the body is sent, but at most for `timeout`.
    pub(super) fn hold(&self, held: Held, timeout: Duration) {
        let Some(shared) = &self.shared else { return };
        if let Some(content) = &mut *shared.content() {
            content.held = Some(held);
        }
        // The timeout needs its own task, because an HTTP server doesn't poll
        // the body if the PEP doesn't read.
        let body = Arc::downgrade(shared);
        let timer = tokio::spawn(async move {
            tokio::time::sleep(timeout).await;
            if let Some(body) = body.upgrade() {
                body.give_up();
            }
        });
        let _ = shared.timer.set(timer.abort_handle());
    }

    /// Returns the bytes that aren't sent yet, for example for a log. After
    /// [`Limits::response_timeout`](super::Limits::response_timeout), there are
    /// none.
    ///
    /// The bytes stay in memory as long as you keep them, and don't count
    /// toward any limit.
    pub fn to_bytes(&self) -> Bytes {
        let content = self.shared.as_ref().map(|shared| shared.content());
        let bytes = content.as_ref().and_then(|content| content.as_ref());
        bytes.map_or_else(Bytes::new, |content| content.bytes.slice(self.sent..))
    }

    fn next(&mut self) -> Option<Result<Bytes, io::Error>> {
        let shared = self.shared.as_ref().filter(|_| self.sent < self.len)?;
        let content = shared.content();
        let Some(Content { bytes, held }) = &*content else {
            self.sent = self.len;
            let why = "the PEP didn't read the response in time";
            return Some(Err(io::Error::new(io::ErrorKind::TimedOut, why)));
        };
        let end = self.len.min(self.sent + FRAME);
        let piece = bytes.slice(self.sent..end);
        self.sent = end;
        if held.is_none() {
            return Some(Ok(piece));
        }
        // Copies a part of the body, because a slice would keep the whole body
        // in memory after `give_up`.
        let whole = piece.len() == self.len;
        let bytes = if whole {
            piece
        } else {
            Bytes::copy_from_slice(&piece)
        };
        let _shared = Arc::clone(shared);
        Some(Ok(Bytes::from_owner(Piece { bytes, _shared })))
    }
}

impl fmt::Debug for Body {
    /// Shows only lengths, and nothing from the response.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Body")
            .field("len", &self.len)
            .field("sent", &self.sent)
            .finish_non_exhaustive()
    }
}

impl http_body::Body for Body {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        Poll::Ready(self.next().map(|bytes| bytes.map(Frame::data)))
    }

    fn is_end_stream(&self) -> bool {
        self.sent == self.len
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact((self.len - self.sent) as u64)
    }
}

/// Reads a whole body. A body of more than `max` bytes is an error.
pub(super) async fn read<B: http_body::Body>(body: B, max: usize) -> Result<Vec<u8>, Error> {
    let too_large = || {
        Error::new(
            ContentTooLarge,
            format!("the body is larger than {max} bytes"),
        )
    };
    // If the size is already known to be too large, for example from
    // `Content-Length`, rejects the body before reading any of it.
    if body.size_hint().lower() > max as u64 {
        return Err(too_large());
    }
    let mut body = pin!(body);
    let mut out = Vec::new();
    loop {
        // Without this call, a body that always has a frame ready, for example
        // an empty one, would never let the timeout end this loop.
        tokio::task::coop::consume_budget().await;
        let Some(frame) = poll_fn(|cx| body.as_mut().poll_frame(cx)).await else {
            return Ok(out);
        };
        // The error describes the connection, and isn't useful to the PEP.
        let frame = frame.map_err(|_| Error::new(BadRequest, "the body didn't arrive whole"))?;
        let Ok(mut data) = frame.into_data() else {
            continue;
        };
        if data.remaining() > max - out.len() {
            return Err(too_large());
        }
        while data.has_remaining() {
            let chunk = data.chunk();
            out.extend_from_slice(chunk);
            let read = chunk.len();
            data.advance(read);
        }
    }
}

#[cfg(test)]
mod tests {
    use http_body::Body as _;
    use tokio::sync::Semaphore;

    use super::*;

    const TIMEOUT: Duration = Duration::from_secs(30);

    /// Returns a body of `len` bytes that holds the only place of the
    /// semaphore, the semaphore, and a weak reference to the body's memory.
    fn body(len: usize) -> (Body, Arc<Semaphore>, std::sync::Weak<Vec<u8>>) {
        struct Watched(Arc<Vec<u8>>);
        impl AsRef<[u8]> for Watched {
            fn as_ref(&self) -> &[u8] {
                &self.0
            }
        }
        let bytes = Arc::new((0..len).map(|i| i as u8).collect::<Vec<_>>());
        let memory = Arc::downgrade(&bytes);
        let all = Arc::new(Semaphore::new(1));
        let place = Arc::clone(&all).try_acquire_owned().unwrap();
        let slot = Slot::new(place, &all, &all, 1);
        let body = Body::new(Bytes::from_owner(Watched(bytes)));
        let held = Held {
            _slot: slot,
            _caller: Arc::new(()),
        };
        body.hold(held, TIMEOUT);
        (body, all, memory)
    }

    fn frame(body: &mut Body) -> Option<Result<Bytes, io::ErrorKind>> {
        let mut context = Context::from_waker(std::task::Waker::noop());
        match Pin::new(body).poll_frame(&mut context) {
            Poll::Ready(frame) => frame.map(|frame| match frame {
                Ok(frame) => Ok(frame.into_data().unwrap()),
                Err(error) => Err(error.kind()),
            }),
            Poll::Pending => panic!("a body always has its frame"),
        }
    }

    #[tokio::test(start_paused = true)]
    async fn the_place_is_held_until_the_last_frame_is_gone() {
        for len in [1, FRAME, FRAME + 1, 5 * FRAME] {
            let (mut body, places, memory) = body(len);
            let mut frames = Vec::new();
            while let Some(bytes) = frame(&mut body) {
                // Checks that the size hint matches the bytes that aren't sent
                // yet.
                let rest = body.to_bytes().len();
                assert_eq!(body.size_hint().exact(), Some(rest as u64));
                assert!(!body.is_end_stream() || body.size_hint().exact() == Some(0));
                frames.push(bytes.unwrap());
            }
            assert!(body.is_end_stream());
            assert!(frames.iter().all(|frame| frame.len() <= FRAME));
            let sent: Vec<u8> = frames.concat();
            assert!(sent.len() == len && sent.iter().enumerate().all(|(i, b)| *b == i as u8));
            drop(body);
            assert_eq!(places.available_permits(), 0);
            let last = frames.pop();
            drop(frames);
            assert_eq!(places.available_permits(), 0, "{len}");
            drop(last);
            assert_eq!(places.available_permits(), 1);
            assert_eq!(memory.strong_count(), 0);
        }
    }

    /// An HTTP server may keep a frame forever, or never request one.
    #[tokio::test(start_paused = true)]
    async fn a_response_that_nobody_reads_is_given_up() {
        for read in [0, 1, 2] {
            let (mut body, places, memory) = body(5 * FRAME);
            let frames: Vec<_> = (0..read).map(|_| frame(&mut body)).collect();
            tokio::time::sleep(TIMEOUT - Duration::from_secs(1)).await;
            assert_eq!((places.available_permits(), memory.strong_count()), (0, 1));
            tokio::time::sleep(Duration::from_secs(2)).await;
            assert_eq!((places.available_permits(), memory.strong_count()), (1, 0));
            assert!(body.to_bytes().is_empty());
            // A body that was only partly sent must never end without an error.
            assert!(!body.is_end_stream());
            assert_eq!(frame(&mut body), Some(Err(io::ErrorKind::TimedOut)));
            assert_eq!(frame(&mut body), None);
            assert_eq!(frames.len(), read);
        }
    }

    /// Reads 1 MB at 40 kB a second, with the default timeout.
    #[tokio::test(start_paused = true)]
    async fn a_slow_reader_gets_a_large_page() {
        let timeout = super::super::Limits::default().response_timeout;
        assert_eq!(timeout, TIMEOUT);
        let (mut body, _, _) = body(1_000_000);
        while let Some(bytes) = frame(&mut body) {
            let time = bytes.unwrap().len() as f64 / 40_000.0;
            tokio::time::sleep(Duration::from_secs_f64(time)).await;
        }
    }
}
