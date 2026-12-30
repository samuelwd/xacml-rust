//! A connection to a syslog receiver. The syslog protocols have no replies.

use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::time::{Duration, Instant};

use crate::time::after;

#[cfg(feature = "syslog-tls")]
pub(super) struct Encrypted {
    pub session: rustls::ClientConnection,
    pub stream: TcpStream,
}

pub(super) enum Connection {
    #[cfg(feature = "syslog-tls")]
    Tls(Box<Encrypted>),
    Tcp(TcpStream),
    #[cfg(unix)]
    Unix(std::os::unix::net::UnixDatagram),
}

/// The state of a connection.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Health {
    Open,
    /// The receiver closed the connection without an error. That doesn't show whether
    /// it read everything.
    Ended,
    Broken,
}

/// How long a connection can be idle before the system checks it with keepalive probes.
/// On Linux and Android, also how long the receiver's system may leave data
/// unacknowledged before the connection counts as broken.
const SILENCE: Duration = Duration::from_secs(30);

/// A stream with a single deadline for all reads and writes, however slowly the other
/// side sends its bytes.
pub(super) struct Timed<'s> {
    pub stream: &'s TcpStream,
    pub end: Instant,
}

impl Timed<'_> {
    fn left(&self) -> io::Result<Duration> {
        let left = self.end.saturating_duration_since(Instant::now());
        if left.is_zero() {
            Err(io::ErrorKind::TimedOut.into())
        } else {
            Ok(left)
        }
    }
}

impl Read for Timed<'_> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        self.stream.set_read_timeout(Some(self.left()?))?;
        self.stream.read(bytes)
    }
}

impl Write for Timed<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.stream.set_write_timeout(Some(self.left()?))?;
        self.stream.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

/// Makes the operating system detect a receiver that is gone. By default, it takes
/// about 15 minutes to do so, and never does while nothing is sent.
pub(super) fn watch(stream: &TcpStream) -> io::Result<()> {
    let socket = socket2::SockRef::from(stream);
    let probes = socket2::TcpKeepalive::new()
        .with_time(SILENCE)
        .with_interval(Duration::from_secs(10));
    socket.set_tcp_keepalive(&probes)?;
    #[cfg(any(target_os = "android", target_os = "linux"))]
    socket.set_tcp_user_timeout(Some(SILENCE))?;
    Ok(())
}

impl Connection {
    /// Checks whether the receiver has closed the connection. There's no other sign
    /// of it, because a syslog receiver never replies.
    pub fn health(&mut self) -> Health {
        let look = |stream: &TcpStream, look: &mut dyn FnMut() -> io::Result<Health>| {
            if stream.set_nonblocking(true).is_err() {
                return Health::Broken;
            }
            let found = match look() {
                Ok(found) => found,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => Health::Open,
                Err(_) => Health::Broken,
            };
            if stream.set_nonblocking(false).is_err() {
                return Health::Broken;
            }
            found
        };
        // Data that the receiver sends is discarded, up to this many reads in each
        // check.
        const READS: usize = 64;
        match self {
            #[cfg(unix)]
            Connection::Unix(_) => Health::Open,
            Connection::Tcp(stream) => {
                let mut reads = &*stream;
                let mut bytes = [0; 256];
                look(stream, &mut || {
                    for _ in 0..READS {
                        if reads.read(&mut bytes)? == 0 {
                            return Ok(Health::Ended);
                        }
                    }
                    Ok(Health::Open)
                })
            }
            #[cfg(feature = "syslog-tls")]
            Connection::Tls(encrypted) => {
                let Encrypted { session, stream } = &mut **encrypted;
                let mut reads = &*stream;
                look(stream, &mut || {
                    for _ in 0..READS {
                        if session.read_tls(&mut reads)? == 0 {
                            return Ok(Health::Ended);
                        }
                        let state = session.process_new_packets().map_err(io::Error::other)?;
                        if state.peer_has_closed() {
                            return Ok(Health::Ended);
                        }
                        let mut plain = [0; 256];
                        while session.reader().read(&mut plain).is_ok_and(|read| read > 0) {}
                    }
                    Ok(Health::Open)
                })
            }
        }
    }

    /// Returns whether the receiver keeps the connection open for this time.
    pub fn stays_open(&mut self, time: Duration) -> bool {
        let end = after(time);
        loop {
            if self.health() != Health::Open {
                return false;
            }
            if Instant::now() >= end {
                return true;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// Writes all bytes before `end`. After an error, it isn't known how many bytes
    /// arrived. Does nothing for a Unix socket, which is written to in
    /// `send_datagrams`.
    pub fn write(&mut self, bytes: &[u8], end: Instant) -> io::Result<()> {
        match self {
            #[cfg(feature = "syslog-tls")]
            Connection::Tls(encrypted) => {
                let Encrypted { session, stream } = &mut **encrypted;
                let mut timed = Timed { stream, end };
                let mut stream = rustls::Stream::new(session, &mut timed);
                stream.write_all(bytes)?;
                stream.flush()
            }
            Connection::Tcp(stream) => Timed { stream, end }.write_all(bytes),
            #[cfg(unix)]
            Connection::Unix(_) => Ok(()),
        }
    }

    /// Tells the receiver that no more data follows, and gives it up to 500 ms to
    /// read the rest. If the connection were dropped at once, data on its way could
    /// be lost. Returns whether the connection broke during that time.
    pub fn close(self) -> bool {
        let end = after(Duration::from_millis(500));
        let stream = match self {
            #[cfg(feature = "syslog-tls")]
            Connection::Tls(encrypted) => {
                let Encrypted {
                    mut session,
                    stream,
                } = *encrypted;
                session.send_close_notify();
                let mut timed = Timed {
                    stream: &stream,
                    end,
                };
                let _ = rustls::Stream::new(&mut session, &mut timed).flush();
                stream
            }
            Connection::Tcp(stream) => stream,
            #[cfg(unix)]
            Connection::Unix(_) => return false,
        };
        let _ = stream.shutdown(Shutdown::Write);
        let mut timed = Timed {
            stream: &stream,
            end,
        };
        let mut bytes = [0; 256];
        loop {
            match timed.read(&mut bytes) {
                Ok(0) => return false,
                Ok(_) => {}
                Err(error) => {
                    // Many receivers leave their side open, so a missing reply
                    // doesn't count as a broken connection.
                    return !matches!(
                        error.kind(),
                        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                    );
                }
            }
        }
    }
}
