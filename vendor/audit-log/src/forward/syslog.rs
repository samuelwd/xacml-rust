//! Syslog: RFC 5424 messages over TLS (RFC 5425), TCP (RFC 6587, octet counting),
//! or a Unix socket.

mod doubt;

use std::collections::VecDeque;
use std::io;
use std::net::{TcpStream, ToSocketAddrs as _};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use self::doubt::Suspect;
use super::address::{Forbidden, may_receive};
use super::connection::{Connection, Health, watch};
#[cfg(feature = "syslog-tls")]
use super::connection::{Encrypted, Timed};
#[cfg(feature = "syslog-tls")]
use super::tls::Tls;
use crate::time::after;
use crate::{Delivery, Fate, Format, Item, Service, Severity, Transport, Trouble};

/// A syslog receiver, such as rsyslog, syslog-ng, QRadar, or ArcSight.
///
/// Each record is one RFC 5424 message, with the type of its event as MSGID (cut to 32 characters).
/// With [`Format::Json`](crate::Format::Json) and the other JSON formats, a message is plain ASCII.
///
/// Syslog has no confirmation, so a record counts as sent once the operating system has it.
/// When a connection breaks, its records from the last 5 minutes are sent again over the next
/// one, because they may not have arrived. This covers up to 4 MiB, and at least the last
/// batch. A receiver can recognize the copies by the ID in the record. Older records and those
/// beyond this limit can be lost without a trace. So can records that were on their way when
/// the application ended, even with a spool. A connection counts as broken if the receiver's system
/// leaves data unacknowledged for 30 seconds (on Linux).
///
/// If the receiver closes several connections in a row right after data was sent, the messages
/// are sent in smaller and smaller parts until the messages that cause this are found. Those are
/// retried over a separate connection. A message is given up and counted as dropped after it has
/// failed alone eight times, if other messages arrived after each failure. No message is given up
/// during an outage. Messages that are still being retried at the shutdown count as dropped too.
/// During this search, a request can take up to about two seconds, even if the
/// [`timeout`](crate::Destination::timeout) is shorter.
///
/// ```
/// use audit_log::{Destination, Syslog};
///
/// # #[cfg(feature = "syslog-tls")]
/// let siem = Destination::syslog(Syslog::tls("siem.example.com:6514").ca_file("/etc/ssl/siem-ca.pem"));
/// let local = Destination::syslog(Syslog::unix("/run/collector/audit.sock")).name("collector");
/// ```
#[derive(Debug, Clone)]
#[must_use = "a syslog receiver is used once it's in a destination"]
pub struct Syslog {
    to: To,
    facility: u8,
    longest: usize,
    app: Option<String>,
    host: Option<String>,
    #[cfg(feature = "syslog-tls")]
    name: Option<String>,
    #[cfg(feature = "syslog-tls")]
    tls: Tls,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum To {
    #[cfg(feature = "syslog-tls")]
    Tls(String),
    Tcp(String),
    #[cfg_attr(not(unix), expect(dead_code, reason = "there are no such sockets"))]
    Unix(PathBuf),
}

impl Syslog {
    fn new(to: To) -> Self {
        Syslog {
            to,
            facility: 13,
            longest: 8000,
            app: None,
            host: None,
            #[cfg(feature = "syslog-tls")]
            name: None,
            #[cfg(feature = "syslog-tls")]
            tls: Tls::default(),
        }
    }

    /// Sends over TLS to `<host>:<port>`, usually port 6514. The server's certificate must be valid
    /// for the host.
    #[cfg(feature = "syslog-tls")]
    pub fn tls(address: impl Into<String>) -> Self {
        Self::new(To::Tls(address.into()))
    }

    /// Sends over TCP to `<host>:<port>`, usually port 601. Anyone on the network path can read and
    /// change the records, so only use it on this machine or in a trusted network.
    pub fn tcp(address: impl Into<String>) -> Self {
        Self::new(To::Tcp(address.into()))
    }

    /// Sends to the datagram socket of a collector on this machine that accepts RFC 5424.
    #[cfg(unix)]
    pub fn unix(path: impl Into<PathBuf>) -> Self {
        Self::new(To::Unix(path.into()))
    }

    /// Sets the facility, from 0 to 23 (13, log audit, by default).
    pub fn facility(mut self, facility: u8) -> Self {
        self.facility = facility.min(23);
        self
    }

    /// Sets the longest message in bytes, including its header (8,000 by default, from 2,048 to 2
    /// MiB). A longer record loses parts, as with
    /// [`Builder::longest_record`](crate::Builder::longest_record), and lists them in its `cut`.
    ///
    /// The receiver must accept messages of this length. rsyslog accepts 8,096 bytes unless its
    /// `maxMessageSize` is changed, and syslog-ng 64 KiB (`log-msg-size()`). A receiver that gets a
    /// longer message cuts it, and may read the rest as another message, or closes the connection.
    pub fn longest_message(mut self, bytes: usize) -> Self {
        self.longest = bytes.clamp(2048, 2 << 20);
        self
    }

    /// Returns the length of the longest record that fits with any header.
    pub(crate) fn longest_record(&self) -> usize {
        self.longest - LONGEST_HEADER
    }

    /// Sets the APP-NAME (the name of the service by default).
    pub fn app_name(mut self, name: impl Into<String>) -> Self {
        self.app = Some(name.into());
        self
    }

    /// Sets the HOSTNAME (the host of the service by default).
    pub fn hostname(mut self, name: impl Into<String>) -> Self {
        self.host = Some(name.into());
        self
    }

    /// Sets the name for which the server's certificate must be valid, if it isn't the host in the
    /// address.
    #[cfg(feature = "syslog-tls")]
    pub fn server_name(mut self, name: impl Into<String>) -> Self {
        self.name = Some(name.into());
        self
    }

    /// Trusts the certificates in a PEM file instead of those that the system trusts. The file is
    /// read again for each connection.
    #[cfg(feature = "syslog-tls")]
    pub fn ca_file(mut self, path: impl Into<PathBuf>) -> Self {
        self.tls.ca = Some(path.into());
        self
    }

    /// Presents a client certificate. The first PEM file has the certificate, followed by those of
    /// its issuers. The second has the private key. Both are read again for each connection.
    #[cfg(feature = "syslog-tls")]
    pub fn client_certificate(
        mut self,
        certificate: impl Into<PathBuf>,
        key: impl Into<PathBuf>,
    ) -> Self {
        self.tls.identity = Some((certificate.into(), key.into()));
        self
    }
}

/// More than the longest header: the priority (5 bytes), the version, the time (27), HOSTNAME
/// (255), APP-NAME (48), PROCID (10), MSGID (32), and the separators.
const LONGEST_HEADER: usize = 400;

/// Messages that were sent over the connection, and may be lost if it breaks.
struct Sent {
    frames: Vec<u8>,
    /// The positions in `frames` where the messages end.
    ends: Vec<usize>,
    at: Instant,
    /// Whether the messages were already sent over an earlier connection too.
    twice: bool,
    /// Whether the connection stayed open after the messages were sent.
    stood: bool,
}

impl Sent {
    /// Removes the second half of the messages, and returns it.
    fn split(&mut self) -> Option<Sent> {
        let half = self.ends.len() / 2;
        let at = *self.ends.get(half.checked_sub(1)?)?;
        let ends = self.ends.split_off(half);
        Some(Sent {
            frames: self.frames.split_off(at),
            ends: ends.into_iter().map(|end| end - at).collect(),
            at: self.at,
            twice: self.twice,
            stood: false,
        })
    }
}

/// After this many connections in a row that ended right after data was sent, the sender searches
/// for the message that causes this.
const SOON: u32 = 2;
/// How long a connection must stay open after a message to show that the message doesn't end it.
const PROOF: Duration = Duration::from_millis(500);
/// How long a call can take at least while the sender searches for the message that ends
/// connections or retries those that failed alone. Each step waits for [`PROOF`], so with a shorter
/// timeout, no step would ever begin.
const SEARCH: Duration = Duration::from_millis(1500);

/// The most bytes that are kept to be sent again, and how long they're kept. The last batch is kept
/// even if it alone has more bytes.
const KEPT: usize = 4 << 20;
const KEPT_FOR: Duration = Duration::from_secs(300);
pub(crate) struct Sender {
    settings: Syslog,
    /// The HOSTNAME, APP-NAME, and PROCID, which come between the time and the type.
    middle: String,
    connection: Option<Connection>,
    /// The messages that may have to be sent again, the oldest first.
    sent: VecDeque<Sent>,
    /// The index in `sent` from which messages must be sent again, over the current or the next
    /// connection.
    again: Option<usize>,
    /// When to try again while there are no new records, and the wait before that attempt.
    pause: Option<(Instant, Duration)>,
    /// How many connections in a row ended right after data was sent.
    ended: u32,
    /// Whether the sender is searching for the message that ends connections.
    searching: bool,
    /// Whether the last attempt made progress in the search.
    further: bool,
    /// The messages that failed alone.
    suspects: Vec<Suspect>,
    /// How many of the suspects to send at once.
    at_once: usize,
    /// The number of records that were reported as taken and have been given up since.
    lost: u64,
    /// The longest timeout of a call so far. It's the configured one, unless the log was already
    /// shutting down at the first call.
    timeout: Duration,
}

/// Returns a field of the header: printable ASCII without spaces, or `-` if the text is empty.
fn field(text: &str, longest: usize) -> String {
    let field: String = text
        .chars()
        .map(|c| if c.is_ascii_graphic() { c } else { '_' })
        .take(longest)
        .collect();
    if field.is_empty() {
        "-".to_owned()
    } else {
        field
    }
}

fn io_trouble(error: &io::Error) -> Trouble {
    #[cfg(feature = "syslog-tls")]
    if error
        .get_ref()
        .is_some_and(|inner| inner.is::<rustls::Error>())
    {
        return Trouble::Tls;
    }
    match error.kind() {
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => Trouble::Timeout,
        _ => Trouble::Connect,
    }
}

impl Sender {
    pub fn new(settings: Syslog) -> Self {
        Sender {
            settings,
            middle: String::new(),
            connection: None,
            sent: VecDeque::new(),
            again: None,
            pause: None,
            ended: 0,
            searching: false,
            further: false,
            suspects: Vec::new(),
            at_once: 1,
            lost: 0,
            timeout: Duration::ZERO,
        }
    }

    /// Returns whether connections end early, or messages that failed alone are retried.
    fn is_careful(&self) -> bool {
        self.ended > 0 || self.searching || !self.suspects.is_empty()
    }

    /// Returns when a call with this timeout must end. If the configured timeout is too short for
    /// a search, that's up to [`SEARCH`] from now. If only the shutdown makes the timeout short, it
    /// isn't extended, so that the last records don't have to wait for a search.
    fn end(&mut self, timeout: Duration) -> Instant {
        self.timeout = self.timeout.max(timeout);
        let extends = self.timeout < SEARCH && self.is_careful();
        after(if extends { SEARCH } else { timeout })
    }

    pub(crate) fn message(&self, item: &Item, out: &mut Vec<u8>) {
        let severity = match item.severity() {
            Severity::Info => 6,
            Severity::Low => 5,
            Severity::Medium => 4,
            Severity::High => 3,
        };
        let priority = u32::from(self.settings.facility) * 8 + severity;
        let (time, middle, kind) = (
            crate::time::rfc3339(item.time()),
            &self.middle,
            field(item.kind(), 32),
        );
        // There's no structured data, because the record has everything.
        out.extend_from_slice(format!("<{priority}>1 {time} {middle} {kind} - ").as_bytes());
        out.extend_from_slice(item.bytes());
    }

    fn connect(&self, timeout: Duration) -> Result<Connection, Trouble> {
        let address = match &self.settings.to {
            #[cfg(unix)]
            To::Unix(path) => {
                let connect = || {
                    let socket = std::os::unix::net::UnixDatagram::unbound()?;
                    socket.connect(path)?;
                    socket.set_write_timeout(Some(timeout.max(Duration::from_millis(1))))?;
                    io::Result::Ok(Connection::Unix(socket))
                };
                return connect().map_err(|error| io_trouble(&error));
            }
            #[cfg(not(unix))]
            To::Unix(_) => return Err(Trouble::Settings),
            #[cfg(feature = "syslog-tls")]
            To::Tls(address) => address,
            To::Tcp(address) => address,
        };
        let end = after(timeout);
        let mut trouble = Trouble::Connect;
        for address in address.to_socket_addrs().map_err(|_| Trouble::Connect)? {
            if !may_receive(address.ip()) {
                trouble = Trouble::Settings;
                continue;
            }
            let left = end
                .saturating_duration_since(Instant::now())
                .max(Duration::from_millis(1));
            let stream = match TcpStream::connect_timeout(&address, left) {
                Ok(stream) => stream,
                Err(error) => {
                    trouble = io_trouble(&error);
                    continue;
                }
            };
            let ready = stream
                .set_nodelay(true)
                .and_then(|()| watch(&stream))
                .map_err(|error| io_trouble(&error));
            ready?;
            #[cfg(feature = "syslog-tls")]
            if matches!(self.settings.to, To::Tls(_)) {
                return self.shake_hands(stream, end);
            }
            return Ok(Connection::Tcp(stream));
        }
        Err(trouble)
    }

    #[cfg(feature = "syslog-tls")]
    fn server_name(&self) -> Option<rustls::pki_types::ServerName<'static>> {
        let To::Tls(address) = &self.settings.to else {
            return None;
        };
        let host = address.rsplit_once(':')?.0.trim_matches(['[', ']']);
        self.settings
            .name
            .as_deref()
            .unwrap_or(host)
            .to_owned()
            .try_into()
            .ok()
    }

    #[cfg(feature = "syslog-tls")]
    fn shake_hands(&self, stream: TcpStream, end: Instant) -> Result<Connection, Trouble> {
        let config = self
            .settings
            .tls
            .config()
            .map_err(|error| error.trouble())?;
        let name = self.server_name().ok_or(Trouble::Settings)?;
        let mut session = rustls::ClientConnection::new(std::sync::Arc::new(config), name)
            .map_err(|_| Trouble::Tls)?;
        let mut timed = Timed {
            stream: &stream,
            end,
        };
        while session.is_handshaking() {
            session
                .complete_io(&mut timed)
                .map_err(|error| io_trouble(&error))?;
        }
        Ok(Connection::Tls(Box::new(Encrypted { session, stream })))
    }

    /// Checks the state of the connection.
    fn look(&mut self) {
        match self.connection.as_mut().map(Connection::health) {
            None => {}
            Some(Health::Open) => {
                let last = self.sent.back();
                let stood = last.is_none_or(|sent| sent.at.elapsed() >= PROOF);
                if stood && self.again.is_none() {
                    self.ended = 0;
                }
                let over_it = self.again.unwrap_or(self.sent.len());
                for sent in self.sent.iter_mut().take(over_it) {
                    sent.stood |= sent.at.elapsed() >= PROOF;
                }
            }
            Some(Health::Broken) => self.lose(false),
            Some(Health::Ended) => {
                // Data that is sent while the receiver closes the connection is lost without an
                // error.
                let just_sent = self.sent.back();
                let clean =
                    just_sent.is_some_and(|sent| sent.at.elapsed() >= Duration::from_secs(1));
                self.lose(clean);
            }
        }
    }

    /// Discards the connection, and marks its messages to be sent again. If the receiver closed it
    /// cleanly, messages that were already sent twice are left out. Otherwise, a receiver that
    /// closes each connection after a while would get the same records again and again.
    fn lose(&mut self, clean: bool) {
        self.connection = None;
        self.ended = if clean { 0 } else { self.ended + 1 };
        if clean {
            self.sent.retain(|sent| !sent.twice);
        }
        self.again = (!self.sent.is_empty()).then_some(0);
    }

    /// Discards messages that have probably arrived, or that exceed the limit.
    fn trim(&mut self) {
        if self.again.is_some() {
            return;
        }
        let mut bytes: usize = self.sent.iter().map(|sent| sent.frames.len()).sum();
        while let Some(first) = self.sent.front()
            && ((bytes > KEPT && self.sent.len() > 1) || first.at.elapsed() > KEPT_FOR)
        {
            bytes -= first.frames.len();
            self.sent.pop_front();
        }
    }

    /// Makes sure that there's a connection, and sends the messages that may have been lost over
    /// it.
    fn ready(&mut self, timeout: Duration, end: Instant) -> Result<(), Trouble> {
        self.look();
        if self.connection.is_none() {
            self.connection = Some(self.connect(timeout)?);
        }
        // A search begins after several connections in a row ended early, if there are messages to
        // send again. Only a completed search ends it.
        self.searching |= self.ended >= SOON && self.again.is_some();
        if self.searching {
            self.find_fault(timeout, end)?;
        }
        self.try_suspects(timeout, end);
        let mut first = true;
        let resent = self.again.is_some();
        while let Some(index) = self.again {
            let (Some(sent), Some(connection)) =
                (self.sent.get_mut(index), self.connection.as_mut())
            else {
                self.again = None;
                break;
            };
            if !first && end.saturating_duration_since(Instant::now()) < timeout / 2 {
                // The remaining messages are sent at the next attempt, over the same connection.
                return Err(Trouble::Timeout);
            }
            first = false;
            if let Err(error) = connection.write(&sent.frames, end) {
                self.lose(false);
                return Err(io_trouble(&error));
            }
            (sent.at, sent.twice) = (Instant::now(), true);
            self.again = Some(index + 1);
        }
        // After an early end, waits until the connection has stayed open after the old messages. If
        // it then ends after new records, those are probably the cause.
        if resent && self.ended > 0 {
            let open = self.connection.as_mut();
            if !open.is_some_and(|connection| connection.stays_open(PROOF)) {
                self.lose(false);
                return Err(Trouble::Connect);
            }
            for sent in &mut self.sent {
                sent.stood = true;
            }
            self.proved();
        }
        Ok(())
    }
}

impl Transport for Sender {
    fn prepare(&mut self, service: &Service, _: Format) -> Result<(), String> {
        let host = self.settings.host.as_deref().unwrap_or(service.hostname());
        let app = self.settings.app.as_deref().unwrap_or(service.name());
        self.middle = format!(
            "{} {} {}",
            field(host, 255),
            field(app, 48),
            std::process::id()
        );
        #[cfg(feature = "syslog-tls")]
        if matches!(self.settings.to, To::Tls(_)) {
            self.server_name()
                .ok_or("its address isn't <host>:<port>")?;
            self.settings
                .tls
                .config()
                .map_err(|error| error.to_string())?;
        }
        let address = match &self.settings.to {
            #[cfg(feature = "syslog-tls")]
            To::Tls(address) => address,
            To::Tcp(address) => address,
            To::Unix(_) => return Ok(()),
        };
        let parts = address
            .rsplit_once(':')
            .filter(|(host, port)| !host.is_empty() && port.parse::<u16>().is_ok());
        let (host, _) = parts.ok_or("its address isn't <host>:<port>")?;
        if host
            .trim_matches(['[', ']'])
            .parse()
            .is_ok_and(|ip| !may_receive(ip))
        {
            return Err(Forbidden.to_string());
        }
        Ok(())
    }

    fn send(&mut self, items: &[Item], timeout: Duration) -> Delivery {
        self.pause = None;
        self.look();
        let careful = self.is_careful();
        let end = self.end(timeout);
        if let Err(trouble) = self.ready(timeout, end) {
            return Delivery::Again(trouble, None);
        }
        #[cfg(unix)]
        if let Some(Connection::Unix(_)) = self.connection {
            return self.send_datagrams(items);
        }
        let mut frames =
            Vec::with_capacity(items.iter().map(|item| item.bytes().len() + 160).sum());
        let (mut ends, mut fates) = (Vec::new(), Vec::new());
        let mut message = Vec::new();
        for item in items {
            message.clear();
            self.message(item, &mut message);
            // The record comes from a spool that was filled with other settings.
            if message.len() > self.settings.longest {
                fates.push(Fate::Refused);
                continue;
            }
            frames.extend_from_slice(format!("{} ", message.len()).as_bytes());
            frames.extend_from_slice(&message);
            ends.push(frames.len());
            fates.push(Fate::Taken);
        }
        if ends.is_empty() {
            return Delivery::Each(fates);
        }
        let Some(connection) = &mut self.connection else {
            return Delivery::Again(Trouble::Connect, None);
        };
        if let Err(error) = connection.write(&frames, end) {
            self.lose(false);
            return Delivery::Again(io_trouble(&error), None);
        }
        if careful {
            // The records count as taken once the connection has stayed open. If it doesn't, the
            // delivery thread finds the record that causes this.
            if !connection.stays_open(PROOF) {
                (self.connection, self.ended) = (None, 1);
                return Delivery::Failed(Trouble::Connect);
            }
            self.proved();
        }
        self.sent.push_back(Sent {
            frames,
            ends,
            at: Instant::now(),
            twice: false,
            stood: careful,
        });
        self.trim();
        Delivery::Each(fates)
    }

    fn idle(&mut self, timeout: Duration) -> Result<(), Trouble> {
        self.look();
        self.trim();
        if self.again.is_none() && !self.has_due() {
            return Ok(());
        }
        let now = Instant::now();
        let wait = match self.pause {
            Some((until, _)) if now < until => return Ok(()),
            Some((_, wait)) => (wait * 2).min(Duration::from_secs(30)),
            None => Duration::from_secs(1),
        };
        self.further = false;
        let end = self.end(timeout);
        let ready = self.ready(timeout, end);
        let waits = ready.is_err() && !self.further;
        self.pause = waits.then(|| (after(wait), wait));
        ready
    }

    fn lost(&mut self) -> u64 {
        std::mem::take(&mut self.lost)
    }

    fn lost_at_the_end(&mut self) -> u64 {
        // The last attempt failed for each of these messages.
        self.suspects.drain(..).count() as u64 + self.lost()
    }
}

impl Sender {
    #[cfg(unix)]
    fn send_datagrams(&mut self, items: &[Item]) -> Delivery {
        let mut fates = Vec::with_capacity(items.len());
        for item in items {
            let mut message = Vec::with_capacity(item.bytes().len() + 128);
            self.message(item, &mut message);
            if message.len() > self.settings.longest {
                fates.push(Fate::Refused);
                continue;
            }
            let Some(Connection::Unix(socket)) = &self.connection else {
                return Delivery::Again(Trouble::Connect, None);
            };
            match socket.send(&message) {
                Ok(_) => fates.push(Fate::Taken),
                // The message is longer than the socket will ever accept.
                Err(error) if error.raw_os_error() == Some(libc::EMSGSIZE) => {
                    fates.push(Fate::Refused);
                }
                Err(error) => {
                    // A restarted collector has a new socket. The records without a fate are sent
                    // again.
                    self.connection = None;
                    if fates.is_empty() {
                        return Delivery::Again(io_trouble(&error), None);
                    }
                    break;
                }
            }
        }
        Delivery::Each(fates)
    }
}

impl Drop for Sender {
    fn drop(&mut self) {
        self.look();
        if self
            .connection
            .take()
            .is_some_and(|connection| connection.close())
        {
            self.lose(false);
        }
        // There's only a short last attempt, because no later one is possible.
        let timeout = Duration::from_secs(1);
        if self.again.is_some()
            && self.ready(timeout, after(timeout)).is_ok()
            && let Some(connection) = self.connection.take()
        {
            connection.close();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_fields() {
        assert_eq!(field("node 1\n<x>é", 48), "node_1_<x>_");
        assert_eq!(
            (field("", 3), field("abcdef", 3)),
            ("-".to_owned(), "abc".to_owned())
        );
    }

    /// Creates a sender that sent batches with these numbers of bytes, in messages of 10 bytes
    /// each.
    fn sent(batches: &[usize]) -> Sender {
        let mut sender = Sender::new(Syslog::tcp("127.0.0.1:1"));
        for bytes in batches {
            sender.sent.push_back(Sent {
                frames: vec![0; *bytes],
                ends: (10..=*bytes).step_by(10).collect(),
                at: Instant::now(),
                twice: false,
                stood: false,
            });
        }
        sender
    }

    fn sizes(sender: &Sender) -> Vec<usize> {
        sender.sent.iter().map(|sent| sent.frames.len()).collect()
    }

    #[test]
    fn what_is_kept_to_be_sent_again_has_bounds() {
        // The oldest batches are discarded above 4 MiB, but never the last batch.
        let mut sender = sent(&[3 << 20, 2 << 20, 1 << 20]);
        sender.trim();
        assert_eq!(sizes(&sender), [2 << 20, 1 << 20]);
        let mut sender = sent(&[10, 5 << 20]);
        sender.trim();
        assert_eq!(sizes(&sender), [5 << 20]);
        // Nothing is discarded while the messages must be sent again.
        let mut sender = sent(&[3 << 20, 2 << 20]);
        sender.again = Some(0);
        sender.trim();
        assert_eq!(sender.sent.len(), 2);
        // Batches are also discarded after the time limit.
        let mut sender = sent(&[10, 20]);
        if let Some(old) = Instant::now().checked_sub(KEPT_FOR + PROOF) {
            sender.sent[0].at = old;
            sender.trim();
            assert_eq!(sizes(&sender), [20]);
        }
    }

    #[test]
    fn what_went_over_two_connections_in_good_order_is_not_sent_again() {
        let mut sender = sent(&[10, 20]);
        sender.sent[0].twice = true;
        sender.lose(true);
        assert_eq!((sizes(&sender), sender.again), (vec![20], Some(0)));
        // After a broken connection, it isn't known which messages arrived.
        let mut sender = sent(&[10, 20]);
        sender.sent[0].twice = true;
        sender.lose(false);
        assert_eq!(sizes(&sender), [10, 20]);
    }

    #[test]
    fn a_batch_splits_between_its_messages() {
        let mut sent = sent(&[50]).sent.remove(0).unwrap();
        let rest = sent.split().unwrap();
        assert_eq!((sent.frames.len(), &sent.ends[..]), (20, &[10, 20][..]));
        assert_eq!((rest.frames.len(), &rest.ends[..]), (30, &[10, 20, 30][..]));
        let mut one = sent.split().unwrap();
        assert!(one.split().is_none());
    }
}
