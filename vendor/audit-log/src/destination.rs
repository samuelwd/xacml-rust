//! Where records go, and the queue and thread that each destination has.

use std::collections::VecDeque;
use std::io::{self, Write};
use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime};

use crate::file::{FileSink, LogFile};
use crate::json::Charset;
use crate::record::Record;
use crate::sink::{Sink, Stdout, WriterSink};
use crate::status::{State, hold};
use crate::time::after;
use crate::{Format, RecordId, Refused, Severity, Text, Trace};

/// What happens when a destination can't keep up.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum OnFull {
    /// New records are dropped and counted. Once there's room, a record of the type
    /// `audit_log.records.drop` says how many.
    #[default]
    Drop,
    /// [`Logger::record`](crate::Logger::record) returns an error, so that the
    /// application can stop: a server answers with an error and no decision.
    Stop,
}

/// A record on its way to a destination, in the destination's format.
#[derive(Clone)]
pub struct Item {
    pub(crate) id: RecordId,
    pub(crate) kind: Text,
    pub(crate) time: SystemTime,
    pub(crate) severity: Severity,
    pub(crate) trace: Option<Trace>,
    pub(crate) bytes: Arc<[u8]>,
    pub(crate) ack: Option<Arc<Ack>>,
    /// Whether a place was reserved for it in [`State::promised`].
    pub(crate) promised: bool,
    /// The dropped records that this one tells of.
    pub(crate) tells: u64,
}

impl Item {
    pub(crate) fn new(record: &Record, bytes: Arc<[u8]>) -> Self {
        let Record {
            id,
            time,
            severity,
            trace,
            ..
        } = *record;
        Item {
            id,
            kind: record.kind.clone(),
            time,
            severity,
            trace,
            bytes,
            ack: None,
            promised: false,
            tells: 0,
        }
    }

    /// The ID of the record.
    #[must_use]
    pub fn id(&self) -> RecordId {
        self.id
    }

    /// The type of its event.
    #[must_use]
    pub fn kind(&self) -> &str {
        self.kind.as_str()
    }

    /// When the event happened.
    #[must_use]
    pub fn time(&self) -> SystemTime {
        self.time
    }

    /// The severity of its type.
    #[must_use]
    pub fn severity(&self) -> Severity {
        self.severity
    }

    /// The trace that it belongs to.
    #[must_use]
    pub fn trace(&self) -> Option<Trace> {
        self.trace
    }

    /// The record on one line, without a line break.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Its bytes in a batch, with what stands between it and the next.
    pub(crate) fn size(&self) -> usize {
        self.bytes.len() + 1
    }

    /// Says what became of the record at its destination.
    pub(crate) fn settle(&self, state: &State, end: End) {
        if self.tells > 0 {
            state.telling.fetch_sub(self.tells, Ordering::Relaxed);
        }
        if self.promised {
            state
                .promised_bytes
                .fetch_sub(self.bytes.len(), Ordering::SeqCst);
            state.promised.fetch_sub(1, Ordering::SeqCst);
        }
        if let Some(ack) = &self.ack {
            ack.one(end);
        }
    }
}

/// What became of a record at one destination.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum End {
    /// It's as safe there as the settings say.
    Kept,
    /// It found no room.
    Dropped,
    /// It's written but not safe, or the receiver refused it.
    Lost,
    /// The destination's format has no form for it.
    Skipped,
}

/// Lets a caller wait until every destination that can say so has kept a record.
pub(crate) struct Ack {
    said: Mutex<Said>,
    changed: Condvar,
}

struct Said {
    /// How many destinations haven't said.
    left: usize,
    kept: bool,
    failed: Option<Refused>,
}

impl Ack {
    pub fn new(destinations: usize) -> Self {
        Ack {
            said: Mutex::new(Said {
                left: destinations,
                kept: false,
                failed: None,
            }),
            changed: Condvar::new(),
        }
    }

    fn one(&self, end: End) {
        let mut said = hold(&self.said);
        said.left = said.left.saturating_sub(1);
        match end {
            End::Kept => said.kept = true,
            End::Dropped => said.failed = Some(Refused::Dropped),
            End::Lost => said.failed = Some(Refused::Unwritable),
            End::Skipped => {}
        }
        if said.left == 0 || said.failed.is_some() {
            self.changed.notify_all();
        }
    }

    pub fn wait(&self, timeout: Duration) -> Result<(), Refused> {
        let said = hold(&self.said);
        let open = |said: &mut Said| said.left > 0 && said.failed.is_none();
        let waited = self.changed.wait_timeout_while(said, timeout, open);
        let said = waited.unwrap_or_else(std::sync::PoisonError::into_inner).0;
        match said.failed {
            Some(failed) => Err(failed),
            None if said.left > 0 => Err(Refused::Late),
            // Without this, a record that no destination was asked about would count as kept.
            None if !said.kept => Err(Refused::Unconfirmed),
            None => Ok(()),
        }
    }
}

/// The records that wait for a destination.
pub(crate) struct Queue {
    waiting: Mutex<Waiting>,
    changed: Condvar,
    most: usize,
    most_bytes: usize,
}

/// How many places are kept for the records that tell what was dropped.
const NOTICES: usize = 4;

#[derive(Default)]
struct Waiting {
    items: VecDeque<Item>,
    bytes: usize,
    /// Records that were taken out and that [`Queue::done`] wasn't told of.
    in_hand: usize,
    /// No more will come. What waits is to be written until then.
    until: Option<Instant>,
}

impl Queue {
    pub fn new(most: usize, most_bytes: usize) -> Self {
        Queue {
            waiting: Mutex::default(),
            changed: Condvar::new(),
            most,
            most_bytes,
        }
    }

    /// Adds a record. One whose place was promised always gets in. It comes back if
    /// there's no room.
    #[expect(clippy::result_large_err, reason = "it comes back as it went in")]
    pub fn push(&self, item: Item) -> Result<(), Item> {
        let waiting = hold(&self.waiting);
        let full =
            waiting.items.len() >= self.most || waiting.bytes + item.bytes.len() > self.most_bytes;
        if full && !item.promised {
            return Err(item);
        }
        self.add(waiting, item);
        Ok(())
    }

    /// Adds a record that tells what was dropped, also if there's no room for others: a flood
    /// can't hide its own drops. `count` runs before anybody can take it. `false` if the
    /// last ones still wait.
    pub fn push_notice(&self, item: Item, last: bool, count: impl FnOnce()) -> bool {
        let waiting = hold(&self.waiting);
        if waiting.items.len() >= self.most + NOTICES && !last {
            return false;
        }
        count();
        self.add(waiting, item);
        true
    }

    /// Adds the last record of all, also if there's no room.
    pub fn push_last(&self, item: Item) {
        self.add(hold(&self.waiting), item);
    }

    fn add(&self, mut waiting: MutexGuard<'_, Waiting>, item: Item) {
        waiting.bytes += item.bytes.len();
        waiting.items.push_back(item);
        drop(waiting);
        self.changed.notify_one();
    }

    /// Says that some of the records that were taken out are settled, or lie elsewhere,
    /// and counts them there, so that [`Queue::waiting`] never sees them twice.
    pub fn done(&self, records: usize, count: impl FnOnce()) {
        let mut waiting = hold(&self.waiting);
        waiting.in_hand = waiting.in_hand.saturating_sub(records);
        count();
    }

    /// Takes the next records, or none if none come in this time.
    pub fn pop(&self, most: usize, most_bytes: usize, timeout: Duration) -> Vec<Item> {
        // One alone is taken whatever its size.
        self.take(most, most_bytes, 1, timeout).unwrap_or_default()
    }

    /// The same, or `None` if the next record is there and has more bytes.
    #[cfg(feature = "forward")]
    pub fn pop_if_fits(
        &self,
        most: usize,
        most_bytes: usize,
        timeout: Duration,
    ) -> Option<Vec<Item>> {
        self.take(most, most_bytes, 0, timeout)
    }

    fn take(
        &self,
        most: usize,
        most_bytes: usize,
        least: usize,
        timeout: Duration,
    ) -> Option<Vec<Item>> {
        let waiting = hold(&self.waiting);
        let idle = |waiting: &mut Waiting| waiting.items.is_empty() && waiting.until.is_none();
        let waited = self.changed.wait_timeout_while(waiting, timeout, idle);
        let mut waiting = waited.unwrap_or_else(std::sync::PoisonError::into_inner).0;
        let mut bytes = 0;
        let fits = |item: &&Item| {
            bytes += item.size();
            bytes <= most_bytes
        };
        let count = waiting
            .items
            .iter()
            .take(most)
            .take_while(fits)
            .count()
            .max(least)
            .min(waiting.items.len());
        if count == 0 && !waiting.items.is_empty() {
            return None;
        }
        let taken: Vec<Item> = waiting.items.drain(..count).collect();
        waiting.bytes -= taken.iter().map(|item| item.bytes.len()).sum::<usize>();
        waiting.in_hand += taken.len();
        Some(taken)
    }

    pub fn close(&self, until: Instant) {
        hold(&self.waiting).until = Some(until);
        self.changed.notify_all();
    }

    /// Whether the queue is closed and nothing is left in it.
    pub fn is_over(&self) -> bool {
        let waiting = hold(&self.waiting);
        waiting.until.is_some() && waiting.items.is_empty()
    }

    /// Until when the rest is to be written, once the queue is closed.
    pub fn closing(&self) -> Option<Instant> {
        hold(&self.waiting).until
    }

    /// How many records wait, those that were taken out and aren't done among them, the
    /// time of the first one in the queue, and what is counted elsewhere at that moment.
    pub fn waiting<T>(&self, count: impl FnOnce() -> T) -> (usize, Option<SystemTime>, T) {
        let waiting = hold(&self.waiting);
        (
            waiting.items.len() + waiting.in_hand,
            waiting.items.front().map(|item| item.time),
            count(),
        )
    }

    /// Waits, but not longer than the queue may live. `false` once it's over.
    pub fn sleep(&self, time: Duration) -> bool {
        let end = after(time);
        let mut waiting = hold(&self.waiting);
        loop {
            let now = Instant::now();
            if waiting.until.is_some_and(|until| now >= until) {
                return false;
            }
            let Some(left) = end
                .checked_duration_since(now)
                .filter(|left| !left.is_zero())
            else {
                return true;
            };
            let left = waiting.until.map_or(left, |until| left.min(until - now));
            waiting = self
                .changed
                .wait_timeout(waiting, left)
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .0;
        }
    }
}

/// Longer and longer waits between attempts, each a random part shorter so that
/// many senders don't come at once.
pub(crate) struct Backoff {
    first: Duration,
    longest: Duration,
    attempts: u32,
}

impl Backoff {
    pub fn new(first: Duration, longest: Duration) -> Self {
        Backoff {
            first,
            longest,
            attempts: 0,
        }
    }

    pub fn next(&mut self) -> Duration {
        use std::hash::BuildHasher as _;
        let full = self
            .first
            .saturating_mul(1 << self.attempts.min(16))
            .min(self.longest);
        self.attempts = self.attempts.saturating_add(1);
        let random = std::hash::RandomState::new().hash_one(self.attempts) % 512;
        full / 1024 * (512 + u32::try_from(random).unwrap_or_default())
    }

    pub fn reset(&mut self) {
        self.attempts = 0;
    }
}

pub(crate) enum Kind {
    Stdout,
    Writer(Box<dyn Write + Send>),
    File(LogFile),
    #[cfg(feature = "forward")]
    Remote(Box<crate::forward::Remote>),
}

/// A place that records go to. Each has its own format, queue, and thread, so that
/// one that is slow or dead holds up no other.
#[must_use = "a destination gets records once it's given to a builder"]
pub struct Destination {
    pub(crate) name: String,
    pub(crate) format: Format,
    pub(crate) charset: Charset,
    pub(crate) on_full: OnFull,
    pub(crate) queue: usize,
    pub(crate) queue_bytes: usize,
    pub(crate) kind: Kind,
    /// The longest record in its format, if it has a limit of its own.
    pub(crate) longest: Option<usize>,
    /// A setting of a remote destination on one that isn't.
    pub(crate) misused: bool,
}

impl Destination {
    pub(crate) fn new(name: &str, kind: Kind) -> Self {
        Destination {
            name: name.to_owned(),
            format: Format::Json,
            charset: Charset::Utf8,
            on_full: OnFull::Drop,
            queue: 8192,
            queue_bytes: 32 << 20,
            kind,
            longest: None,
            misused: false,
        }
    }

    /// The standard output, one line for each record.
    pub fn stdout() -> Self {
        Self::new("stdout", Kind::Stdout)
    }

    /// A file.
    pub fn file(file: LogFile) -> Self {
        Self::new("file", Kind::File(file))
    }

    /// Any writer, one line for each record. It's called on the destination's own
    /// thread and may block.
    pub fn writer(writer: impl Write + Send + 'static) -> Self {
        Self::new("writer", Kind::Writer(Box::new(writer)))
    }

    /// Sets the name in the status and in records about the log itself. Each
    /// destination of a log needs its own.
    pub fn name(mut self, name: impl Into<String>) -> Self {
        self.name = name.into();
        self
    }

    /// Sets the format ([`Format::Json`] without it, or the one that the
    /// destination asks for).
    pub fn format(mut self, format: Format) -> Self {
        self.format = format;
        self
    }

    /// Sets what happens when it can't keep up ([`OnFull::Drop`] without it).
    pub fn on_full(mut self, on_full: OnFull) -> Self {
        self.on_full = on_full;
        self
    }

    /// Sets how many records (8192 without it) and bytes (32 MiB) can wait in memory.
    /// With [`OnFull::Stop`], events that were taken before the bytes were reached can
    /// come on top.
    pub fn queue(mut self, records: usize, bytes: usize) -> Self {
        self.queue = records.clamp(1, 1 << 20);
        self.queue_bytes = bytes.clamp(1 << 10, 1 << 30);
        self
    }

    /// Changes a setting of a remote destination. One on this machine has none of
    /// them, and `start` says so.
    #[cfg(feature = "forward")]
    fn remote(mut self, change: impl FnOnce(&mut crate::forward::Remote)) -> Self {
        match &mut self.kind {
            Kind::Remote(remote) => change(remote),
            _ => self.misused = true,
        }
        self
    }

    /// Any receiver, by the application's own [`Transport`](crate::Transport).
    #[cfg(feature = "forward")]
    pub fn transport(transport: impl crate::Transport) -> Self {
        Self::new(
            "transport",
            Kind::Remote(Box::new(crate::forward::Remote::new(transport))),
        )
    }

    /// Any HTTP receiver that takes a JSON array of records in a POST request. Every
    /// answer from 200 to 299 means that it has them.
    #[cfg(feature = "http")]
    pub fn http(endpoint: crate::Endpoint) -> Self {
        Self::transport(crate::forward::http::Plain::new(endpoint, true)).name("http")
    }

    /// Any HTTP receiver that takes one record on each line in a POST request
    /// (`application/x-ndjson`), in any format.
    #[cfg(feature = "http")]
    pub fn http_lines(endpoint: crate::Endpoint) -> Self {
        Self::transport(crate::forward::http::Plain::new(endpoint, false)).name("http")
    }

    /// A service that takes OPA's decision logs: a JSON array of events, compressed
    /// with gzip, to `<url>/logs`. The URL is that of the service in OPA's
    /// configuration, with the path before `/logs`.
    /// Its format is [`Format::Opa`], which has only decisions.
    #[cfg(all(feature = "http", feature = "decision"))]
    pub fn opa(endpoint: crate::Endpoint) -> Self {
        Self::transport(crate::forward::http::Plain::opa(endpoint))
            .name("opa")
            .format(Format::Opa)
    }

    /// An Elasticsearch data stream.
    #[cfg(feature = "elasticsearch")]
    pub fn elasticsearch(elasticsearch: crate::Elasticsearch) -> Self {
        let sender = crate::forward::elasticsearch::Sender::new(elasticsearch);
        Self::transport(sender)
            .name("elasticsearch")
            .format(Format::Ecs)
    }

    /// An OpenTelemetry Collector or another receiver of OTLP, at `<url>/v1/logs`,
    /// usually on port 4318. The record is the body of a log record.
    #[cfg(feature = "otlp")]
    pub fn otlp(endpoint: crate::Endpoint) -> Self {
        Self::transport(crate::forward::otlp::Sender::new(endpoint)).name("otlp")
    }

    /// Splunk's HTTP Event Collector.
    #[cfg(feature = "splunk")]
    pub fn splunk(splunk: crate::Splunk) -> Self {
        Self::transport(crate::forward::splunk::Sender::new(splunk)).name("splunk")
    }

    /// A syslog receiver.
    #[cfg(feature = "syslog")]
    pub fn syslog(syslog: crate::Syslog) -> Self {
        let longest = syslog.longest_record();
        let mut destination =
            Self::transport(crate::forward::syslog::Sender::new(syslog)).name("syslog");
        destination.longest = Some(longest);
        destination.charset = Charset::Ascii;
        destination
    }

    /// Keeps the records on the disk until they're sent. Without a spool,
    /// they wait in memory, and are lost when the application ends before the
    /// receiver takes them.
    #[cfg(feature = "forward")]
    pub fn spool(self, spool: crate::Spool) -> Self {
        self.remote(|remote| remote.spool = Some(spool))
    }

    /// Sets how many records (500 without it) and bytes (1 MiB) are sent at once.
    #[cfg(feature = "forward")]
    pub fn batch(self, records: usize, bytes: usize) -> Self {
        self.remote(|remote| {
            remote.batch = records.clamp(1, 100_000);
            remote.batch_bytes = bytes.clamp(1, 64 << 20);
        })
    }

    /// Sets how long a batch that isn't full waits for more records (half a second
    /// without it). It doesn't wait if a caller waits for a record in it.
    #[cfg(feature = "forward")]
    pub fn linger(self, wait: Duration) -> Self {
        self.remote(|remote| remote.linger = wait.min(Duration::from_secs(60)))
    }

    /// Sets how long one request may take (10 seconds without it, an hour at most).
    #[cfg(feature = "forward")]
    pub fn timeout(self, timeout: Duration) -> Self {
        let bounds = (Duration::from_millis(1), Duration::from_secs(3600));
        self.remote(|remote| remote.timeout = timeout.clamp(bounds.0, bounds.1))
    }

    /// Sets the waits after a failure: the first (half a second without it), which
    /// doubles with each failure, and the longest (a minute). A receiver's
    /// `Retry-After` can ask for up to an hour.
    #[cfg(feature = "forward")]
    pub fn retry(self, first: Duration, longest: Duration) -> Self {
        self.remote(|remote| remote.retry = (first.max(Duration::from_millis(1)), longest))
    }

    /// Writes the records that the receiver refuses to a file with mode 600, one
    /// JSON object a line, up to this many bytes. Without it, or once it's full, they're lost, and a record
    /// says how many.
    #[cfg(feature = "forward")]
    pub fn refused_records(self, path: impl Into<std::path::PathBuf>, bytes: u64) -> Self {
        self.remote(|remote| remote.refused = Some((path.into(), bytes)))
    }

    /// Whether a caller can wait for its records: it keeps them on this machine, or the
    /// application stops without it. A receiver that may miss records holds nobody up.
    pub(crate) fn confirms(&self) -> bool {
        let keeps = match &self.kind {
            Kind::File(_) => true,
            #[cfg(feature = "forward")]
            Kind::Remote(remote) => remote.spool.is_some(),
            _ => false,
        };
        keeps || self.on_full == OnFull::Stop
    }

    pub(crate) fn is_chained(&self) -> bool {
        matches!(&self.kind, Kind::File(file) if file.is_chained())
    }

    /// The files and the folder in its settings.
    pub(crate) fn paths(&self) -> impl Iterator<Item = &Path> {
        let paths = match &self.kind {
            Kind::File(file) => [Some(file.path()), None],
            #[cfg(feature = "forward")]
            Kind::Remote(remote) => [
                remote.spool.as_ref().map(crate::Spool::folder),
                remote.refused.as_ref().map(|(path, _)| path.as_path()),
            ],
            _ => [None, None],
        };
        paths.into_iter().flatten()
    }

    /// What is wrong with its settings, as far as they show it, for records of so many
    /// bytes at most.
    pub(crate) fn problem(&self, longest: usize) -> Option<&'static str> {
        if self.misused {
            return Some(
                "a destination on this machine has no spool, batch, timeout, retry, or refused records",
            );
        }
        #[cfg(feature = "forward")]
        if let Kind::Remote(remote) = &self.kind
            && let Some(spool) = &remote.spool
            && spool.most() < 2 * longest as u64
        {
            return Some("its spool is smaller than two of the longest records");
        }
        let _ = longest;
        // Otherwise files with nothing but an ending would be made, such as `.lock`.
        let is_file = |path: &Path| {
            let ends = path.to_string_lossy().ends_with(std::path::is_separator);
            path.file_name().is_some() && !ends
        };
        let named = match &self.kind {
            Kind::File(file) => is_file(file.path()),
            #[cfg(feature = "forward")]
            Kind::Remote(remote) => {
                let refused = remote.refused.as_ref();
                let spool = remote.spool.as_ref().map(crate::Spool::folder);
                refused.is_none_or(|(path, _)| is_file(path))
                    && spool.is_none_or(|folder| !folder.as_os_str().is_empty())
            }
            _ => true,
        };
        (!named).then_some("a path in its settings is empty or doesn't name a file")
    }

    pub(crate) fn sink(kind: Kind) -> io::Result<Box<dyn Sink>> {
        Ok(match kind {
            Kind::Stdout => Box::new(WriterSink::new(Stdout)),
            Kind::Writer(writer) => Box::new(WriterSink::new(writer)),
            Kind::File(settings) => Box::new(FileSink::open(settings)?),
            #[cfg(feature = "forward")]
            Kind::Remote(_) => return Err(io::ErrorKind::Unsupported.into()),
        })
    }
}

impl std::fmt::Debug for Destination {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Destination")
            .field("name", &self.name)
            .field("format", &self.format)
            .finish_non_exhaustive()
    }
}
