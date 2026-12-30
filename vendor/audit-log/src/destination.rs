//! Where records go, and the queue of each destination.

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
    /// `audit_log.records.drop` reports how many were dropped.
    #[default]
    Drop,
    /// [`Logger::record`](crate::Logger::record) returns an error, so that the application can
    /// stop. For example, a server then answers with an error instead of the decision.
    Stop,
}

/// A record that waits for a destination, in the destination's format.
#[derive(Clone)]
pub struct Item {
    pub(crate) id: RecordId,
    pub(crate) kind: Text,
    pub(crate) time: SystemTime,
    pub(crate) severity: Severity,
    pub(crate) trace: Option<Trace>,
    pub(crate) bytes: Arc<[u8]>,
    pub(crate) ack: Option<Arc<Ack>>,
    /// Whether a place was reserved for the record in [`State::promised`].
    pub(crate) promised: bool,
    /// How many lost records this record reports.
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

    /// Returns the ID of the record.
    #[must_use]
    pub fn id(&self) -> RecordId {
        self.id
    }

    /// Returns the type of the record's event.
    #[must_use]
    pub fn kind(&self) -> &str {
        self.kind.as_str()
    }

    /// Returns when the event happened.
    #[must_use]
    pub fn time(&self) -> SystemTime {
        self.time
    }

    /// Returns the severity of the event's type.
    #[must_use]
    pub fn severity(&self) -> Severity {
        self.severity
    }

    /// Returns the trace that the record belongs to.
    #[must_use]
    pub fn trace(&self) -> Option<Trace> {
        self.trace
    }

    /// Returns the record on one line, without a line break.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Returns the bytes that the record uses in a batch, including one byte for the separator.
    pub(crate) fn size(&self) -> usize {
        self.bytes.len() + 1
    }

    /// Releases the record's reserved place, and tells a waiting caller what happened to the
    /// record.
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

/// What happened to a record at one destination.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum End {
    /// The record is as safe as the settings require.
    Kept,
    /// There was no room for the record.
    Dropped,
    /// The record was written but isn't safe, or the receiver refused it and it's in no file for
    /// refused records.
    Lost,
    /// The destination's format has no form for the record.
    Skipped,
}

/// Lets a caller wait until every destination that can confirm a record has kept it.
pub(crate) struct Ack {
    said: Mutex<Said>,
    changed: Condvar,
}

struct Said {
    /// How many destinations haven't answered yet.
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
            // If no destination was asked, or all of them skipped the record, nobody has confirmed
            // it.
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

/// How many places above the limit are kept for records that report lost records.
const NOTICES: usize = 4;

#[derive(Default)]
struct Waiting {
    items: VecDeque<Item>,
    bytes: usize,
    /// Records that were taken out and not yet passed to [`Queue::done`].
    in_hand: usize,
    /// Set once the queue is closed: the deadline for writing the remaining records.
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

    /// Adds a record. Returns the record as the error if there's no room. A record with a reserved
    /// place always gets in.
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

    /// Adds a record that reports lost records. It has [`NOTICES`] places of its own, so a flood of
    /// events can't prevent the report of its own drops. Returns `false` without adding the record
    /// if these places are taken too, unless `last` is set. `count` runs before another thread can
    /// take the record.
    pub fn push_notice(&self, item: Item, last: bool, count: impl FnOnce()) -> bool {
        let waiting = hold(&self.waiting);
        if waiting.items.len() >= self.most + NOTICES && !last {
            return false;
        }
        count();
        self.add(waiting, item);
        true
    }

    /// Adds a file's last checkpoint at shutdown, even if there's no room.
    pub fn push_last(&self, item: Item) {
        self.add(hold(&self.waiting), item);
    }

    fn add(&self, mut waiting: MutexGuard<'_, Waiting>, item: Item) {
        waiting.bytes += item.bytes.len();
        waiting.items.push_back(item);
        drop(waiting);
        self.changed.notify_one();
    }

    /// Marks records that were taken out as settled or stored elsewhere. `count` counts them there
    /// under the same lock, so that [`Queue::waiting`] never counts them twice.
    pub fn done(&self, records: usize, count: impl FnOnce()) {
        let mut waiting = hold(&self.waiting);
        waiting.in_hand = waiting.in_hand.saturating_sub(records);
        count();
    }

    /// Takes the next records. Returns an empty list if none arrive within `timeout`.
    pub fn pop(&self, most: usize, most_bytes: usize, timeout: Duration) -> Vec<Item> {
        // At least one record is taken, whatever its size.
        self.take(most, most_bytes, 1, timeout).unwrap_or_default()
    }

    /// Works like [`Queue::pop`], but returns `None` if the next record doesn't fit in
    /// `most_bytes`, or if `most` is 0 and a record waits.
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

    /// Returns the deadline for writing the remaining records, once the queue is closed.
    pub fn closing(&self) -> Option<Instant> {
        hold(&self.waiting).until
    }

    /// Returns how many records wait (including those that were taken out and aren't done), the
    /// time of the first record in the queue, and the result of `count`, all at the same moment.
    pub fn waiting<T>(&self, count: impl FnOnce() -> T) -> (usize, Option<SystemTime>, T) {
        let waiting = hold(&self.waiting);
        (
            waiting.items.len() + waiting.in_hand,
            waiting.items.front().map(|item| item.time),
            count(),
        )
    }

    /// Sleeps for `time`, or until the queue's deadline. Returns `false` once the deadline has
    /// passed.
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

/// Exponential waits between attempts. Each wait is a random part, at most half, shorter than the
/// full time, so that many senders don't retry at the same moment.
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
        let full = self
            .first
            .saturating_mul(1 << self.attempts.min(16))
            .min(self.longest);
        self.attempts = self.attempts.saturating_add(1);
        let random = crate::primitives::jitter() % 512;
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

/// A place that records go to. Each destination has its own format, queue, and thread, so a slow or
/// dead destination doesn't hold up the others.
#[must_use = "a destination gets records once it's given to a builder"]
pub struct Destination {
    pub(crate) name: String,
    pub(crate) format: Format,
    pub(crate) charset: Charset,
    pub(crate) on_full: OnFull,
    pub(crate) queue: usize,
    pub(crate) queue_bytes: usize,
    pub(crate) kind: Kind,
    /// The longest record in the destination's format, in bytes, if the destination has its own
    /// limit.
    pub(crate) longest: Option<usize>,
    /// Whether a setting for remote destinations was used on a local one.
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

    /// Writes to the standard output, one line for each record.
    pub fn stdout() -> Self {
        Self::new("stdout", Kind::Stdout)
    }

    /// Writes to a file.
    pub fn file(file: LogFile) -> Self {
        Self::new("file", Kind::File(file))
    }

    /// Writes to any writer, one line for each record. The writer is called on the destination's
    /// own thread and may block.
    pub fn writer(writer: impl Write + Send + 'static) -> Self {
        Self::new("writer", Kind::Writer(Box::new(writer)))
    }

    /// Sets the name that the status and records about the log itself use. Each destination of a
    /// log needs a different name.
    pub fn name(mut self, name: impl Into<String>) -> Self {
        self.name = name.into();
        self
    }

    /// Sets the format. The default is [`Format::Json`], or the format that the kind of destination
    /// sets.
    pub fn format(mut self, format: Format) -> Self {
        self.format = format;
        self
    }

    /// Sets what happens when the destination can't keep up ([`OnFull::Drop`] by default).
    pub fn on_full(mut self, on_full: OnFull) -> Self {
        self.on_full = on_full;
        self
    }

    /// Sets how many records (8192 by default) and bytes (32 MiB by default) can wait in memory.
    /// With [`OnFull::Stop`], the queue can exceed the byte limit by the events that were accepted
    /// before the limit was reached.
    pub fn queue(mut self, records: usize, bytes: usize) -> Self {
        self.queue = records.clamp(1, 1 << 20);
        self.queue_bytes = bytes.clamp(1 << 10, 1 << 30);
        self
    }

    /// Changes a setting of a remote destination. For a destination on this machine,
    /// [`Builder::start`](crate::Builder::start) returns an error instead.
    #[cfg(feature = "forward")]
    fn remote(mut self, change: impl FnOnce(&mut crate::forward::Remote)) -> Self {
        match &mut self.kind {
            Kind::Remote(remote) => change(remote),
            _ => self.misused = true,
        }
        self
    }

    /// Sends to any receiver through the application's own [`Transport`](crate::Transport).
    #[cfg(feature = "forward")]
    pub fn transport(transport: impl crate::Transport) -> Self {
        Self::new(
            "transport",
            Kind::Remote(Box::new(crate::forward::Remote::new(transport))),
        )
    }

    /// Sends a JSON array of records to any HTTP receiver in a POST request. Every status from 200
    /// to 299 means that the receiver has the records.
    #[cfg(feature = "http")]
    pub fn http(endpoint: crate::Endpoint) -> Self {
        Self::transport(crate::forward::http::Plain::new(endpoint, true)).name("http")
    }

    /// Sends one record on each line to any HTTP receiver in a POST request
    /// (`application/x-ndjson`), in any format.
    #[cfg(feature = "http")]
    pub fn http_lines(endpoint: crate::Endpoint) -> Self {
        Self::transport(crate::forward::http::Plain::new(endpoint, false)).name("http")
    }

    /// Sends to a service that takes OPA's decision logs: a JSON array of events, compressed with
    /// gzip, to `<url>/logs`. The URL is the service's URL in OPA's configuration, with the path
    /// before `/logs`. The format is [`Format::Opa`], which only has decisions.
    #[cfg(all(feature = "http", feature = "decision"))]
    pub fn opa(endpoint: crate::Endpoint) -> Self {
        Self::transport(crate::forward::http::Plain::opa(endpoint))
            .name("opa")
            .format(Format::Opa)
    }

    /// Sends to an Elasticsearch data stream.
    #[cfg(feature = "elasticsearch")]
    pub fn elasticsearch(elasticsearch: crate::Elasticsearch) -> Self {
        let sender = crate::forward::elasticsearch::Sender::new(elasticsearch);
        Self::transport(sender)
            .name("elasticsearch")
            .format(Format::Ecs)
    }

    /// Sends to an OpenTelemetry Collector or another receiver of OTLP, at `<url>/v1/logs`, usually
    /// on port 4318. The record is the body of a log record.
    #[cfg(feature = "otlp")]
    pub fn otlp(endpoint: crate::Endpoint) -> Self {
        Self::transport(crate::forward::otlp::Sender::new(endpoint)).name("otlp")
    }

    /// Sends to Splunk's HTTP Event Collector.
    #[cfg(feature = "splunk")]
    pub fn splunk(splunk: crate::Splunk) -> Self {
        Self::transport(crate::forward::splunk::Sender::new(splunk)).name("splunk")
    }

    /// Sends to a syslog receiver.
    #[cfg(feature = "syslog")]
    pub fn syslog(syslog: crate::Syslog) -> Self {
        let longest = syslog.longest_record();
        let mut destination =
            Self::transport(crate::forward::syslog::Sender::new(syslog)).name("syslog");
        destination.longest = Some(longest);
        destination.charset = Charset::Ascii;
        destination
    }

    /// Keeps the records on the disk until they're sent. Without a spool, they wait in memory, and
    /// are lost if the application ends before the receiver takes them.
    #[cfg(feature = "forward")]
    pub fn spool(self, spool: crate::Spool) -> Self {
        self.remote(|remote| remote.spool = Some(spool))
    }

    /// Sets how many records (500 by default) and bytes (1 MiB by default) are sent at once. A
    /// record that is larger than the limit is sent alone.
    #[cfg(feature = "forward")]
    pub fn batch(self, records: usize, bytes: usize) -> Self {
        self.remote(|remote| {
            remote.batch = records.clamp(1, 100_000);
            remote.batch_bytes = bytes.clamp(1, 64 << 20);
        })
    }

    /// Sets how long a batch that isn't full waits for more records (half a second by default, a
    /// minute at most). A batch doesn't wait if it contains a record that a caller waits for.
    #[cfg(feature = "forward")]
    pub fn linger(self, wait: Duration) -> Self {
        self.remote(|remote| remote.linger = wait.min(Duration::from_secs(60)))
    }

    /// Sets how long one request can take (10 seconds by default, an hour at most).
    #[cfg(feature = "forward")]
    pub fn timeout(self, timeout: Duration) -> Self {
        let bounds = (Duration::from_millis(1), Duration::from_secs(3600));
        self.remote(|remote| remote.timeout = timeout.clamp(bounds.0, bounds.1))
    }

    /// Sets the waits after a failure: the first (half a second by default), which doubles with
    /// each failure, and the longest (a minute by default). A receiver can ask for up to an hour
    /// with `Retry-After`.
    #[cfg(feature = "forward")]
    pub fn retry(self, first: Duration, longest: Duration) -> Self {
        self.remote(|remote| remote.retry = (first.max(Duration::from_millis(1)), longest))
    }

    /// Writes the records that the receiver refuses to a file with mode 600, one JSON object on
    /// each line, up to this many bytes. Without this file, or once it's full, refused records are
    /// lost, and a record reports how many.
    #[cfg(feature = "forward")]
    pub fn refused_records(self, path: impl Into<std::path::PathBuf>, bytes: u64) -> Self {
        self.remote(|remote| remote.refused = Some((path.into(), bytes)))
    }

    /// Returns whether a caller can wait for records at this destination: it keeps them on this
    /// machine, or it has [`OnFull::Stop`]. A receiver that may miss records doesn't hold up a
    /// caller.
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

    /// Returns the paths of the files and the folder in the settings.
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

    /// Returns what is wrong with the settings, as far as it can be seen without opening anything.
    /// `longest` is the length of the longest record.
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
        // Without this check, a path such as `logs/` would create files that only have the suffix
        // as their name, such as `.lock`.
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
