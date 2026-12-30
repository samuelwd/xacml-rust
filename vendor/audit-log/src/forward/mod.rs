//! Sends records to a receiver, in batches, with retries, and optionally through a spool on
//! the disk.

#[cfg(any(feature = "http", feature = "syslog"))]
mod address;
#[cfg(feature = "syslog")]
mod connection;
mod deliver;
#[cfg(feature = "elasticsearch")]
pub(crate) mod elasticsearch;
mod frames;
#[cfg(feature = "http")]
mod hidden;
#[cfg(feature = "http")]
pub(crate) mod http;
#[cfg(feature = "otlp")]
pub(crate) mod otlp;
mod refused;
#[cfg(feature = "splunk")]
pub(crate) mod splunk;
pub(crate) mod spool;
#[cfg(feature = "syslog")]
pub(crate) mod syslog;
#[cfg(any(feature = "http", feature = "syslog-tls"))]
mod tls;

use std::io;
use std::path::PathBuf;
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::destination::{Item, Queue};
use crate::log::Shared;
use crate::status::{Guard, State};
use crate::{Format, Service, StartError, Trouble};
use deliver::Sender;
use refused::RefusedFile;

pub use spool::Spool;
use spool::Spooled;

/// Sends records to a receiver for which the crate has no destination. Batches, retries,
/// and the spool work as for the other destinations.
///
/// ```
/// use std::time::Duration;
/// use audit_log::{Delivery, Destination, Item, Transport, Trouble};
///
/// struct Topic;
///
/// impl Transport for Topic {
///     fn send(&mut self, records: &[Item], timeout: Duration) -> Delivery {
///         for record in records {
///             // Publish record.bytes(), with record.id() to drop doubles.
/// #           let _ = (record.bytes(), record.id(), timeout);
///         }
///         Delivery::Taken
///     }
/// }
///
/// let destination = Destination::transport(Topic).name("topic");
/// ```
pub trait Transport: Send + 'static {
    /// Called once, before the log starts. An error stops the start. Return one for a
    /// setting that can never work, such as a format that the receiver doesn't support, but
    /// not for a receiver that can't be reached.
    ///
    /// # Errors
    ///
    /// Returns a text that says what is wrong with the settings. It must not contain a
    /// credential.
    fn prepare(&mut self, _service: &Service, _format: Format) -> Result<(), String> {
        Ok(())
    }

    /// Sends at least one record, and returns what happened to the records. It may block
    /// for as long as `timeout`.
    fn send(&mut self, records: &[Item], timeout: Duration) -> Delivery;

    /// Called regularly while there's nothing to send. A transport can use it if it finds
    /// out later that records were lost after it had reported them as taken, and send those
    /// records again.
    ///
    /// # Errors
    ///
    /// Returns the reason if the records can't be sent now. The method is called again
    /// later.
    fn idle(&mut self, _timeout: Duration) -> Result<(), Trouble> {
        Ok(())
    }

    /// Returns how many records the transport reported as taken and has given up since the
    /// last call.
    #[doc(hidden)]
    fn lost(&mut self) -> u64 {
        0
    }

    /// Returns the same number at the end, including the records that the transport would
    /// have sent again.
    #[doc(hidden)]
    fn lost_at_the_end(&mut self) -> u64 {
        0
    }
}

/// What happened to the records that were sent.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Delivery {
    /// The receiver has all records.
    Taken,
    /// The fate of each record, in the order of the records.
    Each(Vec<Fate>),
    /// The receiver has none of the records, or it isn't known whether it has them.
    /// They're sent again after the sender's own wait or after this time, whichever is
    /// longer. A time above an hour counts as an hour.
    Again(Trouble, Option<Duration>),
    /// The receiver failed, possibly because of a record's content. The records are sent
    /// again as with [`Again`](Delivery::Again), but in smaller batches, until a record
    /// fails alone. That record is set aside and tried separately. It's refused if it fails
    /// 12 times while the receiver takes other records.
    Failed(Trouble),
    /// The receiver refused the whole batch, because of its size or a record's content. The
    /// batch is sent again in halves until the record is found.
    Refused,
}

/// What happened to a single record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Fate {
    /// The receiver has the record.
    Taken,
    /// The receiver is too busy for the record. The record is sent again later, and is
    /// never refused for this reason.
    Again(Trouble),
    /// The receiver failed, possibly because of the record's content. The record is set
    /// aside and tried separately. It's refused if it fails 12 times while the receiver
    /// takes other records.
    Failed(Trouble),
    /// The receiver will never take the record.
    Refused,
}

/// The settings of a destination that sends to a receiver.
pub(crate) struct Remote {
    transport: Box<dyn Transport>,
    pub spool: Option<Spool>,
    pub batch: usize,
    pub batch_bytes: usize,
    pub linger: Duration,
    pub timeout: Duration,
    pub retry: (Duration, Duration),
    pub refused: Option<(PathBuf, u64)>,
}

impl Remote {
    pub fn new(transport: impl Transport) -> Self {
        Remote {
            transport: Box::new(transport),
            spool: None,
            batch: 500,
            batch_bytes: 1 << 20,
            linger: Duration::from_millis(500),
            timeout: Duration::from_secs(10),
            retry: (Duration::from_millis(500), Duration::from_secs(60)),
            refused: None,
        }
    }
}

/// A remote destination whose files are open and whose threads haven't started.
pub(crate) struct Forwarder {
    remote: Remote,
    spool: Option<Arc<Spooled>>,
    refused: Option<RefusedFile>,
}

impl Forwarder {
    pub fn open(
        mut remote: Remote,
        name: &str,
        format: Format,
        service: &Service,
    ) -> Result<Self, StartError> {
        let prepared = remote.transport.prepare(service, format);
        prepared.map_err(|problem| StartError::Settings(name.to_owned(), problem))?;
        let failed = |error| StartError::open(name.to_owned(), error);
        let spool = remote
            .spool
            .clone()
            .map(|spool| Spooled::open(spool, format.name()))
            .transpose()
            .map_err(failed)?;
        let refused = remote
            .refused
            .clone()
            .map(|(path, most)| RefusedFile::open(path, most));
        Ok(Forwarder {
            spool: spool.map(Arc::new),
            refused: refused.transpose().map_err(failed)?,
            remote,
        })
    }

    pub fn start(
        self,
        name: &str,
        index: usize,
        shared: &Arc<Shared>,
        threads: &mut Vec<JoinHandle<()>>,
    ) -> io::Result<()> {
        let Forwarder {
            remote,
            spool,
            refused,
        } = self;
        if let Some(spool) = &spool {
            let state = &shared.destinations[index].state;
            spool.count(state);
            let lost = spool.lost();
            if lost > 0 {
                state.noted(Trouble::SpoolDamaged);
                state.lost(lost);
            }
        }
        let (own, reads) = (Arc::clone(shared), spool.clone());
        let send = move || {
            let line = &own.destinations[index];
            let _guard = Guard(&line.state);
            let source = match &reads {
                Some(spool) => Source::Spool(spool),
                None => Source::Queue(&line.queue),
            };
            Sender::new(remote, refused, &line.state, source).run();
        };
        threads.push(
            thread::Builder::new()
                .name(format!("{name}-send"))
                .spawn(send)?,
        );
        if let Some(spool) = spool {
            let own = Arc::clone(shared);
            let keep = move || {
                let line = &own.destinations[index];
                let _guard = Guard(&line.state);
                spool.keep(&line.queue, &line.state);
            };
            threads.push(thread::Builder::new().name(name.to_owned()).spawn(keep)?);
        }
        Ok(())
    }
}

/// Where the records to send come from.
enum Source<'s> {
    Queue(&'s Queue),
    Spool(&'s Spooled),
}

/// How long to wait for records before other work is done, such as retries.
const LOOK: Duration = Duration::from_millis(500);

impl Source<'_> {
    /// Returns the records that an earlier run set aside.
    fn set_aside_before(&self) -> Vec<Item> {
        match self {
            Source::Queue(_) => Vec::new(),
            Source::Spool(spool) => spool.set_aside_before(),
        }
    }

    /// Returns the next records, or an empty list if none arrive within `look`. Returns
    /// `None` at the end.
    fn next(&self, settings: &Remote, state: &State, look: Duration) -> Option<Vec<Item>> {
        // A JSON array has one byte more than its elements with a separator each.
        // The spool returns no record at all for a limit of 0.
        let most_bytes = settings.batch_bytes.saturating_sub(1).max(1);
        match self {
            Source::Spool(spool) => {
                spool.next((settings.batch, most_bytes), settings.linger, look, state)
            }
            Source::Queue(queue) => {
                let mut items = queue.pop(settings.batch, most_bytes, look);
                if items.is_empty() {
                    return (!queue.is_over()).then_some(items);
                }
                state.set_oldest(items.first().map(Item::time));
                let bytes = |items: &[Item]| items.iter().map(Item::size).sum::<usize>();
                let waited = |items: &[Item]| items.iter().any(|item| item.ack.is_some());
                let end = Instant::now() + settings.linger;
                while items.len() < settings.batch
                    && bytes(&items) < most_bytes
                    && !waited(&items)
                    && queue.closing().is_none()
                    && let Some(left) = end.checked_duration_since(Instant::now())
                {
                    let room = most_bytes.saturating_sub(bytes(&items));
                    let more = queue.pop_if_fits(settings.batch - items.len(), room, left);
                    let Some(more) = more else { break };
                    items.extend(more);
                }
                Some(items)
            }
        }
    }

    /// Returns a few more records, if some are available now.
    fn more(&self, state: &State) -> Vec<Item> {
        match self {
            Source::Queue(queue) => queue.pop(8, 1 << 20, Duration::ZERO),
            Source::Spool(spool) => spool.more(state),
        }
    }

    fn sleep(&self, time: Duration) -> bool {
        match self {
            Source::Queue(queue) => queue.sleep(time),
            Source::Spool(spool) => spool.sleep(time),
        }
    }

    /// Returns the deadline for sending the remaining records, once the log shuts down.
    fn closing(&self) -> Option<Instant> {
        match self {
            Source::Queue(queue) => queue.closing(),
            Source::Spool(spool) => spool.closing(),
        }
    }
}
