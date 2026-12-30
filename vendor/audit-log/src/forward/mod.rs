//! Sending records to a receiver: in batches, again after a failure, and through a
//! spool on the disk if wanted.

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

/// Sends records to a receiver that the crate has no destination for. Batches, retries, and
/// the spool are the same as for the others.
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
    /// Called once, when the log starts. An error stops the start: a setting that can
    /// never work, such as a format that the receiver doesn't know. A receiver that
    /// can't be reached is no error.
    ///
    /// # Errors
    ///
    /// What is wrong with the settings, without a credential.
    fn prepare(&mut self, _service: &Service, _format: Format) -> Result<(), String> {
        Ok(())
    }

    /// Sends records, at least one, and says what became of them. It may block for
    /// as long as the timeout.
    fn send(&mut self, records: &[Item], timeout: Duration) -> Delivery;

    /// Called now and then while there's nothing to send, for a transport that can find
    /// out later that records which it reported as taken were lost, and send them again.
    ///
    /// # Errors
    ///
    /// Why it can't send them now. It's called again.
    fn idle(&mut self, _timeout: Duration) -> Result<(), Trouble> {
        Ok(())
    }

    /// Records that it reported as taken, and gave up on since the last call.
    #[doc(hidden)]
    fn lost(&mut self) -> u64 {
        0
    }

    /// The same at the end, with those that it would have sent again.
    #[doc(hidden)]
    fn lost_at_the_end(&mut self) -> u64 {
        0
    }
}

/// What became of the records that were sent.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Delivery {
    /// The receiver has them all.
    Taken,
    /// One fate for each record, in the same order.
    Each(Vec<Fate>),
    /// The receiver has none, or it isn't known: send them again later, after this
    /// time at the earliest.
    Again(Trouble, Option<Duration>),
    /// The receiver failed, perhaps over what is in a record. They're sent again
    /// like [`Again`](Delivery::Again), and in smaller batches, until one fails alone. That
    /// one is set aside and tried by itself, and refused if it fails 12 times while the
    /// receiver takes others.
    Failed(Trouble),
    /// The receiver refused the batch as a whole, for its size or for what is in a
    /// record. It's sent again in halves until the record is found.
    Refused,
}

/// What became of one record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Fate {
    /// The receiver has it.
    Taken,
    /// The receiver has no time for it. Send it again later. It's never refused for that.
    Again(Trouble),
    /// The receiver failed, perhaps over what is in the record. It's set aside and tried
    /// by itself, and refused if it fails 12 times while the receiver takes others.
    Failed(Trouble),
    /// The receiver will never take it.
    Refused,
}

/// The settings of a destination that isn't on this machine.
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

/// A remote destination whose files are open.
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

/// How long to wait for records before looking around.
const LOOK: Duration = Duration::from_millis(500);

impl Source<'_> {
    /// The records that an earlier run set aside.
    fn set_aside_before(&self) -> Vec<Item> {
        match self {
            Source::Queue(_) => Vec::new(),
            Source::Spool(spool) => spool.set_aside_before(),
        }
    }

    /// The next records, or none in this time. `None` at the end.
    fn next(&self, settings: &Remote, state: &State, look: Duration) -> Option<Vec<Item>> {
        // A JSON array has one byte more than its elements and their commas.
        let most_bytes = settings.batch_bytes.saturating_sub(1);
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

    /// A few more records, if there are some now.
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

    /// Until when the rest is to be sent, once the log shuts down.
    fn closing(&self) -> Option<Instant> {
        match self {
            Source::Queue(queue) => queue.closing(),
            Source::Spool(spool) => spool.closing(),
        }
    }
}
