//! The running log, and the handle that the application records events with.

use std::collections::HashSet;
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::{self, JoinHandle, Thread};
use std::time::{Duration, Instant, SystemTime};

use crate::builder::Builder;
use crate::destination::{Ack, Destination, Queue};
use crate::event::Ids;
use crate::json::Charset;
use crate::primitives::Unready;
use crate::status::{State, hold};
use crate::time::after;
use crate::{Catalog, Checkpoint, Event, Format, Privacy, RecordId, Service, Status};

/// Why an event wasn't accepted, or why [`Logger::record_and_wait`] can't confirm that its record
/// is kept.
///
/// [`Logger::record`] returns an error only if a destination has
/// [`OnFull::Stop`](crate::OnFull::Stop), if the log was shut down, or if the type of the event
/// isn't in the catalog. A server should then answer with an error instead of the decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Refused {
    /// The log's queue is full, or the queue of a destination with
    /// [`OnFull::Stop`](crate::OnFull::Stop).
    Full,
    /// A destination with [`OnFull::Stop`](crate::OnFull::Stop) can't be written, or its receiver
    /// refused the record. [`Logger::record_and_wait`] also returns this for a file or spool with
    /// [`OnFull::Drop`](crate::OnFull::Drop).
    Unwritable,
    /// The record wasn't confirmed before the timeout. It may already have been written, or be
    /// written later.
    Late,
    /// [`Logger::record_and_wait`] found no room in the log's queue, or waited for a destination
    /// that dropped the record because it had no room. In the second case, other destinations may
    /// have the record.
    Dropped,
    /// [`Logger::record_and_wait`] found no destination that can confirm the record: none has a
    /// file, a spool, or [`OnFull::Stop`](crate::OnFull::Stop), or their formats have no form for
    /// the event. Other destinations may still receive the record.
    Unconfirmed,
    /// The log was shut down, or its thread panicked.
    Closed,
    /// The type of the event isn't in the [`Catalog`]. If the log has room, it writes a record that
    /// names the type (up to 64 bytes), without the event's content.
    Undeclared,
}

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Refused::Full => "the audit log can't take more records now",
            Refused::Unwritable => "the audit log can't be written",
            Refused::Late => "the audit log took too long",
            Refused::Dropped => "the audit log had no room for the record",
            Refused::Unconfirmed => "the audit log can't confirm the record",
            Refused::Closed => "the audit log was shut down",
            Refused::Undeclared => "the event's type isn't in the audit log's catalog",
        })
    }
}

impl std::error::Error for Refused {}

/// A destination's queue and state.
pub(crate) struct Line {
    pub queue: Queue,
    pub state: State,
    pub format: Format,
    pub charset: Charset,
    /// The longest record in the destination's format, in bytes, if the format or the receiver
    /// has its own limit.
    pub longest: Option<usize>,
}

pub(crate) struct Shared {
    pub ids: Ids,
    /// The types in the catalog.
    kinds: HashSet<Arc<str>>,
    most: usize,
    most_bytes: usize,
    pub waiting: AtomicUsize,
    pub waiting_bytes: AtomicUsize,
    /// Repeated events that were counted, and that no record reports yet.
    pub repeated: AtomicU64,
    /// Held while an event moves from the counters into the destinations' queues, so that
    /// `status` and `shutdown` count each event exactly once.
    pub moving: Mutex<()>,
    pub closed: AtomicBool,
    /// The deadline for writing the remaining records. It's set before `closed`.
    pub until: OnceLock<Instant>,
    /// Whether the log's thread sleeps until it's woken.
    pub idle: AtomicBool,
    thread: OnceLock<Thread>,
    accepted: AtomicU64,
    dropped: AtomicU64,
    refused: AtomicU64,
    #[cfg(feature = "decision")]
    input: bool,
    #[cfg(feature = "decision")]
    result: bool,
    pub destinations: Vec<Line>,
}

pub(crate) struct Message {
    pub event: Event,
    pub id: RecordId,
    pub time: SystemTime,
    pub weight: usize,
    pub ack: Option<Arc<Ack>>,
    /// Whether a place was reserved at each destination with `OnFull::Stop`.
    pub promised: bool,
    /// The index of a destination that doesn't get the record.
    pub except: Option<usize>,
}

impl Shared {
    /// Creates the state for the types in a catalog, the limits of the log's queue (events and
    /// bytes), and the destinations.
    pub fn new(
        catalog: &Catalog,
        privacy: &Privacy,
        most: (usize, usize),
        destinations: &[Destination],
    ) -> Result<Self, Unready> {
        let _ = privacy;
        #[cfg(feature = "decision")]
        let wanted = |name| privacy.wants(&["decision", name]);
        let line = |destination: &Destination| Line {
            queue: Queue::new(destination.queue, destination.queue_bytes),
            state: State::new(destination),
            format: destination.format,
            charset: destination.charset,
            longest: destination.longest,
        };
        Ok(Shared {
            ids: Ids::new()?,
            kinds: catalog.names(),
            most: most.0,
            most_bytes: most.1,
            waiting: AtomicUsize::new(0),
            waiting_bytes: AtomicUsize::new(0),
            repeated: AtomicU64::new(0),
            moving: Mutex::new(()),
            closed: AtomicBool::new(false),
            until: OnceLock::new(),
            idle: AtomicBool::new(false),
            thread: OnceLock::new(),
            accepted: AtomicU64::new(0),
            dropped: AtomicU64::new(0),
            refused: AtomicU64::new(0),
            #[cfg(feature = "decision")]
            input: wanted("input"),
            #[cfg(feature = "decision")]
            result: wanted("result"),
            destinations: destinations.iter().map(line).collect(),
        })
    }

    /// Stores the log's thread, which `wake` unparks.
    pub fn woken_by(&self, thread: Thread) {
        let _ = self.thread.set(thread);
    }

    /// Returns whether the type of an event is in the catalog.
    pub fn is_declared(&self, event: &Event) -> bool {
        self.kinds.contains(event.kind.as_str())
    }

    fn stops(&self) -> impl Iterator<Item = &State> {
        self.destinations
            .iter()
            .map(|line| &line.state)
            .filter(|state| state.stops)
    }

    fn wake(&self) {
        if let Some(thread) = self.thread.get() {
            thread.unpark();
        }
    }

    /// Wakes the log's thread only if it sleeps until it's woken, or if the queue is half full.
    /// Otherwise, the thread checks the queue by itself every few milliseconds, so a busy
    /// application makes no system call here.
    fn nudge(&self, before: usize, bytes: usize) {
        let half = before + 1 == self.most.div_ceil(2) || bytes >= self.most_bytes / 2;
        if half || (self.idle.load(Ordering::SeqCst) && self.idle.swap(false, Ordering::SeqCst)) {
            self.wake();
        }
    }

    /// Reserves a place at every destination with `OnFull::Stop`. If one of them refuses,
    /// reserves none and returns the reason.
    fn promise(&self) -> Result<(), Refused> {
        for (index, state) in self.stops().enumerate() {
            let refused = state.refuses().or_else(|| {
                // Another thread may have taken the last place since `refuses` was called.
                let before = state.promised.fetch_add(1, Ordering::SeqCst);
                (before >= state.capacity.0).then(|| {
                    state.promised.fetch_sub(1, Ordering::SeqCst);
                    Refused::Full
                })
            });
            if let Some(refused) = refused {
                self.stops().take(index).for_each(|state| {
                    state.promised.fetch_sub(1, Ordering::SeqCst);
                });
                return Err(refused);
            }
        }
        Ok(())
    }

    pub fn unpromise(&self) {
        for state in self.stops() {
            state.promised.fetch_sub(1, Ordering::SeqCst);
        }
    }

    /// Closes the log after its thread panicked: no thread makes records from events any more.
    pub fn died(&self) {
        // Set before `closed`, so that a caller who is refused finds the reason in the status.
        self.destinations.iter().for_each(|line| line.state.died());
        self.closed.store(true, Ordering::SeqCst);
    }

    /// Queues an event about the log itself for all destinations except `except`. Returns `false`
    /// if the log's thread has ended.
    pub fn tell(&self, sender: &Sender<Message>, event: Event, except: Option<usize>) -> bool {
        self.waiting.fetch_add(1, Ordering::SeqCst);
        let (id, time) = (self.ids.next(), SystemTime::now());
        let sent = sender.send(Message {
            event,
            id,
            time,
            weight: 0,
            ack: None,
            promised: false,
            except,
        });
        if sent.is_err() {
            self.waiting.fetch_sub(1, Ordering::SeqCst);
        }
        self.wake();
        sent.is_ok()
    }
}

/// Records events. Clone it for each thread, or share one.
#[derive(Clone)]
pub struct Logger {
    pub(crate) shared: Arc<Shared>,
    pub(crate) sender: Sender<Message>,
}

impl Logger {
    pub(crate) fn new(shared: Arc<Shared>, sender: Sender<Message>) -> Self {
        Logger { shared, sender }
    }

    /// Returns an ID for a record, if the application needs the ID in advance, for example to
    /// include it in an answer.
    #[must_use]
    pub fn new_id(&self) -> RecordId {
        self.shared.ids.next()
    }

    /// Queues an event. It never blocks: other threads make and write the record.
    ///
    /// # Errors
    ///
    /// Returns an error if a destination with [`OnFull::Stop`](crate::OnFull::Stop) is full or
    /// can't be written, or if the log was shut down. The application must then not carry out
    /// what the event describes. If no destination has `OnFull::Stop`, an event that finds no
    /// room is dropped and counted, and `Ok` is returned. An event whose type isn't in the
    /// catalog always returns an error.
    pub fn record(&self, event: Event) -> Result<RecordId, Refused> {
        self.give(event, None)
    }

    /// Queues an event, and waits until its record is kept.
    ///
    /// It waits for every destination that has a file (on the disk with
    /// [`Sync::Always`](crate::Sync::Always)) or a spool, whatever its [`OnFull`](crate::OnFull).
    /// It also waits for the receiver or writer of every other destination that has
    /// [`OnFull::Stop`](crate::OnFull::Stop). It doesn't wait for a receiver or writer with
    /// [`OnFull::Drop`](crate::OnFull::Drop), so a SIEM that is down doesn't hold up the
    /// application. `Ok` means that at least one of these destinations has the record, and so
    /// does every other one whose format has a form for the event.
    ///
    /// This blocks the thread. In async code, call it where blocking is allowed. An event that
    /// [`repeats`](Event::repeats) gets a record of its own here, and isn't counted.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`record`](Self::record), and [`Refused::Late`],
    /// [`Refused::Dropped`], and [`Refused::Unconfirmed`].
    pub fn record_and_wait(&self, event: Event, timeout: Duration) -> Result<RecordId, Refused> {
        let confirms = |line: &&Line| line.state.confirms;
        let ack = Arc::new(Ack::new(
            self.shared.destinations.iter().filter(confirms).count(),
        ));
        let id = self.give(event, Some(Arc::clone(&ack)))?;
        self.shared.wake();
        ack.wait(timeout).map(|()| id)
    }

    /// Checks whether [`record`](Self::record) could accept an event now, for example before a
    /// costly decision. The type and the size of the event aren't checked, and the answer can
    /// change right after the call.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`record`](Self::record), except [`Refused::Undeclared`].
    pub fn ready(&self) -> Result<(), Refused> {
        if self.shared.closed.load(Ordering::SeqCst) {
            return Err(Refused::Closed);
        }
        let mut stops = self.shared.stops().peekable();
        if stops.peek().is_some() && self.shared.waiting.load(Ordering::SeqCst) >= self.shared.most
        {
            return Err(Refused::Full);
        }
        match stops.find_map(State::refuses) {
            Some(refused) => Err(refused),
            None => Ok(()),
        }
    }

    fn give(&self, event: Event, ack: Option<Arc<Ack>>) -> Result<RecordId, Refused> {
        #[cfg_attr(not(feature = "decision"), allow(unused_mut))]
        let mut event = event;
        #[cfg(feature = "decision")]
        if let Some(decision) = &mut event.decision {
            // An input or result that no privacy path lists is dropped here, so that it doesn't
            // use memory while the event waits.
            if !self.shared.input {
                decision.input.as_mut().map(leave_out);
            }
            if !self.shared.result {
                decision.result.as_mut().map(leave_out);
            }
        }
        let shared = &*self.shared;
        let declared = shared.is_declared(&event);
        let weight = event.weight();
        let before = shared.waiting.fetch_add(1, Ordering::SeqCst);
        let bytes = shared.waiting_bytes.fetch_add(weight, Ordering::SeqCst);
        let undo = || {
            shared.waiting_bytes.fetch_sub(weight, Ordering::SeqCst);
            shared.waiting.fetch_sub(1, Ordering::SeqCst);
        };
        // Checked after `waiting` was increased, because the log's thread only ends once
        // `waiting` is 0.
        if shared.closed.load(Ordering::SeqCst) {
            undo();
            return Err(Refused::Closed);
        }
        let id = event.id.unwrap_or_else(|| shared.ids.next());
        // An event is accepted whatever its size if no other event waits. Otherwise, an event
        // larger than the queue could never be recorded.
        let full = before >= shared.most || (before > 0 && bytes + weight > shared.most_bytes);
        let promised = if full && shared.stops().next().is_some() {
            Err(Refused::Full)
        } else {
            shared.promise()
        };
        if let Err(refused) = promised {
            undo();
            shared.refused.fetch_add(1, Ordering::Relaxed);
            return Err(refused);
        }
        if full {
            undo();
            shared.dropped.fetch_add(1, Ordering::Relaxed);
            for line in &shared.destinations {
                line.state.untold.fetch_add(1, Ordering::Relaxed);
                if !line.state.tells_itself {
                    line.state.missed(1);
                }
            }
            return match ack {
                _ if !declared => Err(Refused::Undeclared),
                Some(_) => Err(Refused::Dropped),
                None => Ok(id),
            };
        }
        let time = event.time.unwrap_or_else(SystemTime::now);
        if self
            .sender
            .send(Message {
                event,
                id,
                time,
                weight,
                ack,
                promised: true,
                except: None,
            })
            .is_err()
        {
            shared.unpromise();
            undo();
            return Err(Refused::Closed);
        }
        shared.accepted.fetch_add(1, Ordering::Relaxed);
        shared.nudge(before, bytes);
        if declared {
            Ok(id)
        } else {
            Err(Refused::Undeclared)
        }
    }

    /// Returns the state of the log and of each destination, for metrics and health checks.
    #[must_use]
    pub fn status(&self) -> Status {
        let load = |count: &AtomicU64| count.load(Ordering::Relaxed);
        let destination = |line: &Line| {
            let (waiting, first, mut status) = line.queue.waiting(|| line.state.status());
            status.waiting += waiting as u64;
            let oldest = line.state.oldest().or(first);
            // If the clock was set back to before that time, the age is 0.
            status.oldest = oldest.map(|time| time.elapsed().unwrap_or_default());
            status
        };
        let _moving = hold(&self.shared.moving);
        Status {
            accepted: load(&self.shared.accepted),
            dropped: load(&self.shared.dropped),
            refused: load(&self.shared.refused),
            waiting: self.shared.waiting.load(Ordering::Relaxed) as u64,
            destinations: self.shared.destinations.iter().map(destination).collect(),
        }
    }
}

impl fmt::Debug for Logger {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Logger").finish_non_exhaustive()
    }
}

#[cfg(feature = "decision")]
fn leave_out(document: &mut Arc<dyn crate::Document>) {
    static NOTHING: OnceLock<Arc<dyn crate::Document>> = OnceLock::new();
    *document = Arc::clone(NOTHING.get_or_init(|| Arc::new(serde_json::Value::Null)));
}

/// A running log. Keep it until the application ends, and then call
/// [`shutdown`](Self::shutdown).
///
/// ```
/// use std::time::Duration;
/// use audit_log::{AuditLog, Catalog, Destination, Event, EventType, Service};
///
/// let log = AuditLog::builder(Service::new("payments", "1.0.0"))
///     .catalog(Catalog::new([EventType::new("policy.set.load", "Policies loaded")])?)
///     .to(Destination::stdout())
///     .start()?;
///
/// let logger = log.logger();
/// logger.record(Event::new("policy.set.load"))?;
///
/// let left = log.shutdown(Duration::from_secs(5));
/// assert_eq!(left.records, 0);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[must_use = "a log that is dropped is shut down"]
pub struct AuditLog {
    logger: Logger,
    threads: Vec<JoinHandle<()>>,
}

/// What [`AuditLog::shutdown`] returns.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Shutdown {
    /// Records that were lost because they weren't written in time. Those in the queue of a
    /// destination, which haven't reached its spool either, are counted for each destination.
    /// Events that no destination has yet are counted once. Records that were dropped earlier are
    /// counted in [`Status`].
    pub records: u64,
    /// Records that stay in spools until the next start.
    pub spooled: u64,
    /// Lost records that no `audit_log.records.drop` record reports, because the destination
    /// didn't take that record in time. Records that were dropped count here, and those that a
    /// receiver refused and that are in no file. Each file that was found changed during the
    /// shutdown, too late for an `audit_log.file.recover` record, adds one. If such a record was
    /// queued and not written, it counts in `records` instead.
    pub untold: u64,
    /// The last line of each file with a hash chain. Keep these checkpoints elsewhere, to detect
    /// later whether lines at the end were removed.
    pub checkpoints: Vec<ChainEnd>,
}

/// The last line of a file with a hash chain.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ChainEnd {
    /// The name of the file's destination.
    pub destination: String,
    /// The number and the hash of the line.
    pub checkpoint: Checkpoint,
}

/// How long dropping an [`AuditLog`] waits for the remaining records.
const DROP_WAIT: Duration = Duration::from_secs(5);

impl AuditLog {
    pub(crate) fn new(logger: Logger, threads: Vec<JoinHandle<()>>) -> Self {
        AuditLog { logger, threads }
    }

    /// Returns a builder with the default settings.
    pub fn builder(service: Service) -> Builder {
        Builder::new(service)
    }

    /// Returns a [`Logger`] for this log.
    #[must_use]
    pub fn logger(&self) -> Logger {
        self.logger.clone()
    }

    /// Returns the state of the log and of each destination.
    #[must_use]
    pub fn status(&self) -> Status {
        self.logger.status()
    }

    /// Stops accepting events, writes the waiting records, and stops the threads, for `timeout` at
    /// most. Records that haven't reached a destination or its spool by then are lost. A thread
    /// that is still blocked then ends with the process.
    pub fn shutdown(mut self, timeout: Duration) -> Shutdown {
        self.stop(timeout)
    }

    fn stop(&mut self, timeout: Duration) -> Shutdown {
        let until = after(timeout);
        let shared = &self.logger.shared;
        let _ = shared.until.set(until);
        shared.closed.store(true, Ordering::SeqCst);
        shared.wake();
        // The log's thread is the last in the list, and is waited for first, so that it can fill
        // the queues of the destinations. The queues are closed after that, and the destinations'
        // threads end.
        for thread in self.threads.drain(..).rev() {
            while !thread.is_finished() && Instant::now() < until {
                thread::sleep(Duration::from_millis(1));
            }
            for line in &shared.destinations {
                line.queue.close(until);
            }
            // A thread that is still blocked in a system call isn't joined. It ends with the
            // process.
            if thread.is_finished() {
                let _ = thread.join();
            }
        }
        let _moving = hold(&shared.moving);
        let waiting = shared.waiting.load(Ordering::SeqCst) as u64;
        let mut records = waiting + shared.repeated.load(Ordering::SeqCst);
        let (mut spooled, mut untold) = (0, 0);
        for line in &shared.destinations {
            let state = &line.state;
            // Includes records that the receiver already has and that the next start sends again.
            let in_spool =
                || state.spooled.load(Ordering::Relaxed) + state.doubled.load(Ordering::Relaxed);
            let (waiting, _, in_spool) = line.queue.waiting(in_spool);
            records += waiting as u64;
            spooled += in_spool;
            // A drop report that's still queued is lost too, so the records in it count as
            // unreported.
            untold += state.telling.load(Ordering::Relaxed) + state.untold.load(Ordering::Relaxed);
        }
        let chain = |line: &Line| {
            Some(ChainEnd {
                destination: line.state.name.clone(),
                checkpoint: line.state.chain()?,
            })
        };
        let checkpoints = shared.destinations.iter().filter_map(chain).collect();
        Shutdown {
            records,
            spooled,
            untold,
            checkpoints,
        }
    }
}

impl Drop for AuditLog {
    fn drop(&mut self) {
        if !self.threads.is_empty() {
            self.stop(DROP_WAIT);
        }
    }
}

impl fmt::Debug for AuditLog {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuditLog").finish_non_exhaustive()
    }
}
