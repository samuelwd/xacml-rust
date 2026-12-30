//! The log and the handle for the application.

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

/// Why an event wasn't accepted, or why [`Logger::record_and_wait`] can't confirm that its
/// record is kept. [`Logger::record`] returns it only for a log with a destination that has
/// [`OnFull::Stop`](crate::OnFull::Stop), for one that was shut down, and for an event of a
/// type that isn't in the catalog. A server answers with an error then, and not with the
/// decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Refused {
    /// The queue of the log is full, or that of a destination with
    /// [`OnFull::Stop`](crate::OnFull::Stop).
    Full,
    /// A destination with [`OnFull::Stop`](crate::OnFull::Stop) can't be written, or its
    /// receiver refused the record. For [`Logger::record_and_wait`], also a file or spool with
    /// [`OnFull::Drop`](crate::OnFull::Drop).
    Unwritable,
    /// The record wasn't safe in time. It's still on its way and may be written.
    Late,
    /// [`Logger::record_and_wait`] waited for a destination that had no room for the
    /// record, and dropped it. The others may have it.
    Dropped,
    /// [`Logger::record_and_wait`] found no destination that can say whether it has the
    /// record: none has a file, a spool, or [`OnFull::Stop`](crate::OnFull::Stop), or their
    /// formats have no form for the event. The record is on its way.
    Unconfirmed,
    /// The log was shut down, or its thread ended by a panic.
    Closed,
    /// The type of the event isn't in the [`Catalog`]. A record says that such an event
    /// came, without what was in it.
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
    /// The longest record in its format, if it has a limit of its own.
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
    /// Repeated events that are counted and of which no record tells yet.
    pub repeated: AtomicU64,
    /// Held while an event becomes records in the queues, so that a look at both never
    /// finds it twice, or not at all.
    pub moving: Mutex<()>,
    pub closed: AtomicBool,
    /// Until when the rest is to be written, set before `closed`.
    pub until: OnceLock<Instant>,
    /// The log's thread sleeps until it's woken.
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
    /// Whether places were reserved with the destinations that stop.
    pub promised: bool,
    /// The destination that doesn't get it.
    pub except: Option<usize>,
}

impl Shared {
    /// For the types in a catalog, so many events and bytes that may wait, and the
    /// destinations.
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

    /// Names the log's thread, once it runs.
    pub fn woken_by(&self, thread: Thread) {
        let _ = self.thread.set(thread);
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

    /// Wakes the log's thread only if it sleeps for good or half of what may wait
    /// does. Otherwise it looks by itself within a few milliseconds, so that a busy
    /// application makes no system call here.
    fn nudge(&self, before: usize, bytes: usize) {
        let half = before + 1 == self.most.div_ceil(2) || bytes >= self.most_bytes / 2;
        if half || (self.idle.load(Ordering::SeqCst) && self.idle.swap(false, Ordering::SeqCst)) {
            self.wake();
        }
    }

    /// Reserves a place with every destination that stops, or with none.
    fn promise(&self) -> Result<(), Refused> {
        for (index, state) in self.stops().enumerate() {
            let refused = state.refuses().or_else(|| {
                // Another thread may have taken the last place meanwhile.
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

    /// Nothing is taken any more, as nobody would make records of it.
    pub fn died(&self) {
        // First, so that whoever is refused finds the reason in the status.
        self.destinations.iter().for_each(|line| line.state.died());
        self.closed.store(true, Ordering::SeqCst);
    }

    /// An event of the log about itself, for all destinations but one. `false` if the log's
    /// own thread has ended.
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

    /// An ID for a record that the application wants to know beforehand, for
    /// example to answer with it.
    #[must_use]
    pub fn new_id(&self) -> RecordId {
        self.shared.ids.next()
    }

    /// Queues an event. It never blocks: the record is made and written on other threads.
    ///
    /// # Errors
    ///
    /// A destination with [`OnFull::Stop`](crate::OnFull::Stop) is full or can't be written,
    /// or the log was shut down. Don't do then what the event says. Without such a destination,
    /// an event that finds no place is dropped and counted, and that's no error. An
    /// event of a type that isn't in the catalog is always one.
    pub fn record(&self, event: Event) -> Result<RecordId, Refused> {
        self.give(event, None)
    }

    /// Queues an event, and waits until its record is kept: with every destination that
    /// has a file (on the disk with [`Sync::Always`](crate::Sync::Always)) or a spool,
    /// whatever its [`OnFull`](crate::OnFull), and with the receiver or writer of every other one
    /// that has [`OnFull::Stop`](crate::OnFull::Stop). It doesn't wait for a receiver or writer
    /// with [`OnFull::Drop`](crate::OnFull::Drop), so that a SIEM that is down doesn't hold up
    /// the application. `Ok` means that all of them have the record, and that there is one.
    ///
    /// It blocks the thread. In async code, call it where blocking is allowed. An event
    /// that [`repeats`](Event::repeats) is written by itself here.
    ///
    /// # Errors
    ///
    /// As [`record`](Self::record), and [`Refused::Late`], [`Refused::Dropped`], and
    /// [`Refused::Unconfirmed`].
    pub fn record_and_wait(&self, event: Event, timeout: Duration) -> Result<RecordId, Refused> {
        let confirms = |line: &&Line| line.state.confirms;
        let ack = Arc::new(Ack::new(
            self.shared.destinations.iter().filter(confirms).count(),
        ));
        let id = self.give(event, Some(Arc::clone(&ack)))?;
        self.shared.wake();
        ack.wait(timeout).map(|()| id)
    }

    /// Whether [`record`](Self::record) would accept an event now, to ask before a
    /// costly decision. The answer can change right after.
    ///
    /// # Errors
    ///
    /// As [`record`](Self::record).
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
            // What no path lists isn't kept while the event waits.
            if !self.shared.input {
                decision.input.as_mut().map(leave_out);
            }
            if !self.shared.result {
                decision.result.as_mut().map(leave_out);
            }
        }
        let shared = &*self.shared;
        let declared = shared.kinds.contains(event.kind.as_str());
        let weight = event.weight();
        let before = shared.waiting.fetch_add(1, Ordering::SeqCst);
        let bytes = shared.waiting_bytes.fetch_add(weight, Ordering::SeqCst);
        let undo = || {
            shared.waiting_bytes.fetch_sub(weight, Ordering::SeqCst);
            shared.waiting.fetch_sub(1, Ordering::SeqCst);
        };
        // After `waiting` was raised: at the end, the log's thread waits for it.
        if shared.closed.load(Ordering::SeqCst) {
            undo();
            return Err(Refused::Closed);
        }
        let id = event.id.unwrap_or_else(|| shared.ids.next());
        // One alone gets in whatever its size, so that a large one isn't lost for good.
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

    /// The state of the log and of each destination, for metrics and health checks.
    #[must_use]
    pub fn status(&self) -> Status {
        let load = |count: &AtomicU64| count.load(Ordering::Relaxed);
        let destination = |line: &Line| {
            let (waiting, first, mut status) = line.queue.waiting(|| line.state.status());
            status.waiting += waiting as u64;
            let oldest = line.state.oldest().or(first);
            // A clock that was set back gives an age of 0.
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

/// A log that runs. Keep it until the application ends, and call
/// [`shutdown`](Self::shutdown) then.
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
    /// Records that were lost, because a destination without a spool didn't take
    /// them in time, counted for each destination. Those that were dropped earlier are in
    /// [`Status`].
    pub records: u64,
    /// Records that wait in spools for the next start.
    pub spooled: u64,
    /// Records that were dropped, or refused and kept in no file, and of which no
    /// `audit_log.records.drop` tells, because the destination didn't take that in time. One
    /// more for each file that was found changed while the log shut down, and so without an
    /// `audit_log.file.recover`. Where that record was begun and not written, it counts in
    /// `records` instead.
    pub untold: u64,
    /// The last line of each chained file. Keep it elsewhere to find out later whether
    /// lines at the end were removed.
    pub checkpoints: Vec<ChainEnd>,
}

/// The last line of a chained file.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ChainEnd {
    /// The name of the file's destination.
    pub destination: String,
    /// The number and the hash of the line.
    pub checkpoint: Checkpoint,
}

/// How long a log that is dropped waits.
const DROP_WAIT: Duration = Duration::from_secs(5);

impl AuditLog {
    pub(crate) fn new(logger: Logger, threads: Vec<JoinHandle<()>>) -> Self {
        AuditLog { logger, threads }
    }

    /// Begins the settings of a log.
    pub fn builder(service: Service) -> Builder {
        Builder::new(service)
    }

    /// A [`Logger`] for this log.
    #[must_use]
    pub fn logger(&self) -> Logger {
        self.logger.clone()
    }

    /// The state of the log and of each destination.
    #[must_use]
    pub fn status(&self) -> Status {
        self.logger.status()
    }

    /// Accepts no more events, writes the ones that wait, and stops the threads, after this
    /// time at the latest. Records that a receiver without a spool didn't take until then are
    /// lost.
    pub fn shutdown(mut self, timeout: Duration) -> Shutdown {
        self.stop(timeout)
    }

    fn stop(&mut self, timeout: Duration) -> Shutdown {
        let until = after(timeout);
        let shared = &self.logger.shared;
        let _ = shared.until.set(until);
        shared.closed.store(true, Ordering::SeqCst);
        shared.wake();
        // The log's own thread is the last of the list. The others end after it.
        for thread in self.threads.drain(..).rev() {
            while !thread.is_finished() && Instant::now() < until {
                thread::sleep(Duration::from_millis(1));
            }
            for line in &shared.destinations {
                line.queue.close(until);
            }
            // One that is still blocked in a system call ends with the process.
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
            // Also those that the receiver has, as they're sent again.
            let in_spool =
                || state.spooled.load(Ordering::Relaxed) + state.doubled.load(Ordering::Relaxed);
            let (waiting, _, in_spool) = line.queue.waiting(in_spool);
            records += waiting as u64;
            spooled += in_spool;
            // What a record has to tell that waits here is lost with it.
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
