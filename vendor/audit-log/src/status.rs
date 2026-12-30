//! What an operator watches.

use std::fmt;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime};

use crate::catalog::own;
use crate::chain::Checkpoint;
use crate::primitives::{Unready, unready};
use crate::{Destination, Item, OnFull, Refused};

/// Why a destination didn't take records, as a fixed code: never a text of the
/// receiver, a URL, or a credential.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Trouble {
    /// The file, the standard output, or the spool can't be written: a full disk, a
    /// folder that is gone, a closed pipe. Or the thread of the destination or of the
    /// log ended by a panic.
    Write,
    /// The spool is full.
    SpoolFull,
    /// Part of the spool was damaged on the disk, and is lost.
    SpoolDamaged,
    /// The spool can't be read now. Nothing of it is given up.
    SpoolUnreadable,
    /// The receiver can't be reached, or the connection broke.
    Connect,
    /// The receiver took too long.
    Timeout,
    /// TLS failed: the certificate isn't trusted, is for another name, or ran out.
    Tls,
    /// A credential, certificate, or key file can't be read, or the system's CA
    /// certificates can't.
    Credential,
    /// The receiver refused the credentials.
    Unauthorized,
    /// The receiver answered with a redirect, which is never followed.
    Redirect,
    /// The receiver is busy or down: HTTP 408, 425, 429, or 5xx.
    Busy,
    /// The receiver doesn't take records at this address or with these settings, or
    /// its name leads to an address that can't be a receiver's: a link-local one, as
    /// the metadata services of cloud providers have, a multicast one, or none.
    Settings,
    /// The receiver refused records for what is in them.
    Refused,
    /// The receiver didn't confirm in time that it has the records.
    Unconfirmed,
    /// The answer of the receiver can't be read.
    Answer,
    /// The OpenSSL FIPS module can't be used, so that no hash can be made. A file with a
    /// chain and a spool take no record until it can, and a value to hash is written as
    /// `[unhashed]`. Only a build with the feature `fips` has it.
    Fips,
}

impl fmt::Display for Trouble {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Trouble::Write => "it can't be written",
            Trouble::SpoolFull => "the spool is full",
            Trouble::SpoolDamaged => "part of the spool was damaged",
            Trouble::SpoolUnreadable => "the spool can't be read",
            Trouble::Connect => "the receiver can't be reached",
            Trouble::Timeout => "the receiver took too long",
            Trouble::Tls => "TLS failed",
            Trouble::Credential => "a credential or certificate can't be read",
            Trouble::Unauthorized => "the receiver refused the credentials",
            Trouble::Redirect => "the receiver answered with a redirect",
            Trouble::Busy => "the receiver is busy or down",
            Trouble::Settings => {
                "the receiver doesn't take records at this address or with these settings"
            }
            Trouble::Refused => "the receiver refused records",
            Trouble::Unconfirmed => "the receiver didn't confirm the records",
            Trouble::Answer => "the receiver's answer can't be read",
            Trouble::Fips => "the OpenSSL FIPS module can't be used",
        })
    }
}

/// What went wrong last at a destination.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct LastTrouble {
    /// What it was.
    pub kind: Trouble,
    /// When it was.
    pub time: SystemTime,
}

/// The state of one destination.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct DestinationStatus {
    /// The name that it was given.
    pub name: String,
    /// Records that it took.
    pub sent: u64,
    /// Records that wait for it, in memory or in the spool.
    pub waiting: u64,
    /// Records that were dropped because too many waited, or lost in a damaged spool.
    pub dropped: u64,
    /// Records that the receiver will never take. They're in the file of refused
    /// records, if there is one and it has room.
    pub refused: u64,
    /// Events that its format has no form for, such as those that aren't decisions
    /// for OPA's format.
    pub skipped: u64,
    /// The age of the oldest record that waits.
    pub oldest: Option<Duration>,
    /// Whether the last attempt failed, its thread ended by a panic, or values that the
    /// privacy settings hash are written as `[unhashed]`, for [`Trouble::Fips`].
    pub failing: bool,
    /// The last trouble.
    pub trouble: Option<LastTrouble>,
    /// The text of the last [`Trouble::Fips`], which says what check of the OpenSSL FIPS
    /// module failed. It stays when the module works again.
    pub fips_error: Option<String>,
    /// The last line of a chained file.
    pub chain: Option<Checkpoint>,
}

/// The state of a log.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Status {
    /// Events that were taken.
    pub accepted: u64,
    /// Events that were dropped before any destination because too many waited.
    pub dropped: u64,
    /// Events that were refused, so that the application could stop.
    pub refused: u64,
    /// Events that wait to be made into records.
    pub waiting: u64,
    /// Each destination.
    pub destinations: Vec<DestinationStatus>,
}

/// Takes a lock, also of a thread that panicked: every state behind one is whole
/// between two statements.
pub(crate) fn hold<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Says that the thread of a destination has ended, and that it's dead if that was by a
/// panic in code of the application: a writer or a transport.
pub(crate) struct Guard<'s>(pub &'s State);

impl Drop for Guard<'_> {
    fn drop(&mut self) {
        if std::thread::panicking() {
            self.0.died();
        }
        self.0.ended.store(true, Ordering::SeqCst);
    }
}

/// The counters of a destination.
pub(crate) struct State {
    pub name: String,
    /// Whether the application stops when this destination can't keep up.
    pub stops: bool,
    /// Whether [`record_and_wait`](crate::Logger::record_and_wait) waits for it.
    pub confirms: bool,
    /// How many records, and how many bytes, can wait.
    pub capacity: (usize, usize),
    /// Records promised to a destination that stops, and not safe yet.
    pub promised: AtomicUsize,
    /// The bytes of those that are made.
    pub promised_bytes: AtomicUsize,
    /// Records can't be kept safe: a destination that stops takes no more.
    blocked: AtomicBool,
    /// The receiver doesn't take records.
    unreachable: AtomicBool,
    /// Its thread ended by a panic. Nothing brings it back.
    dead: AtomicBool,
    /// Values can't be hashed, and records go out without them.
    unhashed: AtomicBool,
    pub sent: AtomicU64,
    pub dropped: AtomicU64,
    /// Of the dropped, those that no record tells of yet.
    pub untold: AtomicU64,
    /// Whether its format has a form for the record that tells of them.
    pub tells_itself: bool,
    /// Those that it lost by itself, of which the other destinations are told.
    pub missed: AtomicU64,
    /// Those that a record tells of which isn't safe yet.
    pub telling: AtomicU64,
    pub refused: AtomicU64,
    pub skipped: AtomicU64,
    /// Records in the spool that aren't settled.
    pub spooled: AtomicU64,
    /// Settled ones that a restart would send again.
    pub doubled: AtomicU64,
    /// Held while a record in the spool goes from one count to another.
    counting: Mutex<()>,
    trouble: Mutex<Option<LastTrouble>>,
    fips_error: Mutex<Option<String>>,
    chain: Mutex<Option<Checkpoint>>,
    /// Whether it's a file with a hash chain.
    pub chained: bool,
    /// The number of the last line that the other destinations were told of.
    pub told_chain: AtomicU64,
    /// Its thread has ended.
    pub ended: AtomicBool,
    /// The time of the oldest record that was taken from the queue.
    oldest: Mutex<Option<SystemTime>>,
}

impl State {
    pub fn new(destination: &Destination) -> Self {
        State {
            name: destination.name.clone(),
            stops: destination.on_full == OnFull::Stop,
            confirms: destination.confirms(),
            capacity: (destination.queue, destination.queue_bytes),
            promised: AtomicUsize::new(0),
            promised_bytes: AtomicUsize::new(0),
            blocked: AtomicBool::new(false),
            unreachable: AtomicBool::new(false),
            dead: AtomicBool::new(false),
            unhashed: AtomicBool::new(false),
            sent: AtomicU64::new(0),
            dropped: AtomicU64::new(0),
            untold: AtomicU64::new(0),
            tells_itself: destination.format.has_events(),
            missed: AtomicU64::new(0),
            telling: AtomicU64::new(0),
            refused: AtomicU64::new(0),
            skipped: AtomicU64::new(0),
            spooled: AtomicU64::new(0),
            doubled: AtomicU64::new(0),
            counting: Mutex::new(()),
            trouble: Mutex::new(None),
            fips_error: Mutex::new(None),
            chain: Mutex::new(None),
            chained: destination.is_chained(),
            told_chain: AtomicU64::new(0),
            ended: AtomicBool::new(false),
            oldest: Mutex::new(None),
        }
    }

    /// Records can't be kept safe. As below, the reason is there first.
    pub fn failed(&self, trouble: Trouble) {
        self.noted(trouble);
        self.blocked.store(true, Ordering::SeqCst);
    }

    /// The same for an operation on a file or spool.
    pub fn failed_by(&self, error: &io::Error) {
        let trouble = self.trouble_of(error, Trouble::Write);
        self.failed(trouble);
    }

    /// The FIPS module can't be used, and why. The trouble to tell of.
    pub fn unready(&self, why: &Unready) -> Trouble {
        *hold(&self.fips_error) = Some(why.to_string());
        Trouble::Fips
    }

    /// The trouble behind an error: the FIPS module's, or else this one.
    pub fn trouble_of(&self, error: &io::Error, other: Trouble) -> Trouble {
        unready(error).map_or(other, |why| self.unready(&why))
    }

    /// The receiver doesn't take records, which a spool may keep safe. If the spool
    /// can't be written, that's the trouble to tell of.
    pub fn unreachable(&self, trouble: Trouble) {
        if !self.blocked.load(Ordering::SeqCst) {
            self.noted(trouble);
        }
        self.unreachable.store(true, Ordering::SeqCst);
    }

    /// Counts what is in the spool, and what became of a record that was there.
    pub fn count_spool(&self, waiting: u64, doubled: u64, count: impl FnOnce()) {
        let _counting = hold(&self.counting);
        self.spooled.store(waiting, Ordering::Relaxed);
        self.doubled.store(doubled, Ordering::Relaxed);
        count();
    }

    /// Trouble that is over already, or that only some records had.
    pub fn noted(&self, trouble: Trouble) {
        *hold(&self.trouble) = Some(LastTrouble {
            kind: trouble,
            time: SystemTime::now(),
        });
    }

    /// Records can be kept safe again.
    pub fn unblocked(&self) {
        self.blocked.store(false, Ordering::SeqCst);
    }

    /// The receiver takes records again.
    pub fn reached(&self) {
        self.unreachable.store(false, Ordering::SeqCst);
    }

    pub fn worked(&self) {
        self.unblocked();
        self.reached();
    }

    /// Why a destination that stops takes no record now, if so.
    pub fn refuses(&self) -> Option<Refused> {
        let is = |flag: &AtomicBool| flag.load(Ordering::SeqCst);
        if is(&self.blocked) || is(&self.dead) || is(&self.unhashed) {
            Some(Refused::Unwritable)
        } else if self.promised.load(Ordering::SeqCst) >= self.capacity.0
            || self.promised_bytes.load(Ordering::SeqCst) >= self.capacity.1
        {
            Some(Refused::Full)
        } else {
            None
        }
    }

    pub fn is_failing(&self) -> bool {
        let flags = [&self.blocked, &self.unreachable, &self.dead, &self.unhashed];
        flags.iter().any(|flag| flag.load(Ordering::SeqCst))
    }

    /// Whether values are hashed, or records go out without them: a destination that stops
    /// takes no more then.
    pub fn hashes(&self, unready: Option<&Unready>) {
        if let Some(why) = unready {
            self.noted(self.unready(why));
        }
        self.unhashed.store(unready.is_some(), Ordering::SeqCst);
    }

    /// A thread that it needs ended by a panic.
    pub fn died(&self) {
        self.noted(Trouble::Write);
        self.dead.store(true, Ordering::SeqCst);
    }

    /// Counts records that are lost, for a record that says how many.
    pub fn lost(&self, records: u64) {
        self.dropped.fetch_add(records, Ordering::Relaxed);
        self.missed(records);
        self.untold.fetch_add(records, Ordering::Relaxed);
    }

    /// Has the other destinations told that this one will never have so many records.
    pub fn missed(&self, records: u64) {
        self.missed.fetch_add(records, Ordering::Relaxed);
    }

    /// Counts a record that found no place, and what it had to tell.
    pub fn drop_one(&self, item: &Item) {
        self.dropped.fetch_add(1, Ordering::Relaxed);
        self.missed(u64::from(item.kind() != own::DROPPED));
        self.untold.fetch_add(1 + item.tells, Ordering::Relaxed);
    }

    pub fn set_chain(&self, chain: &Checkpoint) {
        *hold(&self.chain) = Some(chain.clone());
    }

    pub fn set_oldest(&self, time: Option<SystemTime>) {
        *hold(&self.oldest) = time;
    }

    pub fn oldest(&self) -> Option<SystemTime> {
        *hold(&self.oldest)
    }

    pub fn chain(&self) -> Option<Checkpoint> {
        hold(&self.chain).clone()
    }

    /// What it knows itself: the queue isn't among what waits.
    pub fn status(&self) -> DestinationStatus {
        let load = |count: &AtomicU64| count.load(Ordering::Relaxed);
        let _counting = hold(&self.counting);
        DestinationStatus {
            name: self.name.clone(),
            sent: load(&self.sent),
            waiting: load(&self.spooled),
            dropped: load(&self.dropped),
            refused: load(&self.refused),
            skipped: load(&self.skipped),
            oldest: None,
            failing: self.is_failing(),
            trouble: *hold(&self.trouble),
            fips_error: hold(&self.fips_error).clone(),
            chain: self.chain(),
        }
    }
}
