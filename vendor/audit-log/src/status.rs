//! The state of the log and its destinations, for operators.

use std::fmt;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime};

use crate::catalog::own;
use crate::chain::Checkpoint;
use crate::primitives::{self, UNUSABLE, Unready, unready};
use crate::{Destination, Item, OnFull, Refused};

/// Why a destination didn't take records, as a fixed code. It never contains a text of the
/// receiver, a URL, or a credential.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Trouble {
    /// The file, the standard output, or the spool can't be written, for example because of a
    /// full disk, a missing folder, or a closed pipe. Also set if the thread of the
    /// destination or of the log panicked.
    Write,
    /// The spool is full.
    SpoolFull,
    /// Part of the spool was damaged on the disk, and its records are lost.
    SpoolDamaged,
    /// The spool can't be read at the moment. None of its records are given up.
    SpoolUnreadable,
    /// The receiver can't be reached, or the connection broke.
    Connect,
    /// The receiver took too long.
    Timeout,
    /// TLS failed: the certificate isn't trusted, has another name, or has expired.
    Tls,
    /// A credential, certificate, or key file can't be read, or the system's CA certificates
    /// can't be loaded.
    Credential,
    /// The receiver refused the credentials.
    Unauthorized,
    /// The receiver answered with a redirect, which is never followed.
    Redirect,
    /// The receiver is busy or down: HTTP 408, 425, 429, or 5xx. Without `Retry-After`, 501, 505,
    /// and 506 count as [`Trouble::Settings`] instead.
    Busy,
    /// The receiver doesn't take records at this address or with these settings. Also set if its
    /// name only has addresses that aren't allowed: link-local addresses, such as those of the
    /// metadata services of cloud providers, and multicast and unspecified addresses.
    Settings,
    /// The receiver refused records because of their content.
    Refused,
    /// The receiver didn't confirm in time that it has the records.
    Unconfirmed,
    /// The receiver's answer can't be read.
    Answer,
    /// The FIPS module can't be used, so nothing can be hashed or sent over TLS. Until it works
    /// again, no record is written to a file with a hash chain or to a spool, and a value
    /// that the privacy settings hash is written as `[unhashed]`. Only a build with the
    /// feature `fips` or `fips-aws-lc` returns this.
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
            Trouble::Fips => UNUSABLE,
        })
    }
}

/// The last problem at a destination.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct LastTrouble {
    /// The kind of problem.
    pub kind: Trouble,
    /// When the problem occurred.
    pub time: SystemTime,
}

/// The state of one destination.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct DestinationStatus {
    /// The destination's name.
    pub name: String,
    /// Records that the destination took.
    pub sent: u64,
    /// Records that wait for the destination, in memory or in the spool.
    pub waiting: u64,
    /// Records that were dropped because too many waited, that were lost in a damaged spool, or
    /// that the transport gave up.
    pub dropped: u64,
    /// Records that the receiver refused for good. They're in the file of refused records, if there
    /// is one and they could be written to it.
    pub refused: u64,
    /// Events that the destination's format has no form for. For example, OPA's format only
    /// has decisions.
    pub skipped: u64,
    /// The age of the oldest record that waits.
    pub oldest: Option<Duration>,
    /// Whether the last attempt failed, the destination's thread panicked, or values that the
    /// privacy settings hash are written as `[unhashed]` because of [`Trouble::Fips`].
    pub failing: bool,
    /// The last problem.
    pub trouble: Option<LastTrouble>,
    /// The text of the last [`Trouble::Fips`], with the check of the FIPS module that
    /// failed. The text stays after the module works again.
    pub fips_error: Option<String>,
    /// The last line of a file with a hash chain.
    pub chain: Option<Checkpoint>,
}

/// The state of a log.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Status {
    /// Events that were accepted.
    pub accepted: u64,
    /// Events that were dropped before they reached a destination because too many waited.
    pub dropped: u64,
    /// Events that were refused because of [`OnFull::Stop`].
    pub refused: u64,
    /// Events that wait to be made into records.
    pub waiting: u64,
    /// The state of each destination.
    pub destinations: Vec<DestinationStatus>,
}

/// Locks a mutex, even if a thread panicked while it held the lock. That's safe here, because
/// the data behind every mutex is consistent after each statement.
pub(crate) fn hold<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Marks the thread of a destination as ended when it's dropped. If the thread panicked, for
/// example in a writer or transport of the application, also marks the destination as dead.
pub(crate) struct Guard<'s>(pub &'s State);

impl Drop for Guard<'_> {
    fn drop(&mut self) {
        if std::thread::panicking() {
            self.0.died();
        }
        self.0.ended.store(true, Ordering::SeqCst);
    }
}

/// The counters and flags of a destination.
pub(crate) struct State {
    pub name: String,
    /// Whether the destination has [`OnFull::Stop`].
    pub stops: bool,
    /// Whether [`record_and_wait`](crate::Logger::record_and_wait) waits for this
    /// destination.
    pub confirms: bool,
    /// How many records and how many bytes can wait.
    pub capacity: (usize, usize),
    /// Places reserved for records of a destination with [`OnFull::Stop`], until each record
    /// is settled.
    pub promised: AtomicUsize,
    /// The bytes of the records with a reserved place that are already in the destination's
    /// format.
    pub promised_bytes: AtomicUsize,
    /// Whether records can't be kept safe. A destination with [`OnFull::Stop`] then refuses
    /// events.
    blocked: AtomicBool,
    /// Whether the receiver doesn't take records.
    unreachable: AtomicBool,
    /// Whether a thread that the destination needs has panicked. It stays set.
    dead: AtomicBool,
    /// Whether records are written with `[unhashed]` because the FIPS module can't be used.
    unhashed: AtomicBool,
    pub sent: AtomicU64,
    pub dropped: AtomicU64,
    /// Lost records that no `audit_log.records.drop` record reports yet.
    pub untold: AtomicU64,
    /// Whether the destination's format has a form for `audit_log.records.drop`.
    pub tells_itself: bool,
    /// Records that only this destination lost, which are reported to the other destinations.
    /// Records that the log's own queue dropped count here only if this destination's format
    /// can't report them.
    pub missed: AtomicU64,
    /// Lost records that are named in a queued `audit_log.records.drop` record that isn't
    /// settled.
    pub telling: AtomicU64,
    pub refused: AtomicU64,
    pub skipped: AtomicU64,
    /// Records in the spool that aren't settled.
    pub spooled: AtomicU64,
    /// Settled records that a restart would send again.
    pub doubled: AtomicU64,
    /// Held while a record in the spool moves from one counter to another.
    counting: Mutex<()>,
    trouble: Mutex<Option<LastTrouble>>,
    fips_error: Mutex<Option<String>>,
    chain: Mutex<Option<Checkpoint>>,
    /// Whether the destination is a file with a hash chain.
    pub chained: bool,
    /// The number of the last line whose checkpoint was sent to the other destinations.
    pub told_chain: AtomicU64,
    /// Whether the destination's thread has ended.
    pub ended: AtomicBool,
    /// The time of the oldest record that was taken from the queue and isn't settled.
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

    /// Records that nothing can be kept safe. The trouble is stored first, as in
    /// [`hashes`](Self::hashes), so that whoever sees the flag also finds the reason.
    pub fn failed(&self, trouble: Trouble) {
        self.noted(trouble);
        self.blocked.store(true, Ordering::SeqCst);
    }

    /// Calls [`failed`](Self::failed) for the error of an operation on a file or spool.
    pub fn failed_by(&self, error: &io::Error) {
        let trouble = self.trouble_of(error, Trouble::Write);
        self.failed(trouble);
    }

    /// Stores the reason why the FIPS module can't be used, and returns [`Trouble::Fips`].
    pub fn unready(&self, why: &Unready) -> Trouble {
        *hold(&self.fips_error) = Some(why.to_string());
        Trouble::Fips
    }

    /// Returns [`Trouble::Fips`] if the FIPS module caused the error, and `other` otherwise.
    pub fn trouble_of(&self, error: &io::Error, other: Trouble) -> Trouble {
        unready(error).map_or(other, |why| self.unready(&why))
    }

    /// Records that the receiver doesn't take records, which a spool may still keep safe. If
    /// the spool can't be written either, that trouble is kept instead.
    pub fn unreachable(&self, trouble: Trouble) {
        // A transport only returns the kind of trouble, so the failed check is looked up here.
        if trouble == Trouble::Fips
            && let Err(why) = primitives::ready()
        {
            self.unready(&why);
        }
        if !self.blocked.load(Ordering::SeqCst) {
            self.noted(trouble);
        }
        self.unreachable.store(true, Ordering::SeqCst);
    }

    /// Sets the counts of the spool, and calls `count` under the same lock to count what
    /// happened to a record from the spool.
    pub fn count_spool(&self, waiting: u64, doubled: u64, count: impl FnOnce()) {
        let _counting = hold(&self.counting);
        self.spooled.store(waiting, Ordering::Relaxed);
        self.doubled.store(doubled, Ordering::Relaxed);
        count();
    }

    /// Stores the last problem and its time, without marking the destination as failing.
    pub fn noted(&self, trouble: Trouble) {
        *hold(&self.trouble) = Some(LastTrouble {
            kind: trouble,
            time: SystemTime::now(),
        });
    }

    /// Records that records can be kept safe again.
    pub fn unblocked(&self) {
        self.blocked.store(false, Ordering::SeqCst);
    }

    /// Records that the receiver takes records again.
    pub fn reached(&self) {
        self.unreachable.store(false, Ordering::SeqCst);
    }

    pub fn worked(&self) {
        self.unblocked();
        self.reached();
    }

    /// Returns why a destination with [`OnFull::Stop`] can't take a record now, or `None` if
    /// it can.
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

    /// Records whether values can be hashed: `None` if they can, or the error of the FIPS module.
    /// After an error, a destination with `OnFull::Stop` accepts no more records until this is
    /// called with `None`.
    pub fn hashes(&self, unready: Option<&Unready>) {
        if let Some(why) = unready {
            self.noted(self.unready(why));
        }
        self.unhashed.store(unready.is_some(), Ordering::SeqCst);
    }

    /// Records that a thread that this destination needs has panicked.
    pub fn died(&self) {
        self.noted(Trouble::Write);
        self.dead.store(true, Ordering::SeqCst);
    }

    /// Counts lost records, so that an `audit_log.records.drop` record reports them.
    pub fn lost(&self, records: u64) {
        self.dropped.fetch_add(records, Ordering::Relaxed);
        self.missed(records);
        self.untold.fetch_add(records, Ordering::Relaxed);
    }

    /// Counts records that this destination will never have, so that the other destinations
    /// are told.
    pub fn missed(&self, records: u64) {
        self.missed.fetch_add(records, Ordering::Relaxed);
    }

    /// Counts a record that found no room, and the lost records that it would have reported.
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

    /// Returns the state without the records in the queue, which the caller adds.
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
