//! The log's thread, which makes records from events and queues them for the destinations.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::sync::mpsc::Receiver;
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use crate::catalog::own;
use crate::destination::{Ack, End, Item};
use crate::json::Charset;
use crate::log::{Line, Message, Shared};
use crate::primitives::{self, Unready};
use crate::record::{Record, Recorder};
use crate::status::hold;
use crate::{Event, Format, Outcome, RecordId};

/// How often the log's thread checks for events while it's awake.
const LOOK: Duration = Duration::from_millis(5);
/// How long the thread stays awake after the last event.
const AWAKE: Duration = Duration::from_millis(500);
/// The longest sleep, and the interval between two runs of `chores`.
const ASLEEP: Duration = Duration::from_millis(500);
/// How long repeated events are counted into one record.
const REPEATS: Duration = Duration::from_secs(60);
/// How many different repeated events are counted separately, and how many bytes they may use.
const MOST_REPEATS: (usize, usize) = (1024, 4 << 20);
/// The shortest time between two reports of the records that one destination dropped. The report at
/// the shutdown doesn't wait for it.
const TELL: Duration = Duration::from_secs(10);

struct Repeated {
    event: Event,
    weight: usize,
    since: Instant,
    last: SystemTime,
}

/// Closes the log for the application if its thread panics.
struct Guard(Arc<Shared>);

impl Drop for Guard {
    fn drop(&mut self) {
        if thread::panicking() {
            self.0.died();
        }
    }
}

/// The state of the log's thread.
pub(crate) struct Worker {
    shared: Arc<Shared>,
    recorder: Recorder,
    repeated: HashMap<Vec<u8>, Repeated>,
    /// The bytes that the events in `repeated` use.
    repeated_bytes: usize,
    /// When the dropped records of each destination were last reported.
    told: Vec<Option<Instant>>,
    /// `told_others[loser][other]` is how many records lost by the destination `loser` were
    /// reported to the destination `other`.
    told_others: Vec<Vec<u64>>,
    /// Whether a record was written with `[unhashed]`, and the FIPS module hasn't worked
    /// since.
    unhashed: bool,
}

impl Worker {
    pub fn new(shared: Arc<Shared>, recorder: Recorder) -> Self {
        let destinations = shared.destinations.len();
        Worker {
            shared,
            recorder,
            repeated: HashMap::new(),
            repeated_bytes: 0,
            told: vec![None; destinations],
            told_others: vec![vec![0; destinations]; destinations],
            unhashed: false,
        }
    }

    pub fn run(mut self, receiver: &Receiver<Message>) {
        let _guard = Guard(Arc::clone(&self.shared));
        let (mut busy, mut chores) = (Instant::now(), Instant::now());
        loop {
            let mut some = false;
            while let Ok(message) = receiver.try_recv() {
                self.take(message);
                some = true;
                if chores.elapsed() >= ASLEEP {
                    break;
                }
            }
            if chores.elapsed() >= ASLEEP {
                self.chores(false);
                chores = Instant::now();
            }
            if some {
                busy = Instant::now();
                continue;
            }
            // `closed` is read before `waiting`. An event that was accepted before `closed`
            // was set has already increased `waiting`.
            if self.shared.closed.load(Ordering::SeqCst)
                && self.shared.waiting.load(Ordering::SeqCst) == 0
            {
                self.chores(true);
                self.last_checkpoints(receiver);
                return;
            }
            if busy.elapsed() < AWAKE {
                thread::park_timeout(LOOK);
            } else {
                self.shared.idle.store(true, Ordering::SeqCst);
                // An event that arrived before `idle` was set may not have woken this thread, so
                // `waiting` is checked again.
                if self.shared.waiting.load(Ordering::SeqCst) == 0 {
                    thread::park_timeout(ASLEEP);
                }
                self.shared.idle.store(false, Ordering::SeqCst);
            }
        }
    }

    /// Makes a record. If a value couldn't be hashed, also stores the error in the state of
    /// every destination.
    fn record(&mut self, event: &Event, id: RecordId, time: SystemTime) -> Record {
        let record = self.recorder.record(event, id, time);
        if let Some(unready) = self.recorder.unhashed.take() {
            self.unhashed = true;
            self.tell_hashes(Some(&unready));
        }
        record
    }

    fn tell_hashes(&self, unready: Option<&Unready>) {
        let lines = self.shared.destinations.iter();
        lines.for_each(|line| line.state.hashes(unready));
    }

    fn take(&mut self, message: Message) {
        let Message {
            event,
            id,
            time,
            weight,
            ack,
            promised,
            except,
        } = message;
        // An event that a caller waits for is written immediately. If it were counted, it
        // would only be written up to a minute later.
        let counted = event.is_counted() && ack.is_none() && !self.is_first(&event, time);
        let record = (!counted).then(|| self.record(&event, id, time));
        // Frees the event's memory, such as its input, before the queue's byte count is
        // lowered.
        drop(event);
        self.shared
            .waiting_bytes
            .fetch_sub(weight, Ordering::SeqCst);
        let _moving = hold(&self.shared.moving);
        if let Some(record) = record {
            self.give(&record, ack, promised, except);
        } else {
            self.shared.repeated.fetch_add(1, Ordering::SeqCst);
            if promised {
                self.shared.unpromise();
            }
        }
        self.shared.waiting.fetch_sub(1, Ordering::SeqCst);
    }

    /// Returns whether an event must be written by itself, because it's the first of several equal
    /// events within a minute or can't be counted. Counts it otherwise.
    fn is_first(&mut self, event: &Event, time: SystemTime) -> bool {
        let mut key = event.sameness();
        let mut weight = event.weight() + key.len();
        let mut stands_for = event.clone();
        let full =
            self.repeated.len() >= MOST_REPEATS.0 || self.repeated_bytes + weight > MOST_REPEATS.1;
        if full && !self.repeated.contains_key(&key) {
            // The table is full. Failures with a new key are counted together by type, so a
            // caller who uses many names can't fill the memory. Other events are written one
            // by one, so a flood of failures can't hide a success. So are events whose type
            // isn't in the catalog, because there can be any number of such types.
            if event.outcome != Outcome::Failure || !self.shared.is_declared(event) {
                return true;
            }
            stands_for = Event::new(event.kind.clone()).outcome(event.outcome);
            key = stands_for.sameness();
            weight = 0;
        }
        if let Some(repeated) = self.repeated.get_mut(&key) {
            repeated.event.count += 1;
            repeated.last = time;
            return false;
        }
        stands_for.count = 0;
        self.repeated_bytes += weight;
        self.repeated.insert(
            key,
            Repeated {
                event: stands_for,
                weight,
                since: Instant::now(),
                last: time,
            },
        );
        true
    }

    /// Does the periodic work: writes the counted repetitions, and reports the dropped
    /// records.
    fn chores(&mut self, last: bool) {
        // `OnFull::Stop` can refuse every event while values can't be hashed. No event would
        // then show that the FIPS module works again, so the module is checked here.
        if self.unhashed && primitives::ready().is_ok() {
            self.unhashed = false;
            self.tell_hashes(None);
        }
        let mut due = Vec::new();
        let bytes = &mut self.repeated_bytes;
        self.repeated.retain(|_, repeated| {
            if !last && repeated.since.elapsed() < REPEATS {
                return true;
            }
            if repeated.event.count == 0 {
                *bytes -= repeated.weight;
                return false;
            }
            due.push((repeated.event.clone(), repeated.last));
            repeated.event.count = 0;
            repeated.since = Instant::now();
            !last
        });
        for (event, time) in due {
            let record = self.record(&event, self.shared.ids.next(), time);
            let _moving = hold(&self.shared.moving);
            self.shared
                .repeated
                .fetch_sub(event.count, Ordering::SeqCst);
            self.give(&record, None, false, None);
        }
        let shared = Arc::clone(&self.shared);
        for index in 0..shared.destinations.len() {
            if last || self.told[index].is_none_or(|told| told.elapsed() >= TELL) {
                self.tell_drops(index, last);
            }
        }
    }

    /// Reports the records that the destination `index` lost to every destination whose format has
    /// a form for the report. If a queue has no room, that report stays due.
    fn tell_drops(&mut self, index: usize, last: bool) {
        let shared = Arc::clone(&self.shared);
        let loser = &shared.destinations[index];
        let untold = || loser.state.untold.load(Ordering::Relaxed);
        for (at, line) in shared.destinations.iter().enumerate() {
            let itself = at == index;
            let owed = if itself {
                untold()
            } else {
                let missed = loser.state.missed.load(Ordering::Relaxed);
                missed - self.told_others[index][at]
            };
            if owed == 0 || !line.state.tells_itself {
                continue;
            }
            // If the losing destination's format can't express the report, the report to
            // another destination counts instead.
            let tells = if itself {
                owed
            } else if loser.state.tells_itself {
                0
            } else {
                untold().min(owed)
            };
            let event = Event::new(own::DROPPED)
                .outcome(Outcome::Failure)
                .detail("destination", loser.state.name.clone())
                .detail("records", owed);
            let record = self.record(&event, shared.ids.next(), SystemTime::now());
            let Some(bytes) = self.render(&record, line) else {
                continue;
            };
            let item = Item {
                tells,
                ..Item::new(&record, bytes)
            };
            let _moving = hold(&shared.moving);
            let told = line.queue.push_notice(item, last, || {
                line.state.telling.fetch_add(tells, Ordering::Relaxed);
                loser.state.untold.fetch_sub(tells, Ordering::Relaxed);
            });
            if told {
                self.told[index] = Some(Instant::now());
                if !itself {
                    self.told_others[index][at] += owed;
                }
            }
        }
    }

    /// Closes the files with a hash chain first, one after another, and sends the last checkpoint
    /// of each to the destinations that are still open. Without it, the lines of a short run could
    /// be removed or rewritten without being detected.
    fn last_checkpoints(&mut self, receiver: &Receiver<Message>) {
        let shared = Arc::clone(&self.shared);
        let Some(until) = shared.until.get().copied() else {
            return;
        };
        // Waiting for the files takes at most half of the time, so the receivers have the other
        // half.
        let most = Instant::now() + until.saturating_duration_since(Instant::now()) / 2;
        for line in shared.destinations.iter().filter(|line| line.state.chained) {
            let open = |other: &&Line| !other.state.ended.load(Ordering::SeqCst);
            let others = || shared.destinations.iter().filter(open);
            if others().all(|other| std::ptr::eq(other, line)) {
                return;
            }
            line.queue.close(until);
            while !line.state.ended.load(Ordering::SeqCst) && Instant::now() < most {
                thread::sleep(Duration::from_millis(1));
            }
            // Handles the events that the file's thread sent before it ended, such as a
            // recovery.
            while let Ok(message) = receiver.try_recv() {
                self.take(message);
            }
            let Some(chain) = line.state.chain() else {
                continue;
            };
            if chain.sequence == line.state.told_chain.load(Ordering::SeqCst)
                || !line.state.ended.load(Ordering::SeqCst)
            {
                continue;
            }
            let event = chain.event(line.state.name.clone());
            let record = self.record(&event, shared.ids.next(), SystemTime::now());
            let _moving = hold(&shared.moving);
            for other in others() {
                if let Some(bytes) = self.render(&record, other) {
                    other.queue.push_last(Item::new(&record, bytes));
                }
            }
        }
    }

    /// Returns a record in the format of a destination, or `None` if the format has no form
    /// for it. If the record is longer than the destination allows, members are removed and
    /// named in the record's `cut`.
    fn render(&self, record: &Record, line: &Line) -> Option<Arc<[u8]>> {
        let service = &self.recorder.service;
        let mut out = Vec::with_capacity(1024);
        if !line.format.write(record, service, line.charset, &mut out) {
            return None;
        }
        if let Some(longest) = line.longest.filter(|longest| out.len() > *longest) {
            record.clone().shorten(longest, |record| {
                out.clear();
                line.format.write(record, service, line.charset, &mut out);
                out.len()
            });
        }
        Some(out.into())
    }

    /// Queues a record for every destination except `except`, in the destination's format. Counts
    /// the record as skipped if the format has no form for it, and as dropped if the queue has no
    /// room.
    fn give(&self, record: &Record, ack: Option<Arc<Ack>>, promised: bool, except: Option<usize>) {
        type Form = (Format, Charset, Option<usize>);
        type Made = (Form, Option<Arc<[u8]>>);
        let mut made: Vec<Made> = Vec::with_capacity(self.shared.destinations.len());
        for (index, line) in self.shared.destinations.iter().enumerate() {
            if except == Some(index) {
                continue;
            }
            let form = (line.format, line.charset, line.longest);
            let bytes = match made.iter().find(|(other, _)| *other == form) {
                Some((_, bytes)) => bytes.clone(),
                None => {
                    let bytes = self.render(record, line);
                    made.push((form, bytes.clone()));
                    bytes
                }
            };
            let item = Item {
                ack: ack.clone().filter(|_| line.state.confirms),
                promised: promised && line.state.stops,
                ..Item::new(record, bytes.clone().unwrap_or_else(|| Arc::from([])))
            };
            if item.promised {
                line.state
                    .promised_bytes
                    .fetch_add(item.bytes.len(), Ordering::SeqCst);
            }
            if bytes.is_none() {
                line.state.skipped.fetch_add(1, Ordering::Relaxed);
                item.settle(&line.state, End::Skipped);
            } else if let Err(item) = line.queue.push(item) {
                line.state.drop_one(&item);
                item.settle(&line.state, End::Dropped);
            }
        }
    }
}
