//! The log's thread: makes records of events and gives them to the destinations.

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

/// How often the log's thread looks for events while there are some now and then.
const LOOK: Duration = Duration::from_millis(5);
/// How long it goes on looking before it sleeps until it's woken.
const AWAKE: Duration = Duration::from_millis(500);
/// How long it sleeps at most, for what it does by itself.
const ASLEEP: Duration = Duration::from_millis(500);
/// For how long repeated events are counted into one record.
const REPEATS: Duration = Duration::from_secs(60);
/// How many different ones are told apart, and the bytes of their events.
const MOST_REPEATS: (usize, usize) = (1024, 4 << 20);
/// How often a destination is told of dropped records.
const TELL: Duration = Duration::from_secs(10);

struct Repeated {
    event: Event,
    weight: usize,
    since: Instant,
    last: SystemTime,
}

/// Ends the log for the application if its thread panics.
struct Guard(Arc<Shared>);

impl Drop for Guard {
    fn drop(&mut self) {
        if thread::panicking() {
            self.0.died();
        }
    }
}

/// What the thread has.
pub(crate) struct Worker {
    shared: Arc<Shared>,
    recorder: Recorder,
    repeated: HashMap<Vec<u8>, Repeated>,
    /// The bytes of those events.
    repeated_bytes: usize,
    /// When each destination was last told of dropped records.
    told: Vec<Option<Instant>>,
    /// Of how many records that each lost each of the others was told.
    told_others: Vec<Vec<u64>>,
    /// Records went out without a hash, as none can be made.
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
            // `closed` is read first: an event that got in before it was set is in
            // `waiting` by then.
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
                // One that came before the line above didn't wake this thread.
                if self.shared.waiting.load(Ordering::SeqCst) == 0 {
                    thread::park_timeout(ASLEEP);
                }
                self.shared.idle.store(false, Ordering::SeqCst);
            }
        }
    }

    /// Makes a record, and tells the destinations if it lacks a hash.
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
        // One that a caller waits for is written by itself: counted, it would be safe only
        // a minute later.
        let counted = event.is_counted() && ack.is_none() && !self.is_first(&event, time);
        let record = (!counted).then(|| self.record(&event, id, time));
        // An input holds memory until here.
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

    /// Whether an event is the first of its kind in this minute. The others are
    /// counted.
    fn is_first(&mut self, event: &Event, time: SystemTime) -> bool {
        let mut key = event.sameness();
        let mut weight = event.weight() + key.len();
        let mut stands_for = event.clone();
        let full =
            self.repeated.len() >= MOST_REPEATS.0 || self.repeated_bytes + weight > MOST_REPEATS.1;
        if full && !self.repeated.contains_key(&key) {
            // Someone who comes under many names can't fill the memory, and can't hide what
            // succeeded among what was refused.
            if event.outcome != Outcome::Failure {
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

    /// What it does by itself: the counted repetitions, and the dropped records.
    fn chores(&mut self, last: bool) {
        // Looked for here, as no event comes that would show it while all are refused.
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

    /// Tells every destination of the records that one of them lost.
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
            // Where its own format can't say it, another one tells in its place.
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

    /// Ends the files with a hash chain first, one after another, so that the other
    /// destinations learn where each ends. Otherwise the lines of a short run could be
    /// removed or made anew, and nothing would show it.
    fn last_checkpoints(&mut self, receiver: &Receiver<Message>) {
        let shared = Arc::clone(&self.shared);
        let Some(until) = shared.until.get().copied() else {
            return;
        };
        // A file that can't be written leaves half of the time to the receivers.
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
            // What it had to tell meanwhile.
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

    /// A record in the format of a destination, and as long as that one takes. What is left
    /// out then is named in the record's `cut`.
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

    /// Gives a record to every destination, in its format.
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
