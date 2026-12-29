//! The thread that sends the records of a destination.
//!
//! A receiver that fails is down, or it fails over one record: a filter in front of it
//! answers with 403, or a proxy with 502. The two are told apart by the other records. The
//! batch is halved until one record fails alone. That one is set aside, and the others go
//! on. It's sent again alone, after longer and longer waits, and refused only after
//! [`TRIES`] of these attempts failed and each time the next request with other records
//! succeeded. While the others fail too, nothing counts against it, and it waits like them.
//!
//! Only so many are set aside. Those that find no room stay in hand behind the others, and
//! are sent only if no others come. A spool can't let go of anything as long as a record that
//! was read is in hand, so it takes them back before it's full.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use super::refused::RefusedFile;
use super::{LOOK, Remote, Source};
use crate::catalog::own;
use crate::destination::{Backoff, End, Item};
use crate::status::State;
use crate::{Delivery, Fate, Trouble};

/// After how many failures alone, each with a success of others behind it, a record is
/// refused. One that is as good as the others gets there less than once in 4,096 times,
/// however often the receiver fails at random: each time, it's more likely to be taken.
const TRIES: u32 = 12;
/// After how many answers a record that the receiver had no time for is set aside too. It's
/// never refused for that.
const BUSY: u32 = 4;
/// How many records, and how many bytes, are set aside at most. Beyond that the first of
/// them don't wait between their attempts.
const MOST_ASIDE: (usize, usize) = (64, 4 << 20);
/// How many records, and how many bytes, are searched for one that the receiver takes.
const MOST_IN_HAND: (usize, usize) = (10_000, 32 << 20);
/// The longest wait that a receiver can ask for.
const LONGEST_WAIT: Duration = Duration::from_secs(3600);

/// A record over which the receiver failed when it was sent alone.
struct Suspect {
    item: Item,
    /// The last attempt failed, and nothing else was sent since.
    failed: bool,
    /// How many attempts failed while the receiver took others.
    tries: u32,
    next: Instant,
    backoff: Backoff,
}

pub(super) struct Sender<'s> {
    settings: Remote,
    refused: Option<RefusedFile>,
    state: &'s State,
    source: Source<'s>,
    backoff: Backoff,
    /// The oldest first.
    aside: Vec<Suspect>,
    /// How many of those in hand, the last ones, failed alone too and found no room there.
    known: usize,
    /// The last request succeeded, those with a suspect aside.
    works: bool,
    /// A request succeeded since the last record that failed alone.
    proven: bool,
    /// It failed while there was nothing to send.
    quiet: bool,
}

/// What became of a request.
enum Then {
    /// Something was settled, or the next one has fewer records.
    Go,
    /// It failed, and the next one waits so long.
    Wait(Trouble, Duration),
}

impl<'s> Sender<'s> {
    pub fn new(
        settings: Remote,
        refused: Option<RefusedFile>,
        state: &'s State,
        source: Source<'s>,
    ) -> Self {
        let backoff = Backoff::new(settings.retry.0, settings.retry.1);
        let mut sender = Sender {
            settings,
            refused,
            state,
            source,
            backoff,
            aside: Vec::new(),
            known: 0,
            works: false,
            proven: false,
            quiet: false,
        };
        // Those that an earlier run set aside.
        for item in sender.source.set_aside_before() {
            let suspect = sender.suspect(item, Instant::now());
            sender.aside.push(suspect);
        }
        sender
    }

    pub fn run(mut self) {
        self.work();
        let lost = self.settings.transport.lost_at_the_end();
        self.settings.count(self.state, lost);
    }

    fn work(&mut self) {
        loop {
            let next = self.aside.iter().map(|suspect| suspect.next).min();
            let look = next.map_or(LOOK, |next| {
                let left = next.saturating_duration_since(Instant::now());
                left.clamp(Duration::from_millis(1), LOOK)
            });
            let Some(items) = self.source.next(&self.settings, self.state, look) else {
                break;
            };
            if items.is_empty() {
                if !self.try_aside(false) {
                    return;
                }
                self.idle();
            } else if !self.deliver(items) {
                break;
            }
        }
        self.last();
    }

    fn idle(&mut self) {
        if self.source.closing().is_some() {
            return;
        }
        // Short, as the application may shut down meanwhile.
        let timeout = self.settings.timeout.min(Duration::from_secs(2));
        let idle = self.settings.transport.idle(timeout);
        self.settings.count_lost(self.state);
        match idle {
            Ok(()) if self.quiet => {
                self.quiet = false;
                self.state.reached();
            }
            Ok(()) => {}
            Err(trouble) => {
                self.quiet = true;
                self.state.unreachable(trouble);
            }
        }
    }

    /// At the end, those that are set aside: what is in a spool stays there.
    fn last(&mut self) {
        if matches!(self.source, Source::Spool(_)) {
            return;
        }
        if self.refused.is_none() {
            // They would be lost: as long as there's time, one may still be taken.
            while let Some(next) = self.aside.iter().map(|suspect| suspect.next).min() {
                let left = next.saturating_duration_since(Instant::now());
                if !self.source.sleep(left) || !self.try_aside(false) {
                    return;
                }
            }
            return;
        }
        // One more attempt for each, and then the file has it.
        for suspect in std::mem::take(&mut self.aside) {
            let item = &suspect.item;
            let sent = self.time().map(|time| {
                self.settings
                    .request(self.state, std::slice::from_ref(item), time)
            });
            match sent {
                Some(Delivery::Taken) => self.took(item),
                Some(Delivery::Refused) => self.refuse(item),
                _ => {
                    let file = self.refused.as_mut();
                    if file.is_some_and(|file| file.write(&self.state.name, item)) {
                        self.state.noted(Trouble::Refused);
                        self.done(item, End::Kept, &self.state.refused);
                    }
                }
            }
        }
    }

    fn set_oldest(&self, items: &[Item]) {
        let aside = self.aside.first().map(|suspect| suspect.item.time());
        let first = items.first().map(Item::time);
        self.state.set_oldest(aside.into_iter().chain(first).min());
    }

    /// Counts a record, and settles it if it's from the queue. One from the spool was
    /// settled when it got there.
    fn done(&self, item: &Item, end: End, count: &AtomicU64) {
        let add = || {
            count.fetch_add(1, Ordering::Relaxed);
        };
        match self.source {
            Source::Queue(queue) => {
                queue.done(1, add);
                item.settle(self.state, end);
            }
            Source::Spool(spool) => spool.settle(self.state, add),
        }
    }

    /// How long a request may take, or `None` once the time is over.
    fn time(&self) -> Option<Duration> {
        let left = self.source.closing().map_or(Duration::MAX, |until| {
            until.saturating_duration_since(Instant::now())
        });
        let time = left.min(self.settings.timeout);
        (!time.is_zero()).then_some(time)
    }

    /// Sends records until each has been taken, refused, or set aside. `false` if the time
    /// is over before.
    fn deliver(&mut self, mut items: Vec<Item>) -> bool {
        // How many go at once: fewer after a failure, and more again after a success.
        let mut size = items.len();
        // The receiver failed over this batch before.
        let mut failed = false;
        // How often it had no time for some of these.
        let mut busy = 0;
        self.known = 0;
        while !items.is_empty() {
            self.set_oldest(&items);
            self.find_room(&mut items);
            if items.is_empty() {
                break;
            }
            // One that failed is at fault if the next request succeeds: no other one is tried
            // in between.
            let is_open = self.aside.iter().any(|suspect| suspect.failed);
            let worked = self.works;
            if worked && !is_open && !self.try_aside(true) {
                return false;
            }
            if worked && self.known == items.len() {
                // They have failed before. Perhaps others come that show who is at fault.
                let wait = self.backoff.next();
                let more = self.source.next(&self.settings, self.state, wait);
                items.splice(..0, more.unwrap_or_default());
            }
            let fresh = items.len() - self.known;
            size = size.clamp(1, if fresh > 0 { fresh } else { items.len() });
            let Some(time) = self.time() else {
                return false;
            };
            let delivery = self.settings.request(self.state, &items[..size], time);
            let then = match delivery {
                Delivery::Taken => {
                    for item in items.drain(..size) {
                        self.took(&item);
                    }
                    size = size.saturating_mul(2);
                    self.succeeded();
                    Then::Go
                }
                Delivery::Each(fates) => {
                    let then = self.each(&mut items, size, fates, &mut busy);
                    size = items.len();
                    then
                }
                Delivery::Refused if size > 1 => {
                    size /= 2;
                    Then::Go
                }
                Delivery::Refused => {
                    self.refuse(&items.remove(0));
                    // The next one alone too: refusals often come in a row.
                    size = 2;
                    Then::Go
                }
                Delivery::Again(trouble, wait) => {
                    self.others_failed();
                    Then::Wait(trouble, self.backoff.next().max(asked_for(wait)))
                }
                Delivery::Failed(trouble) if size > 1 => {
                    self.others_failed();
                    if std::mem::replace(&mut failed, true) {
                        // Another request than the last one, and a smaller one.
                        size /= 2;
                        Then::Wait(trouble, Duration::ZERO)
                    } else {
                        Then::Wait(trouble, self.backoff.next())
                    }
                }
                Delivery::Failed(trouble) => {
                    self.others_failed();
                    failed = true;
                    size = 2;
                    self.failed_alone(&mut items);
                    if std::mem::take(&mut self.proven) {
                        Then::Wait(trouble, Duration::ZERO)
                    } else {
                        // Perhaps it's down.
                        Then::Wait(trouble, self.backoff.next())
                    }
                }
            };
            let then = match then {
                // The rest is set aside, and waits by itself.
                Then::Wait(trouble, _) if items.is_empty() => Then::Wait(trouble, Duration::ZERO),
                then => then,
            };
            if !self.go_on(then) && !items.is_empty() {
                return false;
            }
        }
        self.set_oldest(&[]);
        match self.source {
            Source::Spool(spool) => spool.delivered(self.state),
            // The next record shows whether the receiver works, so one that failed can't
            // stop the application for good.
            Source::Queue(_) if !self.works => self.state.unblocked(),
            Source::Queue(_) => {}
        }
        true
    }

    /// Says how it went, and waits if it has to. `false` if the time is over.
    fn go_on(&mut self, then: Then) -> bool {
        let Then::Wait(trouble, wait) = then else {
            self.backoff.reset();
            self.quiet = false;
            match self.source {
                Source::Spool(_) => self.state.reached(),
                Source::Queue(_) => self.state.worked(),
            }
            return true;
        };
        self.works = false;
        match self.source {
            // What is in the spool is safe.
            Source::Spool(_) => self.state.unreachable(trouble),
            Source::Queue(_) => {
                self.state.unreachable(trouble);
                self.state.failed(trouble);
            }
        }
        if self.source.closing().is_some() && matches!(self.source, Source::Spool(_)) {
            return false;
        }
        wait.is_zero() || self.source.sleep(wait)
    }

    /// The first records of the batch, each with a fate of its own.
    fn each(
        &mut self,
        items: &mut Vec<Item>,
        size: usize,
        fates: Vec<Fate>,
        busy: &mut u32,
    ) -> Then {
        let any = fates.contains(&Fate::Taken);
        *busy += 1;
        let (mut kept, mut again) = (Vec::new(), None);
        let mut fates = fates.into_iter();
        for item in items.drain(..size) {
            match fates.next() {
                Some(Fate::Taken) => self.took(&item),
                Some(Fate::Refused) => self.refuse(&item),
                Some(Fate::Again(trouble)) => {
                    again = Some(trouble);
                    // Those after it may go in although this one has to wait for long.
                    if *busy < BUSY {
                        kept.push(item);
                    } else if let Err(item) = self.set_aside(item, false) {
                        kept.push(item);
                    }
                }
                Some(Fate::Failed(trouble)) => {
                    // It failed, and others in the same answer were taken.
                    let left = if any {
                        self.set_aside(item, true)
                    } else {
                        Err(item)
                    };
                    if let Err(item) = left {
                        again = Some(trouble);
                        kept.push(item);
                    }
                }
                // The transport didn't say.
                None => {
                    again = again.or(Some(Trouble::Busy));
                    kept.push(item);
                }
            }
        }
        kept.append(items);
        *items = kept;
        if any {
            self.succeeded();
        } else {
            self.others_failed();
        }
        again.map_or(Then::Go, |trouble| Then::Wait(trouble, self.backoff.next()))
    }

    /// The first record of these failed alone.
    fn failed_alone(&mut self, items: &mut Vec<Item>) {
        let item = items.remove(0);
        self.known = self.known.min(items.len());
        if let Err(item) = self.set_aside(item, true) {
            // Too many are set aside. Only one that the receiver takes shows that it works,
            // and there may be none among these.
            let bytes: usize = items.iter().map(Item::size).sum();
            let mut more = Vec::new();
            if items.len() < MOST_IN_HAND.0 && bytes < MOST_IN_HAND.1 {
                more = self.source.more(self.state);
            }
            let is_last = more.is_empty();
            items.splice(..0, more);
            items.push(item);
            self.known += 1;
            // A spool that is full takes no others as long as it keeps those that the
            // receiver has.
            if let Source::Spool(spool) = self.source
                && is_last
                && spool.put_back(items, self.state)
            {
                items.clear();
            }
        }
    }

    /// Sets those aside that found no room before, as far as there's some now.
    fn find_room(&mut self, items: &mut Vec<Item>) {
        self.known = self.known.min(items.len());
        while self.known > 0
            && let Some(item) = items.pop()
        {
            if let Err(item) = self.set_aside(item, false) {
                items.push(item);
                break;
            }
            self.known -= 1;
        }
    }

    fn suspect(&self, item: Item, next: Instant) -> Suspect {
        Suspect {
            item,
            failed: false,
            tries: 0,
            next,
            backoff: Backoff::new(self.settings.retry.0, self.settings.retry.1),
        }
    }

    /// Sets a record aside, or gives it back if there's no room.
    #[expect(clippy::result_large_err, reason = "it comes back as it went in")]
    fn set_aside(&mut self, item: Item, failed: bool) -> Result<(), Item> {
        if self.is_full(item.size()) {
            return Err(item);
        }
        let mut suspect = self.suspect(item, Instant::now());
        suspect.next += suspect.backoff.next();
        suspect.failed = failed;
        self.aside.push(suspect);
        if self.keep_aside() {
            return Ok(());
        }
        // The disk has no room for it: it stays in its place in the spool.
        match self.aside.pop() {
            Some(suspect) => Err(suspect.item),
            None => Ok(()),
        }
    }

    fn is_full(&self, more: usize) -> bool {
        let sizes = self.aside.iter().map(|suspect| suspect.item.size());
        self.aside.len() >= MOST_ASIDE.0
            || (!self.aside.is_empty() && sizes.sum::<usize>() + more > MOST_ASIDE.1)
    }

    /// Has the spool keep those that are set aside.
    fn keep_aside(&self) -> bool {
        match self.source {
            Source::Queue(_) => true,
            Source::Spool(spool) => {
                let items = self.aside.iter().map(|suspect| &suspect.item);
                spool.keep_aside(items, self.state)
            }
        }
    }

    /// Sends one of those that are set aside, alone, if its time has come. `among` others,
    /// one goes at once if there are too many. `false` if the time is over.
    fn try_aside(&mut self, among: bool) -> bool {
        // Only one, as the next request is to show whether the receiver works.
        let now = Instant::now();
        let due = |suspect: &&Suspect| suspect.next <= now;
        let best = |suspect: &&Suspect| (suspect.tries, std::cmp::Reverse(suspect.next));
        let mut one = self.aside.iter().filter(due).max_by_key(best);
        if one.is_none() && among && self.is_full(0) {
            one = self.aside.iter().max_by_key(best);
        }
        let Some(id) = one.map(|suspect| suspect.item.id()) else {
            return true;
        };
        let Some(at) = self
            .aside
            .iter()
            .position(|suspect| suspect.item.id() == id)
        else {
            return true;
        };
        let Some(time) = self.time() else {
            return false;
        };
        let item = std::slice::from_ref(&self.aside[at].item);
        let delivery = self.settings.request(self.state, item, time);
        if !matches!(delivery, Delivery::Taken) {
            self.others_failed();
        }
        let suspect = &mut self.aside[at];
        let wait = suspect.backoff.next();
        match delivery {
            Delivery::Taken => {
                let suspect = self.aside.remove(at);
                self.took(&suspect.item);
                self.succeeded();
                self.keep_aside();
                self.go_on(Then::Go);
            }
            Delivery::Refused => {
                let suspect = self.aside.remove(at);
                self.refuse(&suspect.item);
                self.keep_aside();
            }
            Delivery::Failed(trouble) => {
                (suspect.failed, suspect.next) = (true, Instant::now() + wait);
                self.state.noted(trouble);
            }
            Delivery::Again(trouble, asked) => {
                suspect.next = Instant::now() + wait.max(asked_for(asked));
                self.state.noted(trouble);
            }
            // It has no time for this one.
            Delivery::Each(_) => {
                suspect.next = Instant::now() + wait;
                self.state.noted(Trouble::Busy);
            }
        }
        true
    }

    /// The receiver took others: what failed alone before that was at fault.
    fn succeeded(&mut self) {
        (self.works, self.proven) = (true, true);
        for suspect in &mut self.aside {
            suspect.tries += u32::from(std::mem::take(&mut suspect.failed));
        }
        let guilty: Vec<Suspect> = self
            .aside
            .extract_if(.., |suspect| suspect.tries >= TRIES)
            .collect();
        for suspect in &guilty {
            self.refuse(&suspect.item);
        }
        if !guilty.is_empty() {
            self.keep_aside();
        }
    }

    /// Another request failed: perhaps the receiver is down, and no record is at fault.
    fn others_failed(&mut self) {
        for suspect in &mut self.aside {
            suspect.failed = false;
        }
    }

    fn took(&self, item: &Item) {
        self.done(item, End::Kept, &self.state.sent);
    }

    fn refuse(&mut self, item: &Item) {
        self.state.noted(Trouble::Refused);
        let kept = self
            .refused
            .as_mut()
            .is_some_and(|file| file.write(&self.state.name, item));
        if !kept {
            // Lost: a record says so. If it's that record itself, what it tells is told again
            // later, and it isn't counted, or there would be no end.
            let lost = if item.kind() == own::DROPPED {
                item.tells
            } else {
                1
            };
            self.state.missed(u64::from(item.kind() != own::DROPPED));
            self.state.untold.fetch_add(lost, Ordering::Relaxed);
        }
        let end = if kept { End::Kept } else { End::Lost };
        self.done(item, end, &self.state.refused);
    }
}

impl Remote {
    /// Sends records.
    fn request(&mut self, state: &State, items: &[Item], timeout: Duration) -> Delivery {
        let delivery = self.transport.send(items, timeout);
        self.count_lost(state);
        as_a_whole(delivery)
    }

    /// Counts what the transport has given up since.
    fn count_lost(&mut self, state: &State) {
        let lost = self.transport.lost();
        self.count(state, lost);
    }

    fn count(&self, state: &State, lost: u64) {
        if lost > 0 {
            state.noted(Trouble::Refused);
            state.lost(lost);
        }
    }
}

/// How long a receiver may ask to be left alone.
fn asked_for(wait: Option<Duration>) -> Duration {
    wait.unwrap_or_default().min(LONGEST_WAIT)
}

/// An answer with a fate for each record in which all have the same is one for them all.
fn as_a_whole(delivery: Delivery) -> Delivery {
    let Delivery::Each(fates) = &delivery else {
        return delivery;
    };
    let Some(first) = fates.first() else {
        return delivery;
    };
    let same = fates
        .iter()
        .all(|fate| std::mem::discriminant(fate) == std::mem::discriminant(first));
    match first {
        Fate::Failed(trouble) if same => Delivery::Failed(*trouble),
        Fate::Taken if same && fates.len() == 1 => Delivery::Taken,
        Fate::Refused if same && fates.len() == 1 => Delivery::Refused,
        _ => delivery,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_receiver_waits_an_hour_at_most() {
        let hours = |hours: u64| Duration::from_secs(hours * 3600);
        assert_eq!(asked_for(None), Duration::ZERO);
        assert_eq!(asked_for(Some(hours(1) / 2)), hours(1) / 2);
        assert_eq!(asked_for(Some(hours(10_000))), hours(1));
    }
}
