//! The thread that sends the records of a destination.
//!
//! A failing receiver is either down, or fails because of a single record: for example, a
//! filter in front of it answers with 403, or a proxy with 502. The other records show which
//! of the two it is. The batch is halved until one record fails alone. That record is set
//! aside, and the others are sent. The record is retried alone, after increasing waits. It's
//! only refused after [`TRIES`] attempts failed and the next request with other records
//! succeeded each time. While other records fail too, a failure doesn't count against the
//! record.
//!
//! The number of records that are set aside is limited. If there's no room for a failed
//! record, it stays in hand after the others, and is only sent if no others arrive. A spool
//! can't delete anything while a record that was read from it is in hand, so it takes these
//! records back before it's full.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use super::refused::RefusedFile;
use super::{LOOK, Remote, Source};
use crate::catalog::own;
use crate::destination::{Backoff, End, Item};
use crate::status::State;
use crate::{Delivery, Fate, Trouble};

/// A record is refused after this many failed attempts that were each followed by a success
/// with other records. If a receiver fails at random, each attempt is at least as likely to
/// succeed as to count against the record. A valid record is therefore refused in less than 1
/// of 4,096 cases.
const TRIES: u32 = 12;
/// From this many answers with a separate fate for each record on, the records of a batch that the
/// receiver is too busy for are set aside too. Such a record is never refused for that reason.
const BUSY: u32 = 4;
/// The most records and bytes that are set aside, although a single record can be larger. At this
/// limit, if other records wait to be sent, the record with the most counted failures is retried
/// before its wait is over.
const MOST_ASIDE: (usize, usize) = (64, 4 << 20);
/// While the thread looks for a record that the receiver takes, it reads more records as long as it
/// has fewer records and bytes than this in hand.
const MOST_IN_HAND: (usize, usize) = (10_000, 32 << 20);
/// The longest wait that a receiver can ask for.
const LONGEST_WAIT: Duration = Duration::from_secs(3600);

/// A record that is set aside and retried alone.
struct Suspect {
    item: Item,
    /// Whether the last attempt failed and no other request was sent since.
    failed: bool,
    /// How many attempts failed while the receiver took other records.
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
    /// The records that are set aside, in the order in which that happened.
    aside: Vec<Suspect>,
    /// How many records at the end of the batch also failed alone, and found no room in
    /// `aside`.
    known: usize,
    /// Whether the receiver has taken a record since the last request that has to be repeated. A
    /// request that was refused, or that failed with a record from `aside`, doesn't change this.
    works: bool,
    /// Whether a request succeeded since the last record that failed alone.
    proven: bool,
    /// Whether the transport's last `idle` call failed, with no success since.
    quiet: bool,
}

/// What happens after a request.
enum Then {
    /// Send the next request at once: a record was settled, or the next request has fewer
    /// records.
    Go,
    /// The request failed with this trouble. Wait this long before the next one.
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
        // Continues with the records that an earlier run set aside.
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
        // The timeout is short, because the application could shut down during the call.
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

    /// Handles the records that are set aside when the log shuts down. With a spool, they
    /// stay in the spool.
    fn last(&mut self) {
        if matches!(self.source, Source::Spool(_)) {
            return;
        }
        if self.refused.is_none() {
            // Without a file for refused records, these records would be lost, so they're
            // retried until the deadline.
            while let Some(next) = self.aside.iter().map(|suspect| suspect.next).min() {
                let left = next.saturating_duration_since(Instant::now());
                if !self.source.sleep(left) || !self.try_aside(false) {
                    return;
                }
            }
            return;
        }
        // Tries each record once more while there's time, and writes it to the file if the attempt
        // fails or the time is up.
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

    /// Counts a record. A record from the queue is also settled. A record from the spool was
    /// already settled when it was written to the spool.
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

    /// Returns how long a request may take, or `None` once the deadline has passed.
    fn time(&self) -> Option<Duration> {
        let left = self.source.closing().map_or(Duration::MAX, |until| {
            until.saturating_duration_since(Instant::now())
        });
        let time = left.min(self.settings.timeout);
        (!time.is_zero()).then_some(time)
    }

    /// Sends records until each has been taken, refused, set aside, or put back into the spool.
    /// Returns `false` if the shutdown stops the sending before that.
    fn deliver(&mut self, mut items: Vec<Item>) -> bool {
        // The number of records in the next request. It's reduced after a failure, and
        // increased after a success.
        let mut size = items.len();
        // Whether the receiver has already failed for this batch.
        let mut failed = false;
        // How many answers gave a separate fate for each record.
        let mut busy = 0;
        self.known = 0;
        while !items.is_empty() {
            self.set_oldest(&items);
            self.find_room(&mut items);
            if items.is_empty() {
                break;
            }
            // A record that has just failed alone is at fault if the next request succeeds,
            // so no other record from `aside` is tried in between.
            let is_open = self.aside.iter().any(|suspect| suspect.failed);
            let worked = self.works;
            if worked && !is_open && !self.try_aside(true) {
                return false;
            }
            if worked && self.known == items.len() {
                // All remaining records have failed before. New records may arrive that show
                // whether the records or the receiver are at fault.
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
                    // The next request has at most two records, because refusals often come in a
                    // row.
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
                        // The next request isn't the same as the last one, because it has
                        // fewer records, so it's sent without a wait.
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
                        // The receiver may be down.
                        Then::Wait(trouble, self.backoff.next())
                    }
                }
            };
            let then = match then {
                // Every remaining record was set aside, and each has its own wait.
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
            // The next record shows whether the receiver works. If the destination stayed
            // blocked, one failed record could stop the application forever.
            Source::Queue(_) if !self.works => self.state.unblocked(),
            Source::Queue(_) => {}
        }
        true
    }

    /// Updates the state after a request, and waits if necessary. Returns `false` if sending
    /// should stop because the log is shutting down.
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
            // The records are safe in the spool.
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

    /// Handles an answer that gives the first `size` records of the batch a separate fate
    /// each.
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
                    // After enough such answers, this record is set aside, so that the records
                    // after it don't have to wait with it.
                    if *busy < BUSY {
                        kept.push(item);
                    } else if let Err(item) = self.set_aside(item, false) {
                        kept.push(item);
                    }
                }
                Some(Fate::Failed(trouble)) => {
                    // If other records in the same answer were taken, the failure counts against
                    // this record.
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
                // The transport returned fewer fates than records.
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

    /// Sets the first record aside after it failed alone. If there's no room, keeps it in
    /// hand.
    fn failed_alone(&mut self, items: &mut Vec<Item>) {
        let item = items.remove(0);
        self.known = self.known.min(items.len());
        if let Err(item) = self.set_aside(item, true) {
            // Too many records are set aside. Only a success shows that the receiver works,
            // and it's possible that none of the records in hand can succeed, so more records
            // are read.
            let bytes: usize = items.iter().map(Item::size).sum();
            let mut more = Vec::new();
            if items.len() < MOST_IN_HAND.0 && bytes < MOST_IN_HAND.1 {
                more = self.source.more(self.state);
            }
            let is_last = more.is_empty();
            items.splice(..0, more);
            items.push(item);
            self.known += 1;
            // The spool can't delete delivered records while a record that was read from it
            // is in hand, and it takes no new records once it's full. So it may take the
            // records in hand back.
            if let Source::Spool(spool) = self.source
                && is_last
                && spool.put_back(items, self.state)
            {
                items.clear();
            }
        }
    }

    /// Sets aside the records that found no room before, as many as there's room for now.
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

    /// Sets a record aside. Returns the record as the error if there's no room for it.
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
        // The spool couldn't store the record as set aside, so the record keeps its place in the
        // spool.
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

    /// Makes the spool store the records that are set aside. Returns `false` if that fails.
    fn keep_aside(&self) -> bool {
        match self.source {
            Source::Queue(_) => true,
            Source::Spool(spool) => {
                let items = self.aside.iter().map(|suspect| &suspect.item);
                spool.keep_aside(items, self.state)
            }
        }
    }

    /// Sends a single record from `aside` whose wait is over. If `among` is set, other
    /// records are waiting to be sent, and a record is also sent before its wait is over if
    /// `aside` is full. Returns `false` once the deadline has passed.
    fn try_aside(&mut self, among: bool) -> bool {
        // Only one record is sent, because the next request must show whether the receiver
        // works.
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
            // The receiver is too busy for this record, or the answer has no fate for it.
            Delivery::Each(_) => {
                suspect.next = Instant::now() + wait;
                self.state.noted(Trouble::Busy);
            }
        }
        true
    }

    /// Notes that the receiver took other records, so a record that failed alone just before
    /// was at fault. Refuses the records that have now reached [`TRIES`].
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

    /// Notes that another request failed. The receiver may be down, so the last failure
    /// doesn't count against a record.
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
            // The record is lost, so a drop report must count it. If the record is itself a
            // drop report, only the records that it reports are counted again. Counting the
            // report too would never end.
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
    /// Sends records, and counts what the transport has lost.
    fn request(&mut self, state: &State, items: &[Item], timeout: Duration) -> Delivery {
        let delivery = self.transport.send(items, timeout);
        self.count_lost(state);
        as_a_whole(delivery, items.len())
    }

    /// Counts the records that the transport has given up since the last call.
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

/// Returns the wait that a receiver asked for, limited to [`LONGEST_WAIT`].
fn asked_for(wait: Option<Duration>) -> Duration {
    wait.unwrap_or_default().min(LONGEST_WAIT)
}

/// Converts an answer with a fate for each record into one for the whole batch, if all fates
/// are failures or if the batch has a single record. An answer can have fewer fates than
/// the batch has `records`. The records without one are sent again.
fn as_a_whole(delivery: Delivery, records: usize) -> Delivery {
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
        Fate::Taken if records == 1 => Delivery::Taken,
        Fate::Refused if records == 1 => Delivery::Refused,
        _ => delivery,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_fate_applies_to_the_batch_only_if_it_has_one_record() {
        let each = |fate: Fate| Delivery::Each(vec![fate]);
        assert!(matches!(as_a_whole(each(Fate::Taken), 1), Delivery::Taken));
        assert!(matches!(
            as_a_whole(each(Fate::Refused), 1),
            Delivery::Refused
        ));
        for fate in [Fate::Taken, Fate::Refused] {
            assert!(matches!(as_a_whole(each(fate), 2), Delivery::Each(_)));
        }
    }

    #[test]
    fn a_receiver_waits_an_hour_at_most() {
        let hours = |hours: u64| Duration::from_secs(hours * 3600);
        assert_eq!(asked_for(None), Duration::ZERO);
        assert_eq!(asked_for(Some(hours(1) / 2)), hours(1) / 2);
        assert_eq!(asked_for(Some(hours(10_000))), hours(1));
    }
}
