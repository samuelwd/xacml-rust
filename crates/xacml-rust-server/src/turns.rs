//! Limits the requests that are being evaluated or wait for a thread, in total and for each
//! client, and decides which request gets the next thread. Waiting clients take turns, so a
//! client that sends many slow requests delays mostly its own. With 3 or more threads, a
//! client that has all but one thread gets no more while other clients wait.

use std::collections::{HashMap, VecDeque};
use std::hash::Hash;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use tokio::sync::Notify;

pub(crate) struct Turns<C: Eq + Hash + Clone> {
    /// The maximum number of requests, including those that wait.
    places: usize,
    state: Mutex<State<C>>,
}

struct State<C> {
    /// The number of current requests.
    taken: usize,
    /// The number of free threads. While there are any, no request waits.
    free: usize,
    /// A client with this many threads is passed over while other clients wait.
    most_of_client: usize,
    next: u64,
    clients: HashMap<C, OfClient>,
    /// The clients with waiting requests, in order. The first client below the thread limit
    /// gets the next thread, or the first client if none is below the limit.
    order: VecDeque<C>,
}

/// The requests of one client.
#[derive(Default)]
struct OfClient {
    taken: usize,
    /// The waiting requests, with their numbers.
    waiting: VecDeque<(u64, Arc<Notify>)>,
}

impl OfClient {
    /// Returns the number of threads that the client has.
    fn threads(&self) -> usize {
        self.taken - self.waiting.len()
    }
}

/// The reason that a request can't wait.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Busy {
    Full,
    /// The client has the maximum number of requests for one client.
    TooManyOfClient,
}

impl<C: Eq + Hash + Clone> State<C> {
    /// Gives a free thread to the next waiting request, or marks the thread as free.
    fn give(&mut self) {
        let has_few = |client| self.clients.get(client).is_some_and(|of| of.threads() < self.most_of_client);
        // Two clients can't both have reached the limit, so this looks at no more than two
        // clients.
        let first = self.order.iter().position(has_few).unwrap_or(0);
        let next = self.order.remove(first).and_then(|client| {
            let of_client = self.clients.get_mut(&client)?;
            let (_, thread) = of_client.waiting.pop_front()?;
            if !of_client.waiting.is_empty() {
                self.order.push_back(client);
            }
            Some(thread)
        });
        match next {
            Some(thread) => thread.notify_one(),
            None => self.free += 1,
        }
    }

    /// Removes a request, which may have a thread or still wait for one.
    fn leave(&mut self, client: &C, number: u64) {
        let Some(of_client) = self.clients.get_mut(client) else { return };
        self.taken -= 1;
        of_client.taken -= 1;
        let waited = of_client.waiting.len();
        of_client.waiting.retain(|(other, _)| *other != number);
        let has_thread = of_client.waiting.len() == waited;
        if !has_thread && of_client.waiting.is_empty() {
            self.order.retain(|other| other != client);
        }
        if of_client.taken == 0 {
            self.clients.remove(client);
        }
        if has_thread {
            self.give();
        }
    }
}

impl<C: Eq + Hash + Clone> Turns<C> {
    /// Returns the state for this many threads, and this many requests that can wait for one.
    pub fn new(threads: usize, queue: usize) -> Arc<Self> {
        // With 2 threads, keeping one for others would take half of them from a single client.
        let most_of_client = if threads >= 3 { threads - 1 } else { threads };
        let (clients, order) = (HashMap::new(), VecDeque::new());
        let state = State { taken: 0, free: threads, most_of_client, next: 0, clients, order };
        Arc::new(Turns { places: threads + queue, state: Mutex::new(state) })
    }

    fn state(&self) -> MutexGuard<'_, State<C>> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Waits for a thread. Returns an error if there are too many requests in total, or
    /// already `most` of this client.
    pub async fn take(self: &Arc<Self>, client: C, most: usize) -> Result<Turn<C>, Busy> {
        let (turn, thread) = {
            let mut state = self.state();
            if state.clients.get(&client).is_some_and(|of_client| of_client.taken >= most) {
                return Err(Busy::TooManyOfClient);
            }
            if state.taken >= self.places {
                return Err(Busy::Full);
            }
            let number = state.next;
            state.next += 1;
            state.taken += 1;
            let has_thread = state.free > 0;
            state.free -= usize::from(has_thread);
            let of_client = state.clients.entry(client.clone()).or_default();
            of_client.taken += 1;
            let thread = (!has_thread).then(Arc::<Notify>::default);
            if let Some(thread) = &thread {
                let is_first = of_client.waiting.is_empty();
                of_client.waiting.push_back((number, Arc::clone(thread)));
                if is_first {
                    state.order.push_back(client.clone());
                }
            }
            (Turn { turns: Arc::clone(self), client, number }, thread)
        };
        if let Some(thread) = thread {
            thread.notified().await;
        }
        Ok(turn)
    }
}

/// The place of a request, and its thread. Dropping it frees both. That also works for a
/// request that still waits, for example if its client disconnects.
pub(crate) struct Turn<C: Eq + Hash + Clone> {
    turns: Arc<Turns<C>>,
    client: C,
    number: u64,
}

impl<C: Eq + Hash + Clone> Drop for Turn<C> {
    fn drop(&mut self) {
        self.turns.state().leave(&self.client, self.number);
    }
}

#[cfg(test)]
mod tests {
    use std::future::Future;
    use std::pin::{Pin, pin};
    use std::task::{Context, Poll, Waker};

    use super::*;

    type Taken = Result<Turn<char>, Busy>;
    type Waiting<'t> = Pin<&'t mut dyn Future<Output = Taken>>;

    fn poll(future: &mut Waiting<'_>) -> Option<Taken> {
        match future.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
            Poll::Ready(turn) => Some(turn),
            Poll::Pending => None,
        }
    }

    /// Requests a turn that must be granted or refused at once.
    fn take(turns: &Arc<Turns<char>>, client: char, most: usize) -> Taken {
        poll(&mut (pin!(turns.take(client, most)) as Waiting<'_>)).unwrap()
    }

    fn is_empty(turns: &Turns<char>, threads: usize) -> bool {
        let state = turns.state();
        state.taken == 0 && state.free == threads && state.clients.is_empty() && state.order.is_empty()
    }

    #[test]
    fn clients_have_it_in_turn() {
        let turns = Turns::new(1, 5);
        let mut running = take(&turns, 'a', 9).unwrap();
        let (a1, a2, a3) = (pin!(turns.take('a', 9)), pin!(turns.take('a', 9)), pin!(turns.take('a', 9)));
        let (b1, c1) = (pin!(turns.take('b', 9)), pin!(turns.take('c', 9)));
        let mut all: [(&str, Waiting<'_>); 5] = [("a1", a1), ("a2", a2), ("a3", a3), ("b1", b1), ("c1", c1)];
        for (name, waits) in &mut all {
            assert!(poll(waits).is_none(), "{name}");
        }
        let mut order = Vec::new();
        while order.len() < all.len() {
            // Only one of the waiting requests gets the thread.
            drop(running);
            let mut next = all.iter_mut().filter(|(name, _)| !order.contains(name));
            let (name, turn) = next.find_map(|(name, waits)| Some((*name, poll(waits)?))).unwrap();
            order.push(name);
            running = turn.unwrap();
        }
        assert_eq!(order, ["a1", "b1", "c1", "a2", "a3"]);
        drop(running);
        assert!(is_empty(&turns, 1));
    }

    /// Each client queues its next request while its current request still holds the thread.
    /// The new request goes behind all clients already waiting.
    #[test]
    fn who_comes_back_waits_for_its_turn() {
        let turns = Turns::new(1, 9);
        let names = ['a', 'b', 'c'];
        let mut running = Some(take(&turns, 'z', 9).unwrap());
        let mut waits = names.map(|name| Box::pin(turns.take(name, 9)));
        for wait in &mut waits {
            assert!(poll(&mut (wait.as_mut() as Waiting<'_>)).is_none());
        }
        for turn in 0..9 {
            drop(running.take());
            let next = turn % names.len();
            let given = poll(&mut (waits[next].as_mut() as Waiting<'_>));
            running = Some(given.unwrap_or_else(|| panic!("turn {turn} went to another client")).unwrap());
            waits[next] = Box::pin(turns.take(names[next], 9));
            assert!(poll(&mut (waits[next].as_mut() as Waiting<'_>)).is_none());
        }
        drop(waits);
        drop(running);
        assert!(is_empty(&turns, 1));
    }

    /// Returns the order in which clients get a thread. One client has all `threads` threads
    /// with slow requests and one more request that waits, ahead of three other clients. First
    /// one slow request ends, and then each quick one.
    fn beside_slow_requests(threads: usize) -> Vec<char> {
        let turns = Turns::new(threads, 9);
        let mut slow: Vec<_> = (0..threads).map(|_| take(&turns, 's', 99).unwrap()).collect();
        let mut waits = ['s', 'a', 'b', 'c'].map(|name| (name, Box::pin(turns.take(name, 99))));
        for (_, wait) in &mut waits {
            assert!(poll(&mut (wait.as_mut() as Waiting<'_>)).is_none());
        }
        let mut order = Vec::new();
        let mut running = slow.pop();
        while order.len() < waits.len() {
            drop(running.take());
            let mut left = waits.iter_mut().filter(|(name, _)| !order.contains(name));
            let next = left.find_map(|(name, wait)| Some((*name, poll(&mut (wait.as_mut() as Waiting<'_>))?)));
            let (name, turn) = next.unwrap();
            order.push(name);
            running = turn.ok();
        }
        drop((running, slow));
        assert!(is_empty(&turns, threads));
        order
    }

    #[test]
    fn slow_requests_of_one_client_leave_a_thread_to_others() {
        for threads in [3, 4, 16] {
            assert_eq!(beside_slow_requests(threads), ['a', 'b', 'c', 's'], "{threads} threads");
        }
        // With only 1 or 2 threads, keeping one for others would take all or half of them, so
        // the slow client gets its turn.
        for threads in [1, 2] {
            assert_eq!(beside_slow_requests(threads), ['s', 'a', 'b', 'c'], "{threads} threads");
        }
    }

    #[test]
    fn who_hangs_up_is_forgotten() {
        let turns = Turns::new(1, 5);
        let running = take(&turns, 'a', 9).unwrap();
        {
            let mut gone = pin!(turns.take('b', 9));
            assert!(poll(&mut (gone.as_mut() as Waiting<'_>)).is_none());
            assert_eq!(turns.state().order, ['b']);
        }
        assert!(turns.state().order.is_empty() && turns.state().taken == 1);
        {
            // The request gets a thread, but is dropped before it's polled again.
            let mut gone = pin!(turns.take('c', 9));
            assert!(poll(&mut (gone.as_mut() as Waiting<'_>)).is_none());
            drop(running);
            assert_eq!(turns.state().free, 0);
        }
        assert!(is_empty(&turns, 1));
    }

    #[test]
    fn places_and_shares_are_given_back() {
        let turns = Turns::new(2, 2);
        let running = [take(&turns, 'a', 2).unwrap(), take(&turns, 'b', 2).unwrap()];
        let refused = |client| take(&turns, client, 2).err();
        {
            let mut waits: Waiting<'_> = pin!(turns.take('a', 2));
            assert!(poll(&mut waits).is_none());
            assert_eq!(refused('a'), Some(Busy::TooManyOfClient));
            let mut other: Waiting<'_> = pin!(turns.take('c', 2));
            assert!(poll(&mut other).is_none());
            assert_eq!([refused('a'), refused('b')], [Some(Busy::TooManyOfClient), Some(Busy::Full)]);
        }
        // A running request counts toward the client's share, like a waiting one.
        let mut second: Waiting<'_> = pin!(turns.take('a', 2));
        assert!(poll(&mut second).is_none());
        drop(running);
        assert!(poll(&mut second).unwrap().is_ok());
        assert!(is_empty(&turns, 2));
    }
}
