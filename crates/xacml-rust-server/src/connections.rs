//! The open connections of a listener, and which of them has to go when there
//! are too many.
//!
//! A connection is a stranger's until its client has shown who it is. Strangers
//! can be displaced by newer connections, and others can't, so nobody keeps
//! clients out by holding connections. Nor does a client that has a name: beyond
//! its share, more of its own count as a stranger's.
//!
//! The address with the most strangers loses the oldest of them. So whoever opens
//! many in a short time displaces its own, and not a client that has just come and
//! hasn't had the time to say who it is.

use std::cmp::Reverse;
use std::collections::{BTreeSet, HashMap};
use std::net::{IpAddr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use tokio::sync::{Notify, watch};

use crate::auth::Client;

pub(crate) struct Connections {
    most: usize,
    /// At most for one address, if there's such a limit.
    most_of_address: Option<usize>,
    /// At most for one client that can't be displaced.
    most_of_client: usize,
    open: Mutex<Open>,
    /// Those whose task still runs, displaced ones too.
    running: watch::Sender<usize>,
}

/// The open connections by their number. A new one has the highest.
#[derive(Default)]
struct Open {
    next: u64,
    all: HashMap<u64, One>,
    /// Those of a Unix socket have no address, and count as those of one.
    addresses: HashMap<Option<IpAddr>, OfAddress>,
    /// The addresses that have strangers, by [`OfAddress::rank`], so that the one
    /// with the most is found without a look at each.
    crowds: BTreeSet<(Rank, Option<IpAddr>)>,
    /// How many each client has that can't be displaced.
    clients: HashMap<Client, usize>,
}

struct One {
    address: Option<IpAddr>,
    displaced: Arc<Notify>,
    /// Set if it can't be displaced and its client has a name.
    client: Option<Client>,
}

#[derive(Default)]
struct OfAddress {
    open: usize,
    strangers: BTreeSet<u64>,
}

/// The number of strangers, and the oldest one, which comes first of two.
type Rank = (usize, Reverse<u64>);

impl OfAddress {
    fn rank(&self) -> Option<Rank> {
        Some((self.strangers.len(), Reverse(*self.strangers.first()?)))
    }
}

impl Open {
    /// Changes what an address has, and its rank with it.
    fn change(&mut self, address: Option<IpAddr>, change: impl FnOnce(&mut OfAddress)) {
        let of_address = self.addresses.entry(address).or_default();
        let before = of_address.rank();
        change(of_address);
        let after = of_address.rank();
        if of_address.open == 0 {
            self.addresses.remove(&address);
        }
        if before != after {
            before.map(|rank| self.crowds.remove(&(rank, address)));
            after.map(|rank| self.crowds.insert((rank, address)));
        }
    }

    fn add(&mut self, address: Option<IpAddr>, displaced: Arc<Notify>) -> u64 {
        let number = self.next;
        self.next += 1;
        self.all.insert(number, One { address, displaced, client: None });
        self.change(address, |of_address| {
            of_address.open += 1;
            of_address.strangers.insert(number);
        });
        number
    }

    /// Whether the connection can't be displaced from here on, as its client has
    /// no more than `most` of these.
    fn recognize(&mut self, number: u64, client: Option<&Client>, most: usize) -> bool {
        if let (Some(client), Some(one)) = (client, self.all.get_mut(&number)) {
            let count = self.clients.entry(client.clone()).or_default();
            if *count >= most {
                return false;
            }
            *count += 1;
            one.client = Some(client.clone());
        }
        if let Some(address) = self.all.get(&number).map(|one| one.address) {
            self.change(address, |of_address| {
                of_address.strangers.remove(&number);
            });
        }
        true
    }

    /// Forgets a connection. One that was displaced is forgotten already.
    fn remove(&mut self, number: u64) -> Option<One> {
        let one = self.all.remove(&number)?;
        if let Some(client) = &one.client
            && let Some(count) = self.clients.get_mut(client)
        {
            *count -= 1;
            if *count == 0 {
                self.clients.remove(client);
            }
        }
        self.change(one.address, |of_address| {
            of_address.open -= 1;
            of_address.strangers.remove(&number);
        });
        Some(one)
    }

    /// Ends a connection, if there's one to end.
    fn displace(&mut self, number: Option<u64>) -> bool {
        let one = number.and_then(|number| self.remove(number));
        one.map(|one| one.displaced.notify_one()).is_some()
    }
}

/// What came of a new connection.
pub(crate) struct Opened {
    /// `None` if there's no place for it.
    pub place: Option<Place>,
    /// Whether another one had to go.
    pub has_displaced: bool,
}

impl Connections {
    pub fn new(most: usize, most_of_address: Option<usize>, most_of_client: usize) -> Arc<Self> {
        let (running, _) = watch::channel(0);
        Arc::new(Connections { most, most_of_address, most_of_client, open: Mutex::default(), running })
    }

    fn open(&self) -> MutexGuard<'_, Open> {
        self.open.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A place for a new connection, if need be that of the oldest stranger: of
    /// its own address when that has too many, else of the one with the most.
    pub fn enter(self: &Arc<Self>, address: Option<IpAddr>) -> Opened {
        let address = address.map(group);
        let mut open = self.open();
        let mut has_displaced = false;
        if let (Some(_), Some(most)) = (address, self.most_of_address)
            && let Some(of_address) = open.addresses.get(&address)
            && of_address.open >= most
        {
            let oldest = of_address.strangers.first().copied();
            if !open.displace(oldest) {
                return Opened { place: None, has_displaced };
            }
            has_displaced = true;
        }
        if open.all.len() >= self.most {
            let oldest = open.crowds.last().map(|((_, Reverse(oldest)), _)| *oldest);
            if !open.displace(oldest) {
                return Opened { place: None, has_displaced };
            }
            has_displaced = true;
        }
        let displaced = Arc::new(Notify::new());
        let number = open.add(address, Arc::clone(&displaced));
        self.running.send_modify(|running| *running += 1);
        let place =
            Place { connections: Arc::clone(self), number, address, displaced, is_known: AtomicBool::new(false) };
        Opened { place: Some(place), has_displaced }
    }

    /// How many still run.
    pub fn running(&self) -> usize {
        *self.running.borrow()
    }

    /// Waits until none runs.
    pub async fn end(&self) {
        // The sender is in `self`, so this can't fail.
        let _ = self.running.subscribe().wait_for(|running| *running == 0).await;
    }
}

/// The addresses that count as one: those of an IPv6 network of 64 bits, as a
/// single machine has all of them.
fn group(address: IpAddr) -> IpAddr {
    match address.to_canonical() {
        IpAddr::V6(address) => Ipv6Addr::from_bits(address.to_bits() >> 64 << 64).into(),
        address => address,
    }
}

/// The place of an open connection, given back when it's dropped.
pub(crate) struct Place {
    connections: Arc<Connections>,
    number: u64,
    address: Option<IpAddr>,
    displaced: Arc<Notify>,
    is_known: AtomicBool,
}

impl Place {
    /// The client has shown who it is, so the connection isn't displaced, unless
    /// the client has its share already. `None` is one that needs no name.
    pub fn recognize(&self, client: Option<&Client>) {
        if !self.is_known.load(Relaxed) {
            let is_known = self.connections.open().recognize(self.number, client, self.connections.most_of_client);
            self.is_known.store(is_known, Relaxed);
        }
    }

    /// The address of the client, or the network that counts as one.
    pub fn address(&self) -> Option<IpAddr> {
        self.address
    }

    /// Waits until a newer connection has taken the place. This one ends then.
    pub async fn displaced(&self) {
        self.displaced.notified().await;
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        self.connections.open().remove(self.number);
        self.connections.running.send_modify(|running| *running -= 1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn is_displaced(place: &Place) -> bool {
        !place.connections.open().all.contains_key(&place.number)
    }

    fn enter(connections: &Arc<Connections>, address: &str) -> Option<Place> {
        connections.enter(Some(address.parse().unwrap())).place
    }

    #[test]
    fn the_oldest_stranger_goes_first() {
        let connections = Connections::new(3, None, 3);
        let places: Vec<Place> = (0..3).map(|_| connections.enter(None).place.unwrap()).collect();
        places[0].recognize(None);
        let new = connections.enter(None);
        assert!(new.has_displaced);
        assert_eq!(places.iter().map(is_displaced).collect::<Vec<_>>(), [false, true, false]);
        new.place.as_ref().unwrap().recognize(None);
        places[2].recognize(None);
        // All are known, so there's no place, until one ends.
        let refused = connections.enter(None);
        assert!(refused.place.is_none() && !refused.has_displaced);
        assert_eq!(connections.running(), 4);
        drop(places);
        assert_eq!(connections.running(), 1);
        assert!(!connections.enter(None).has_displaced);
        drop(new);
        let open = connections.open();
        assert!(open.all.is_empty() && open.crowds.is_empty() && open.addresses.is_empty());
    }

    #[test]
    fn an_address_displaces_its_own() {
        let connections = Connections::new(5, Some(2), 5);
        let other = enter(&connections, "192.0.2.1").unwrap();
        let first = enter(&connections, "192.0.2.2").unwrap();
        // The same address, as a listener for IPv6 has it.
        let second = enter(&connections, "::ffff:192.0.2.2").unwrap();
        let third = enter(&connections, "192.0.2.2").unwrap();
        assert!(is_displaced(&first) && !is_displaced(&second) && !is_displaced(&other));
        second.recognize(None);
        third.recognize(None);
        assert!(enter(&connections, "192.0.2.2").is_none());
        assert!(!is_displaced(&other));
        // It has room again when one ends.
        drop(third);
        assert!(enter(&connections, "192.0.2.2").is_some());
        // Of IPv6, a network of 64 bits is one.
        let _held = [enter(&connections, "2001:db8::1"), enter(&connections, "2001:db8::2")].map(|place| {
            let place = place.unwrap();
            place.recognize(None);
            place
        });
        assert!(enter(&connections, "2001:db8::3").is_none());
        assert!(enter(&connections, "2001:db8:0:1::1").is_some());
    }

    /// Such as one with an address of IPv4 and one of IPv6.
    #[test]
    fn a_client_keeps_its_share() {
        let connections = Connections::new(4, None, 2);
        let (one, other) = (Client::Token("one".into()), Client::Token("other".into()));
        let mut places: Vec<Place> = (0..4).map(|_| connections.enter(None).place.unwrap()).collect();
        for place in &places {
            // A connection counts once.
            place.recognize(Some(&one));
            place.recognize(Some(&one));
        }
        let new = connections.enter(None).place.unwrap();
        new.recognize(Some(&other));
        assert_eq!(places.iter().map(is_displaced).collect::<Vec<_>>(), [false, false, true, false]);
        // When one ends, the next request of another connection takes its part.
        places.remove(0);
        places[2].recognize(Some(&one));
        assert!(connections.open().crowds.is_empty());
        drop((places, new));
        assert!(connections.open().clients.is_empty());
    }

    /// A client that connects needs a round trip to say who it is. Strangers from a
    /// few addresses don't take its place in that time, however many they open.
    #[test]
    fn a_flood_displaces_its_own() {
        let connections = Connections::new(8, Some(8), 4);
        let flood = |many: usize| -> Vec<Place> {
            let addresses = ["192.0.2.1", "2001:db8::1"].into_iter().cycle();
            addresses.take(many).filter_map(|address| enter(&connections, address)).collect()
        };
        let mut held = flood(8);
        let new = enter(&connections, "192.0.2.3").unwrap();
        held.extend(flood(1000));
        assert!(!is_displaced(&new) && connections.open().all.len() == 8);
        // Of two addresses with as many, the one with the oldest loses it.
        new.recognize(None);
        let first = held.iter().position(|place| !is_displaced(place)).unwrap();
        let other = enter(&connections, "192.0.2.4").unwrap();
        assert!(is_displaced(&held[first]) && !is_displaced(&other));
        drop((held, new, other));
        let open = connections.open();
        assert!(open.all.is_empty() && open.crowds.is_empty() && open.addresses.is_empty());
    }
}
